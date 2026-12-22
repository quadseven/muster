"""The HTTP surface, including the parts a stranger can reach.

Two of these endpoints are open to the internet by necessity - a device that has
not enrolled has no credential to present - so the tests that matter are the
ones asserting what an unauthenticated caller CANNOT do, and that the full
happy path still ends with a real certificate.

`test_the_whole_ceremony_end_to_end` is the readable one: mint, present, vouch,
collect, and the certificate that comes out is signed by the CA and carries the
name the administrator vouched for rather than the one the device asked for.
"""
from __future__ import annotations

import base64
import datetime as dt
import io
import json
import os
import pathlib
import urllib.parse
import zlib
from email.utils import format_datetime

import pytest
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from starlette.routing import Host

from muster import console, telemetry
from muster import kith as kith_store
from muster.api import State, create_app
from muster.device_channel import _take_diagnostic_slot
from muster.ca import Authority
from muster.enroll import (
    DEFAULT_SCANNED_CODE_TTL_S,
    MAX_ATTEMPTS,
    Enrollment,
    Pending,
    Shape,
    fingerprint,
)
from muster.proof import Proofs, payload_digest, signing_message
from muster.revocation import CLOCK_SKEW, FRESHNESS
from tests.app_pool import pooled_client
from tests.conftest import FakeProvider

# One shared fake identity provider for every test in this file that needs "an
# administrator, signed in" - not the bootstrap token, which has been removed.
# A single instance so its signing key is consistent everywhere `ADMIN` is
# presented as a cookie: any `State` built with `_ADMIN_PROVIDER.sign_in()`
# will verify it.
_ADMIN_PROVIDER = FakeProvider()
ADMIN = {console.SESSION_COOKIE: _ADMIN_PROVIDER.id_token()}


class Clock:
    def __init__(self) -> None:
        self.t = dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc).timestamp()

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def state(clock):
    return State(
        enrollment=Enrollment(clock=clock),
        authority=Authority.create(
            "muster test CA",
            clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
        ),
        sign_in=_ADMIN_PROVIDER.sign_in(),
        telemetry=telemetry.Telemetry(record=True),
    )


@pytest.fixture()
def client(state):
    return pooled_client(state)


def _csr_pem(common_name="whatever-the-device-claims"):
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode(), key


# ---- the ceremony --------------------------------------------------------


def test_the_whole_ceremony_end_to_end(client, state):
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]

    csr_pem, key = _csr_pem(common_name="i-would-like-to-be-admin")
    presented = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "pixel-6a-new"},
    )
    assert presented.status_code == 202
    request_id = presented.json()["request_id"]
    fingerprint = presented.json()["fingerprint"]

    # The administrator sees the same fingerprint the device is displaying.
    listed = client.get("/v1/enroll/requests", cookies=ADMIN).json()["pending"]
    assert [p["fingerprint"] for p in listed] == [fingerprint]

    vouched = client.post(
        f"/v1/enroll/requests/{request_id}/vouch",
        json={"fingerprint": fingerprint},
        cookies=ADMIN,
    )
    assert vouched.status_code == 200

    collected = client.get(f"/v1/enroll/requests/{request_id}/identity")
    assert collected.status_code == 200
    cert = x509.load_pem_x509_certificate(collected.json()["certificate_pem"].encode())

    # The name is the vouched one, not the requested one.
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "pixel-6a-new"
    # And it certifies the key the device actually holds.
    assert cert.public_key().public_numbers() == key.public_key().public_numbers()


def test_an_identity_is_handed_over_only_once(client):
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr_pem, _ = _csr_pem()
    presented = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "pixel"},
    ).json()
    client.post(
        f"/v1/enroll/requests/{presented['request_id']}/vouch",
        json={"fingerprint": presented["fingerprint"]},
        cookies=ADMIN,
    )

    first = client.get(f"/v1/enroll/requests/{presented['request_id']}/identity")
    second = client.get(f"/v1/enroll/requests/{presented['request_id']}/identity")
    assert first.status_code == 200
    assert second.status_code == 404, (
        "a certificate left collectable forever is a credential guarded only by "
        "a request id that has, by then, travelled"
    )


def test_a_poll_that_lands_while_a_vouch_is_signing_says_wait_rather_than_no(
    client, state, monkeypatch
):
    """muster#300. A vouch takes the request out of the queue before it signs,
    and the certificate reaches this replica's cache and the kith only after
    the signature. A device poll that lands in between found nothing in any of
    the three places and was answered 404, which the agent reads as gone for
    good: it stops polling for a certificate muster is in the act of signing.
    The device polls every three seconds, so this is the ordinary path, not
    a contrived one."""
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr_pem, _ = _csr_pem()
    presented = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "pixel"},
    ).json()
    identity_path = f"/v1/enroll/requests/{presented['request_id']}/identity"

    # A second client on the same app is the device, polling from its own
    # connection while the administrator's vouch is still inside the signer.
    device = TestClient(client.app)
    during = []
    real_issue = state.authority.issue

    def issue_while_the_device_polls(*args, **kwargs):
        during.append(device.get(identity_path))
        return real_issue(*args, **kwargs)

    monkeypatch.setattr(state.authority, "issue", issue_while_the_device_polls)

    vouched = client.post(
        f"/v1/enroll/requests/{presented['request_id']}/vouch",
        json={"fingerprint": presented["fingerprint"]},
        cookies=ADMIN,
    )
    assert vouched.status_code == 200, vouched.text

    assert [r.status_code for r in during] == [202], [r.text for r in during]
    assert device.get(identity_path).status_code == 200
    # The mark is gone with the vouch, so a request that is collected, or a
    # vouch that is refused, is answered exactly as before.
    assert state.issuing == {}
    assert device.get(identity_path).status_code == 404
    refused = client.post(
        "/v1/enroll/requests/not-a-request/vouch",
        json={"fingerprint": presented["fingerprint"]},
        cookies=ADMIN,
    )
    assert refused.status_code == 404
    assert state.issuing == {}


def test_collecting_before_a_vouch_says_wait_rather_than_no(client):
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr_pem, _ = _csr_pem()
    presented = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "pixel"},
    ).json()

    waiting = client.get(f"/v1/enroll/requests/{presented['request_id']}/identity")
    assert waiting.status_code == 202, "202 is retry; 404 would tell the device to stop"


def test_admin_can_decline_a_pending_request(client):
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr_pem, _ = _csr_pem()
    presented = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "pixel"},
    ).json()
    request_id = presented["request_id"]

    assert client.post(f"/v1/enroll/requests/{request_id}/decline").status_code == 401

    declined = client.post(
        f"/v1/enroll/requests/{request_id}/decline", cookies=ADMIN
    )
    assert declined.status_code == 200, declined.text
    assert declined.json() == {"request_id": request_id, "device_name": "pixel"}
    assert client.get("/v1/enroll/requests", cookies=ADMIN).json()["pending"] == []
    assert client.get(f"/v1/enroll/requests/{request_id}/identity").status_code == 404
    assert (
        client.post(f"/v1/enroll/requests/{request_id}/decline", cookies=ADMIN).status_code
        == 404
    )


def test_decline_returns_503_when_ceremony_store_is_unreachable(
    client, state, monkeypatch
):
    def _down(_request_id):
        raise OSError("connection refused")

    monkeypatch.setattr(state.enrollment.store, "take_pending", _down)

    response = client.post("/v1/enroll/requests/req-1/decline", cookies=ADMIN)
    assert response.status_code == 503
    assert "do not start a new enrollment" in response.json()["detail"]


# ---- one ceremony, two replicas -------------------------------------------
#
# Muster runs one replica today, but every step must already work when the
# steps land on different replicas: the kith is shared state, and the
# short-lived half of the ceremony now lives in the same store (muster#243).
# These tests hold two app instances over one shared store - two States, two
# Enrollments, two Kiths, one MemoryRecords - and run one ceremony across
# them: mint on A, present on B, vouch on A, collect on B.


def _replica(clock, records, authority):
    state = State(
        enrollment=Enrollment(clock=clock, store=records),
        authority=authority,
        sign_in=_ADMIN_PROVIDER.sign_in(),
        kith=kith_store.Kith(records),
    )
    return state, pooled_client(state)


def test_one_ceremony_runs_across_two_instances_on_one_store(clock):
    """Mint on A, present on B, vouch on A, collect on B - and the certificate
    is real: signed by the shared CA, for the key the device holds (muster#243).
    """
    records = kith_store.MemoryRecords()
    authority = Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    _state_a, client_a = _replica(clock, records, authority)
    _state_b, client_b = _replica(clock, records, authority)

    code = client_a.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]

    csr_pem, key = _csr_pem(common_name="i-would-like-to-be-admin")
    presented = client_b.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "pixel-6a-new"},
    )
    assert presented.status_code == 202
    request_id = presented.json()["request_id"]
    presented_fingerprint = presented.json()["fingerprint"]

    # The console served by A sees the request B took.
    listed = client_a.get("/v1/enroll/requests", cookies=ADMIN).json()["pending"]
    assert [p["fingerprint"] for p in listed] == [presented_fingerprint]

    vouched = client_a.post(
        f"/v1/enroll/requests/{request_id}/vouch",
        json={"fingerprint": presented_fingerprint},
        cookies=ADMIN,
    )
    assert vouched.status_code == 200

    # The certificate was signed on A and collected from B.
    collected = client_b.get(f"/v1/enroll/requests/{request_id}/identity")
    assert collected.status_code == 200
    cert = x509.load_pem_x509_certificate(collected.json()["certificate_pem"].encode())
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "pixel-6a-new"
    assert cert.public_key().public_numbers() == key.public_key().public_numbers()

    # And it is handed over once, across instances too.
    assert client_b.get(f"/v1/enroll/requests/{request_id}/identity").status_code == 404


def test_peer_replica_returns_202_during_signing_and_200_after_completion(
    clock, monkeypatch
):
    """While replica A is inside `ca.issue`, both replica A and peer replica B
    return HTTP 202 on collect, while peer `list_pending` and `decline` exclude
    the actively leased request. Once signing completes, peer collect returns 200."""
    records = kith_store.MemoryRecords()
    authority = Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    state_a, client_a = _replica(clock, records, authority)
    _state_b, client_b = _replica(clock, records, authority)

    code = client_a.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr_pem, _key = _csr_pem()
    presented = client_b.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "pixel-lease"},
    ).json()
    request_id = presented["request_id"]
    identity_path = f"/v1/enroll/requests/{request_id}/identity"

    observed = {}
    real_issue = state_a.authority.issue

    def issue_while_polling(*args, **kwargs):
        observed["signing_replica_collect"] = client_a.get(identity_path).status_code
        observed["peer_replica_collect"] = client_b.get(identity_path).status_code
        observed["peer_list_pending"] = client_b.get(
            "/v1/enroll/requests", cookies=ADMIN
        ).json()["pending"]
        observed["peer_decline"] = client_b.post(
            f"/v1/enroll/requests/{request_id}/decline", cookies=ADMIN
        ).status_code
        return real_issue(*args, **kwargs)

    monkeypatch.setattr(state_a.authority, "issue", issue_while_polling)

    vouched = client_a.post(
        f"/v1/enroll/requests/{request_id}/vouch",
        json={"fingerprint": presented["fingerprint"]},
        cookies=ADMIN,
    )
    assert vouched.status_code == 200, vouched.text
    assert observed == {
        "signing_replica_collect": 202,
        "peer_replica_collect": 202,
        "peer_list_pending": [],
        "peer_decline": 404,
    }

    collected = client_b.get(identity_path)
    assert collected.status_code == 200, collected.text
    assert client_b.get(identity_path).status_code == 404


def test_concurrent_vouch_issues_one_certificate_and_returns_404_to_second(
    clock, monkeypatch
):
    """Two simultaneous vouch requests for the same request_id issue exactly
    one certificate and answer HTTP 404 to the second caller."""
    import threading

    records = kith_store.MemoryRecords()
    authority = Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    _state_a, client_a = _replica(clock, records, authority)
    _state_b, client_b = _replica(clock, records, authority)

    code = client_a.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr_pem, _key = _csr_pem()
    presented = client_a.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "pixel-race"},
    ).json()
    request_id = presented["request_id"]
    fp = presented["fingerprint"]

    barrier = threading.Barrier(2, timeout=2.0)
    real_get_pending = records.get_pending

    def synchronized_get_pending(req_id):
        result = real_get_pending(req_id)
        try:
            barrier.wait()
        except threading.BrokenBarrierError:
            pass
        return result

    issue_count = 0
    issue_lock = threading.Lock()
    real_issue = authority.issue

    def counted_issue(*args, **kwargs):
        nonlocal issue_count
        with issue_lock:
            issue_count += 1
        return real_issue(*args, **kwargs)

    monkeypatch.setattr(records, "get_pending", synchronized_get_pending)
    monkeypatch.setattr(authority, "issue", counted_issue)

    statuses = []

    def do_vouch(c):
        resp = c.post(
            f"/v1/enroll/requests/{request_id}/vouch",
            json={"fingerprint": fp},
            cookies=ADMIN,
        )
        statuses.append(resp.status_code)

    threads = [
        threading.Thread(target=do_vouch, args=(client_a,)),
        threading.Thread(target=do_vouch, args=(client_b,)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    assert sorted(statuses) == [200, 404], statuses
    assert issue_count == 1


@pytest.mark.parametrize("kind", ["untrusted", "invalid_name"])
def test_vouch_422_refusal_deletes_pending_row_immediately(clock, monkeypatch, kind):
    """When `_issue` refuses with HTTP 422 (Untrusted CSR or ValueError invalid
    device name), the pending row is deleted immediately rather than lingering
    until lease expiry."""
    from muster.ca import Untrusted

    exc = (
        Untrusted("CSR rejected by CA")
        if kind == "untrusted"
        else ValueError("invalid common name")
    )
    records = kith_store.MemoryRecords()
    authority = Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    state_a, client_a = _replica(clock, records, authority)
    _state_b, client_b = _replica(clock, records, authority)

    code = client_a.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr_pem, _key = _csr_pem()
    presented = client_a.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "pixel-bad"},
    ).json()
    request_id = presented["request_id"]

    def refuse(*_args, **_kwargs):
        raise exc

    monkeypatch.setattr(state_a.authority, "issue", refuse)

    vouched = client_a.post(
        f"/v1/enroll/requests/{request_id}/vouch",
        json={"fingerprint": presented["fingerprint"]},
        cookies=ADMIN,
    )
    assert vouched.status_code == 422, vouched.text
    assert client_b.get(f"/v1/enroll/requests/{request_id}/identity").status_code == 404
    assert client_b.get("/v1/enroll/requests", cookies=ADMIN).json()["pending"] == []


# ---- one proof, two replicas (muster#274) ---------------------------------
#
# Every proven device request is two HTTP requests: a challenge, then the
# signed answer. Behind one Service the two legs land on replicas
# independently, so a nonce issued by one replica has to be answerable on the
# other. These tests hold two app instances over one shared store, as the
# ceremony tests above do, and split the legs across them.


def _proving_replica(clock, records, authority):
    state = State(
        enrollment=Enrollment(clock=clock, store=records),
        authority=authority,
        sign_in=_ADMIN_PROVIDER.sign_in(),
        kith=kith_store.Kith(records),
        proofs=Proofs(
            clock=clock,
            ca_certificate=authority.certificate_chain[0],
            ca_chain=authority.certificate_chain,
            store=records,
        ),
        telemetry=telemetry.Telemetry(record=True),
    )
    return state, pooled_client(state)


def _device_holding(authority):
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
    )
    identity = authority.issue(csr.public_bytes(serialization.Encoding.DER), "pixel")
    return key, identity.certificate_pem.decode()


def _signed_answer(
    key, certificate_pem, nonce, path="/v1/auth/verify", method="POST", **extra
):
    digest = payload_digest(extra)
    signature = key.sign(
        signing_message(nonce, method, path, digest), ec.ECDSA(hashes.SHA256())
    )
    return {
        "nonce": nonce,
        "signature_b64": base64.b64encode(signature).decode(),
        "certificate_pem": certificate_pem,
        "proof_version": 2,
        **extra,
    }


def test_a_challenge_issued_by_one_instance_is_answered_on_another(clock):
    """The challenge on A, the answer on B. On main the nonce lived in A's
    memory only, so B answered NO_SUCH_NONCE (400) to a device that had done
    everything right, about half of all proven requests with two replicas."""
    records = kith_store.MemoryRecords()
    authority = Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    _state_a, client_a = _proving_replica(clock, records, authority)
    _state_b, client_b = _proving_replica(clock, records, authority)
    key, certificate_pem = _device_holding(authority)

    nonce = client_a.post("/v1/auth/challenge", json={}).json()["nonce"]
    answered = client_b.post("/v1/auth/verify", json=_signed_answer(key, certificate_pem, nonce))
    assert answered.status_code == 200, answered.text
    assert answered.json()["verdict"] == "ok"

    # Still single use, across instances: the answer B accepted is refused by
    # both, including A, which issued it.
    for client in (client_a, client_b):
        replayed = client.post("/v1/auth/verify", json=_signed_answer(key, certificate_pem, nonce))
        assert replayed.status_code == 400
        detail = replayed.json()["detail"]
        assert detail != "no-such-nonce"
        assert "new challenge" in detail


def test_an_expired_challenge_is_swept_once_across_instances(clock):
    """Two replicas sweeping one store count each dead challenge once."""
    from muster.proof import NONCE_TTL_S

    records = kith_store.MemoryRecords()
    authority = Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    state_a, client_a = _proving_replica(clock, records, authority)
    state_b, _client_b = _proving_replica(clock, records, authority)
    for _ in range(3):
        client_a.post("/v1/auth/challenge", json={})
    assert len(state_b.proofs.challenges) == 3

    clock.advance(NONCE_TTL_S + 1)
    assert state_a.proofs.sweep() + state_b.proofs.sweep() == 3


class _UnreachableChallenges(kith_store.MemoryRecords):
    """A store whose challenge table does not answer, as a database that has
    gone away does not."""

    def _gone(self, *_args):
        raise OSError("server closed the connection unexpectedly")

    put_challenge = take_challenge = sweep_challenges = list_challenges = _gone


def test_an_unreachable_challenge_store_is_503_not_a_verdict(clock):
    """A nonce issued into one replica's memory because the store did not
    answer is one every other replica refuses, and a 400 on the answer blames
    the device for the server's outage. Both legs say 503: retry."""
    records = _UnreachableChallenges()
    authority = Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    _state, client = _proving_replica(clock, records, authority)
    key, certificate_pem = _device_holding(authority)

    issued = client.post("/v1/auth/challenge", json={})
    assert issued.status_code == 503
    assert issued.headers["cache-control"] == "no-store"
    assert "server closed" not in issued.text, "a driver error reached the response"

    answered = client.post(
        "/v1/auth/verify", json=_signed_answer(key, certificate_pem, "any-nonce")
    )
    assert answered.status_code == 503
    assert answered.headers["cache-control"] == "no-store"


class _RefusesNul(kith_store.MemoryRecords):
    """A store that refuses a NUL byte the way the Postgres driver does.

    PostgreSQL `text` cannot hold one, and the driver refuses the statement
    before it is sent. The store is healthy: only that one value is refused.
    """

    def __init__(self) -> None:
        super().__init__()
        self.asked: list[str] = []

    def _refuse_nul(self, value: str) -> None:
        self.asked.append(value)
        if "\x00" in value:
            raise ValueError("PostgreSQL text fields cannot contain NUL (0x00) bytes")

    def take_challenge(self, nonce):
        self._refuse_nul(nonce)
        return super().take_challenge(nonce)

    def claim_code(self, code, now):
        self._refuse_nul(code)
        return super().claim_code(code, now)


def test_a_nonce_that_could_not_have_been_issued_is_not_an_outage(clock):
    """The nonce arrives on an open route and went to the store as it came. A
    NUL byte there is a statement the store refuses, which the challenge layer
    reported as an outage: a 503 telling the device to retry, and a count on the
    `proof.store.unreachable` series on a healthy database. A nonce is
    `token_urlsafe`, so anything outside that alphabet was never issued."""
    records = _RefusesNul()
    authority = Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    state, client = _proving_replica(clock, records, authority)
    key, certificate_pem = _device_holding(authority)

    for impossible in ("\x00", "a\x00b", "with space", "a/b", "x" * 300):
        answered = client.post(
            "/v1/auth/verify", json=_signed_answer(key, certificate_pem, impossible)
        )
        assert answered.status_code == 400, (impossible, answered.text)
        detail = answered.json()["detail"]
        assert detail != "no-such-nonce"
        assert "new challenge" in detail
        assert answered.headers["cache-control"] == "no-store"
    assert records.asked == [], "the store was asked about a nonce nobody issued"
    assert not any(
        "proof.store.unreachable" in line for line in state.telemetry.sent
    ), "a refused value was counted as a store outage"

    # A nonce the server did issue still reaches the store and still proves.
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    answered = client.post(
        "/v1/auth/verify", json=_signed_answer(key, certificate_pem, nonce)
    )
    assert answered.status_code == 200, answered.text
    assert records.asked == [nonce]


def test_a_pairing_code_that_could_not_have_been_minted_is_not_an_outage(clock):
    """The same hole on the enrollment route. A code with a NUL byte is ASCII, so
    it passed the guard that turns a non-ASCII code into a wrong guess, reached
    the store, and came back as a 503 saying the ceremony store is unreachable
    and telling the device not to start a new enrollment. Every minted code is
    six digits or `token_urlsafe`, so anything else is a wrong guess."""
    records = _RefusesNul()
    authority = Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    state, client = _proving_replica(clock, records, authority)
    live = state.enrollment.mint()
    csr_pem, _key = _csr_pem()

    for impossible in ("12345\x00", "123 456", "abc/def"):
        presented = client.post(
            "/v1/enroll/requests",
            json={"code": impossible, "csr_pem": csr_pem, "device_name": "pixel"},
        )
        assert presented.status_code == 403, (impossible, presented.text)
    assert records.asked == [], "the store was asked about a code nobody minted"
    # Still a wrong guess, so still charged: a refusal that cost nothing would
    # be a way to probe the window for free.
    assert records.find_code(live).attempts == 3


# ---- what a stranger cannot do -------------------------------------------


@pytest.mark.parametrize(
    "method,path",
    [("post", "/v1/enroll/codes"),
     ("get", "/v1/enroll/requests"),
     ("post", "/v1/enroll/requests/anything/vouch"),
     ("post", "/v1/enroll/requests/anything/decline")],
)
def test_admin_endpoints_refuse_without_a_token(client, method, path):
    # GET takes no body in this client, so the kwarg cannot be passed blindly.
    kwargs = {"json": {}} if method == "post" else {}
    response = getattr(client, method)(path, **kwargs)
    assert response.status_code == 401


def test_admin_endpoints_refuse_a_wrong_token(client):
    response = client.post(
        "/v1/enroll/codes", json={}, headers={"Authorization": "Bearer nope"}
    )
    assert response.status_code == 401


def test_a_bare_token_without_the_bearer_prefix_is_refused(client):
    response = client.post(
        "/v1/enroll/codes", json={}, headers={"Authorization": "test-admin-token"}
    )
    assert response.status_code == 401


def test_a_racer_who_guesses_the_code_gets_nothing_without_a_vouch(client):
    """The attack, over HTTP this time. The racer presents successfully - that
    endpoint is open by necessity - and then cannot get past the vouch, because
    the administrator is comparing against the fingerprint on their own device."""
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]

    attacker_csr, _ = _csr_pem()
    attacker = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": attacker_csr, "device_name": "not-your-phone"},
    ).json()

    honest_fingerprint = "AAAA BBBB CCCC DDDD"
    refused = client.post(
        f"/v1/enroll/requests/{attacker['request_id']}/vouch",
        json={"fingerprint": honest_fingerprint},
        cookies=ADMIN,
    )
    assert refused.status_code == 409
    assert client.get(
        f"/v1/enroll/requests/{attacker['request_id']}/identity"
    ).status_code == 202


# ---- refusals map to statuses a device can act on ------------------------


def test_a_wrong_code_is_403(client):
    minted = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    wrong = f"{(int(minted) + 1) % 10 ** 6:06d}"
    csr_pem, _ = _csr_pem()
    response = client.post(
        "/v1/enroll/requests",
        json={"code": wrong, "csr_pem": csr_pem, "device_name": "pixel"},
    )
    assert response.status_code == 403


def test_an_expired_code_is_410_not_403(client, clock):
    """410 and 403 are both no; only one of them means "ask for a new code"."""
    code = client.post(
        "/v1/enroll/codes", json={"ttl_s": 300.0}, cookies=ADMIN
    ).json()["code"]
    clock.advance(301.0)
    csr_pem, _ = _csr_pem()
    response = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "pixel"},
    )
    assert response.status_code == 410


@pytest.mark.parametrize(
    "raw", ["NaN", "Infinity", "-Infinity", "0", "-5", "3601", "1e308"]
)
def test_a_ttl_that_is_not_a_window_of_minutes_is_422_and_mints_nothing(
    state, raw
):
    """Python's JSON parser reads NaN and Infinity. On main a NaN or infinite
    TTL stored a code that never expires or sweeps, then failed to render the
    response, so the administrator got a 500 and never saw the code
    (muster#272). The refusal must render too: a validation error that quotes
    NaN back is itself a 500."""
    client = pooled_client(state, raise_server_exceptions=False)
    client.cookies.update(ADMIN)
    response = client.post(
        "/v1/enroll/codes",
        content=b'{"ttl_s": ' + raw.encode() + b"}",
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 422, response.text
    assert "ttl_s" in response.json()["detail"]
    assert state.enrollment.codes == {}


def test_an_ordinary_ttl_still_mints(client, state):
    response = client.post(
        "/v1/enroll/codes", json={"ttl_s": 120.0}, cookies=ADMIN
    )
    assert response.status_code == 201
    assert response.json()["ttl_s"] == 120.0
    assert state.enrollment.codes[response.json()["code"]].ttl_s == 120.0


@pytest.mark.parametrize("raw_ttl,expected", [("60", 60.0), ("300.0", 300.0)])
def test_integer_and_float_ttls_still_mint(client, state, raw_ttl, expected):
    response = client.post(
        "/v1/enroll/codes",
        content=b'{"ttl_s": ' + raw_ttl.encode() + b"}",
        headers={"content-type": "application/json"},
        cookies=ADMIN,
    )
    assert response.status_code == 201, response.text
    assert response.json()["ttl_s"] == expected
    assert state.enrollment.codes[response.json()["code"]].ttl_s == expected


@pytest.mark.parametrize("raw_bool", ["true", "false"])
def test_boolean_ttl_is_rejected_with_422_and_mints_nothing(state, raw_bool):
    client = pooled_client(state, raise_server_exceptions=False)
    client.cookies.update(ADMIN)
    response = client.post(
        "/v1/enroll/codes",
        content=b'{"ttl_s": ' + raw_bool.encode() + b"}",
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 422, response.text
    body = response.json()
    assert body["code"] == "validation-error"
    assert isinstance(body["detail"], list)
    assert all("input" not in item for item in body["detail"])
    assert state.enrollment.codes == {}


def test_a_reused_code_is_409(client):
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr_pem, _ = _csr_pem()
    body = {"code": code, "csr_pem": csr_pem, "device_name": "pixel"}
    client.post("/v1/enroll/requests", json=body)
    assert client.post("/v1/enroll/requests", json=body).status_code == 409


def test_an_unreadable_csr_is_400(client):
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    response = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": "not a csr", "device_name": "pixel"},
    )
    assert response.status_code == 400


def _with_an_unknown_key_type(csr_pem: str) -> str:
    """The same CSR with its key's algorithm moved to an unassigned OID.

    The PEM still loads, because the library reads the key lazily, so this is
    the input that gets past `load_pem_x509_csr` and only fails when something
    asks for the public key.
    """
    der = x509.load_pem_x509_csr(csr_pem.encode()).public_bytes(serialization.Encoding.DER)
    ec_public_key = bytes.fromhex("06072a8648ce3d0201")  # 1.2.840.10045.2.1
    assert der.count(ec_public_key) == 1
    unknown = der.replace(ec_public_key, bytes.fromhex("06072a8648ce3d027f"))
    body = base64.encodebytes(unknown).decode()
    return f"-----BEGIN CERTIFICATE REQUEST-----\n{body}-----END CERTIFICATE REQUEST-----\n"


def test_a_csr_with_a_key_type_the_library_cannot_read_is_400_not_500(state):
    """muster#294. The key is read on `csr.public_key()`, after the parse, and a
    key type the library does not know raises `UnsupportedAlgorithm` there. That
    is not a ValueError, so it escaped as a 500 with a traceback in the CA
    process's log, on an open route and before any pairing code was checked."""
    client = pooled_client(state, raise_server_exceptions=False)
    csr_pem, _ = _csr_pem()
    response = client.post(
        "/v1/enroll/requests",
        json={
            "code": "000000",
            "csr_pem": _with_an_unknown_key_type(csr_pem),
            "device_name": "pixel",
        },
    )
    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert detail.startswith("unreadable CSR")
    assert "PEM-encoded" in detail and "P-256" in detail
    assert "https://" not in detail
    assert "cryptography" not in detail.lower()
    assert "MalformedFraming" not in detail


def test_malformed_pem_csr_on_enrollment_returns_safe_400(state):
    client = pooled_client(state, raise_server_exceptions=False)
    response = client.post(
        "/v1/enroll/requests",
        json={
            "code": "000000",
            "csr_pem": "not-a-pem-csr",
            "device_name": "pixel",
        },
    )
    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert detail.startswith("unreadable CSR")
    assert "PEM-encoded" in detail and "P-256" in detail
    assert "https://" not in detail
    assert "cryptography" not in detail.lower()
    assert "MalformedFraming" not in detail


def _tampered_p256_csr_pem() -> str:
    """A P-256 CSR with a flipped signature byte."""
    csr_pem, _ = _csr_pem()
    der = bytearray(
        x509.load_pem_x509_csr(csr_pem.encode()).public_bytes(serialization.Encoding.DER)
    )
    der[-1] ^= 0xFF
    body = base64.encodebytes(bytes(der)).decode()
    return f"-----BEGIN CERTIFICATE REQUEST-----\n{body}-----END CERTIFICATE REQUEST-----\n"


def _rsa_csr_pem() -> str:
    """A self-signed 3072-bit RSA CSR."""
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wrong-key")]))
        .sign(rsa_key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def _non_p256_ec_csr_pem() -> str:
    """A self-signed EC CSR on a non-P-256 curve."""
    ec_key = ec.generate_private_key(ec.SECP384R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wrong-curve")]))
        .sign(ec_key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode()


@pytest.mark.parametrize(
    "bad_csr_factory",
    [_tampered_p256_csr_pem, _rsa_csr_pem, _non_p256_ec_csr_pem],
    ids=["tampered-p256", "rsa", "secp384r1"],
)
def test_invalid_csr_is_422_and_does_not_spend_typed_code(client, bad_csr_factory):
    """An invalid CSR is rejected with 422 before the pairing code is claimed."""
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    rejected = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": bad_csr_factory(), "device_name": "pixel"},
    )
    assert rejected.status_code == 422
    assert client.get("/v1/enroll/requests", cookies=ADMIN).json()["pending"] == []

    valid_csr, _ = _csr_pem()
    retried = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": valid_csr, "device_name": "pixel"},
    )
    assert retried.status_code == 202
    pending = client.get("/v1/enroll/requests", cookies=ADMIN).json()["pending"]
    assert len(pending) == 1


def test_invalid_base64_signature_on_verify_returns_safe_uncached_400(state):
    client = _proof_client(state)
    response = client.post(
        "/v1/auth/verify",
        json={
            "nonce": "any-nonce",
            "signature_b64": "not valid base64!!!",
            "certificate_pem": "-----BEGIN CERTIFICATE-----\n",
        },
    )
    assert response.status_code == 400, response.text
    assert response.headers["Cache-Control"] == "no-store"
    detail = response.json()["detail"]
    assert "base64" in detail
    assert "retry" in detail
    assert "Only base64 data is allowed" not in detail


# ---- startup -------------------------------------------------------------


def test_the_app_refuses_to_start_without_administrator_sign_in(monkeypatch):
    """An admin surface that comes up open because a variable was unset fails at
    the worst moment: the first time it is exposed, before anyone is watching."""
    from muster.api import app_from_env

    for name in _SIGN_IN_ENV:
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(RuntimeError) as caught:
        app_from_env()
    assert "MUSTER_OIDC" in str(caught.value)


def test_health_endpoints_need_no_token(client):
    assert client.get("/livez").status_code == 200
    assert client.get("/readyz").status_code == 200


# ---- the console ---------------------------------------------------------


def test_the_console_is_served_and_carries_no_secrets(client):
    """Unauthenticated on purpose - it is the page the sign-in button is on,
    and there is nothing in it that is not in this repository. Everything it
    shows comes from calls that carry the session cookie, so a reader who is
    not signed in gets the shell and no data."""
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    body = response.text
    assert "PRIVATE KEY" not in body


def test_the_console_makes_the_operator_confirm_the_fingerprint(client):
    """The security model is a comparison between two screens. A one-click
    approve makes it a comparison between a human and their own impatience, so
    the page must open a confirmation that shows the fingerprint alone."""
    body = client.get("/").text
    assert "openConfirm" in body
    assert "Does this match the device?" in body
    # The vouch call must send a fingerprint, not just an id.
    assert "fingerprint: pendingRequest.fingerprint" in body


def test_the_console_does_not_persist_a_credential(client):
    """The session is an HttpOnly cookie the browser attaches on its own, so
    there is nothing for the page to keep - and a credential a script can read
    is the shared token in a different shirt."""
    body = client.get("/").text
    # Checks for CALLS, not for the word: the page carries a comment explaining
    # why it stores nothing, and an assertion that trips on its own
    # documentation teaches people to delete the comment.
    for store in ("localStorage", "sessionStorage"):
        for call in (f"{store}.setItem", f"{store}["):
            assert call not in body, f"the console persists a credential via {call}"


# ---- the pairing QR, which is gone ---------------------------------------


def test_there_is_no_pairing_qr_because_nothing_could_ever_read_it(client):
    """A QR nothing can scan is worse than no QR (muster#47).

    This endpoint rendered the pairing code as a QR "so a freshly provisioned
    device needs neither typed at it", and no device could read it: the agent
    declares no CAMERA permission, contains no scanner, and EnrollActivity has
    only a MAIN/LAUNCHER intent-filter. Drawing it taught an operator to hold a
    phone up to a monitor and wait for something that would never happen.

    Asserted rather than deleted quietly, because the tempting fix for "the QR
    does nothing" is to add the endpoint back rather than the scanner.
    """
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    assert client.get(f"/v1/enroll/codes/{code}/qr.svg", cookies=ADMIN).status_code == 404


# ---- proof of possession over HTTP ---------------------------------------


def _proof_client(state):
    from muster.proof import Proofs
    from cryptography import x509 as _x509

    state.proofs = Proofs(
        clock=state.enrollment.clock,
        ca_certificate=_x509.load_pem_x509_certificate(state.authority.certificate_pem),
    )
    return pooled_client(state)


def test_a_device_proves_possession_over_http(state):
    import base64

    client = _proof_client(state)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
    )
    identity = state.authority.issue(csr.public_bytes(serialization.Encoding.DER), "pixel")

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    response = client.post(
        "/v1/auth/verify",
        json=_signed_answer(key, identity.certificate_pem.decode(), nonce),
    )
    assert response.status_code == 200
    assert response.json()["verdict"] == "ok"


def test_an_unrecognised_certificate_is_401_not_403(state):
    """401 says 'I do not know you, enroll'; 403 would say 'I know you and you
    may not'. A device acting on the wrong one does the wrong recovery."""
    import base64

    client = _proof_client(state)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "impostor")])
    now = dt.datetime.now(dt.timezone.utc)
    selfsigned = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    ).public_bytes(serialization.Encoding.PEM)

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    response = client.post(
        "/v1/auth/verify",
        json=_signed_answer(key, selfsigned.decode(), nonce),
    )
    assert response.status_code == 401


def test_unanswered_challenges_do_not_accumulate_forever(state, clock):
    """`Proofs.sweep` HAD TESTS AND NO CALLER, which is this codebase's own
    recurring failure - a mechanism that is written, green, and unreachable.

    It matters more now that every device asks for a nonce at every boot
    (muster#46): a challenge nobody answers stayed in memory for the life of the
    process, so anyone who could reach this open endpoint could grow the pod
    that holds the CA without limit, one request at a time.
    """
    from muster.proof import NONCE_TTL_S

    client = _proof_client(state)
    for _ in range(20):
        assert client.post("/v1/auth/challenge", json={}).status_code == 201
    assert len(state.proofs.challenges) == 20

    clock.advance(NONCE_TTL_S + 1)
    client.post("/v1/auth/challenge", json={})

    assert len(state.proofs.challenges) == 1, (
        "expired challenges were never reclaimed"
    )


def _capped_challenge_replica(clock, max_challenges=3):
    records = kith_store.MemoryRecords(max_challenges=max_challenges)
    authority = Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    state, client = _proving_replica(clock, records, authority)
    return state, client, authority


def test_challenge_endpoint_enforces_cap_with_429_and_telemetry(clock):
    """POST /v1/auth/challenge returns 429 with Retry-After and no-store when
    active challenges hit the configured cap and emits capacity telemetry."""
    from muster.proof import NONCE_TTL_S

    state, client, _authority = _capped_challenge_replica(clock, max_challenges=3)

    for _ in range(3):
        assert client.post("/v1/auth/challenge", json={}).status_code == 201

    refused = client.post("/v1/auth/challenge", json={})
    assert refused.status_code == 429
    assert refused.headers["retry-after"] == str(int(NONCE_TTL_S))
    assert refused.headers["cache-control"] == "no-store"
    sent = "\n".join(state.telemetry.sent)
    assert "proof.challenge.refused" in sent
    assert "reason:capacity" in sent
    assert "proof.store.unreachable" not in sent


def test_challenge_endpoint_recovers_after_consumption_and_expiry(clock):
    """POST /v1/auth/challenge recovers from 429 as soon as an active nonce is
    consumed by /v1/auth/verify or expires past NONCE_TTL_S."""
    from muster.proof import NONCE_TTL_S

    state, client, authority = _capped_challenge_replica(clock, max_challenges=3)
    key, certificate_pem = _device_holding(authority)

    nonces = [
        client.post("/v1/auth/challenge", json={}).json()["nonce"] for _ in range(3)
    ]
    assert client.post("/v1/auth/challenge", json={}).status_code == 429

    # Consuming one challenge frees capacity immediately.
    verified = client.post(
        "/v1/auth/verify", json=_signed_answer(key, certificate_pem, nonces[0])
    )
    assert verified.status_code == 200
    assert client.post("/v1/auth/challenge", json={}).status_code == 201
    assert client.post("/v1/auth/challenge", json={}).status_code == 429

    # Advancing past TTL frees all expired challenges.
    clock.advance(NONCE_TTL_S + 1)
    recovered = client.post("/v1/auth/challenge", json={})
    assert recovered.status_code == 201
    assert len(state.proofs.challenges) == 1


def test_a_signature_that_is_not_base64_is_400(state):
    client = _proof_client(state)
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    response = client.post("/v1/auth/verify", json={
        "nonce": nonce, "signature_b64": "not base64!!", "certificate_pem": "x",
    })
    assert response.status_code == 400


# ---- a device fetching its own configuration (muster#46) -----------------
#
# The tests that carry the security are
# `one_devices_secrets_never_reach_another` and
# `a_served_secret_never_reaches_a_log_or_a_metric`. The one that carries the
# rule in CONTEXT.md is `an_unreadable_policy_is_503_and_not_an_empty_answer`:
# operation must not need the internet, so an answer muster is not sure of must
# be refused rather than shortened, or a device withdraws policy over a bad byte.


def _enrolled(state, name="pixel", record=False):
    """A device with a real certificate from this state's CA, and its key."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .sign(key, hashes.SHA256())
    )
    identity = state.authority.issue(csr.public_bytes(serialization.Encoding.DER), name)
    from muster.enroll import key_id as _key_id

    device_id = _key_id(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    if record:
        now = state.kith.now()
        state.kith.issued(
            kith_store.Device(
                key_id=device_id,
                fingerprint=fingerprint(
                    key.public_key().public_bytes(
                        serialization.Encoding.DER,
                        serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                ),
                name=name,
                first_seen=now,
                last_seen=now,
            ),
            kith_store.Certificate(
                serial=f"{identity.serial:X}",
                request_id=f"test-{identity.serial:X}",
                not_before=identity.not_before,
                not_after=identity.not_after,
                issued_at=now,
                certificate_pem=identity.certificate_pem.decode(),
            ),
        )
    return key, identity, device_id


def _collect_identity(client, state, request_id=None):
    """The certificate a self-vouched device is issued, as the device sees it.

    Goes through the polling endpoint the handset actually uses, so the test
    exercises the same path. Without a request id, the one whose certificate
    has not been collected yet is read out of the kith - which is also where
    the device would find it, since the held certificate lives there now
    (muster#243), not in any one pod's memory.
    """
    from muster.ca import Identity

    if request_id is None:
        for member in state.kith.roll():
            for certificate in state.kith.history(member.device.key_id):
                if certificate.collected_at is None:
                    request_id = certificate.request_id
                    break
            if request_id is not None:
                break
        assert request_id is not None, "no uncollected certificate in the kith"
    body = client.get(f"/v1/enroll/requests/{request_id}/identity").json()
    return Identity(
        certificate_pem=body["certificate_pem"].encode(),
        not_before=dt.datetime.now(dt.timezone.utc),
        not_after=dt.datetime.now(dt.timezone.utc),
        serial=0,
    )


def _fetch_config(client, key, identity):
    """The whole exchange a device makes: challenge, sign, fetch."""
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    return client.post(
        "/v1/device/config",
        json=_signed_answer(
            key, identity.certificate_pem.decode(), nonce, path="/v1/device/config"
        ),
    )


def _send_diagnostics(client, key, identity, diagnostics):
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    return client.post(
        "/v1/device/diagnostics",
        json=_signed_answer(
            key,
            identity.certificate_pem.decode(),
            nonce,
            path="/v1/device/diagnostics",
            diagnostics=diagnostics,
        ),
    )


def test_device_sends_bounded_diagnostics_over_its_proven_identity(state):
    import io
    import json
    from muster import telemetry as telemetry_module

    stream = io.StringIO()
    telemetry_module.configure_logging(stream)
    client = _proof_client(state)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")])
    ).sign(key, hashes.SHA256())
    identity = state.authority.issue(
        csr.public_bytes(serialization.Encoding.DER), "device"
    )

    response = _send_diagnostics(
        client, key, identity,
        ["configuration: refused password=NEVER_EMIT_SENTINEL", "apps: healthy"],
    )

    assert response.status_code == 202
    assert state.telemetry.sent[-1] == "custom.muster.device.diagnostics.received:1|c"
    assert "NEVER_EMIT_SENTINEL" not in stream.getvalue()
    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    report = next(
        event for event in events
        if event["message"] == "device diagnostics received"
    )
    assert "[REDACTED]" in report["diagnostics"][0]


def test_diagnostic_upload_rejects_over_limit_bundle(state):
    client = _proof_client(state)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")])
    ).sign(key, hashes.SHA256())
    identity = state.authority.issue(
        csr.public_bytes(serialization.Encoding.DER), "device"
    )
    response = _send_diagnostics(client, key, identity, ["x" * 513])
    assert response.status_code == 413


def test_diagnostic_upload_rejects_bundle_over_total_byte_limit(state):
    client = _proof_client(state)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")])
    ).sign(key, hashes.SHA256())
    identity = state.authority.issue(
        csr.public_bytes(serialization.Encoding.DER), "device"
    )
    response = _send_diagnostics(client, key, identity, ["x" * 512] * 9)
    assert response.status_code == 413


def test_diagnostic_upload_is_rate_limited_per_device(state):
    client = _proof_client(state)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")])
    ).sign(key, hashes.SHA256())
    identity = state.authority.issue(
        csr.public_bytes(serialization.Encoding.DER), "device"
    )
    assert _send_diagnostics(client, key, identity, ["one"]).status_code == 202
    assert _send_diagnostics(client, key, identity, ["two"]).status_code == 429


def test_diagnostic_upload_is_not_suppressed_when_monotonic_clock_starts_at_zero(
    state, monkeypatch
):
    monkeypatch.setattr("muster.device_channel.time.monotonic", lambda: 0.0)

    assert _take_diagnostic_slot(state, "device") is True
    assert _take_diagnostic_slot(state, "device") is False


# ---- what a device says it did (muster#146) -------------------------------


def _send_report(
    client, key, identity, steps, packages,
    security_patch=None, build_id=None, pending_update=None,
):
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    extra = {
        "steps": steps,
        "packages": packages,
    }
    if security_patch is not None:
        extra["security_patch"] = security_patch
    if build_id is not None:
        extra["build_id"] = build_id
    if pending_update is not None:
        extra["pending_update"] = pending_update
    return client.post(
        "/v1/device/report",
        json=_signed_answer(
            key,
            identity.certificate_pem.decode(),
            nonce,
            path="/v1/device/report",
            **extra,
        ),
    )


_WELDED = (
    "WELDED app.example.companion: INSTALL_FAILED_UPDATE_INCOMPATIBLE - refused "
    "before downloading"
)


def test_a_device_report_is_stored_and_an_administrator_can_read_it(state):
    """The question an MDM could not answer before: did the install work?"""
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)

    response = _send_report(
        client, key, identity,
        steps=[
            {"name": "configuration", "outcome": "fetched", "concerns": []},
            {"name": "install-apps", "outcome": "installed=[]", "concerns": [_WELDED]},
        ],
        packages=[
            {"package": "app.example.companion", "version_code": 78},
            {"package": "app.example.other", "version_code": None},
        ],
    )

    assert response.status_code == 202, response.text
    report = client.get(f"/v1/kith/{device_id}", cookies=ADMIN).json()["report"]
    assert report["steps"][1] == {
        "name": "install-apps", "outcome": "installed=[]", "concerns": [_WELDED],
    }
    assert report["packages"] == [
        {"package": "app.example.companion", "version_code": 78},
        {"package": "app.example.other", "version_code": None},
    ]
    assert report["concerns"] == 1
    assert report["received_at"]
    assert "custom.muster.device.report.received:1|c" in state.telemetry.sent
    assert "custom.muster.device.report.concerns:1|c" in state.telemetry.sent


def test_device_report_carries_security_patch_build_id_and_pending_update(state):
    """The report carries patch level, build id, and pending update state (muster#191)."""
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)

    response = _send_report(
        client, key, identity,
        steps=[],
        packages=[],
        security_patch="2026-10-05",
        build_id="TQ3A.230901.001",
        pending_update=True,
    )
    assert response.status_code == 202, response.text
    report = client.get(f"/v1/kith/{device_id}", cookies=ADMIN).json()["report"]
    assert report["security_patch"] == "2026-10-05"
    assert report["build_id"] == "TQ3A.230901.001"
    assert report["pending_update"] is True


@pytest.mark.parametrize(
    "pending_update",
    [{"status": "pending"}, "true", 1, ["x"]],
)
def test_device_report_refuses_a_pending_update_that_is_not_a_bool(state, pending_update):
    """pending_update is a strict bool: a device cannot store arbitrary JSON in it (muster#191)."""
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)

    response = _send_report(
        client, key, identity,
        steps=[],
        packages=[],
        pending_update=pending_update,
    )
    assert response.status_code == 422, response.text
    assert client.get(f"/v1/kith/{device_id}", cookies=ADMIN).json()["report"] is None


def test_roll_carries_security_patch_build_id_and_pending_update(state):
    """The roll endpoint supplies each device's patch level for the console (muster#191)."""
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)

    _send_report(
        client, key, identity,
        steps=[],
        packages=[],
        security_patch="2026-10-05",
        build_id="TQ3A.230901.001",
        pending_update=False,
    )
    devices = client.get("/v1/kith", cookies=ADMIN).json()["devices"]
    dev = next(d for d in devices if d["key_id"] == device_id)
    assert dev["security_patch"] == "2026-10-05"
    assert dev["build_id"] == "TQ3A.230901.001"
    assert dev["pending_update"] is False


def test_report_freshness_uses_report_time_not_last_seen(state, monkeypatch):
    from muster import routes_kith

    now = [dt.datetime.now(dt.timezone.utc)]
    state.kith = kith_store.Kith(kith_store.MemoryRecords(), clock=lambda: now[0])
    monkeypatch.setattr(routes_kith, "CHECK_IN_STALE_AFTER_PERIODS", 2)
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)
    assert _send_report(client, key, identity, [], [], pending_update=True).status_code == 202

    def assert_freshness(expected):
        roll = client.get("/v1/kith", cookies=ADMIN).json()["devices"]
        detail = client.get(f"/v1/kith/{device_id}", cookies=ADMIN).json()["device"]
        assert next(d for d in roll if d["key_id"] == device_id)["report_freshness"] == expected
        assert detail["report_freshness"] == expected
        assert detail["pending_update"] is True

    assert_freshness("unknown")
    now[0] += dt.timedelta(seconds=1800)
    state.kith.seen(device_id, interval_s=900)
    state.kith.flush()
    assert_freshness("fresh")
    now[0] += dt.timedelta(seconds=1)
    state.kith.seen(device_id, interval_s=900)
    state.kith.flush()
    assert_freshness("stale")


@pytest.mark.parametrize(
    "interval_s,elapsed_s,expected",
    [
        (None, 10, "unknown"),
        (False, 10, "unknown"),
        (True, 10, "unknown"),
        (0, 10, "unknown"),
        (-900, 10, "unknown"),
        (float("nan"), 10, "unknown"),
        (float("inf"), 10, "unknown"),
        (float("-inf"), 10, "unknown"),
        (10**18, 10, "fresh"),
        (10**400, 10, "fresh"),
        (1e308, 10, "fresh"),
        (900, 1800, "fresh"),
        (900, 1801, "stale"),
    ],
)
def test_report_freshness_guards_invalid_huge_and_boundary_intervals(
    monkeypatch, interval_s, elapsed_s, expected
):
    from muster import routes_kith

    monkeypatch.setattr(routes_kith, "CHECK_IN_STALE_AFTER_PERIODS", 2)
    received = dt.datetime(2026, 8, 18, 12, 0, 0, tzinfo=dt.timezone.utc)
    now = received + dt.timedelta(seconds=elapsed_s)
    report = kith_store.ReportSummary(received_at=received)
    assert routes_kith._report_freshness(report, interval_s, now) == expected


_INSTALL_OK_STEPS = [{"name": "install-apps", "outcome": "ok", "concerns": []}]


def _roll_world(state, monkeypatch):
    """Three enrolled devices: a full report, a report with null fields, no report."""
    from muster import routes_kith

    now = [dt.datetime.now(dt.timezone.utc)]
    state.kith = kith_store.Kith(kith_store.MemoryRecords(), clock=lambda: now[0])
    monkeypatch.setattr(routes_kith, "CHECK_IN_STALE_AFTER_PERIODS", 2)
    client = _proof_client(state)
    key_full, id_full, dev_full = _enrolled(state, record=True)
    key_nulls, id_nulls, dev_nulls = _enrolled(state, record=True)
    _, _, dev_none = _enrolled(state, record=True)

    nulls = _send_report(
        client, key_nulls, id_nulls, steps=_INSTALL_OK_STEPS,
        packages=[{"package": "app.example.companion", "version_code": 78}],
        security_patch=None, build_id=None, pending_update=None,
    )
    assert nulls.status_code == 202
    now[0] += dt.timedelta(seconds=2000)
    full = _send_report(
        client, key_full, id_full, steps=_INSTALL_OK_STEPS,
        packages=[{"package": "app.example.companion", "version_code": 152}],
        security_patch="2026-10-05", build_id="TQ3A.230901.001", pending_update=False,
    )
    assert full.status_code == 202
    now[0] += dt.timedelta(seconds=1)
    state.kith.seen(dev_full, interval_s=900)
    state.kith.seen(dev_nulls, interval_s=900)
    state.kith.flush()
    return client, now[0], dev_full, dev_nulls, dev_none


def _expected_roll_body(state, now):
    """The roll as the full-report path serialises it, for a byte comparison."""
    import json

    from muster import routes_kith

    full_reports = state.kith.reports()
    return json.dumps(
        {
            "store": state.kith.status(),
            "devices": [
                routes_kith._member(m, full_reports.get(m.device.key_id), now)
                for m in state.kith.roll()
            ],
            "unrecorded": [],
        },
        separators=(",", ":"),
    ).encode()


def _assert_roll_row(row, security_patch, build_id, pending_update, freshness):
    assert row["security_patch"] == security_patch
    assert row["build_id"] == build_id
    assert row["pending_update"] is pending_update
    assert row["report_freshness"] == freshness


def test_roll_uses_report_summaries_and_matches_full_report_payload_byte_for_byte(
    state, monkeypatch
):
    """GET /v1/kith reads summaries without changing its JSON payload or detail route."""
    client, now, dev_full, dev_nulls, dev_none = _roll_world(state, monkeypatch)
    expected_body = _expected_roll_body(state, now)

    def _forbid_full_reports():
        raise AssertionError("GET /v1/kith must call report_summaries(), not reports()")

    monkeypatch.setattr(state.kith, "reports", _forbid_full_reports)

    roll_response = client.get("/v1/kith", cookies=ADMIN)
    assert roll_response.status_code == 200
    assert roll_response.content == expected_body

    by_id = {d["key_id"]: d for d in roll_response.json()["devices"]}
    _assert_roll_row(by_id[dev_full], "2026-10-05", "TQ3A.230901.001", False, "fresh")
    _assert_roll_row(by_id[dev_nulls], None, None, None, "stale")
    _assert_roll_row(by_id[dev_none], None, None, None, "unknown")

    detail_response = client.get(f"/v1/kith/{dev_full}", cookies=ADMIN)
    assert detail_response.status_code == 200
    detail = detail_response.json()
    assert detail["report"]["steps"] == _INSTALL_OK_STEPS
    assert detail["report"]["packages"] == [
        {"package": "app.example.companion", "version_code": 152}
    ]
    assert isinstance(detail["drift"], dict)
    assert "known" in detail["drift"]


def test_roll_returns_503_when_report_summaries_is_unreachable(monkeypatch):
    """A store failure on report_summaries() returns 503 even if roll() succeeded."""
    from tests.test_kith import Breakable

    records = Breakable()
    state, _ = _kith_state(records=records)
    client = pooled_client(state)
    _enroll(client, name="Pixel 6a")

    def _fail_summaries():
        raise OSError("connection refused")

    monkeypatch.setattr(records, "report_summaries", _fail_summaries)

    response = client.get("/v1/kith", cookies=ADMIN)
    assert response.status_code == 503
    assert "unreachable" in response.json()["detail"]


def test_a_device_that_never_reported_shows_no_report_rather_than_an_empty_one(state):
    """An empty report would read as "every step fine, nothing installed"."""
    client = _proof_client(state)
    _key, _identity, device_id = _enrolled(state, record=True)

    assert client.get(f"/v1/kith/{device_id}", cookies=ADMIN).json()["report"] is None


def test_a_device_report_is_sanitized_before_it_is_kept(state):
    """Concerns are device prose, and a steward can quote a config line."""
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)

    _send_report(
        client, key, identity,
        steps=[{"name": "app-config", "outcome": "token=NEVER_KEEP_SENTINEL",
                "concerns": ["REFUSED password=NEVER_KEEP_SENTINEL"]}],
        packages=[],
    )

    report = client.get(f"/v1/kith/{device_id}", cookies=ADMIN).json()["report"]
    assert "NEVER_KEEP_SENTINEL" not in str(report)
    assert "[REDACTED]" in report["steps"][0]["concerns"][0]


@pytest.mark.parametrize("steps,packages", [
    ([{"name": "x", "outcome": "o" * 513, "concerns": []}], []),
    ([{"name": "x", "outcome": "o", "concerns": ["c" * 513]}], []),
    ([{"name": "x", "outcome": "o", "concerns": ["c"] * 33}], []),
    ([{"name": "x", "outcome": "o", "concerns": []}] * 33, []),
    ([], [{"package": "not a package", "version_code": 1}]),
    ([], [{"package": "app.example.x", "version_code": -1}]),
    ([], [{"package": "app.example.x", "version_code": 1}] * 65),
])
def test_a_device_report_out_of_bounds_is_refused(state, steps, packages):
    """Bounded like diagnostics: this is a row every device rewrites each check-in."""
    client = _proof_client(state)
    key, identity, _device_id = _enrolled(state, record=True)

    assert _send_report(client, key, identity, steps, packages).status_code == 422


def test_a_device_report_over_the_total_byte_limit_is_refused(state):
    """Every field in bounds, and the row as a whole still too big."""
    client = _proof_client(state)
    key, identity, _device_id = _enrolled(state, record=True)
    step = {"name": "x", "outcome": "o" * 512, "concerns": ["c" * 512] * 31}

    assert _send_report(client, key, identity, [step], []).status_code == 413


def test_a_device_report_while_the_store_is_down_is_503_and_not_kept(state):
    """A report must not queue behind issuance in the bounded backlog."""
    class Down(kith_store.MemoryRecords):
        def record_report(self, key_id, report):
            raise OSError("connection refused")

    state.kith = kith_store.Kith(Down())
    client = _proof_client(state)
    key, identity, _device_id = _enrolled(state, record=True)

    response = _send_report(client, key, identity, [], [])

    assert response.status_code == 503
    assert state.kith.status()["deferred"] == 0


def test_a_device_report_is_rate_limited_per_device(state):
    client = _proof_client(state)
    key, identity, _device_id = _enrolled(state, record=True)

    assert _send_report(client, key, identity, [], []).status_code == 202
    assert _send_report(client, key, identity, [], []).status_code == 429


def test_a_report_and_diagnostics_from_one_check_in_do_not_share_a_limit(state):
    """The agent sends both at the end of the same check-in."""
    client = _proof_client(state)
    key, identity, _device_id = _enrolled(state, record=True)

    assert _send_diagnostics(client, key, identity, ["one"]).status_code == 202
    assert _send_report(client, key, identity, [], []).status_code == 202


# ---- drift: what a device carries against what it is told (muster#162) ----

_APK_DIGEST = "3f2a" + "0" * 60


def _expecting(state, tmp_path, lines, scope="kith"):
    """A policy directory whose `install-apps` names these (package, version)s."""
    from muster import policy

    (tmp_path / f"{scope}.install-apps").write_text("".join(
        f"install {package} {package}.apk sha256 {_APK_DIGEST} version {version}\n"
        for package, version in lines
    ))
    state.policies = policy.Policies(root=tmp_path)


def _drift(client, device_id):
    return client.get(f"/v1/kith/{device_id}", cookies=ADMIN).json()["drift"]


def test_a_version_behind_the_expected_one_is_drift(state, tmp_path):
    """THE ACCEPTANCE CRITERION: an operator sees a phone that is behind."""
    _expecting(state, tmp_path, [("app.muster.agent", 41), ("app.example.companion", 72)])
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)
    _send_report(client, key, identity, steps=[], packages=[
        {"package": "app.muster.agent", "version_code": 41},
        {"package": "app.example.companion", "version_code": 70},
    ])

    drift = _drift(client, device_id)

    assert drift["known"] is True
    assert drift["drifted"] == 1
    assert drift["packages"] == [
        {"package": "app.muster.agent", "expected_version_code": 41,
         "installed_version_code": 41, "state": "current"},
        {"package": "app.example.companion", "expected_version_code": 72,
         "installed_version_code": 70, "state": "behind"},
    ]


def test_an_expected_package_not_installed_or_not_reported_is_drift(state, tmp_path):
    """Null from the device is "not installed"; missing is "policy moved on"."""
    _expecting(state, tmp_path, [("app.example.other", 3), ("app.example.new", 1)])
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)
    _send_report(client, key, identity, steps=[], packages=[
        {"package": "app.example.other", "version_code": None},
    ])

    drift = _drift(client, device_id)

    assert drift["drifted"] == 2
    assert [(p["package"], p["state"]) for p in drift["packages"]] == [
        ("app.example.other", "absent"),
        ("app.example.new", "unreported"),
    ]
    assert drift["packages"][1]["installed_version_code"] is None


def test_a_newer_installed_version_is_ahead_and_not_drift(state, tmp_path):
    """The agent leaves a newer build alone; Android refuses the downgrade."""
    _expecting(state, tmp_path, [("app.example.companion", 72)])
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)
    _send_report(client, key, identity, steps=[], packages=[
        {"package": "app.example.companion", "version_code": 80},
    ])

    drift = _drift(client, device_id)

    assert drift["drifted"] == 0
    assert drift["packages"][0]["state"] == "ahead"


def test_a_package_muster_does_not_ship_is_never_drift(state, tmp_path):
    """Play-managed apps are out of reach: only `install-apps` sets a version."""
    _expecting(state, tmp_path, [("app.example.companion", 72)])
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)
    _send_report(client, key, identity, steps=[], packages=[
        {"package": "app.example.companion", "version_code": 72},
        {"package": "com.example.fromplay", "version_code": 1},
    ])

    drift = _drift(client, device_id)

    assert [p["package"] for p in drift["packages"]] == ["app.example.companion"]
    assert drift["drifted"] == 0


def test_a_device_that_never_reported_has_no_drift_rather_than_none(state, tmp_path):
    """Null, not an empty list: an empty one would read as "nothing behind"."""
    _expecting(state, tmp_path, [("app.example.companion", 72)])
    client = _proof_client(state)
    _key, _identity, device_id = _enrolled(state, record=True)

    assert _drift(client, device_id) is None


def test_drift_muster_cannot_measure_says_so_and_keeps_the_device_readable(state):
    """No policy source is "unknown", not "nothing expected" - and not a 503
    that would hide the device's certificates over a question about apps."""
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)
    _send_report(client, key, identity, steps=[], packages=[
        {"package": "app.example.companion", "version_code": 70},
    ])

    response = client.get(f"/v1/kith/{device_id}", cookies=ADMIN)

    assert response.status_code == 200
    drift = response.json()["drift"]
    assert drift["known"] is False
    assert "policy directory" in drift["reason"]
    assert "packages" not in drift


def test_drift_is_measured_against_the_devices_own_scope(state, tmp_path):
    """The same merge the device is served: a role's version wins its package."""
    _expecting(state, tmp_path, [("app.example.companion", 72)])
    _expecting(state, tmp_path, [("app.example.companion", 90)], scope="role-zippie")
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)
    assert state.kith.set_role(device_id, "zippie")
    _send_report(client, key, identity, steps=[], packages=[
        {"package": "app.example.companion", "version_code": 72},
    ])

    drift = _drift(client, device_id)

    assert drift["packages"][0]["expected_version_code"] == 90
    assert drift["packages"][0]["state"] == "behind"


# ---- concerns: shadowing the operator should see (muster#181) ----


def _concerns(client, device_id):
    return client.get(f"/v1/kith/{device_id}", cookies=ADMIN).json()["concerns"]


def test_a_shadowed_kith_install_line_is_a_concern_on_the_device_report(state, tmp_path):
    """muster#181: the kith says "everyone runs agent 72" and the device's role
    pins 90. The device still gets the role's line (the override is allowed),
    but the device report says so out loud instead of carrying on silently."""
    _expecting(state, tmp_path, [("app.example.companion", 72)])
    _expecting(state, tmp_path, [("app.example.companion", 90)], scope="role-zippie")
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)
    assert state.kith.set_role(device_id, "zippie")

    concerns = _concerns(client, device_id)

    assert concerns["known"] is True
    assert len(concerns["concerns"]) == 1
    only = concerns["concerns"][0]
    assert only["package"] == "app.example.companion"
    assert only["scope"] == "role"
    assert only["role"] == "zippie"
    assert "version 72" in only["shadowed_line"]
    assert "version 90" in only["winner_line"]


def test_no_shadowing_means_a_quiet_concerns_list(state, tmp_path):
    """A kith-only estate has nothing to report: known, and an empty list -
    not null, which would read as "the check did not run"."""
    _expecting(state, tmp_path, [("app.example.companion", 72)])
    client = _proof_client(state)
    _key, _identity, device_id = _enrolled(state, record=True)

    concerns = _concerns(client, device_id)

    assert concerns == {"known": True, "concerns": []}


def test_concerns_say_unknown_when_policy_cannot_be_read(state):
    """No policy source is "unknown", not "nothing shadowed" - and not a 503
    that would hide the device's certificates over a question about policy,
    the same bargain `_drift` makes."""
    client = _proof_client(state)
    _key, _identity, device_id = _enrolled(state, record=True)

    response = client.get(f"/v1/kith/{device_id}", cookies=ADMIN)

    assert response.status_code == 200
    concerns = response.json()["concerns"]
    assert concerns["known"] is False
    assert "policy directory" in concerns["reason"]
    assert "concerns" not in concerns


def _policy_root(tmp_path):
    from muster import policy

    return policy.Policies(root=tmp_path)


def test_an_enrolled_device_fetches_its_configuration_with_no_cable(state, tmp_path):
    """THE POINT OF THE WHOLE ISSUE. No adb, no `run-as`, no debuggable build -
    just the certificate the device already holds and the key it cannot
    export."""
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, _ = _enrolled(state)

    response = _fetch_config(client, key, identity)

    assert response.status_code == 200
    assert response.json()["files"]["restrictions"] == "DISALLOW_SAFE_BOOT\n"
    assert response.json()["revision"]
    # Every device asks the same URL and the answers differ per device. An
    # intermediary that cached one would hand another device's write tokens to
    # whoever asked next - a worse version of the stale-APK failure /agent.apk
    # carries this header for.
    assert response.headers["Cache-Control"] == "no-store"


def test_a_device_that_cannot_prove_itself_gets_no_configuration(state, tmp_path):
    """A certificate muster did not issue is a stranger, whatever it says on it.

    This is the test that makes "authenticated by the device's identity" mean
    something: without it the endpoint is an open read of the estate's policy,
    which includes another device's write tokens.
    """
    import base64

    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "impostor")])
    now = dt.datetime.now(dt.timezone.utc)
    selfsigned = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    ).public_bytes(serialization.Encoding.PEM)

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    response = client.post(
        "/v1/device/config",
        json=_signed_answer(key, selfsigned.decode(), nonce, path="/v1/device/config"),
    )

    assert response.status_code == 401
    assert "DISALLOW_SAFE_BOOT" not in response.text
    # NO-STORE ON THE REFUSAL, not only on the answer. FastAPI merges an
    # injected Response's headers on a normal return and NOT when the endpoint
    # raises, so a route that sets the header in its body has set it on exactly
    # the path that needed it least. A cached 401 is a device that cannot be
    # configured again until the entry expires, on a phone nobody is holding.
    assert response.headers["Cache-Control"] == "no-store"


def test_a_nonce_cannot_be_replayed_to_fetch_twice(state, tmp_path):
    """The single-use rule is the whole value of a nonce, and it has to hold on
    a request that RETURNS something rather than only on the one that says
    yes."""
    import base64

    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, _ = _enrolled(state)

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    body = _signed_answer(
        key, identity.certificate_pem.decode(), nonce, path="/v1/device/config"
    )
    assert client.post("/v1/device/config", json=body).status_code == 200
    assert client.post("/v1/device/config", json=body).status_code == 400


def test_one_devices_secrets_never_reach_another(state, tmp_path):
    """`announceToken` is a write token for one leg of the estate. A device
    that could read another's has been handed the ability to speak as it."""
    state.policies = _policy_root(tmp_path)
    client = _proof_client(state)

    kitchen_key, kitchen_identity, kitchen_id = _enrolled(state, "kitchen")
    hallway_key, hallway_identity, hallway_id = _enrolled(state, "hallway")
    for key_id_, token in ((kitchen_id, "kitchen-token"), (hallway_id, "hallway-token")):
        (tmp_path / f"{key_id_}.app-config").write_text(
            f"set app.zippie.companion announceToken {token}\n"
        )

    kitchen = _fetch_config(client, kitchen_key, kitchen_identity)
    hallway = _fetch_config(client, hallway_key, hallway_identity)

    assert "kitchen-token" in kitchen.text
    assert "hallway-token" not in kitchen.text
    assert "hallway-token" in hallway.text
    assert "kitchen-token" not in hallway.text


def test_a_served_secret_never_reaches_a_log_or_a_metric(state, tmp_path):
    """THE TEST THAT SHOULD FAIL IF A TOKEN CAN LEAK.

    A log is the one place a credential cannot be deleted from afterwards, and
    a metric tag is the other. Both are asserted against the same real fetch
    rather than against `telemetry.event` in isolation, because the way this
    breaks is a call site passing the wrong field - not the guard forgetting
    how to drop one.
    """
    import io
    import json as _json

    from muster import telemetry as _telemetry

    state.policies = _policy_root(tmp_path)
    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state)
    (tmp_path / f"{key_id_}.app-config").write_text(
        "set app.zippie.companion announceToken zk_live_7f3a91c4e08b46d2a5\n"
    )

    stream = io.StringIO()
    _telemetry.configure_logging(stream)
    response = _fetch_config(client, key, identity)
    assert "zk_live_7f3a91c4e08b46d2a5" in response.text, "the DEVICE still gets it"

    written = stream.getvalue()
    assert "zk_live_7f3a91c4e08b46d2a5" not in written, "the token reached a log"
    assert "\n".join(state.telemetry.sent).find("zk_live") == -1, "and a metric"

    served = [
        line for line in written.splitlines()
        if _json.loads(line)["message"] == "device configuration served"
    ]
    assert served, "the fetch was not logged at all, which is its own failure"
    assert _json.loads(served[0])["file_names"] == ["app-config"], (
        "the NAMES are what makes a fetch answerable"
    )


def test_an_unreadable_policy_is_503_and_not_an_empty_answer(state, tmp_path):
    """A SHORTER ANSWER IS AN INSTRUCTION TO WITHDRAW.

    The agent removes a file that a successful fetch does not mention, because
    that is how a device stops being managed. So muster must never shorten an
    answer it is unsure of: 503 tells the device to keep what it has, which is
    exactly what CONTEXT.md's second rule requires.
    """
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    (tmp_path / "kith.visible-apps").write_bytes(b"app.muster.agent\n\xff\xfe")
    client = _proof_client(state)
    key, identity, _ = _enrolled(state)

    response = _fetch_config(client, key, identity)

    assert response.status_code == 503
    assert "restrictions" not in response.text or "DISALLOW" not in response.text
    assert "stays in force" in response.json()["detail"]


def test_two_install_lines_leave_the_device_as_it_is_and_are_reported(state, tmp_path):
    """The refusal over HTTP: no shorter answer, and the reason where an
    administrator looks. The device is served again once one line is gone."""
    from muster import policy

    package = "app.example.companion"
    line = f"install {package} app.apk sha256 {'1' * 64} version %d\n"
    installs = tmp_path / "installs"
    installs.mkdir()
    state.policies = policy.Policies(root=tmp_path, install_root=installs)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, device_id = _enrolled(state, record=True)
    (tmp_path / f"{device_id}.install-apps").write_text(line % 5)
    (installs / f"{device_id}.install-apps").write_text(line % 7)

    refused = _fetch_config(client, key, identity)
    assert refused.status_code == 503
    assert "files" not in refused.json()
    assert "stays in force" in refused.json()["detail"]

    concerns = _concerns(client, device_id)
    assert concerns["known"] is False
    assert package in concerns["reason"]

    (tmp_path / f"{device_id}.install-apps").unlink()
    served = _fetch_config(client, key, identity).json()["files"]
    assert served == {"restrictions": "DISALLOW_SAFE_BOOT\n", "install-apps": line % 7}


def test_a_muster_with_no_policy_source_refuses_rather_than_answering_nothing(state):
    """THE FAILURE THAT WOULD ACTUALLY HAVE HAPPENED, over HTTP.

    `muster-policy` is an OPTIONAL secret volume and kubelet mounts an absent
    one as an EMPTY DIRECTORY, so a deleted or misnamed secret reads exactly
    like a policy nobody has written. Answering that with 200 and no files is
    an authoritative instruction to the whole fleet to delete every file muster
    manages, because the agent removes what a successful fetch does not mention.
    503 tells the device to keep what it has, which is the only recoverable
    reading of the two.
    """
    client = _proof_client(state)
    key, identity, _ = _enrolled(state)

    response = _fetch_config(client, key, identity)

    assert response.status_code == 503
    assert "stays in force" in response.json()["detail"]
    assert response.headers["Cache-Control"] == "no-store", (
        "a cached refusal is a device that cannot be configured again"
    )


def test_an_empty_policy_directory_refuses_too(state, tmp_path):
    """The same failure with the volume present. This is exactly what an
    optional secret that does not exist looks like from inside the pod."""
    state.policies = _policy_root(tmp_path)
    client = _proof_client(state)
    key, identity, _ = _enrolled(state)

    assert _fetch_config(client, key, identity).status_code == 503


def test_readyz_counts_the_policy_files_because_readable_proves_nothing(state, tmp_path):
    """An absent optional secret mounts as an empty readable directory, so
    `readable` is true for the exact failure this field exists to surface. The
    count is what tells a live policy source from a deleted one, and there is
    already an http_check on /readyz."""
    state.policies = _policy_root(tmp_path)
    client = pooled_client(state)
    assert client.get("/readyz").json()["policy"] == {
        "directory": str(tmp_path),
        "readable": True,
        "files": 0,
    }

    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    assert client.get("/readyz").json()["policy"]["files"] == 1

    from muster import policy

    state.policies = policy.Policies(root=None, configured="/etc/muster/policy")
    assert client.get("/readyz").json()["policy"] == {
        "directory": "/etc/muster/policy",
        "readable": False,
        "files": 0,
    }


# ---- serving the agent, and the QR that installs it ----------------------


def _published(state, tmp_path):
    """A state with a signed APK published, built rather than fixtured."""
    from tests.test_provisioning import _fake_apk  # noqa: PLC0415

    apk, _cert = _fake_apk(tmp_path / "agent.apk")
    state.agent_apk = str(apk)
    state.base_url = "https://enroll.muster.example"
    return pooled_client(state), apk


def _published_and_proving(state, tmp_path):
    """Both halves of a full ceremony: a published APK AND working proofs.

    `_published` alone leaves `state.proofs` unset, so /v1/auth/challenge
    answers a refusal rather than a nonce - which surfaces much later as a
    KeyError on 'nonce' in a test that looks like it is about something else.
    """
    from tests.test_provisioning import _fake_apk  # noqa: PLC0415
    from muster.proof import Proofs  # noqa: PLC0415
    from cryptography import x509 as _x509  # noqa: PLC0415

    apk, _cert = _fake_apk(tmp_path / "agent.apk")
    state.agent_apk = str(apk)
    state.base_url = "https://enroll.muster.example"
    state.proofs = Proofs(
        clock=state.enrollment.clock,
        ca_certificate=_x509.load_pem_x509_certificate(state.authority.certificate_pem),
    )
    return pooled_client(state), apk


def test_the_agent_apk_is_served_unauthenticated(state, tmp_path):
    """It HAS to be: the downloader is Android's setup wizard on a device with
    no credential and no way to be given one. Safe because the QR carries the
    signing-certificate checksum and the platform refuses a mismatch."""
    client, apk = _published(state, tmp_path)
    response = client.get("/agent.apk")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/vnd.android.package-archive"
    assert response.content == apk.read_bytes()


def test_neither_agent_endpoint_may_be_cached(state, tmp_path):
    """The bug that reset a handset, one layer out from where it was designed.

    The APK is baked into the image so /agent.apk and /agent.json always
    describe the same file. Cloudflare then cached the APK by file extension -
    four hours - while /agent.json, having no extension and 31 bytes of body,
    stayed DYNAMIC. The pair disagreed: the advertised checksum described the
    build in the pod, and a phone downloaded the previous build from the edge.

    It fails SILENTLY, which is what makes it worth a test. A stale APK signed
    with the same key still satisfies the QR's certificate checksum, so the
    platform accepts it and provisions against the wrong agent.
    """
    client, _apk = _published(state, tmp_path)

    for path in ("/agent.apk", "/agent.json"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert response.headers.get("cache-control") == "no-store", (
            f"{path} may be cached; an edge copy can shadow the bytes the "
            "checksum was computed from, and the phone finds out by wiping"
        )


def test_no_published_agent_says_so_rather_than_404ing(state):
    """503 with a sentence beats a 404 that reads like a typo in the URL."""
    client = pooled_client(state)
    response = client.get("/agent.apk")
    assert response.status_code == 503
    assert "no agent APK" in response.json()["detail"]


def test_a_configured_apk_that_is_missing_is_reported_as_missing(state, tmp_path):
    state.agent_apk = str(tmp_path / "not-there.apk")
    client = pooled_client(state)
    response = client.get("/agent.apk")
    assert response.status_code == 503
    detail = response.json()["detail"]
    assert "not on disk" in detail
    assert "verify" in detail
    assert str(tmp_path) not in response.text
    assert response.headers["Cache-Control"] == "no-store"


def test_missing_apk_returns_safe_503_without_path_across_agent_and_qr_routes(
    state, tmp_path
):
    state.agent_apk = str(tmp_path / "missing-agent.apk")
    client = pooled_client(state, raise_server_exceptions=False)

    responses = [
        client.get("/agent.apk"),
        client.get("/agent.json"),
        client.get("/v1/provision/qr.svg", cookies=ADMIN),
        client.post("/v1/provision/qr", json={}, cookies=ADMIN),
    ]
    for response in responses:
        assert response.status_code == 503, response.text
        assert response.headers["Cache-Control"] == "no-store"
        detail = response.json()["detail"]
        assert "not on disk" in detail
        assert str(tmp_path) not in response.text


def test_unsigned_and_corrupt_apks_return_structured_503_on_metadata_and_qr_routes(
    state, tmp_path
):
    import zipfile
    from tests.test_provisioning import _fake_apk

    unsigned_apk, _cert = _fake_apk(
        tmp_path / "unsigned.apk", with_signature_block=False
    )
    corrupt_zip = tmp_path / "corrupt.apk"
    corrupt_zip.write_bytes(b"definitely not a zip archive")
    corrupt_pkcs7 = tmp_path / "corrupt-sig.apk"
    with zipfile.ZipFile(corrupt_pkcs7, "w") as archive:
        archive.writestr("AndroidManifest.xml", "manifest")
        archive.writestr("META-INF/CERT.RSA", b"not-valid-pkcs7-der")

    client = pooled_client(state, raise_server_exceptions=False)
    for apk_path in (unsigned_apk, corrupt_zip, corrupt_pkcs7):
        state.agent_apk = str(apk_path)
        for response in (
            client.get("/agent.json"),
            client.get("/v1/provision/qr.svg", cookies=ADMIN),
            client.post("/v1/provision/qr", json={}, cookies=ADMIN),
        ):
            assert response.status_code == 503, response.text
            assert response.headers["Cache-Control"] == "no-store"
            detail = response.json()["detail"]
            assert "v1-signed" in detail
            assert str(tmp_path) not in response.text


def _assert_unreadable_apk_503(responses, tmp_path):
    for response in responses:
        assert response.status_code == 503, response.text
        assert response.headers["Cache-Control"] == "no-store"
        detail = response.json()["detail"]
        assert "v1-signed" in detail
        assert str(tmp_path) not in response.text


@pytest.mark.parametrize(
    ("builder_name", "filename"),
    [
        ("_apk_with_corrupt_deflate", "corrupt-deflate.apk"),
        ("_apk_with_encrypted_signature", "encrypted.apk"),
        ("_apk_with_unsupported_compression", "unsupported-method.apk"),
    ],
)
def test_corrupt_deflate_encrypted_and_unsupported_apks_return_503(
    state, tmp_path, builder_name, filename
):
    from tests import test_provisioning

    builder = getattr(test_provisioning, builder_name)
    apk_path = builder(tmp_path / filename)
    state.agent_apk = str(apk_path)
    client = TestClient(create_app(state), raise_server_exceptions=False)
    responses = [
        client.get("/agent.json"),
        client.get("/v1/provision/qr.svg", cookies=ADMIN),
        client.post("/v1/provision/qr", json={}, cookies=ADMIN),
    ]
    _assert_unreadable_apk_503(responses, tmp_path)
    bad_zip_metrics = [
        m for m in state.telemetry.sent
        if "agent.apk.unreadable" in m and "reason:bad-zip" in m
    ]
    assert len(bad_zip_metrics) == 3


@pytest.mark.parametrize(
    "exc",
    [
        zlib.error("corrupt deflate"),
        RuntimeError("encrypted entry"),
        NotImplementedError("unsupported compression"),
        EOFError("truncated stream"),
    ],
)
def test_apk_signature_checksum_maps_archive_errors_to_bad_zip_503(
    state, tmp_path, monkeypatch, exc
):
    from muster import provisioning

    client, _apk = _published(state, tmp_path)
    monkeypatch.setattr(
        provisioning,
        "signature_checksum",
        lambda _path: (_ for _ in ()).throw(exc),
    )
    responses = [
        client.get("/agent.json"),
        client.get("/v1/provision/qr.svg", cookies=ADMIN),
        client.post("/v1/provision/qr", json={}, cookies=ADMIN),
    ]
    _assert_unreadable_apk_503(responses, tmp_path)
    bad_zip_metrics = [
        m for m in state.telemetry.sent
        if "agent.apk.unreadable" in m and "reason:bad-zip" in m
    ]
    assert len(bad_zip_metrics) == 3


def test_unreadable_apk_permissions_return_503_across_all_agent_routes(state, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root bypasses chmod 0o000")
    from tests.test_provisioning import _fake_apk

    apk, _cert = _fake_apk(tmp_path / "locked.apk")
    apk.chmod(0o000)
    try:
        state.agent_apk = str(apk)
        state.base_url = "https://enroll.muster.example"
        client = TestClient(create_app(state), raise_server_exceptions=False)
        responses = [
            client.get("/agent.apk"),
            client.get("/agent.json"),
            client.get("/v1/provision/qr.svg", cookies=ADMIN),
            client.post("/v1/provision/qr", json={}, cookies=ADMIN),
        ]
        _assert_unreadable_apk_503(responses, tmp_path)
        assert not any("agent.apk.served" in m for m in state.telemetry.sent)
        read_error_metrics = [
            m for m in state.telemetry.sent
            if "agent.apk.unreadable" in m and "reason:read-error" in m
        ]
        assert len(read_error_metrics) == 4
    finally:
        apk.chmod(0o600)


def test_unreadable_apk_parent_directory_returns_503(state, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root bypasses chmod 0o000")
    from tests.test_provisioning import _fake_apk

    locked_dir = tmp_path / "locked-dir"
    apk, _cert = _fake_apk(locked_dir / "agent.apk")
    locked_dir.chmod(0o000)
    try:
        state.agent_apk = str(apk)
        state.base_url = "https://enroll.muster.example"
        client = TestClient(create_app(state), raise_server_exceptions=False)
        responses = [
            client.get("/agent.apk"),
            client.get("/agent.json"),
            client.get("/v1/provision/qr.svg", cookies=ADMIN),
            client.post("/v1/provision/qr", json={}, cookies=ADMIN),
        ]
        _assert_unreadable_apk_503(responses, tmp_path)
    finally:
        locked_dir.chmod(0o700)


@pytest.mark.parametrize(
    ("method", "url"),
    [
        ("GET", "/agent.apk"),
        ("GET", "/agent.json"),
        ("GET", "/v1/provision/qr.svg"),
        ("POST", "/v1/provision/qr"),
    ],
)
def test_toctou_unlink_after_is_file_returns_503(
    state, tmp_path, monkeypatch, method, url
):
    from tests.test_provisioning import _fake_apk

    apk, _cert = _fake_apk(tmp_path / "vanishing.apk")
    state.agent_apk = str(apk)
    state.base_url = "https://enroll.muster.example"
    real_is_file = pathlib.Path.is_file

    def _is_file_then_unlink(self):
        result = real_is_file(self)
        if self == apk and result:
            apk.unlink()
        return result

    monkeypatch.setattr(pathlib.Path, "is_file", _is_file_then_unlink)
    client = TestClient(create_app(state), raise_server_exceptions=False)
    if method == "POST":
        response = client.post(url, json={}, cookies=ADMIN)
    else:
        response = client.get(url, cookies=ADMIN)
    _assert_unreadable_apk_503([response], tmp_path)
    assert not any("agent.apk.served" in m for m in state.telemetry.sent)
    assert any(
        "agent.apk.unreadable" in m and "reason:read-error" in m
        for m in state.telemetry.sent
    )


def test_toctou_unlink_before_metadata_read_bytes_returns_503(
    state, tmp_path, monkeypatch
):
    from muster import provisioning
    from tests.test_provisioning import _fake_apk

    apk, _cert = _fake_apk(tmp_path / "vanish-read.apk")
    state.agent_apk = str(apk)
    real_checksum = provisioning.signature_checksum

    def _checksum_then_unlink(path):
        checksum = real_checksum(path)
        apk.unlink()
        return checksum

    monkeypatch.setattr(provisioning, "signature_checksum", _checksum_then_unlink)
    client = TestClient(create_app(state), raise_server_exceptions=False)
    response = client.get("/agent.json")
    _assert_unreadable_apk_503([response], tmp_path)
    assert any(
        "agent.apk.unreadable" in m and "reason:read-error" in m
        for m in state.telemetry.sent
    )


def test_metadata_lets_a_human_check_without_downloading_it(state, tmp_path):
    client, apk = _published(state, tmp_path)
    body = client.get("/agent.json").json()
    assert body["bytes"] == apk.stat().st_size
    assert len(body["sha256"]) == 64
    assert body["component"] == "app.muster.agent/.MusterDeviceAdminReceiver"
    # The signature checksum is the certificate digest, NOT the file digest.
    assert body["signature_checksum"] != body["sha256"]


def test_the_published_agent_is_only_read_once_per_set_of_bytes(
    state, tmp_path, monkeypatch
):
    """Describing it means reading and hashing twelve megabytes.

    The console's settings panel asks for this, so it went from a thing a human
    ran occasionally to a thing a page requests - and the APK is baked into the
    image, so in a running pod the answer cannot change.
    """
    from muster import provisioning

    client, apk = _published(state, tmp_path)
    reads = []
    real = provisioning.signature_checksum
    monkeypatch.setattr(
        provisioning,
        "signature_checksum",
        lambda path: (reads.append(path), real(path))[1],
    )

    first = client.get("/agent.json").json()
    second = client.get("/agent.json").json()

    assert first == second
    assert len(reads) == 1, reads


def test_a_replaced_agent_is_described_again(state, tmp_path):
    """The cache is keyed on the bytes, not on the path. Somebody rebuilding an
    APK under a running server must not be told about the old one."""
    from tests.test_provisioning import _fake_apk

    client, apk = _published(state, tmp_path)
    before = client.get("/agent.json").json()

    replacement, _cert = _fake_apk(tmp_path / "replacement.apk", filler=b"v2" * 2048)
    apk.write_bytes(replacement.read_bytes())

    assert client.get("/agent.json").json() != before


def test_the_provisioning_qr_is_admin_only(state, tmp_path):
    """THE reason it is gated: this payload can carry the wifi password in
    clear text. The pairing QR is safe on a screen in a shared room; this is
    not."""
    client, _apk = _published(state, tmp_path)
    assert client.get("/v1/provision/qr.svg").status_code == 401


def test_the_provisioning_qr_omits_wifi_unless_asked(state, tmp_path):
    """Opt-in per request, so a QR printed for a device that will join a
    network by hand never contains a password at all."""
    from muster import provisioning

    client, apk = _published(state, tmp_path)
    data = provisioning.payload(
        component=provisioning.ADMIN_COMPONENT_DEFAULT,
        download_url="https://enroll.muster.example/agent.apk",
        checksum=provisioning.signature_checksum(apk),
        server_url=state.base_url,
    )
    assert provisioning.WIFI_PASSWORD not in data
    assert client.get("/v1/provision/qr.svg", cookies=ADMIN).status_code == 200


def test_the_provisioning_qr_points_at_this_servers_own_apk(state, tmp_path):
    """The download URL must be reachable from a phone mid-setup. Deriving it
    from base_url keeps it consistent with the address the QR also hands the
    agent for enrollment."""
    from muster import provisioning

    client, apk = _published(state, tmp_path)
    data = provisioning.payload(
        component=provisioning.ADMIN_COMPONENT_DEFAULT,
        download_url=f"{state.base_url}/agent.apk",
        checksum=provisioning.signature_checksum(apk),
        server_url=state.base_url,
    )
    assert data[provisioning.DOWNLOAD] == "https://enroll.muster.example/agent.apk"
    assert data[provisioning.ADMIN_EXTRAS]["muster.server_url"] == "https://enroll.muster.example"

    response = client.get("/v1/provision/qr.svg", cookies=ADMIN)
    assert response.status_code == 200
    assert b"<svg" in response.content


def test_neither_provisioning_qr_may_be_cached(state, tmp_path):
    """THE SAME BUG AS /agent.apk, one path along, and it fails the same way.

    The edge in front of this service caches by file extension when the origin
    says nothing, and `.svg` is on that list exactly as `.apk` is - which cost
    four hours of a stale APK once already. A cached QR describes an agent that
    may since have been replaced, and a checksum that no longer matches the
    download is a device that fails mid-setup after it has already been wiped.
    """
    client, _apk = _published(state, tmp_path)

    plain = client.get("/v1/provision/qr.svg", cookies=ADMIN)
    assert plain.status_code == 200
    assert plain.headers.get("cache-control") == "no-store", (
        "an edge that caches this by extension shows an operator a QR for an "
        "agent that is no longer published"
    )

    described = client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    assert described.status_code == 200
    assert described.headers.get("cache-control") == "no-store"


def test_wifi_credentials_may_not_travel_in_a_url(state, tmp_path):
    """A query string is written to this server's access log, to whatever proxy
    is in front of it, and to the browser's history.

    Refused rather than ignored: an operator copying the older `curl` would
    otherwise get a QR with no wifi in it, find out on a wiped phone that will
    not join a network, and have nothing to read that says why.
    """
    client, _apk = _published(state, tmp_path)

    refused = client.get(
        "/v1/provision/qr.svg?wifi_ssid=house&wifi_password=hunter2", cookies=ADMIN
    )
    assert refused.status_code == 400
    detail = refused.json()["detail"]
    assert "wifi_password" in detail and "/v1/provision/qr" in detail
    # The refusal is about the URL, so it must not put the value in the answer.
    assert "hunter2" not in detail

    assert client.get("/v1/provision/qr.svg", cookies=ADMIN).status_code == 200


def test_the_text_beside_the_qr_describes_the_qr_that_was_drawn(state, tmp_path):
    """A QR is opaque, and these three fields are the only part a human can
    check. They are read back out of the payload that was encoded, so they
    cannot describe a different one."""
    from muster import provisioning

    client, apk = _published(state, tmp_path)
    described = client.post("/v1/provision/qr", json={}, cookies=ADMIN).json()

    assert described["download_url"] == "https://enroll.muster.example/agent.apk"
    assert described["signature_checksum"] == provisioning.signature_checksum(apk)
    assert described["server_url"] == "https://enroll.muster.example"
    assert described["component"] == provisioning.ADMIN_COMPONENT_DEFAULT
    assert described["wifi"] is None
    assert described["svg"].startswith("<?xml")
    # Handed over whole rather than field by field, so a key added to the bundle
    # - muster#48 may put enrollment in it - reaches the console without the
    # page or this endpoint being rewritten for it.
    assert described["extras"] == {"muster.server_url": "https://enroll.muster.example"}


def test_the_description_agrees_with_what_this_server_publishes(state, tmp_path):
    """The console refuses to draw a QR when these two disagree, because a
    disagreement means something between the browser and muster is serving a
    copy. They can only be made to agree here by coming from one read."""
    client, _apk = _published(state, tmp_path)

    described = client.post("/v1/provision/qr", json={}, cookies=ADMIN).json()
    published = client.get("/agent.json").json()

    assert described["signature_checksum"] == published["signature_checksum"]
    assert described["component"] == published["component"]


def test_the_wifi_password_goes_in_the_qr_and_nowhere_else(state, tmp_path):
    """It has to be in the payload - that is what the operator asked for - and
    it must not come back as text beside it. The QR is on a screen for as long
    as it takes to scan; a second copy in a JSON body is one more place it can
    be read from, logged, or left in a tab."""
    client, _apk = _published(state, tmp_path)

    response = client.post(
        "/v1/provision/qr",
        json={"wifi_ssid": "house", "wifi_password": "correct-horse-battery"},
        cookies=ADMIN,
    )
    described = response.json()

    assert described["wifi"] == {
        "ssid": "house",
        "security": "WPA",
        "carries_password": True,
    }
    assert "correct-horse-battery" not in response.text
    # And it really did change the payload: a QR that quietly dropped the
    # credentials would look identical and join no network.
    without = client.post("/v1/provision/qr", json={}, cookies=ADMIN).json()
    assert described["svg"] != without["svg"]


@pytest.mark.real_qr
def test_the_qr_is_drawn_to_be_scanned_off_a_monitor(state, tmp_path):
    """Not decoration: this is read by a phone camera at arm's length.

    The quiet zone is what lets a camera find the code at all, and four modules
    is what ISO/IEC 18004 asks for - this drew two, which the page's own
    background eats into first. The white is carried by the image rather than
    borrowed from whatever it is laid on, so the quiet zone stays white in the
    full-screen view and in a printout.
    """
    import re as _re

    client, _apk = _published(state, tmp_path)
    svg = client.get("/v1/provision/qr.svg", cookies=ADMIN).text

    background = _re.search(r'<path fill="#fff" d="M0 0h(\d+)v(\d+)', svg)
    assert background is not None, "the QR does not carry its own white"
    dark = _re.search(r'stroke="#000" d="M(\d+) ', svg)
    assert dark is not None, "the modules are not drawn in black"
    quiet = int(dark.group(1))
    assert quiet == 4, f"the quiet zone is {quiet} modules, and the standard asks 4"
    # The white covers the quiet zone on the far side too, not just the modules.
    assert int(background.group(1)) >= quiet * 2

# ---- one scan, and nobody types ------------------------------------------
#
# The provisioning QR now carries a pairing code, which is what takes the last
# person off the handset. Read enroll.py's module docstring first: the security
# question these tests are the answer to is what replaces the fingerprint
# comparison when nobody is looking at the device's screen.


def _minted(state):
    """The one code the QR endpoint minted."""
    from muster.enroll import Shape  # noqa: PLC0415

    scanned = [
        c for c in state.enrollment.store.list_codes() if c.shape is Shape.SCANNED
    ]
    assert len(scanned) == 1, f"expected one scanned code, got {len(scanned)}"
    return scanned[0]


def _qr_for(state, apk, code):
    """The SVG this endpoint MUST have produced, rebuilt from first principles.

    Comparing rendered bytes rather than decoding the QR: there is no decoder in
    this dependency set, and a QR is a deterministic rendering of its payload -
    so an identical SVG is proof the served payload is identical too. It catches
    the failure that matters, which is a code being minted and then not reaching
    the bundle: on a handset that looks like a phone which provisions perfectly
    and then sits waiting to be typed at.

    The drawing constants come from muster.routes_agent rather than being
    repeated, so this cannot pass by both sides being wrong in the same way.
    """
    import segno  # noqa: PLC0415

    from muster import routes_agent  # noqa: PLC0415
    from muster import provisioning  # noqa: PLC0415

    data = provisioning.payload(
        component=provisioning.ADMIN_COMPONENT_DEFAULT,
        download_url=f"{state.base_url}/agent.apk",
        checksum=provisioning.signature_checksum(apk),
        server_url=state.base_url,
        pairing_code=code,
    )
    buffer = io.BytesIO()
    segno.make(provisioning.encode(data), error="m").save(
        buffer,
        kind="svg",
        scale=routes_agent._QR_SCALE,
        border=routes_agent._QUIET_ZONE,
        dark=routes_agent._QR_DARK,
        light=routes_agent._QR_LIGHT,
    )
    return buffer.getvalue().decode()


@pytest.mark.real_qr
def test_the_provisioning_qr_carries_a_code_nobody_has_to_type(state, tmp_path):
    """THE acceptance criterion: one scan is the whole ceremony up to the vouch.

    Rebuilding the SVG proves the minted code actually reached the admin extras
    bundle. Minting one and forgetting to put it in is the failure this catches,
    and it is invisible from the server: the QR renders, the endpoint answers
    200, and the phone comes up unable to enroll.
    """
    client, apk = _published(state, tmp_path)
    response = client.post("/v1/provision/qr", json={}, cookies=ADMIN)

    assert response.status_code == 200
    assert response.json()["svg"] == _qr_for(state, apk, _minted(state).code)


def test_the_code_in_the_qr_is_one_a_device_can_actually_present_with(
    state, tmp_path
):
    """THE WHOLE CEREMONY, with nobody typing and nobody clicking twice.

    An administrator renders a QR; a wiped phone presents against it; the
    certificate exists. That is the entire flow, and the queue this test used to
    assert against is empty on purpose - a row there is a console asking for an
    approval that was already given when the QR was made.
    """
    client, _apk = _published(state, tmp_path)
    client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    csr, _key = _csr_pem()

    presented = client.post(
        "/v1/enroll/requests",
        json={"code": _minted(state).code, "csr_pem": csr, "device_name": "pixel-6a"},
    )
    assert presented.status_code == 202

    # Nothing waiting for a human.
    assert client.get("/v1/enroll/requests", cookies=ADMIN).json()["pending"] == []

    # And the identity is already there for the device's first poll - which is
    # why no change to the agent was needed: it already polls this.
    identity = client.get(
        f"/v1/enroll/requests/{presented.json()['request_id']}/identity"
    )
    assert identity.status_code == 200
    assert "BEGIN CERTIFICATE" in identity.json()["certificate_pem"]


def test_a_qr_provisioned_device_can_present_after_measured_provisioning_time(
    state, clock, tmp_path
):
    """muster#149: A Pixel 6a real provisioning run from factory reset to presenting
    the QR takes 332s. The scanned-path pairing code TTL must cover the measured
    332s duration with headroom, rather than refusing with 410 Gone at 300s."""
    client, _apk = _published(state, tmp_path)
    client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    csr, _key = _csr_pem()

    # Advance clock by the measured 332s duration of a Pixel 6a provisioning run
    clock.advance(332.0)

    presented = client.post(
        "/v1/enroll/requests",
        json={"code": _minted(state).code, "csr_pem": csr, "device_name": "pixel-6a"},
    )
    assert presented.status_code == 202

    identity = client.get(
        f"/v1/enroll/requests/{presented.json()['request_id']}/identity"
    )
    assert identity.status_code == 200
    assert "BEGIN CERTIFICATE" in identity.json()["certificate_pem"]


def test_the_pairing_code_goes_in_the_qr_and_nowhere_else(state, tmp_path):
    """THE SAME RULE THE WIFI PASSWORD FOLLOWS, one field along.

    `extras` is handed back whole so a key added to the bundle reaches the
    console without anybody adding a row for it - which is right for values an
    operator is meant to CHECK and wrong for one they are meant to HOLD. The
    console renders that dict as text, so a code left in it would be printed on
    the page beside the image that already carries it, and would sit in the
    response body of an endpoint whose whole output is otherwise checkable.
    """
    client, _apk = _published(state, tmp_path)
    response = client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    described = response.json()
    code = _minted(state).code

    assert described["pairing"] == {
        "carries_code": True,
        "expires_in_s": 600,
        # Described back on purpose: a role is a value the operator CHECKS, not
        # one they hold. See the dict's own comment.
        "role": "",
    }
    assert "muster.pairing_code" not in described["extras"]
    assert code not in response.text, "the code came back as text beside its own QR"
    # And the server address is still passed through generically beside it.
    assert described["extras"] == {"muster.server_url": "https://enroll.muster.example"}


@pytest.mark.real_qr
def test_a_qr_meant_to_be_printed_can_be_minted_without_a_code(state, tmp_path):
    """The rest of this payload is stable for the life of the signing key, which
    is the whole argument for the certificate checksum. A code expires in
    minutes, so a printed QR carrying one has a hands-free half that is always
    dead. Such a device still provisions and is enrolled by hand afterwards."""
    client, apk = _published(state, tmp_path)

    plain = client.get("/v1/provision/qr.svg?hands_free=false", cookies=ADMIN)
    assert plain.status_code == 200
    assert state.enrollment.codes == {}, "a printed QR must mint nothing"
    assert state.enrollment.store.list_codes() == [], "a printed QR must mint nothing"
    assert "x-muster-pairing-expires-in" not in plain.headers
    assert plain.text == _qr_for(state, apk, "")

    described = client.post(
        "/v1/provision/qr", json={"hands_free": False}, cookies=ADMIN
    ).json()
    assert described["pairing"] == {
        "carries_code": False,
        "expires_in_s": None,
        # No code means no role travelled either: a printed QR with no pairing
        # code enrols nobody, so a role on it would describe an intention that
        # nothing acts on.
        "role": "",
    }
    assert state.enrollment.codes == {}
    assert state.enrollment.store.list_codes() == []


@pytest.mark.real_qr
def test_the_plain_qr_is_read_only_and_post_says_how_long_it_has_left(state, tmp_path):
    """GET /v1/provision/qr.svg is strictly read-only and never mints a code,
    so it carries no pairing expiration header. POST /v1/provision/qr mints the
    pairing code and reports its lifetime in JSON."""
    client, apk = _published(state, tmp_path)
    plain = client.get("/v1/provision/qr.svg", cookies=ADMIN)
    assert plain.status_code == 200
    assert plain.headers.get("cache-control") == "no-store"
    assert plain.headers.get("cross-origin-resource-policy") == "same-origin"
    assert plain.headers.get("content-security-policy") == "frame-ancestors 'none'"
    assert "x-muster-pairing-expires-in" not in plain.headers
    assert state.enrollment.store.list_codes() == []
    assert plain.text == _qr_for(state, apk, "")

    described = client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    assert described.status_code == 200
    assert described.json()["pairing"]["expires_in_s"] == 600


def test_choosing_hands_free_in_a_url_is_not_a_credential_in_a_url(state, tmp_path):
    """Explicitly passing hands_free=false on GET remains allowed because it
    requests the same read-only QR without minting a code."""
    client, _apk = _published(state, tmp_path)
    assert (
        client.get("/v1/provision/qr.svg?hands_free=false", cookies=ADMIN).status_code
        == 200
    )
    assert state.enrollment.store.list_codes() == []


def test_cross_site_post_provision_qr_is_refused_and_mints_zero_codes(state, tmp_path):
    """Cross-site POST /v1/provision/qr is blocked by AdministratorMiddleware's
    CSRF check before reaching the handler, so zero pairing codes are minted."""
    client, _apk = _published(state, tmp_path)
    refused = client.post(
        "/v1/provision/qr",
        json={},
        cookies=ADMIN,
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert refused.status_code == 403
    assert state.enrollment.store.list_codes() == []


@pytest.mark.real_qr
def test_cross_site_get_provision_qr_mints_zero_codes_and_is_read_only(state, tmp_path):
    """SameSite=Lax sends cookies on top-level cross-site GET navigations, so
    GET /v1/provision/qr.svg must stay strictly read-only, mint zero codes, and
    keep Cache-Control: no-store."""
    client, apk = _published(state, tmp_path)
    response = client.get(
        "/v1/provision/qr.svg",
        cookies=ADMIN,
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert response.status_code == 200
    assert response.headers.get("cache-control") == "no-store"
    assert "x-muster-pairing-expires-in" not in response.headers
    assert state.enrollment.store.list_codes() == []
    assert response.text == _qr_for(state, apk, "")


def test_get_provision_qr_refuses_hands_free_true_and_role_parameters(state, tmp_path):
    """Requesting a minted code or role via GET /v1/provision/qr.svg is refused
    with HTTP 400 pointing callers to POST /v1/provision/qr, minting zero codes."""
    client, _apk = _published(state, tmp_path)
    for query in (
        "/v1/provision/qr.svg?hands_free=true",
        "/v1/provision/qr.svg?role=zippie",
        "/v1/provision/qr.svg?role=",
    ):
        refused = client.get(query, cookies=ADMIN)
        assert refused.status_code == 400, query
        assert "POST /v1/provision/qr" in refused.json()["detail"], query
    assert state.enrollment.store.list_codes() == []


def test_the_qr_mints_a_code_that_cannot_be_guessed(state, tmp_path):
    """The security answer, asserted where it is reachable from HTTP.

    Nobody is holding the phone, so there is no second copy of the fingerprint
    for the administrator to compare - the racer the vouch catches on the typed
    path is uncatchable here. So the racer is made impossible instead: a code
    that nothing has to read aloud is not constrained to six digits.
    """
    client, _apk = _published(state, tmp_path)
    client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    code = _minted(state).code
    assert not code.isdigit()
    assert len(code) >= 32


def test_a_stale_qr_and_a_replayed_one_are_told_apart(state, clock, tmp_path):
    """Both refuse the device, and they call for opposite responses: stale means
    render another, replayed means a second device used a code that was on your
    monitor. Separable in telemetry, because averaged into one number neither
    question is answerable."""
    client, _apk = _published(state, tmp_path)
    csr, _key = _csr_pem()

    client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    replayed = _minted(state).code
    client.post(
        "/v1/enroll/requests",
        json={"code": replayed, "csr_pem": csr, "device_name": "pixel-6a"},
    )
    again = client.post(
        "/v1/enroll/requests",
        json={"code": replayed, "csr_pem": csr, "device_name": "pixel-6a"},
    )

    # The second QR's code is aged past its window by the clock, rather than by
    # editing its stored record: the store is shared, and a test must not need
    # to reach into it to move time. The first code is spent by now, so the
    # one unused code in the store is the second QR's.
    client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    unused = [
        c for c in state.enrollment.store.list_codes() if not c.used
    ]
    assert len(unused) == 1
    stale = unused[0].code
    clock.advance(DEFAULT_SCANNED_CODE_TTL_S + 1)
    expired = client.post(
        "/v1/enroll/requests",
        json={"code": stale, "csr_pem": csr, "device_name": "pixel-6a"},
    )

    assert again.status_code == 409, "replayed"
    assert expired.status_code == 410, "stale"
    for reason in ("code-used", "code-expired"):
        assert (
            f"custom.muster.enroll.present.refused:1|c|#reason:{reason},shape:scanned"
            in state.telemetry.sent
        ), state.telemetry.sent


def test_a_refusal_that_names_no_code_names_no_shape(state, tmp_path):
    """`unknown` rather than a guess. Classifying by the FORM of what arrived
    would let an attacker choose which bucket their traffic lands in, and then
    "the QR path is failing" is answered from attacker input."""
    client, _apk = _published(state, tmp_path)
    csr, _key = _csr_pem()
    client.post(
        "/v1/enroll/requests",
        json={"code": "000000", "csr_pem": csr, "device_name": "pixel-6a"},
    )
    assert (
        "custom.muster.enroll.present.refused:1|c|#reason:no-such-code,shape:unknown"
        in state.telemetry.sent
    ), state.telemetry.sent


def test_the_typed_path_is_untouched_by_any_of_this(state, tmp_path):
    """A device enrolled AFTER provisioning, or re-enrolled after a lapse, has
    no QR to scan - somebody is holding it and typing. That path is the one with
    a real fingerprint comparison behind it and it must not have been traded
    away for the scan."""
    client, _apk = _published(state, tmp_path)
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    assert len(code) == 6 and code.isdigit()

    csr, _key = _csr_pem()
    presented = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr, "device_name": "pixel-6a"},
    ).json()
    pending = client.get("/v1/enroll/requests", cookies=ADMIN).json()["pending"]
    assert [p["shape"] for p in pending] == ["typed"]

    vouched = client.post(
        f"/v1/enroll/requests/{presented['request_id']}/vouch",
        json={"fingerprint": presented["fingerprint"]},
        cookies=ADMIN,
    )
    assert vouched.status_code == 200


def test_a_typed_device_is_still_refused_a_certificate_until_vouched(state, tmp_path):
    """The conservative half of the design, and it is UNCHANGED.

    This test used to make the same assertion about a scanned code and said
    that removing the vouch there had to be a decision rather than a
    convenience. It was made deliberately - see enroll.py's module docstring -
    and only for the scanned shape.

    Six digits is guessable by design, so on this path the fingerprint really is
    a second copy, read off a handset somebody is holding. Nothing here moves.
    """
    client, _apk = _published(state, tmp_path)
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr, _key = _csr_pem()
    presented = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr, "device_name": "pixel-6a"},
    ).json()

    collected = client.get(f"/v1/enroll/requests/{presented['request_id']}/identity")
    assert collected.status_code == 202
    assert "vouch" in collected.json()["status"]
    # And it IS waiting for a human, which is the whole difference.
    assert client.get("/v1/enroll/requests", cookies=ADMIN).json()["pending"]


def test_a_qr_enrolled_device_lands_in_the_kith_without_anybody_clicking(
    state, tmp_path
):
    """The kith write is the half that would be easy to lose.

    Issuance moved into a helper so the scanned path and the typed path share
    one copy; if they had been two, this is the line the QR path - the one
    nobody watches - would have forgotten.
    """
    client, _apk = _published(state, tmp_path)
    client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    csr, _key = _csr_pem()
    client.post(
        "/v1/enroll/requests",
        json={"code": _minted(state).code, "csr_pem": csr, "device_name": "pixel-6a"},
    )

    roll = client.get("/v1/kith", cookies=ADMIN).json()["devices"]
    assert [d["name"] for d in roll] == ["pixel-6a"]


def test_an_unsignable_csr_on_the_qr_path_fails_the_presentation(state, tmp_path):
    """A phone must not be left polling for a certificate nobody will sign.

    On the typed path an unsignable CSR surfaces when an administrator clicks
    vouch and gets a 422. On this path there is no click, and the request was
    never queued - so if this returned 202 the handset would poll forever
    against a spent code with nothing on the other end.
    """
    client, _apk = _published(state, tmp_path)
    client.post("/v1/provision/qr", json={}, cookies=ADMIN)

    # An RSA CSR: parseable and self-signed, so it reaches the CA and is
    # refused there. Devices generate P-256; anything else did not come from
    # our agent.
    from cryptography.hazmat.primitives.asymmetric import rsa

    # 3072: RSA below 3072 bits is weak by the post-quantum bar
    # even as a refusal vector.
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    rsa_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wrong-key")]))
        .sign(rsa_key, hashes.SHA256())
    )

    presented = client.post(
        "/v1/enroll/requests",
        json={
            "code": _minted(state).code,
            "csr_pem": rsa_csr.public_bytes(serialization.Encoding.PEM).decode(),
            "device_name": "pixel-6a",
        },
    )
    assert presented.status_code == 422
    # And nothing was left behind for a human to find.
    assert client.get("/v1/enroll/requests", cookies=ADMIN).json()["pending"] == []


def test_tampered_csr_is_422_and_does_not_spend_scanned_code(state, tmp_path):
    """A tampered P-256 CSR on a scanned code returns 422 and preserves the code."""
    client, _apk = _published(state, tmp_path)
    client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    code = _minted(state).code

    rejected = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": _tampered_p256_csr_pem(), "device_name": "pixel-6a"},
    )
    assert rejected.status_code == 422
    assert client.get("/v1/enroll/requests", cookies=ADMIN).json()["pending"] == []

    valid_csr, _ = _csr_pem()
    retried = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": valid_csr, "device_name": "pixel-6a"},
    )
    assert retried.status_code == 202
    identity = client.get(
        f"/v1/enroll/requests/{retried.json()['request_id']}/identity"
    )
    assert identity.status_code == 200
    assert "BEGIN CERTIFICATE" in identity.json()["certificate_pem"]


def test_a_scanned_qr_does_not_burn_a_typed_codes_budget_or_the_reverse(
    state, tmp_path
):
    """Wrong guesses must still cost the typed codes their attempts - that is
    what bounds a guessing run - while leaving a provisioning run in flight
    alone. Both halves, because getting either wrong is silent."""
    client, _apk = _published(state, tmp_path)
    typed = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    scanned = _minted(state).code
    csr, _key = _csr_pem()

    for _ in range(MAX_ATTEMPTS):
        client.post(
            "/v1/enroll/requests",
            json={"code": "000001", "csr_pem": csr, "device_name": "guesser"},
        )

    burned = client.post(
        "/v1/enroll/requests",
        json={"code": typed, "csr_pem": csr, "device_name": "pixel-6a"},
    )
    survived = client.post(
        "/v1/enroll/requests",
        json={"code": scanned, "csr_pem": csr, "device_name": "pixel-6a"},
    )
    assert burned.status_code == 429
    assert survived.status_code == 202, (
        "five wrong six-digit guesses from anywhere must not strand a phone "
        "that has already been wiped and provisioned"
    )


# ---- observability, wired to the endpoints -------------------------------
#
# SEPARATE FROM test_telemetry.py ON PURPOSE. That file proves the emitter
# works; these prove it is CONNECTED. An emitter with perfect unit tests that
# no endpoint ever calls is the shape this estate keeps finding, and it passes
# every test in the other file.


def test_minting_a_code_is_counted(client, state):
    """Tagged with the SHAPE, because the two are minted by different endpoints
    for different ceremonies and "codes are being minted" answers neither."""
    client.post("/v1/enroll/codes", json={}, cookies=ADMIN)
    assert "custom.muster.enroll.code.minted:1|c|#shape:typed" in state.telemetry.sent


def test_a_refused_presentation_is_counted_with_its_reason(client, state):
    """THE metric that makes enrollment failures diagnosable. Without the tag,
    a code that expired and somebody guessing at codes are the same number."""
    _csr, _key = _csr_pem()
    client.post(
        "/v1/enroll/requests",
        json={"code": "000000", "csr_pem": _csr, "device_name": "pixel-6a"},
    )
    assert any(
        line.startswith("custom.muster.enroll.present.refused:1|c|#reason:")
        for line in state.telemetry.sent
    ), state.telemetry.sent


def test_a_fingerprint_mismatch_is_counted_as_itself(client, state):
    """Somebody enrolling against the operator's code while they watch. It must
    never be averaged into a total with 'the code expired'."""
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr, _key = _csr_pem()
    presented = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr, "device_name": "pixel-6a"},
    ).json()

    client.post(
        f"/v1/enroll/requests/{presented['request_id']}/vouch",
        json={"fingerprint": "not the one on the screen"},
        cookies=ADMIN,
    )
    assert (
        "custom.muster.enroll.vouch.refused:1|c|#reason:fingerprint-mismatch"
        in state.telemetry.sent
    ), state.telemetry.sent


def test_a_non_ascii_fingerprint_is_refused_and_counted_as_a_mismatch(client, state):
    """muster#302: one non-ASCII character in the typed fingerprint was an
    unhandled TypeError, so a 500 and no mismatch count, on the route whose
    refusal count is the signal that somebody is racing the operator."""
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr, _key = _csr_pem()
    presented = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr, "device_name": "pixel-6a"},
    ).json()

    refused = client.post(
        f"/v1/enroll/requests/{presented['request_id']}/vouch",
        json={"fingerprint": presented["fingerprint"][:-1] + "\u00c9"},
        cookies=ADMIN,
    )
    assert refused.status_code == 409, refused.text
    assert "does not match" in refused.json()["detail"]
    assert (
        "custom.muster.enroll.vouch.refused:1|c|#reason:fingerprint-mismatch"
        in state.telemetry.sent
    ), state.telemetry.sent

    vouched = client.post(
        f"/v1/enroll/requests/{presented['request_id']}/vouch",
        json={"fingerprint": presented["fingerprint"]},
        cookies=ADMIN,
    )
    assert vouched.status_code == 200, vouched.text


def test_issuing_a_certificate_is_counted_and_timed(client, state):
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr, _key = _csr_pem()
    presented = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr, "device_name": "pixel-6a"},
    ).json()
    client.post(
        f"/v1/enroll/requests/{presented['request_id']}/vouch",
        json={"fingerprint": presented["fingerprint"]},
        cookies=ADMIN,
    )

    assert (
        "custom.muster.enroll.present.accepted:1|c|#shape:typed"
        in state.telemetry.sent
    )
    assert "custom.muster.ca.issued:1|c" in state.telemetry.sent
    assert any(
        line.startswith("custom.muster.ca.issue.duration:") and line.endswith("|ms")
        for line in state.telemetry.sent
    ), state.telemetry.sent


# ---- the kith, over HTTP -------------------------------------------------
#
# The acceptance criteria of muster#34, exercised through the endpoints rather
# than against the store directly. The store's own rules are in test_kith.py;
# what these check is that the API is actually wired to it - a store nothing
# calls is a store that works perfectly and remembers nothing.


def _kith_state(records=None, clock_=None):
    """A State whose kith is one a test can hold on to and break."""
    from muster import kith as kith_store

    records = records if records is not None else kith_store.MemoryRecords()
    at = clock_ or (lambda: dt.datetime(2026, 8, 19, tzinfo=dt.timezone.utc))
    state = State(
        enrollment=Enrollment(clock=Clock()),
        authority=Authority.create(
            "muster test CA",
            clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
        ),
        sign_in=_ADMIN_PROVIDER.sign_in(),
        kith=kith_store.Kith(records, clock=at),
        telemetry=telemetry.Telemetry(record=True),
    )
    return state, records


def _enroll(client, key=None, name="Pixel 6a", collect=True):
    """Mint, present, vouch and (usually) collect. Returns what came back.

    `key` is how a renewal is staged: a renewal is the SAME key asking for a new
    certificate, so passing the key back in is exactly what a renewing device
    does. There is no renew endpoint yet, so this is the closest the HTTP
    surface can get to one - and it is the same store path either way.
    """
    if key is None:
        key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "whatever")]))
        .sign(key, hashes.SHA256())
    )
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    presented = client.post(
        "/v1/enroll/requests",
        json={
            "code": code,
            "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode(),
            "device_name": name,
        },
    ).json()
    vouched = client.post(
        f"/v1/enroll/requests/{presented['request_id']}/vouch",
        json={"fingerprint": presented["fingerprint"]},
        cookies=ADMIN,
    )
    assert vouched.status_code == 200, vouched.text
    if collect:
        client.get(f"/v1/enroll/requests/{presented['request_id']}/identity")
    return key, presented, vouched.json()


def test_a_vouched_device_survives_a_pod_restart():
    """muster#34's first acceptance criterion, and the reason it was filed.

    A restart is modeled as what it actually is: the same store, and everything
    else new. The pending queue and the collectable certificate lived in a
    process that has gone, so if the device is still there afterwards it is
    because the kith was written down.
    """
    state, records = _kith_state()
    client = pooled_client(state)
    _key, presented, _ = _enroll(client, name="Pixel 6a", collect=False)

    # The pod is replaced. New enrollment queue, new issued-but-uncollected map,
    # same CA and the same store.
    restarted, _ = _kith_state(records=records)
    restarted.authority = state.authority
    after = pooled_client(restarted)

    roll = after.get("/v1/kith", cookies=ADMIN).json()
    assert [d["name"] for d in roll["devices"]] == ["Pixel 6a"]

    # And the certificate it had not collected yet is still collectable, rather
    # than a 404 telling a freshly wiped phone to enroll all over again.
    collected = after.get(f"/v1/enroll/requests/{presented['request_id']}/identity")
    assert collected.status_code == 200, collected.text
    assert "BEGIN CERTIFICATE" in collected.json()["certificate_pem"]
    assert collected.json()["renew_after"] < collected.json()["not_after"]


def test_a_renewal_is_one_device_with_two_certificates():
    """muster#34's second acceptance criterion.

    The same key enrolling again is what renewal is: the device keeps the
    private key it generated in its own hardware and asks for a fresh
    certificate over it. A store keyed on the certificate would show two phones
    here, and a fleet that had not changed would grow one every ninety days.
    """
    state, _records = _kith_state()
    client = pooled_client(state)

    key, _, first = _enroll(client, name="Pixel 6a")
    _, _, second = _enroll(client, key=key, name="Pixel 6a")
    assert first["serial"] != second["serial"], "a renewal is a NEW certificate"

    devices = client.get("/v1/kith", cookies=ADMIN).json()["devices"]
    assert len(devices) == 1, devices
    assert devices[0]["certificates"] == 2
    assert devices[0]["check_in_stale_after_periods"] == 3

    detail = client.get(f"/v1/kith/{devices[0]['key_id']}", cookies=ADMIN).json()
    assert len(detail["certificates"]) == 2
    assert {int(c["serial"], 16) for c in detail["certificates"]} == {
        first["serial"], second["serial"]
    }


def test_the_kith_is_only_readable_by_an_administrator():
    state, _ = _kith_state()
    client = pooled_client(state)
    assert client.get("/v1/kith").status_code == 401
    assert client.get("/v1/kith/anything").status_code == 401


def test_an_unknown_device_is_404_not_an_empty_record():
    state, _ = _kith_state()
    client = pooled_client(state)
    assert client.get("/v1/kith/nosuchkey", cookies=ADMIN).status_code == 404


def test_readiness_stays_ready_when_the_kith_store_is_unreachable():
    """The single most important line in api.py to get right.

    Reporting unready would have Kubernetes pull the pod out of the Service,
    which stops enrollment and renewal for every device - the exact outcome the
    deferred writes exist to prevent, arrived at through the health check
    instead of through the code.
    """
    from tests.test_kith import Breakable

    records = Breakable()
    state, _ = _kith_state(records=records)
    client = pooled_client(state)
    records.up = False

    _enroll(client, name="Pixel 6a")  # must still issue

    ready = client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ok"
    assert ready.json()["kith"]["state"] == "deferring"
    assert ready.json()["kith"]["deferred"] > 0


def test_vouching_still_issues_when_the_kith_store_is_down():
    """A store outage must not turn a vouch into a 500 for a signed certificate.

    On renewal the same failure is worse than an error message: a device that
    cannot renew LAPSES, and lapse means a pairing code and a human holding the
    handset.
    """
    from tests.test_kith import Breakable

    records = Breakable()
    state, _ = _kith_state(records=records)
    client = pooled_client(state)
    records.up = False

    _key, presented, issued = _enroll(client, name="Pixel 6a", collect=False)
    assert issued["serial"]

    collected = client.get(f"/v1/enroll/requests/{presented['request_id']}/identity")
    assert collected.status_code == 200, "the device could not collect what was signed"


def test_the_roll_refuses_rather_than_showing_an_empty_kith():
    """503, not an empty list. An empty list reads exactly like a fleet that
    vanished, and sends the operator looking for phones instead of a database."""
    from tests.test_kith import Breakable

    records = Breakable()
    state, _ = _kith_state(records=records)
    client = pooled_client(state)
    _enroll(client, name="Pixel 6a")
    records.up = False

    response = client.get("/v1/kith", cookies=ADMIN)
    assert response.status_code == 503
    assert "unreachable" in response.json()["detail"]


def test_collecting_during_a_store_outage_says_retry_not_gone():
    """404 and 503 are a re-enrollment apart.

    The agent reads 404 as Gone and stops polling for good; anything it does not
    recognize it retries with backoff (EnrollmentClient.kt). Answering 404
    because the DATABASE is unreachable would tell a device to abandon a
    certificate muster really did sign.
    """
    from tests.test_kith import Breakable

    records = Breakable()
    state, _ = _kith_state(records=records)
    client = pooled_client(state)
    records.up = False

    response = client.get("/v1/enroll/requests/never-heard-of-it/identity")
    assert response.status_code == 503, response.text
    assert "do not start a new enrollment" in response.json()["detail"]


def test_a_proof_of_possession_moves_last_seen():
    """"Last seen" has to mean something, and only a proof can honestly set it.

    An unauthenticated request proves that somebody sent bytes. A verified
    signature proves THIS device was reachable and still holds its key.
    """
    import base64

    from muster.proof import Proofs

    moving = [dt.datetime(2026, 8, 19, tzinfo=dt.timezone.utc)]
    state, _ = _kith_state(clock_=lambda: moving[0])
    state.proofs = Proofs(
        clock=state.enrollment.clock,
        ca_certificate=x509.load_pem_x509_certificate(state.authority.certificate_pem),
    )
    client = pooled_client(state)

    key, _, _ = _enroll(client, name="Pixel 6a")
    device = client.get("/v1/kith", cookies=ADMIN).json()["devices"][0]
    assert device["last_seen"] == device["first_seen"]

    moving[0] += dt.timedelta(days=1)
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    certificate = state.authority.issue(
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER),
        "Pixel 6a",
    )
    verified = client.post(
        "/v1/auth/verify",
        json=_signed_answer(key, certificate.certificate_pem.decode(), nonce),
    )
    assert verified.json()["verdict"] == "ok"

    after = client.get("/v1/kith", cookies=ADMIN).json()["devices"][0]
    assert after["last_seen"] > after["first_seen"], "a proof did not move last_seen"
    assert after["first_seen"] == device["first_seen"]
    assert "custom.muster.device.check_in:1|c" in state.telemetry.sent


def test_fetching_configuration_moves_last_seen_too(tmp_path):
    """A DEVICE THAT FETCHES HAS PROVED ITSELF, so it has been seen.

    This is what makes "last seen" answer the question people actually ask.
    /v1/auth/verify proves possession and asks for nothing, so nothing on a
    device had a reason to call it on a schedule; a configuration fetch is a
    thing every device does at every boot, and it carries the same proof.
    """
    from muster.proof import Proofs

    moving = [dt.datetime(2026, 8, 19, tzinfo=dt.timezone.utc)]
    state, _ = _kith_state(clock_=lambda: moving[0])
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    state.proofs = Proofs(
        clock=state.enrollment.clock,
        ca_certificate=x509.load_pem_x509_certificate(state.authority.certificate_pem),
    )
    client = pooled_client(state)

    key, _, _ = _enroll(client, name="Pixel 6a")
    device = client.get("/v1/kith", cookies=ADMIN).json()["devices"][0]
    assert device["last_seen"] == device["first_seen"]

    moving[0] += dt.timedelta(days=1)
    certificate = state.authority.issue(
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER),
        "Pixel 6a",
    )
    fetched = _fetch_config(client, key, certificate)
    assert fetched.status_code == 200, fetched.text

    after = client.get("/v1/kith", cookies=ADMIN).json()["devices"][0]
    assert after["last_seen"] > after["first_seen"], "a fetch did not move last_seen"


def test_a_name_a_certificate_or_a_database_cannot_hold_is_refused_at_the_door():
    """An unauthenticated string that becomes a Common Name and a Postgres row.

    The NUL byte is the one that costs something beyond a bad name: kith writes
    replay in order, so one undeliverable row blocks every write behind it and
    makes a healthy database report as unreachable. The store now recognizes
    that and drops it, but nothing should have to.
    """
    state, records = _kith_state()
    client = pooled_client(state)

    for bad, why in [
        ("", "empty"),
        ("   ", "whitespace only"),
        ("Pixel\x006a", "a NUL byte, which Postgres text cannot hold"),
        ("Pixel\n6a", "a newline"),
        ("p" * 65, "longer than a Common Name may be"),
    ]:
        code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
        csr, _key = _csr_pem()
        response = client.post(
            "/v1/enroll/requests",
            json={"code": code, "csr_pem": csr, "device_name": bad},
        )
        assert response.status_code == 400, f"{why} was accepted: {response.text}"

    assert records.roll() == [], "a refused name still reached the kith"


def test_a_lone_surrogate_or_c1_control_in_a_name_is_refused_at_the_door():
    """muster#275: a lone surrogate cannot be a Common Name or a Postgres text
    value, and a C1 control prints one string as another. Both are refused with
    400 and nothing is stored. The body is raw JSON, the way a device sends it:
    the escape \\ud800 parses to a one-character string that UTF-8 cannot hold."""
    state, records = _kith_state()
    client = pooled_client(state)

    for bad, why in [
        ("Pixel\\ud8006a", "a lone surrogate"),
        ("Pixel\\u00856a", "U+0085 NEXT LINE"),
        ("Pixel\\u009b31m", "U+009B, the 8-bit CSI"),
    ]:
        code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
        csr, _key = _csr_pem()
        body = '{"code": %s, "csr_pem": %s, "device_name": "%s"}' % (
            json.dumps(code),
            json.dumps(csr),
            bad,
        )
        response = client.post(
            "/v1/enroll/requests",
            content=body.encode("ascii"),
            headers={"content-type": "application/json"},
        )
        assert response.status_code == 400, f"{why} was accepted: {response.text}"

    assert records.roll() == [], "a refused name still reached the kith"


def test_oversized_multibyte_name_refused_without_burning_scanned_code(client, state):
    code = state.enrollment.mint(shape=Shape.SCANNED)
    csr, _key = _csr_pem()

    refused = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr, "device_name": "é" * 33},
    )
    assert refused.status_code == 400, refused.text
    assert refused.json()["code"] == "malformed-request"

    retried = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr, "device_name": "é" * 32},
    )
    assert retried.status_code == 202, retried.text
    request_id = retried.json()["request_id"]

    identity = client.get(f"/v1/enroll/requests/{request_id}/identity")
    assert identity.status_code == 200, identity.text
    cert = x509.load_pem_x509_certificate(identity.json()["certificate_pem"].encode())
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == "é" * 32


def test_oversized_multibyte_name_refused_without_burning_typed_code(client):
    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr, _key = _csr_pem()

    refused = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr, "device_name": "é" * 33},
    )
    assert refused.status_code == 400, refused.text
    assert refused.json()["code"] == "malformed-request"

    retried = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr, "device_name": "é" * 32},
    )
    assert retried.status_code == 202, retried.text
    presented = retried.json()

    vouched = client.post(
        f"/v1/enroll/requests/{presented['request_id']}/vouch",
        json={"fingerprint": presented["fingerprint"]},
        cookies=ADMIN,
    )
    assert vouched.status_code == 200, vouched.text


def test_vouching_oversized_pending_device_name_returns_422_and_counts_refusal(
    client, state
):
    csr_pem, key = _csr_pem()
    csr_der = x509.load_pem_x509_csr(csr_pem.encode()).public_bytes(
        serialization.Encoding.DER
    )
    pub_der = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fp = fingerprint(pub_der)
    request_id = "legacy-oversized-name"
    state.enrollment.store.put_pending(
        Pending(
            request_id=request_id,
            csr_der=csr_der,
            public_key_der=pub_der,
            device_name="é" * 33,
            presented_at=state.enrollment.clock(),
            fingerprint=fp,
        )
    )

    refused = client.post(
        f"/v1/enroll/requests/{request_id}/vouch",
        json={"fingerprint": fp},
        cookies=ADMIN,
    )
    assert refused.status_code == 422, refused.text
    assert refused.json()["code"] == "malformed-request"
    assert (
        "custom.muster.ca.issue.refused:1|c|#reason:invalid-device-name"
        in state.telemetry.sent
    )


def test_the_flusher_runs_for_the_life_of_the_app_and_no_longer():
    """The retry thread has to be STARTED, and a test suite is where that gets
    forgotten: nothing else in this file enters the lifespan, so a `start_flushing`
    that was never wired would pass every other test here."""
    import threading

    state, _ = _kith_state()
    app = create_app(state)

    assert "kith-flusher" not in {t.name for t in threading.enumerate()}
    with TestClient(app):
        assert "kith-flusher" in {t.name for t in threading.enumerate()}
    assert "kith-flusher" not in {t.name for t in threading.enumerate()}


def test_the_sweeper_runs_for_the_life_of_the_app_and_no_longer():
    """muster#103: sweep() has to be STARTED, and a test suite is where that gets
    forgotten: nothing else in this file enters the lifespan, so a
    `start_sweeping` that was never wired would pass every other test here."""
    import threading

    state, _ = _kith_state()
    app = create_app(state)

    assert "enroll-sweeper" not in {t.name for t in threading.enumerate()}
    with TestClient(app):
        assert "enroll-sweeper" in {t.name for t in threading.enumerate()}
    assert "enroll-sweeper" not in {t.name for t in threading.enumerate()}


def test_nothing_secret_reaches_the_kith():
    """muster#34: nothing is stored that is not already in the certificate.

    The two things worth checking are the pairing code, which is the one live
    secret in the ceremony, and a private key, which by design never arrives
    here at all. The certificate itself is public - a device hands it to
    anything that asks - so storing it costs nothing.
    """
    state, records = _kith_state()
    client = pooled_client(state)

    minted = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
    )
    presented = client.post(
        "/v1/enroll/requests",
        json={
            "code": minted,
            "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode(),
            "device_name": "Pixel 6a",
        },
    ).json()
    client.post(
        f"/v1/enroll/requests/{presented['request_id']}/vouch",
        json={"fingerprint": presented["fingerprint"]},
        cookies=ADMIN,
    )

    written = repr(records.roll()) + repr(
        records.history(records.roll()[0].device.key_id)
    )
    assert minted not in written, "the pairing code was written into the kith"
    assert "PRIVATE KEY" not in written


# ---- who may reach what, made executable ---------------------------------
#
# THE TABLE IN api.py's MODULE DOCSTRING, AS A TEST. Documenting an audience in
# a comment and enforcing it on a route are two different things, and the gap
# between them is where an endpoint quietly changes sides. Every route the app
# registers has to appear in exactly one of these sets, so adding one is a
# decision somebody makes on purpose rather than a default nobody noticed.

OPEN_TO_ANYONE = {
    # A device with no credential, which is the whole problem enrollment solves.
    ("POST", "/v1/enroll/requests"),
    ("GET", "/v1/enroll/requests/{request_id}/identity"),
    ("POST", "/v1/auth/challenge"),
    ("POST", "/v1/auth/verify"),
    # Android's setup wizard, on a phone that has just been wiped.
    ("GET", "/agent.apk"),
    ("GET", "/agent.json"),
    # The console shell and the steps of signing into it - all reached by a
    # browser that has no session yet, by definition.
    ("GET", "/"),
    ("GET", "/v1/session"),
    ("GET", "/auth/signin"),
    ("GET", "/auth/callback"),
    ("POST", "/auth/signout"),
    # Probes. The kubelet has no credential either.
    ("GET", "/livez"),
    ("GET", "/readyz"),
    # What FastAPI mounts on its own. It describes the API rather than exposes
    # it, and it is listed here so that the day it starts doing something else,
    # this test is what says so. /docs and /redoc are turned off - see below.
    ("GET", "/openapi.json"),
}

# A DEVICE THAT HAS ENROLLED, proving it with the key in its keystore. Neither
# of the other two sets: an administrator session here would mean a phone in a
# cupboard could never be configured, and leaving it open would mean anyone who
# guessed a key_id could read another device's write tokens.
#
# muster#27 (diagnostics up) and muster#42 (inventory up) belong in this set
# when they land, which is the point of it existing as a set rather than as one
# route with a comment.
DEVICE_PROVEN = {
    ("POST", "/v1/device/config"),
    ("POST", "/v1/device/diagnostics"),
    # muster#146: what each step did and which versions are installed. Proven
    # for the same reason diagnostics are: a report is stored against the key
    # that signed it, so an unproven one could rewrite another device's record.
    ("POST", "/v1/device/report"),
    # muster#45: the bytes an operator put in the store, for the device that
    # was told to expect them. Not open, because the store is where an APK is
    # about to live; not administrator-only, because a phone in a cupboard has
    # to be able to fetch its own wallpaper.
    ("POST", "/v1/device/asset"),
    # muster#10: a fresh certificate over the identity the device already holds.
    # Device-proven and NOT open, because possession of the enrolled key is what
    # stands in for the pairing code - it is the whole authorization.
    ("POST", "/v1/enroll/renew"),
    ("POST", "/v1/device/renew"),
    # muster#15: a wipe-pending device acknowledges that it received the
    # instruction before it erases itself. Device-proven for the same reason
    # every other device action is: the proof is the authorization.
    ("POST", "/v1/device/wipe"),
    # muster#58: a reboot-requested device acknowledges before calling
    # DevicePolicyManager.reboot(), same shape as wipe and the same reason.
    ("POST", "/v1/device/reboot"),
}

ADMINISTRATOR_ONLY = {
    ("PUT", "/v1/assets/{name}"),
    ("POST", "/v1/enroll/codes"),
    ("GET", "/v1/enroll/requests"),
    ("POST", "/v1/enroll/requests/{request_id}/vouch"),
    ("POST", "/v1/enroll/requests/{request_id}/decline"),
    # The provisioning QR, and the same QR with what it commits to beside it.
    # Administrator-only because the payload can carry a network password in
    # clear text - see the endpoint's own docstring.
    ("GET", "/v1/provision/qr.svg"),
    ("POST", "/v1/provision/qr"),
    # The roll and one device on it (muster#34). Administrator-only because the
    # kith is the answer to "which devices are yours", which is not a question
    # the internet gets to ask.
    ("GET", "/v1/kith"),
    ("GET", "/v1/kith/{key_id}"),
    # muster#166: certificates signed here that the store does not hold, by
    # device. The same question as the roll, so the same audience.
    ("GET", "/v1/kith/unrecorded"),
    # muster#73: changing what a device is FOR. Administrator-only rather than
    # device-proven, because a role selects which policy scope is served -
    # including app-config, which carries write tokens.
    ("POST", "/v1/kith/{key_id}/role"),
    # muster#29: the label an administrator uses for a device, when `name`
    # does not tell two of them apart. Administrator-only for the sharpest
    # reason of any route in this set: this exists so an administrator can
    # tell devices apart BEFORE acting on one, and a device that could rename
    # itself could make that confirmation lie.
    ("POST", "/v1/kith/{key_id}/name"),
    ("POST", "/v1/kith/{key_id}/revoke"),
    ("POST", "/v1/kith/{key_id}/forget"),
    # muster#15: the separate state that must come BEFORE revocation, so the
    # wipe instruction can still travel to the device that will be refused
    # after it acknowledges.
    ("POST", "/v1/kith/{key_id}/wipe"),
    # muster#58: a device that could reboot itself on request could be told
    # to by whatever compromised it, at a moment of the attacker's choosing.
    ("POST", "/v1/kith/{key_id}/reboot"),
    # muster#22: a device that could arm its own short renewal could pick
    # its own certificate lifetime, which is the CA's decision.
    ("POST", "/v1/kith/{key_id}/short-renewal"),
}

# THE FOURTH AUDIENCE: public, unauthenticated, and cacheable - standard
# revocation answers for relying parties outside muster (muster#17). Mounted
# on hostnames rather than paths because both standards conventionally live
# at `/`, which the console already serves, and only the hostname tells the
# surfaces apart. Entries are `hostname/path` for two reasons: an entry here
# can never be confused with a console route, and moving one of these onto
# the console hostname fails the exact match below instead of silently
# joining OPEN_TO_ANYONE. The hostnames are the authority URLs the `state`
# fixture above configures - the ca.py module defaults.
PUBLIC_UNAUTHENTICATED = {
    ("GET", "crl.muster.example/"),
    ("POST", "ocsp.muster.example/"),
    # RFC 5019: the same request, base64 in the final path segment, for
    # clients that cannot POST.
    ("GET", "ocsp.muster.example/{request_b64:path}"),
}


def _registered(app):
    registered = {
        (method, route.path)
        for route in app.routes
        for method in getattr(route, "methods", set())
        if method != "HEAD"
    }
    # HOST-MOUNTED ROUTES ARE AUDITED TOO, and were not: a Starlette Host has
    # no `methods`, so the comprehension above was blind to it - and the
    # public CRL and OCSP surfaces are mounted that way, because they share
    # the path `/` with the console and only the hostname tells them apart.
    # A surface this check cannot see is a surface that can be added without
    # the deliberate decision this test exists to force. Named here as
    # `hostname/path` so the two cannot be confused with a console route.
    registered |= {
        (method, f"{host.host}{route.path}")
        for host in app.routes
        if isinstance(host, Host)
        for route in host.routes
        for method in getattr(route, "methods", set())
        if method != "HEAD"
    }
    return registered


def _walkable(path):
    for name in ("{request_id}", "{code}", "{key_id}", "{name}"):
        path = path.replace(name, "x")
    return path


def test_every_route_is_deliberately_open_or_deliberately_not(client):
    """A new endpoint defaults to reachable by anyone, which is the right
    default for this service and the wrong one to leave unexamined.

    HOST-MOUNTED ROUTES COUNT, and once did not: a Starlette Host has no
    `methods`, so `_registered` was blind to it, and the public CRL and OCSP
    surfaces - mounted that way, because they share the path `/` with the
    console - could be added, changed, or removed with no test noticing. An
    audit with a blind spot for a whole audience approves it by omission.
    """
    assert _registered(client.app) == (
        OPEN_TO_ANYONE
        | DEVICE_PROVEN
        | ADMINISTRATOR_ONLY
        | PUBLIC_UNAUTHENTICATED
    )


def test_the_audiences_do_not_overlap():
    """A route in two sets would pass whichever test ran first and prove
    nothing. Cheap here, and the sets are about to grow (muster#27, #42)."""
    audiences = (
        OPEN_TO_ANYONE,
        DEVICE_PROVEN,
        ADMINISTRATOR_ONLY,
        PUBLIC_UNAUTHENTICATED,
    )
    for index, first in enumerate(audiences):
        for second in audiences[index + 1:]:
            assert not first & second


@pytest.mark.parametrize("path", ["/docs", "/redoc"])
def test_the_interactive_api_browser_is_not_served(client, path):
    """FastAPI's own documentation pages load their JavaScript from a public
    CDN, which would put a third-party script on the SAME ORIGIN as the
    console. Same-origin is the whole problem: such a script can call every
    administrator endpoint with the operator's session cookie attached, and the
    console's policy header cannot reach it, because a policy applies to the
    response it arrives on."""
    assert client.get(path).status_code == 404


@pytest.mark.parametrize("method,path", sorted(ADMINISTRATOR_ONLY))
def test_an_administrator_route_refuses_a_caller_with_nothing(client, method, path):
    assert client.request(method, _walkable(path)).status_code == 401


@pytest.mark.parametrize("method,path", sorted(OPEN_TO_ANYONE))
def test_an_open_route_never_asks_a_device_to_sign_in(client, method, path):
    """THE TEST THAT PROTECTS ENROLLMENT.

    A device presenting a CSR has no credential and no way to be given one -
    that is the entire design. If administrator sign-in ever spreads onto these
    paths, every device in the estate stops being able to enroll or renew, and
    the only sign of it is a 401 on a phone nobody is looking at. Put an admin
    dependency on `present` and this test says so.
    """
    response = client.request(method, _walkable(path))
    assert response.status_code != 401, f"{method} {path} now demands a session"


@pytest.mark.parametrize("method,path", sorted(DEVICE_PROVEN))
def test_a_device_route_asks_for_a_proof_and_not_for_a_session(client, method, path):
    """THE SAME GUARD AS ABOVE, for a device that HAS enrolled.

    An administrator dependency landing on one of these is the failure that
    reads as "the endpoint is protected" and is actually "every device in the
    estate is now unconfigurable, and nobody will find out until one is opened".
    422 is the schema refusing an empty body, which is the proof being asked
    for - a 401 would be a person being asked for.
    """
    response = client.request(method, _walkable(path))
    assert response.status_code == 422, f"{method} {path} refused for the wrong reason"


@pytest.mark.parametrize("method,path", sorted(DEVICE_PROVEN))
def test_a_device_route_refuses_a_well_formed_request_with_no_proof(client, method, path):
    """A body of the right SHAPE and the wrong content gets nothing. The nonce
    is server-issued and single use, so one nobody minted is unknown."""
    response = client.request(
        method,
        _walkable(path),
        json={
            "nonce": "a-nonce-nobody-issued",
            "signature_b64": "",
            "certificate_pem": "not a certificate",
            "diagnostics": [],
            "steps": [],
            "packages": [],
        },
    )
    assert response.status_code in (400, 503), response.text


@pytest.mark.parametrize(
    "method,path", sorted(DEVICE_PROVEN | {("POST", "/v1/auth/verify")})
)
def test_a_certificate_that_is_not_text_is_refused_rather_than_a_500(state, method, path):
    """muster#296. Python's JSON parser turns a `\\ud800` escape into a lone
    surrogate, and `_proven_device` encoded the certificate with no guard, so
    every proven route answered it with a 500 before the proof was judged."""
    client = _proof_client(state)
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    body = (
        '{"nonce": %s, "signature_b64": "AAAA", "certificate_pem": "\\ud800",'
        ' "diagnostics": [], "steps": [], "packages": []}' % json.dumps(nonce)
    )

    response = client.request(
        method, _walkable(path), content=body.encode(),
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 400, response.text
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize(
    "value", ["NaN", "Infinity", "-Infinity", "1e999"]
)
def test_a_value_the_422_cannot_echo_back_is_still_a_422(state, value):
    """FastAPI's 422 puts the offending input in its body, and the
    response is rendered as strict JSON in UTF-8: a non-finite number
    there raised while the refusal was being written, and the request
    that should have been told what was wrong got a 500 instead."""
    client = pooled_client(state, raise_server_exceptions=False)
    json_body = {"Content-Type": "application/json"}

    enrolling = client.post(
        "/v1/enroll/requests",
        content=('{"code": %s, "csr_pem": "x", "device_name": "p"}' % value).encode(),
        headers=json_body,
    )
    assert enrolling.status_code == 422, enrolling.text
    enrolling_errors = enrolling.json()["detail"]
    assert enrolling_errors[0]["loc"] == ["body", "code"]
    assert all("input" not in err for err in enrolling_errors)

    # The device channel answers its 422s through its own route class, which
    # keeps them uncached.
    reporting = client.post(
        "/v1/device/report",
        content=(
            '{"nonce": %s, "signature_b64": "", "certificate_pem": "",'
            ' "steps": [], "packages": []}' % value
        ).encode(),
        headers=json_body,
    )
    assert reporting.status_code == 422, reporting.text
    reporting_errors = reporting.json()["detail"]
    assert reporting_errors[0]["loc"] == ["body", "nonce"]
    assert all("input" not in err for err in reporting_errors)
    assert reporting.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize(
    "path,field,other",
    [
        ("/v1/enroll/requests", "code", {"csr_pem": "x", "device_name": "p"}),
        (
            "/v1/device/report",
            "nonce",
            {"signature_b64": "", "certificate_pem": "", "steps": [], "packages": []},
        ),
    ],
)
def test_surrogate_in_a_wrong_shaped_field_keeps_the_422(state, path, field, other):
    client = pooled_client(state)
    ordinary = client.post(path, json={**other, field: ["text"]})
    response = client.post(
        path,
        content=json.dumps({**other, field: ["\ud800"]}),
        headers={"Content-Type": "application/json"},
    )

    assert ordinary.status_code == response.status_code == 422
    assert response.content == ordinary.content
    error = response.json()["detail"][0]
    assert error["loc"] == ["body", field]
    assert "input" not in error
    assert response.headers["Cache-Control"] == "no-store"


def test_malformed_certificate_takes_precedence_over_other_body_errors(state):
    response = _proof_client(state).post(
        "/v1/device/config",
        content=b'{"nonce": ["\\udfff"], "signature_b64": "", "certificate_pem": "\\ud800"}',
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 400
    assert response.headers["Cache-Control"] == "no-store"


def _strings_in(value):
    """Every string in a parsed JSON body, keys included, at any depth."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings_in(key)
            yield from _strings_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings_in(item)


def _assert_422_without_secrets(response, secrets):
    """A 422 whose parsed body keeps `loc`, `type` and `msg`, drops `input`, and
    carries none of `secrets` in any string, in raw text, or in its repr."""
    assert response.status_code == 422, response.text
    body = response.json()
    errors = body["detail"]
    assert errors
    for err in errors:
        assert "loc" in err and "type" in err and "msg" in err
        assert "input" not in err
    strings = list(_strings_in(body))
    for secret in secrets:
        assert secret not in response.text
        assert secret not in repr(body)
        assert not any(secret in text for text in strings)


def test_422_responses_strip_input_fields_and_never_echo_secrets(state, tmp_path):
    """Malformed JSON fields carrying secrets must not reflect `input` back on
    422 responses across enrollment, proof verification, and provisioning QR."""
    client, _apk = _published(state, tmp_path)
    code, csr = "pairing-value-9911", "csr-material-8822"
    sig, cert = "signature-value-7733", "certificate-value-6644"
    wifi = "wifi-value-5566"

    enroll = client.post(
        "/v1/enroll/requests",
        json={"code": [code], "csr_pem": [csr], "device_name": "pixel"},
    )
    _assert_422_without_secrets(enroll, [code, csr])

    verify = client.post(
        "/v1/auth/verify",
        json={"nonce": "nonce-1", "signature_b64": [sig], "certificate_pem": [cert]},
    )
    _assert_422_without_secrets(verify, [sig, cert])
    assert verify.headers["Cache-Control"] == "no-store"

    qr = client.post(
        "/v1/provision/qr",
        json={"wifi_ssid": "lab-wifi", "wifi_password": [wifi]},
        cookies=ADMIN,
    )
    _assert_422_without_secrets(qr, [wifi])


def test_validation_strip_inputs_leaves_ordinary_text_unchanged():
    """Plain error text, a bare pipe and letter, and context values that do not
    mirror the rejected input all come back exactly as they went in."""
    from muster.validation import strip_inputs

    raw = [
        {
            "type": "missing",
            "loc": ("body", "device_name"),
            "msg": "Field required | a b",
            "ctx": {"hint": "use a | b", "limit": 3},
        },
        {
            "type": "string_too_short",
            "loc": ("body", "code"),
            "msg": "String should have at least 3 characters",
            "input": "ab",
            "ctx": {"min_length": 3, "label": "code | pairing"},
        },
    ]

    cleaned = strip_inputs(raw)
    assert cleaned[0] == raw[0]
    assert cleaned[1] == {
        "type": "string_too_short",
        "loc": ("body", "code"),
        "msg": "String should have at least 3 characters",
        "ctx": {"min_length": 3, "label": "code | pairing"},
    }


def test_validation_strip_inputs_drops_input_and_preserves_safe_metadata():
    """Ordinary error metadata (`loc`, `type`, `msg`, non-input `ctx`) comes
    back unchanged while `input` and input-mirroring `ctx` entries are removed."""
    from muster.validation import strip_inputs

    raw = [
        {
            "type": "string_too_short",
            "loc": ("body", "device_name"),
            "msg": "String should have at least 3 characters",
            "input": "ab",
            "ctx": {"min_length": 3},
        },
        {
            "type": "value_error",
            "loc": ("body", "wifi_password"),
            "msg": "Value error",
            "input": "super-secret-value",
            "ctx": {
                "error": ValueError("rejected super-secret-value"),
                "input": "super-secret-value",
                "expected": "non-empty string",
            },
        },
    ]

    cleaned = strip_inputs(raw)
    assert cleaned[0] == {
        "type": "string_too_short",
        "loc": ("body", "device_name"),
        "msg": "String should have at least 3 characters",
        "ctx": {"min_length": 3},
    }
    assert cleaned[1] == {
        "type": "value_error",
        "loc": ("body", "wifi_password"),
        "msg": "Value error",
        "ctx": {"expected": "non-empty string"},
    }


def test_a_device_enrolls_end_to_end_while_sign_in_is_configured():
    """The same guard again, with a provider actually wired up.

    The device half of the ceremony carries no cookie, no token and no header,
    from the first request to the certificate coming out.
    """
    state = State(
        enrollment=Enrollment(clock=Clock()),
        authority=Authority.create(
            "muster test CA",
            clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
        ),
        sign_in=_ADMIN_PROVIDER.sign_in(),
        cookie_secure=False,
    )
    client = pooled_client(state)

    code = client.post("/v1/enroll/codes", json={}, cookies=ADMIN).json()["code"]
    csr_pem, _key = _csr_pem()
    presented = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "pixel-6a"},
    )
    assert presented.status_code == 202, presented.text
    request_id = presented.json()["request_id"]

    client.post(
        f"/v1/enroll/requests/{request_id}/vouch",
        json={"fingerprint": presented.json()["fingerprint"]},
        cookies=ADMIN,
    )
    collected = client.get(f"/v1/enroll/requests/{request_id}/identity")

    assert collected.status_code == 200, collected.text
    assert "BEGIN CERTIFICATE" in collected.json()["certificate_pem"]


# ---- refusing to start without a way in ----------------------------------

_SIGN_IN_ENV = (
    "MUSTER_OIDC_ISSUER",
    "MUSTER_OIDC_JWKS_URL",
    "MUSTER_OIDC_AUTHORIZE_URL",
    "MUSTER_OIDC_TOKEN_URL",
    "MUSTER_OIDC_CLIENT_ID",
    "MUSTER_ADMIN_SUBJECTS",
)


def _ca_on_disk(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization

    ca = Authority.create("muster test CA")
    key, cert = tmp_path / "ca.key", tmp_path / "ca.crt"
    key.write_bytes(
        ca._key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert.write_bytes(ca.certificate_pem)
    monkeypatch.setenv("MUSTER_CA_KEY", str(key))
    monkeypatch.setenv("MUSTER_CA_CERT", str(cert))
    monkeypatch.setenv("MUSTER_BASE_URL", "https://enroll.muster.example")
    monkeypatch.setenv("MUSTER_CRL_URL", "http://crl.muster.example/")
    monkeypatch.setenv("MUSTER_OCSP_URL", "http://ocsp.muster.example/")


def _configure_sign_in(monkeypatch):
    monkeypatch.delenv("MUSTER_OIDC_FLOW_KEY", raising=False)
    monkeypatch.setenv("MUSTER_OIDC_ISSUER", "https://identity.example.test/pool")
    monkeypatch.setenv(
        "MUSTER_OIDC_JWKS_URL", "https://identity.example.test/pool/keys"
    )
    monkeypatch.setenv(
        "MUSTER_OIDC_AUTHORIZE_URL", "https://identity.example.test/authorize"
    )
    monkeypatch.setenv("MUSTER_OIDC_TOKEN_URL", "https://identity.example.test/token")
    monkeypatch.setenv("MUSTER_OIDC_CLIENT_ID", "muster-console")


def test_sign_in_alone_is_a_way_in(monkeypatch, tmp_path):
    """Administrator sign-in, fully configured, is enough on its own to start
    and to answer that it is the way in - no bearer credential is accepted."""
    from muster.api import app_from_env

    _ca_on_disk(tmp_path, monkeypatch)
    _configure_sign_in(monkeypatch)
    monkeypatch.setenv("MUSTER_ADMIN_SUBJECTS", "s-0001-administrator")

    client = TestClient(app_from_env())

    assert client.get("/v1/session").json()["sign_in_configured"] is True
    assert (
        client.get(
            "/v1/enroll/requests", headers={"Authorization": "Bearer anything"}
        ).status_code
        == 401
    )


@pytest.mark.parametrize(
    "callback", ["valid", "wrong-state", "wrong-nonce", "expired", "wrong-key"]
)
def test_administrator_sign_in_across_replicas(monkeypatch, tmp_path, provider, callback):
    from muster import administrator
    from muster.api import app_from_env

    _ca_on_disk(tmp_path, monkeypatch)
    _configure_sign_in(monkeypatch)
    monkeypatch.setenv("MUSTER_ADMIN_SUBJECTS", provider.subject)
    monkeypatch.setenv("MUSTER_OIDC_FLOW_KEY", Fernet.generate_key().decode())
    clock = [dt.datetime.now(dt.timezone.utc).timestamp()]
    sign_in = administrator.SignIn

    def use_test_provider(**settings):
        return sign_in(**settings, transport=provider.transport, clock=lambda: clock[0])

    monkeypatch.setattr(administrator, "SignIn", use_test_provider)
    first = TestClient(app_from_env(), base_url="https://enroll.muster.example")
    started = first.get("/auth/signin", follow_redirects=False)
    assert started.status_code == 303
    code, state = provider.redeem(started.headers["location"])

    if callback == "wrong-state":
        state = "a-different-state"
    if callback == "wrong-nonce":
        provider.nonce_to_return = "a-different-nonce"
    if callback == "expired":
        clock[0] += administrator.FLOW_TTL_S + 1
    if callback == "wrong-key":
        monkeypatch.setenv("MUSTER_OIDC_FLOW_KEY", Fernet.generate_key().decode())

    second = TestClient(app_from_env(), base_url="https://enroll.muster.example")
    second.cookies.update(first.cookies)
    landed = second.get(
        "/auth/callback", params={"code": code, "state": state}, follow_redirects=False
    )

    if callback == "valid":
        assert landed.status_code == 303, landed.text
        assert second.get("/v1/session").json()["subject"] == provider.subject
        refused = second.post("/auth/signout", headers={"Sec-Fetch-Site": "same-site"})
        assert refused.status_code == 403
        assert second.get("/v1/session").json()["signed_in"] is True
    else:
        assert landed.status_code == 403
        assert second.get("/v1/session").json()["signed_in"] is False
    expected_exchanges = 1 if callback in {"valid", "wrong-nonce"} else 0
    assert len(provider.token_requests) == expected_exchanges


def test_administrator_sign_in_refuses_a_bad_flow_key_at_startup(
    monkeypatch, tmp_path, capfd
):
    from muster.api import app_from_env

    _ca_on_disk(tmp_path, monkeypatch)
    _configure_sign_in(monkeypatch)
    monkeypatch.setenv("MUSTER_ADMIN_SUBJECTS", "s-0001-administrator")
    bad_key = "bad-test-fixture"
    monkeypatch.setenv("MUSTER_OIDC_FLOW_KEY", bad_key)

    with pytest.raises(RuntimeError, match="MUSTER_OIDC_FLOW_KEY") as caught:
        app_from_env()

    captured = capfd.readouterr()
    assert all(bad_key not in output for output in (str(caught.value), *captured))


@pytest.mark.parametrize(
    ("missing", "expected_match"),
    [
        ("flow-key", "MUSTER_OIDC_FLOW_KEY"),
        ("database", "MUSTER_DATABASE_URL"),
        ("bad-database", "MUSTER_DATABASE_URL"),
        ("bad-flag", "MUSTER_MULTI_REPLICA"),
    ],
)
def test_multi_replica_mode_refuses_missing_or_invalid_shared_config_at_startup(
    monkeypatch, tmp_path, capfd, missing, expected_match
):
    """muster#250: multi-replica mode must fail clearly at startup when shared
    flow sealing or the shared store is missing, or when the flag is invalid."""
    from muster.api import app_from_env

    _ca_on_disk(tmp_path, monkeypatch)
    _configure_sign_in(monkeypatch)
    monkeypatch.setenv("MUSTER_ADMIN_SUBJECTS", "s-0001-administrator")
    monkeypatch.setenv("MUSTER_MULTI_REPLICA", "true")
    monkeypatch.setenv("MUSTER_OIDC_FLOW_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv(
        "MUSTER_DATABASE_URL",
        "postgresql://user:pass@db.example.invalid:5432/muster",
    )

    if missing == "flow-key":
        monkeypatch.delenv("MUSTER_OIDC_FLOW_KEY", raising=False)
    elif missing == "database":
        monkeypatch.delenv("MUSTER_DATABASE_URL", raising=False)
    elif missing == "bad-database":
        monkeypatch.setenv("MUSTER_DATABASE_URL", "malformed-test-dsn")
    elif missing == "bad-flag":
        monkeypatch.setenv("MUSTER_MULTI_REPLICA", "sometimes")

    with pytest.raises(RuntimeError, match=expected_match) as caught:
        app_from_env()

    assert all(
        "malformed-test-dsn" not in output
        for output in (str(caught.value), *capfd.readouterr())
    )


def test_multi_replica_mode_starts_when_shared_configuration_is_present(
    monkeypatch, tmp_path
):
    from muster.api import app_from_env

    _ca_on_disk(tmp_path, monkeypatch)
    _configure_sign_in(monkeypatch)
    monkeypatch.setenv("MUSTER_ADMIN_SUBJECTS", "s-0001-administrator")
    monkeypatch.setenv("MUSTER_MULTI_REPLICA", "true")
    monkeypatch.setenv("MUSTER_OIDC_FLOW_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv(
        "MUSTER_DATABASE_URL",
        "postgresql://user:pass@db.example.invalid:5432/muster",
    )

    app = app_from_env()
    ready = TestClient(app).get("/readyz")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ok"


def _rotating_refresh_transport(provider):
    """Simulate rotation and revoke the token family on reuse."""
    import httpx as httpx_lib

    family_revoked = False
    active_refresh = "refresh-v1"
    used_refreshes: set[str] = set()
    refresh_calls = 0

    def rotating_handler(request: httpx_lib.Request) -> httpx_lib.Response:
        nonlocal active_refresh, family_revoked, refresh_calls
        url = str(request.url)
        if url.startswith(provider.config.jwks_url):
            provider.jwks_fetches += 1
            return httpx_lib.Response(200, json=provider.jwks())
        if url.startswith(provider.config.token_url):
            form = dict(urllib.parse.parse_qsl(request.content.decode()))
            provider.token_requests.append({"form": form})
            if form.get("grant_type") == "authorization_code":
                return httpx_lib.Response(
                    200,
                    json={
                        "id_token": provider.id_token(nonce=provider.last_nonce),
                        "refresh_token": active_refresh,
                        "token_type": "Bearer",
                    },
                )
            presented = form.get("refresh_token", "")
            refresh_calls += 1
            if (
                family_revoked
                or presented in used_refreshes
                or presented != active_refresh
            ):
                family_revoked = True
                return httpx_lib.Response(400, json={"error": "invalid_grant"})
            used_refreshes.add(presented)
            active_refresh = f"refresh-v{refresh_calls + 1}"
            return httpx_lib.Response(
                200,
                json={
                    "id_token": provider.id_token(),
                    "refresh_token": active_refresh,
                    "token_type": "Bearer",
                },
            )
        raise AssertionError(f"unexpected URL {url}")

    def assert_single_refresh():
        assert not family_revoked
        assert refresh_calls == 1

    return httpx_lib.MockTransport(rotating_handler), assert_single_refresh


def _present_device_for_restart(client):
    code = client.post("/v1/enroll/codes", json={})
    assert code.status_code == 201
    csr_pem, device_key = _csr_pem(common_name="Pixel 6a")
    presented = client.post(
        "/v1/enroll/requests",
        json={
            "code": code.json()["code"],
            "csr_pem": csr_pem,
            "device_name": "Pixel 6a",
        },
    )
    assert presented.status_code == 202
    return device_key, presented.json()


def test_rolling_restart_with_two_replicas_preserves_sign_in_refresh_and_check_ins(
    monkeypatch, tmp_path, provider
):
    """muster#250: a rolling restart across two replicas sharing the flow key
    and database store preserves administrator sign-in, rotating refresh-token
    renewal across replicas, and enrolled device check-ins."""
    from muster import administrator
    from muster.api import app_from_env

    _ca_on_disk(tmp_path, monkeypatch)
    _configure_sign_in(monkeypatch)
    monkeypatch.setenv("MUSTER_ADMIN_SUBJECTS", provider.subject)
    monkeypatch.setenv("MUSTER_OIDC_FLOW_KEY", Fernet.generate_key().decode())
    monkeypatch.delenv("MUSTER_MULTI_REPLICA", raising=False)

    shared_records = kith_store.MemoryRecords()
    monkeypatch.setattr(kith_store, "records_from_env", lambda **_: shared_records)

    transport, assert_single_refresh = _rotating_refresh_transport(provider)
    clock = [dt.datetime.now(dt.timezone.utc).timestamp()]
    real_sign_in = administrator.SignIn

    def use_test_provider(**settings):
        return real_sign_in(
            **settings, transport=transport, clock=lambda: clock[0]
        )

    monkeypatch.setattr(administrator, "SignIn", use_test_provider)

    # Start replicas 1 and 2.
    replica_1 = TestClient(app_from_env(), base_url="https://enroll.muster.example")
    replica_2 = TestClient(app_from_env(), base_url="https://enroll.muster.example")

    # 1. Admin starts sign-in on replica 1; replica 1 shuts down (rolling restart);
    #    callback completes on replica 2.
    started = replica_1.get("/auth/signin", follow_redirects=False)
    assert started.status_code == 303
    code, state_param = provider.redeem(started.headers["location"])
    replica_2.cookies.update(replica_1.cookies)
    replica_1.close()

    landed = replica_2.get(
        "/auth/callback",
        params={"code": code, "state": state_param},
        follow_redirects=False,
    )
    assert landed.status_code == 303, landed.text
    assert replica_2.get("/v1/session").json()["signed_in"] is True

    # 2. Enroll a device via replica 2, then bring up replacement replica 3.
    device_key, presented = _present_device_for_restart(replica_2)
    request_id = presented["request_id"]

    # Replacement replica 3 comes up during rolling restart; vouches and device collects.
    replica_3 = TestClient(app_from_env(), base_url="https://enroll.muster.example")
    replica_3.cookies.update(replica_2.cookies)
    vouched = replica_3.post(
        f"/v1/enroll/requests/{request_id}/vouch",
        json={"fingerprint": presented["fingerprint"]},
    )
    assert vouched.status_code == 200
    cert_pem = _collect_pem(replica_2, presented).encode()

    # Enrolled device check-ins succeed on both replica 2 and replica 3.
    assert _prove(replica_2, device_key, cert_pem).status_code == 200
    assert _prove(replica_3, device_key, cert_pem).status_code == 200

    # 3. Session expires: browser sends requests with the expired session and
    #    same rotating refresh token to replica 2 and replica 3. Both succeed
    #    with a single provider refresh call and no family revocation.
    expired_token = provider.id_token(expires_in=-120)
    for client in (replica_2, replica_3):
        client.cookies.set("muster_session", expired_token)
        client.cookies.set("muster_renewal", "refresh-v1")

    res_2 = replica_2.get("/v1/session")
    res_3 = replica_3.get("/v1/session")
    assert res_2.status_code == 200 and res_2.json()["signed_in"] is True
    assert res_3.status_code == 200 and res_3.json()["signed_in"] is True
    assert_single_refresh()

    # Replica 2 now shuts down; replica 3 continues serving admin + device check-ins.
    replica_2.close()
    assert replica_3.get("/v1/session").json()["signed_in"] is True
    assert _prove(replica_3, device_key, cert_pem).status_code == 200
    replica_3.close()


@pytest.mark.parametrize(
    "missing", ["MUSTER_CRL_URL", "MUSTER_OCSP_URL", "both"]
)
def test_the_app_refuses_to_start_half_configured_on_revocation_urls(
    monkeypatch, tmp_path, missing
):
    """Each URL is stamped into every certificate muster issues AND is the
    hostname the matching public endpoint answers on. A pod that comes up
    with only one of them - or with a silent default - would mint
    certificates pointing at one hostname while serving revocation checks
    on another, and nothing inside muster follows either URL, so the
    disagreement would never surface in a test or a log. Half-configured
    must be a pod that does not start."""
    from muster.api import app_from_env

    _ca_on_disk(tmp_path, monkeypatch)
    _configure_sign_in(monkeypatch)
    monkeypatch.setenv("MUSTER_ADMIN_SUBJECTS", "s-0001-administrator")
    if missing in ("MUSTER_CRL_URL", "both"):
        monkeypatch.delenv("MUSTER_CRL_URL", raising=False)
    if missing in ("MUSTER_OCSP_URL", "both"):
        monkeypatch.delenv("MUSTER_OCSP_URL", raising=False)

    with pytest.raises(RuntimeError) as caught:
        app_from_env()
    message = str(caught.value)
    assert "MUSTER_CRL_URL" in message
    assert "MUSTER_OCSP_URL" in message


def test_a_provider_with_nobody_allowed_refuses_to_start(monkeypatch, tmp_path):
    """The pool is shared with the rest of the estate. An empty allowlist means
    every account in it can vouch for devices, and the console would look
    exactly like a correctly configured one."""
    from muster.api import app_from_env

    _ca_on_disk(tmp_path, monkeypatch)
    _configure_sign_in(monkeypatch)
    monkeypatch.delenv("MUSTER_ADMIN_SUBJECTS", raising=False)

    with pytest.raises(RuntimeError) as caught:
        app_from_env()
    assert "MUSTER_ADMIN_SUBJECTS" in str(caught.value)


# --------------------------------------------------------------------------
# Assets a device fetches over its own identity (muster#45).
#
# The route the wallpaper travels, and the one an APK will travel when
# muster#42 lands. The tests that matter most are the two about what a device
# is NOT allowed to fetch: this endpoint turns a caller-supplied name into a
# path, on a pod that also holds the CA.


def _fetch_asset(client, key, identity, name):
    """The whole exchange a device makes for one asset."""
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    return client.post(
        "/v1/device/asset",
        json=_signed_answer(
            key,
            identity.certificate_pem.decode(),
            nonce,
            path="/v1/device/asset",
            name=name,
        ),
    )


def _asset_store(tmp_path):
    from muster import assets

    root = tmp_path / "assets"
    root.mkdir(exist_ok=True)
    (root / "wall.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"wallpaper bytes")
    return assets.Assets(root=root, configured=str(root))


def test_an_enrolled_device_fetches_an_asset_and_its_digest(state, tmp_path):
    """THE POINT OF muster#45. The image reaches a phone on somebody else's
    network, over the identity it already holds, with no cable and no router
    serving files for the fleet."""
    import hashlib

    state.assets = _asset_store(tmp_path)
    client = _proof_client(state)
    key, identity, _ = _enrolled(state)

    response = _fetch_asset(client, key, identity, "wall.png")

    assert response.status_code == 200
    assert response.content.startswith(b"\x89PNG")
    assert response.headers["Content-Type"] == "image/png"
    # THE DIGEST IS THE POINT. Cloudflare served a stale APK for hours while
    # the endpoint describing it stayed current; an asset the device cannot
    # check inherits exactly that bug.
    assert response.headers["X-Muster-Digest"] == hashlib.sha256(response.content).hexdigest()
    assert response.headers["Cache-Control"] == "no-store"


def test_a_request_id_that_could_not_have_been_minted_is_not_asked_after(state):
    """The collect route is open, and it used to hand whatever was in the path
    to the store. A NUL byte there is a statement Postgres refuses before it is
    sent, and the breaker counted that refusal as an outage - so one request
    every thirty seconds held every device proof at 503. A request id is
    `token_urlsafe`, and anything outside that alphabet names nothing."""
    def never(_request_id):
        raise AssertionError("the store was asked about an impossible request id")

    state.kith.awaiting_collection = never
    client = pooled_client(state)

    for impossible in ("%00", "a%00b", "%2e%2e", "with%20space", "x" * 65):
        response = client.get(f"/v1/enroll/requests/{impossible}/identity")
        assert response.status_code == 404, impossible
        detail = response.json()["detail"]
        assert detail != "no such request"
        assert "new enrollment" in detail


def test_an_administrator_uploads_an_asset_for_a_device(state, tmp_path):
    """An operator can publish from anywhere with the admin session."""
    import hashlib

    state.assets = _asset_store(tmp_path)
    client = _proof_client(state)
    client.cookies.update(ADMIN)
    content = b"new operator asset"

    uploaded = client.put(
        "/v1/assets/new.png", content=content,
        headers={"Content-Type": "application/octet-stream"},
    )

    assert uploaded.status_code == 200
    assert uploaded.json() == {
        "name": "new.png",
        "bytes": len(content),
        "digest": hashlib.sha256(content).hexdigest(),
    }
    key, identity, _ = _enrolled(state)
    fetched = _fetch_asset(client, key, identity, "new.png")
    assert fetched.status_code == 200
    assert fetched.content == content
    assert fetched.headers["X-Muster-Digest"] == hashlib.sha256(content).hexdigest()
    assert fetched.headers["Cache-Control"] == "no-store"


def test_an_upload_is_published_off_the_event_loop(state, tmp_path, monkeypatch):
    """The route is `async` so it can stream the body, and `put` blocks on the
    share and then fsyncs. Called on the loop it held every other route - a
    wedged share under one upload stalled /readyz, configuration and renewal
    for the full bound - so it has to be handed to a worker thread."""
    import asyncio

    state.assets = _asset_store(tmp_path)
    client = _proof_client(state)
    client.cookies.update(ADMIN)
    on_the_loop = []
    real_put = state.assets.put

    def put_noting_where_it_ran(name, content):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            on_the_loop.append(False)
        else:
            on_the_loop.append(True)
        return real_put(name, content)

    monkeypatch.setattr(state.assets, "put", put_noting_where_it_ran)

    uploaded = client.put("/v1/assets/new.png", content=b"x")

    assert uploaded.status_code == 200
    assert on_the_loop == [False], "the upload ran on the event loop"


def test_asset_upload_requires_an_administrator_session(state, tmp_path):
    state.assets = _asset_store(tmp_path)
    response = pooled_client(state).put("/v1/assets/new.png", content=b"x")
    assert response.status_code == 401


@pytest.mark.parametrize(
    "raw_headers",
    [
        [(b"content-length", b"-1")],
        [(b"content-length", b"abc")],
        [(b"content-length", "\u00b2".encode())],
        [(b"content-length", b"10"), (b"content-length", b"10")],
        [(b"content-length", b"10"), (b"content-length", b"20")],
    ],
)
def test_upload_asset_rejects_malformed_or_duplicate_content_length(
    state, tmp_path, raw_headers
):
    import asyncio
    from fastapi import HTTPException
    from starlette.requests import Request

    state.assets = _asset_store(tmp_path)
    app = create_app(state)
    endpoint = next(
        route.endpoint
        for route in app.routes
        if getattr(route, "path", None) == "/v1/assets/{name}"
    )

    async def receive():
        return {"type": "http.request", "body": b"x", "more_body": False}

    scope = {
        "type": "http",
        "method": "PUT",
        "path": "/v1/assets/new.png",
        "headers": raw_headers,
    }
    request = Request(scope, receive)
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(endpoint("new.png", request))
    assert exc_info.value.status_code == 400
    assert exc_info.value.detail == "invalid content length"


def test_an_asset_is_not_served_to_a_caller_with_no_identity(state, tmp_path):
    """Open, this is a read of any file in the store by anyone who guesses a
    name - and the store is where an APK is about to live."""
    state.assets = _asset_store(tmp_path)
    client = _proof_client(state)
    assert client.post("/v1/device/asset", json={
        "nonce": "x", "signature_b64": "x", "certificate_pem": "x", "name": "wall.png",
    }).status_code in (400, 401)


@pytest.mark.parametrize("name", ["../../etc/passwd", "../secret", "a/b.png", ".env"])
def test_a_proven_device_still_cannot_read_outside_the_store(state, tmp_path, name):
    """Proving you are a device buys you an asset, not a file.

    The pod holds the CA. A device with a valid certificate is not a caller
    this endpoint may hand an arbitrary path to.
    """
    state.assets = _asset_store(tmp_path)
    (tmp_path / "secret").write_bytes(b"the CA key")
    client = _proof_client(state)
    key, identity, _ = _enrolled(state)

    assert _fetch_asset(client, key, identity, name).status_code == 404


def test_an_asset_that_is_not_there_is_a_404_and_not_a_500(state, tmp_path):
    state.assets = _asset_store(tmp_path)
    client = _proof_client(state)
    key, identity, _ = _enrolled(state)
    assert _fetch_asset(client, key, identity, "nothing.png").status_code == 404


def test_a_missing_store_is_a_503_rather_than_a_missing_asset(state, tmp_path):
    """The difference between "the operator has not uploaded it" and "the
    secret did not mount" is the difference between editing policy and fixing
    a deployment, and a 404 sends somebody to the wrong one."""
    from muster import assets

    state.assets = assets.Assets(root=None, configured="/etc/muster/assets")
    client = _proof_client(state)
    key, identity, _ = _enrolled(state)
    assert _fetch_asset(client, key, identity, "wall.png").status_code == 503


def test_an_asset_fetch_is_never_cached_even_when_it_fails(state, tmp_path):
    """A cached 404 is a device that cannot fetch a wallpaper the operator has
    since uploaded, on a phone nobody is holding. Same reasoning as the
    no-store on _proven_device's own refusals."""
    state.assets = _asset_store(tmp_path)
    client = _proof_client(state)
    key, identity, _ = _enrolled(state)
    response = _fetch_asset(client, key, identity, "nothing.png")
    assert response.headers["Cache-Control"] == "no-store"


def test_the_asset_store_is_reported_on_readyz(state, tmp_path):
    """A store that did not mount and a fleet nobody has uploaded to answer
    every device identically, and only a count tells them apart."""
    state.assets = _asset_store(tmp_path)
    client = _proof_client(state)
    assert client.get("/readyz").json()["assets"]["assets"] == 1


# ---- roles, end to end (muster#70) ---------------------------------------


def test_a_qr_minted_as_a_role_produces_a_device_that_gets_that_roles_policy(
    state, tmp_path
):
    """THE WHOLE ASK: "make it a zippie android so it does zippie config".

    One administrator action - mint a QR for a role - and a wiped phone comes up
    holding that role's policy, including the app config the kith may not carry.
    Nothing types a code and nobody clicks a second time.
    """
    from muster import policy as policy_mod

    root = tmp_path / "policy"
    root.mkdir()
    (root / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    (root / "role-zippie.app-config").write_text(
        "set app.zippie.companion announceToken tok\n"
    )
    state.policies = policy_mod.Policies(root=root)
    client, _apk = _published_and_proving(state, tmp_path)

    described = client.post(
        "/v1/provision/qr", json={"role": "zippie"}, cookies=ADMIN
    ).json()
    assert described["pairing"]["role"] == "zippie"

    csr, key = _csr_pem()
    client.post(
        "/v1/enroll/requests",
        json={"code": _minted(state).code, "csr_pem": csr, "device_name": "pixel-6a"},
    )

    # The kith remembers what it is for.
    roll = client.get("/v1/kith", cookies=ADMIN).json()["devices"]
    assert [d["name"] for d in roll] == ["pixel-6a"]

    # And the device is served the role's policy over its own identity.
    identity = _collect_identity(client, state)
    served = _fetch_config(client, key, identity).json()["files"]
    assert "announceToken" in served["app-config"]
    assert served["restrictions"] == "DISALLOW_SAFE_BOOT\n"


def test_a_device_cannot_choose_its_own_role(state, tmp_path):
    """A role selects which policy scope is served, INCLUDING `app-config`,
    which carries write tokens. A device that could name its own role could ask
    for another role's credentials, so the role is read from the kith and a
    `role` in the request body is ignored."""
    from muster import policy as policy_mod

    root = tmp_path / "policy"
    root.mkdir()
    (root / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    (root / "role-zippie.app-config").write_text("set app.zippie.companion t s\n")
    state.policies = policy_mod.Policies(root=root)
    client, _apk = _published_and_proving(state, tmp_path)

    # Enrolled with NO role.
    client.post("/v1/provision/qr", json={}, cookies=ADMIN)
    csr, key = _csr_pem()
    client.post(
        "/v1/enroll/requests",
        json={"code": _minted(state).code, "csr_pem": csr, "device_name": "pixel-6a"},
    )
    identity = _collect_identity(client, state)

    import base64

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    served = client.post(
        "/v1/device/config",
        json=_signed_answer(
            key,
            identity.certificate_pem.decode(),
            nonce,
            path="/v1/device/config",
            role="zippie",
        ),
    ).json()["files"]
    assert "app-config" not in served, "a device talked its way into a role"


def test_a_role_that_is_not_a_role_is_a_400_rather_than_a_500(state, tmp_path):
    client, _apk = _published(state, tmp_path)
    for bad in ("../etc", "has.dot", "UPPER"):
        assert client.post(
            "/v1/provision/qr", json={"role": bad}, cookies=ADMIN
        ).status_code == 400, bad


def test_provision_qr_rejects_invalid_role_when_hands_free_is_false(state, tmp_path):
    """`validate_role` runs unconditionally regardless of `hands_free`, while
    ordinary valid inputs still succeed."""
    client, _apk = _published(state, tmp_path)
    for bad in ("../etc", "has.dot", "UPPER"):
        refused = client.post(
            "/v1/provision/qr",
            json={"hands_free": False, "role": bad},
            cookies=ADMIN,
        )
        assert refused.status_code == 400, (bad, refused.text)
    assert state.enrollment.codes == {}

    valid_static = client.post(
        "/v1/provision/qr",
        json={"hands_free": False, "role": "zippie", "wifi_ssid": "GuestNet"},
        cookies=ADMIN,
    )
    assert valid_static.status_code == 200, valid_static.text
    assert state.enrollment.codes == {}

    valid_hands_free = client.post(
        "/v1/provision/qr",
        json={"hands_free": True, "role": "zippie", "wifi_ssid": "GuestNet"},
        cookies=ADMIN,
    )
    assert valid_hands_free.status_code == 200, valid_hands_free.text
    assert len(state.enrollment.codes) == 1


@pytest.mark.real_qr
@pytest.mark.parametrize("hands_free", [True, False])
def test_provision_qr_oversized_wifi_ssid_returns_400_with_zero_minted_codes(
    state, tmp_path, hands_free
):
    """An oversized provisioning payload fails the QR capacity dry-run with
    HTTP 400 before minting a pairing code or emitting mint telemetry."""
    client, _apk = _published(state, tmp_path)

    refused = client.post(
        "/v1/provision/qr",
        json={"hands_free": hands_free, "wifi_ssid": "S" * 3000},
        cookies=ADMIN,
    )
    assert refused.status_code == 400, refused.text
    assert state.enrollment.codes == {}
    assert not any("enroll.code.minted" in line for line in state.telemetry.sent)


# ---- re-roling a device (muster#73) --------------------------------------


def _enrolled_device(client, state, tmp_path, role=""):
    client.post("/v1/provision/qr", json={"role": role}, cookies=ADMIN)
    csr, key = _csr_pem()
    client.post(
        "/v1/enroll/requests",
        json={"code": _minted(state).code, "csr_pem": csr, "device_name": "pixel-6a"},
    )
    roll = client.get("/v1/kith", cookies=ADMIN).json()["devices"]
    return roll[0]["key_id"], key


def test_a_device_can_be_re_roled_and_gets_the_new_policy_at_its_next_fetch(
    state, tmp_path
):
    """THE POINT OF THE TICKET. A handset enrolled with no role becomes a zippie
    android without being wiped, and the policy follows at its next check-in
    because the scope is resolved from the kith on every fetch."""
    from muster import policy as policy_mod

    root = tmp_path / "policy"
    root.mkdir()
    (root / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    (root / "role-zippie.app-config").write_text("set app.zippie.companion t s\n")
    state.policies = policy_mod.Policies(root=root)
    client, _apk = _published_and_proving(state, tmp_path)

    key_id, key = _enrolled_device(client, state, tmp_path)
    identity = _collect_identity(client, state)

    # Before: the kith's policy and nothing else.
    assert "app-config" not in _fetch_config(client, key, identity).json()["files"]

    assert client.post(
        f"/v1/kith/{key_id}/role", json={"role": "zippie"}, cookies=ADMIN
    ).status_code == 200

    # After: no wipe, no re-enrolment, no new certificate.
    assert "app-config" in _fetch_config(client, key, identity).json()["files"]


def test_a_role_can_be_taken_off_a_device(state, tmp_path):
    """An empty role CLEARS, and it has to: `record_issuance` refuses to let an
    empty one overwrite a set role, so without this there is no way back."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path, role="zippie")

    client.post(f"/v1/kith/{key_id}/role", json={"role": ""}, cookies=ADMIN)
    assert client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"]["role"] == ""


def test_re_roling_needs_an_administrator(state, tmp_path):
    """A role selects which policy scope is served, INCLUDING app-config, which
    carries write tokens. Open, this endpoint hands anyone another role's
    credentials by way of a device they can already reach."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)
    assert client.post(
        f"/v1/kith/{key_id}/role", json={"role": "zippie"}
    ).status_code == 401


def test_re_roling_a_device_that_is_not_in_the_kith_is_a_404(state, tmp_path):
    client, _apk = _published_and_proving(state, tmp_path)
    assert client.post(
        f"/v1/kith/{'a' * 64}/role", json={"role": "zippie"}, cookies=ADMIN
    ).status_code == 404


def test_a_role_that_is_not_a_role_is_a_400_here_too(state, tmp_path):
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)
    for bad in ("../etc", "has.dot", "UPPER"):
        assert client.post(
            f"/v1/kith/{key_id}/role", json={"role": bad}, cookies=ADMIN
        ).status_code == 400, bad


# ---- naming a device, so a confirmation dialog names something (muster#29) -


def test_an_administrator_can_rename_a_device(state, tmp_path):
    """THE POINT OF THE TICKET. Three devices vouched for with the same model
    name are indistinguishable in a wipe or revoke confirmation; renaming one
    is the fix, and it must reach the roll without a re-enrolment."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)

    assert client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"][
        "admin_name"
    ] is None

    assert client.post(
        f"/v1/kith/{key_id}/name", json={"name": "The operator's Pixel"}, cookies=ADMIN
    ).status_code == 200

    device = client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"]
    assert device["admin_name"] == "The operator's Pixel"
    assert device["name"] == "pixel-6a", "the device-reported name must survive too"


def test_renaming_does_not_touch_the_device_reported_name(state, tmp_path):
    """`name` and `admin_name` are different columns for a reason: `name`
    keeps meaning what the device itself reports, and only `admin_name` is
    what a person typed."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)
    client.post(f"/v1/kith/{key_id}/name", json={"name": "hall thermostat"}, cookies=ADMIN)
    assert client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"][
        "name"
    ] == "pixel-6a"


def test_an_empty_name_clears_the_override(state, tmp_path):
    """The same shape as an empty role: a deliberate clear, not a no-op,
    because there must be a way back from a rename typed in error."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)
    client.post(f"/v1/kith/{key_id}/name", json={"name": "temp label"}, cookies=ADMIN)
    client.post(f"/v1/kith/{key_id}/name", json={"name": ""}, cookies=ADMIN)
    assert client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"][
        "admin_name"
    ] is None


def test_a_name_with_only_whitespace_also_clears(state, tmp_path):
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)
    client.post(f"/v1/kith/{key_id}/name", json={"name": "temp label"}, cookies=ADMIN)
    client.post(f"/v1/kith/{key_id}/name", json={"name": "   "}, cookies=ADMIN)
    assert client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"][
        "admin_name"
    ] is None


def test_renaming_needs_an_administrator(state, tmp_path):
    """The confirmation dialog this rename is meant to fix exists to stop an
    action against the wrong device; a device that could set the label itself
    could make that confirmation lie."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)
    assert client.post(
        f"/v1/kith/{key_id}/name", json={"name": "The operator's Pixel"}
    ).status_code == 401


def test_renaming_a_device_that_is_not_in_the_kith_is_a_404(state, tmp_path):
    client, _apk = _published_and_proving(state, tmp_path)
    assert client.post(
        f"/v1/kith/{'a' * 64}/name", json={"name": "The operator's Pixel"}, cookies=ADMIN
    ).status_code == 404


def test_a_name_over_the_cap_is_a_400(state, tmp_path):
    """A device name is shown in a confirmation dialog, not stored as a
    document."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)
    assert client.post(
        f"/v1/kith/{key_id}/name", json={"name": "x" * 201}, cookies=ADMIN
    ).status_code == 400


# ---- which agent is this? (muster#67 self-update) -------------------------


def test_agent_json_says_which_version_it_serves(state, tmp_path, monkeypatch):
    """WITHOUT THIS MUSTER CANNOT UPDATE ITS OWN AGENT. A device installs only
    when it is carrying a LOWER version than it is told, so an operator naming
    the agent in `install-apps` has to know the number - and until now nothing
    anywhere reported it."""
    from tests.test_provisioning import _fake_apk

    apk, _cert = _fake_apk(tmp_path / "agent.apk")
    apk.with_name("agent-version.txt").write_text("72")
    state.agent_apk = str(apk)
    monkeypatch.setenv("MUSTER_AGENT_APK", str(apk))
    client = pooled_client(state)

    assert client.get("/agent.json").json()["version_code"] == 72


def test_an_unstamped_agent_is_not_given_a_made_up_version(state, tmp_path, monkeypatch):
    """THE FABRICATION THAT WOULD BE WORST. An image built from an agent that
    predates the stamp has no version file. Reporting 0 would read as an agent
    older than every device in the fleet, and every handset would try to
    downgrade itself to it. Absent means muster does not know, and says so by
    omitting the field."""
    from tests.test_provisioning import _fake_apk

    apk, _cert = _fake_apk(tmp_path / "agent.apk")
    state.agent_apk = str(apk)
    monkeypatch.setenv("MUSTER_AGENT_APK", str(apk))
    client = pooled_client(state)

    assert "version_code" not in client.get("/agent.json").json()


def test_a_version_file_that_is_not_a_number_is_not_reported(state, tmp_path, monkeypatch):
    from tests.test_provisioning import _fake_apk

    apk, _cert = _fake_apk(tmp_path / "agent.apk")
    apk.with_name("agent-version.txt").write_text("probably-72")
    state.agent_apk = str(apk)
    monkeypatch.setenv("MUSTER_AGENT_APK", str(apk))
    client = pooled_client(state)

    assert "version_code" not in client.get("/agent.json").json()


def test_a_version_file_with_invalid_utf8_bytes_is_omitted(state, tmp_path, monkeypatch):
    from tests.test_provisioning import _fake_apk

    apk, _cert = _fake_apk(tmp_path / "agent.apk")
    apk.with_name("agent-version.txt").write_bytes(b"\xff\xfe72")
    state.agent_apk = str(apk)
    monkeypatch.setenv("MUSTER_AGENT_APK", str(apk))
    client = TestClient(create_app(state), raise_server_exceptions=False)

    response = client.get("/agent.json")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert "version_code" not in response.json()


def test_a_kith_outage_does_not_500_the_device_config_route(state, tmp_path, monkeypatch):
    """The route's own comment says a store outage means no role, not no
    configuration - and the mechanism it names does not exist.

    `api.py` reads `member = state.kith.member(proven)` under a comment
    asserting "`member` answers None when the kith cannot be read", then falls
    back to the kith scope. But `kith.py`'s `_read` raises `Unreachable` on an
    unreadable store; it never returns None. Its own section header says so:
    "reads: raise, never lie".

    So the documented degradation is unreachable code. During a store outage
    the exception escapes an endpoint that catches only `policy.Unreadable` and
    `policy.NoSource`, and a device asking what it should be gets an unhandled
    500 instead of either the intended kith-scope answer or the deliberate 503
    that five other routes in this file already return via `_unreachable`.

    A 500 also skips the `kith.read.refused` counter, so the outage is missing
    from the metric the operator would look at.
    """
    import base64

    from muster import kith as kith_store

    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, _ = _enrolled(state)

    def unreadable(_key_id):
        raise kith_store.Unreachable("the kith store cannot be read")

    monkeypatch.setattr(state.kith, "member", unreadable)

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    response = client.post(
        "/v1/device/config",
        json=_signed_answer(
            key, identity.certificate_pem.decode(), nonce, path="/v1/device/config"
        ),
    )

    assert response.status_code == 503, (
        f"expected a deliberate 503, got {response.status_code} - a kith outage "
        "raised straight through the device-config route"
    )
    # 503 AND NOT A SMALLER ANSWER. Falling back to the shared scope would
    # serve fewer files than this device's role earns, and the agent removes a
    # file a successful fetch did not mention - so the "keep it configured"
    # fallback would have withdrawn the very files it meant to protect.
    assert "DISALLOW_SAFE_BOOT" not in response.text
    assert response.headers["Cache-Control"] == "no-store"


# ---- revocation ---------------------------------------------------------
#
# WHY THIS EXISTS. muster is about to grow unattended renewal (muster#10), and a
# device that can renew itself forever with no way to stop it is not a control
# plane, it is a hole with a schedule. Revocation is the half that has to land
# first: the point of automatic renewal is that nobody has to say yes each time,
# which is only safe if somebody can still say no once.


def _revoked_device(state, tmp_path):
    """A really-enrolled device, then revoked. Returns (client, key, identity, key_id).

    THROUGH THE WHOLE CEREMONY, not `_enrolled` beside it. That helper mints a
    certificate straight off the authority and never writes a kith row, so a
    device built with it is not revocable until its first proof records it
    (muster#166) - the revoke route would answer 404 and a careless test would
    "fix" that by writing the column directly, proving nothing about the route
    an administrator uses.
    """
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, key = _enrolled_device(client, state, tmp_path)
    identity = _collect_identity(client, state)
    # Through the ROUTE, not by reaching into the store: the route is what an
    # administrator uses, and a test that writes the column directly would pass
    # against a revocation endpoint that did nothing at all.
    assert client.post(
        f"/v1/kith/{key_id}/revoke", json={"revoked": True}, cookies=ADMIN
    ).status_code == 200
    return client, key, identity, key_id


def _wipe_pending_device(state, tmp_path):
    """A really-enrolled device, then told to wipe itself. Returns the same
    shape as `_revoked_device` so the ordering tests can use either state."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, key = _enrolled_device(client, state, tmp_path)
    identity = _collect_identity(client, state)
    assert client.post(
        f"/v1/kith/{key_id}/wipe", json={"wipe": True}, cookies=ADMIN
    ).status_code == 200
    return client, key, identity, key_id


def _fetch_config(client, key, identity):
    """One proven /v1/device/config fetch. Returns the raw response."""
    import base64

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    return client.post(
        "/v1/device/config",
        json=_signed_answer(
            key, identity.certificate_pem.decode(), nonce, path="/v1/device/config"
        ),
    )


def test_a_wipe_pending_device_is_served_the_wipe_rather_than_refused(
    state, tmp_path
):
    """THE ORDERING, AND IT IS THE WHOLE DESIGN.

    `_proven_device` refuses a revoked key BEFORE anything is served, so
    revocation removes the only channel a wipe could travel down. That is why
    wipe is a second state rather than a flag on the first: `wipe_pending_at`
    is deliberately NOT refused, so the device is still served and the
    instruction reaches it.
    """
    from muster import policy

    client, key, identity, _key_id = _wipe_pending_device(state, tmp_path)

    response = _fetch_config(client, key, identity)

    assert response.status_code == 200, (
        f"a wipe-pending device was answered {response.status_code} - it can no "
        "longer be reached, so the wipe can never arrive"
    )
    assert policy.WIPE_FILE in response.json()["files"], (
        "the device was served, but not the wipe instruction"
    )


def test_revoking_before_the_wipe_lands_means_the_wipe_never_arrives(
    state, tmp_path
):
    """THE WRONG ORDER, WRITTEN DOWN SO IT CANNOT BE REINTRODUCED QUIETLY.

    This is the failure the two-state design exists to prevent, and it is not
    hypothetical - it is what a single call setting both columns would do. Once
    `revoked_at` is set, `_proven_device` refuses the key before the policy
    layer is ever consulted, so a wipe queued behind it is unreachable forever.

    The device in this test is BOTH wipe-pending and revoked, which is exactly
    the state an administrator produces by reaching for revoke first.
    """
    client, key, identity, key_id = _wipe_pending_device(state, tmp_path)
    assert client.post(
        f"/v1/kith/{key_id}/revoke", json={"revoked": True}, cookies=ADMIN
    ).status_code == 200

    response = _fetch_config(client, key, identity)

    assert response.status_code == 403, (
        f"got {response.status_code} - revocation stopped refusing the device"
    )
    assert "revoked" in response.json()["detail"]


def test_the_wipe_route_is_administrator_only(state, tmp_path):
    """A device that could ask for its own wipe state is a device that could
    ask about another one's. Same argument as the role route next door."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)

    assert client.post(
        f"/v1/kith/{key_id}/wipe", json={"wipe": True}
    ).status_code == 401


def test_a_wipe_can_be_called_off_before_the_device_comes_back(state, tmp_path):
    """REVERSIBLE, because an administrator can name the wrong key_id and the
    alternative to a way back is a factory reset somebody did not intend. Same
    argument revoke makes.

    A REAL POLICY DIRECTORY, deliberately. Once the wipe is called off the
    device falls back to an ordinary policy read, and with no source that is a
    503 - which would pass this test for the wrong reason, by proving only that
    muster stopped answering rather than that it stopped saying "wipe".
    """
    from muster import policy

    root = tmp_path / "policy-called-off"
    root.mkdir()
    (root / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    state.policies = policy.Policies(root=root)
    client, key, identity, key_id = _wipe_pending_device(state, tmp_path)
    assert client.post(
        f"/v1/kith/{key_id}/wipe", json={"wipe": False}, cookies=ADMIN
    ).status_code == 200

    response = _fetch_config(client, key, identity)

    assert response.status_code == 200
    assert policy.WIPE_FILE not in response.json()["files"], (
        "the wipe was called off and the device was still told to wipe"
    )


def _call_off_wipe(client, key_id):
    assert client.post(
        f"/v1/kith/{key_id}/wipe", json={"wipe": False}, cookies=ADMIN
    ).status_code == 200


def _acknowledge_wipe(client, key, identity):
    import base64

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    return client.post(
        "/v1/device/wipe",
        json=_signed_answer(
            key, identity.certificate_pem.decode(), nonce, path="/v1/device/wipe"
        ),
    )


def test_calling_off_an_erase_puts_a_revoked_device_back_to_revoked(
    state, tmp_path
):
    """Queueing an erase lifts revocation so the instruction can travel (D29).
    That lift belongs to the erase, so calling the erase off takes it back. The
    original time survives too, because the CRL publishes it."""
    client, key, identity, key_id = _revoked_device(state, tmp_path)
    revoked_at = client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"]["revoked_at"]
    assert client.post(
        f"/v1/kith/{key_id}/wipe", json={"wipe": True}, cookies=ADMIN
    ).status_code == 200

    _call_off_wipe(client, key_id)

    response = _fetch_config(client, key, identity)
    assert response.status_code == 403, (
        f"got {response.status_code} - calling off an erase readmitted a device "
        "an administrator revoked"
    )
    view = client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"]
    assert view["revoked_at"] == revoked_at
    assert view["wipe_pending_at"] is None


def test_calling_off_an_erase_that_is_not_pending_readmits_nobody(state, tmp_path):
    """The route takes `wipe: false` whatever the device's state, and readmission
    has its own route. No erase was queued here, so nothing changes."""
    client, key, identity, key_id = _revoked_device(state, tmp_path)

    _call_off_wipe(client, key_id)

    assert _fetch_config(client, key, identity).status_code == 403


def test_a_stale_call_off_cannot_readmit_a_device_that_already_erased(
    state, tmp_path
):
    """A console page opened before the acknowledgement still offers the call
    off. The device has gone to revoked by then and must stay there."""
    client, key, identity, key_id = _wipe_pending_device(state, tmp_path)
    assert _acknowledge_wipe(client, key, identity).status_code == 200

    _call_off_wipe(client, key_id)

    assert _fetch_config(client, key, identity).status_code == 403


def test_a_revoked_device_can_still_be_erased(state, tmp_path):
    """D29's deliberate path, end to end: the erase lifts the revocation, the
    device collects the instruction, and the acknowledgement refuses it again."""
    from muster import policy

    client, key, identity, key_id = _revoked_device(state, tmp_path)
    assert _fetch_config(client, key, identity).status_code == 403
    assert client.post(
        f"/v1/kith/{key_id}/wipe", json={"wipe": True}, cookies=ADMIN
    ).status_code == 200

    served = _fetch_config(client, key, identity)
    assert served.status_code == 200
    assert policy.WIPE_FILE in served.json()["files"]

    assert _acknowledge_wipe(client, key, identity).status_code == 200
    assert _fetch_config(client, key, identity).status_code == 403


def test_an_unreachable_store_refuses_a_wipe_acknowledgement_rather_than_crashing(
    state, tmp_path,
):
    """muster#59. the wipe acknowledgement (now `_acknowledge`) referenced `_unreachable`
    as if it were module-level; it is actually a closure local to a different
    function (`_register_kith_routes`). A kith outage landing on exactly this
    read used to crash with `NameError` instead of answering 503 - the same
    unhandled-exception shape a device gets for any unrelated bug, which
    tells it nothing about whether to retry.
    """
    from muster import kith as kith_store

    client, key, identity, key_id = _wipe_pending_device(state, tmp_path)

    # `_proven_device` reads `state.kith.member` once and passes the result to
    # `_acknowledge`, which then runs the synchronous conditional write
    # `acknowledged_wipe` inside `refusing`. Count `member` calls to confirm
    # there is no duplicate lookup, and make `acknowledged_wipe` unreachable so
    # `_acknowledge`'s own `refusing` guard is exercised.
    real_member = state.kith.member
    calls = {"n": 0}

    def count_member(key_id_arg):
        calls["n"] += 1
        return real_member(key_id_arg)

    def unreachable_ack(_key_id_arg):
        raise kith_store.Unreachable("the kith store cannot be written")

    import unittest.mock

    with (
        unittest.mock.patch.object(state.kith, "member", side_effect=count_member),
        unittest.mock.patch.object(
            state.kith, "acknowledged_wipe", side_effect=unreachable_ack
        ),
    ):
        nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
        response = client.post(
            "/v1/device/wipe",
            json=_signed_answer(
                key, identity.certificate_pem.decode(), nonce, path="/v1/device/wipe"
            ),
        )

    assert calls["n"] == 1, (
        "expected exactly one state.kith.member call (_proven_device reused by "
        f"_acknowledge); got {calls['n']}"
    )
    assert response.status_code == 503, (
        f"got {response.status_code} - an unreachable store during a wipe "
        "acknowledgement must be a clean 503, not whatever a NameError "
        f"produces (key_id={key_id})"
    )
    assert response.headers["Cache-Control"] == "no-store"


# ---- rebooting a device remotely (muster#58) -------------------------------


def _reboot_requested_device(state, tmp_path):
    """A really-enrolled device, then told to reboot itself. Same return shape
    as `_wipe_pending_device`."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, key = _enrolled_device(client, state, tmp_path)
    identity = _collect_identity(client, state)
    assert client.post(
        f"/v1/kith/{key_id}/reboot", json={"reboot": True}, cookies=ADMIN
    ).status_code == 200
    return client, key, identity, key_id


def test_a_reboot_requested_device_is_served_the_reboot_file(state, tmp_path):
    """UNLIKE WIPE, this does not need its own policy directory - reboot is
    merged into the normal response rather than short-circuiting it, so a
    device with a real policy source still gets both."""
    from muster import policy

    root = tmp_path / "policy-reboot"
    root.mkdir()
    (root / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    state.policies = policy.Policies(root=root)
    client, key, identity, _key_id = _reboot_requested_device(state, tmp_path)

    response = _fetch_config(client, key, identity)

    assert response.status_code == 200
    files = response.json()["files"]
    assert policy.REBOOT_FILE in files, "the reboot instruction did not arrive"
    assert "restrictions" in files, (
        "reboot short-circuited the rest of policy - it must not, unlike wipe"
    )


def test_reboot_cannot_be_armed_on_a_revoked_device(state, tmp_path):
    """THE OPPOSITE DESIGN FROM WIPE, DELIBERATELY. `set_wipe_pending` clears
    `revoked_at` because wipe supersedes revocation; silently readmitting a
    revoked device just to reboot it would be a dangerous surprise instead of
    a convenience, so arming a reboot on one is refused outright."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)
    assert client.post(
        f"/v1/kith/{key_id}/revoke", json={"revoked": True}, cookies=ADMIN
    ).status_code == 200

    response = client.post(
        f"/v1/kith/{key_id}/reboot", json={"reboot": True}, cookies=ADMIN
    )

    assert response.status_code == 409
    assert "revoked" in response.json()["detail"]
    assert client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"][
        "reboot_requested_at"
    ] is None, "the refused request must not have been written anyway"


def test_revoking_after_a_reboot_is_armed_leaves_it_undeliverable(state, tmp_path):
    """A reboot armed before a later revocation is not cleared - it simply
    can never be fetched, because `_proven_device` refuses the key before the
    policy layer runs. Written down so this shape is not confused with wipe's:
    wipe is DESIGNED to still reach a revoked-along-the-way device; reboot is
    not, and is not meant to be."""
    client, key, identity, key_id = _reboot_requested_device(state, tmp_path)
    assert client.post(
        f"/v1/kith/{key_id}/revoke", json={"revoked": True}, cookies=ADMIN
    ).status_code == 200

    response = _fetch_config(client, key, identity)

    assert response.status_code == 403
    assert "revoked" in response.json()["detail"]


def test_the_reboot_route_is_administrator_only(state, tmp_path):
    """A device that could reboot itself on request could be told to by
    whatever compromised it. Same argument as wipe."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)

    assert client.post(
        f"/v1/kith/{key_id}/reboot", json={"reboot": True}
    ).status_code == 401


def test_a_reboot_can_be_called_off_before_the_device_comes_back(state, tmp_path):
    """REVERSIBLE, same argument as wipe: an administrator can name the wrong
    key_id, and cancelling must not be blocked by anything - unlike arming, it
    never touches `revoked_at` either way."""
    from muster import policy

    root = tmp_path / "policy-reboot-called-off"
    root.mkdir()
    (root / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    state.policies = policy.Policies(root=root)
    client, key, identity, key_id = _reboot_requested_device(state, tmp_path)
    assert client.post(
        f"/v1/kith/{key_id}/reboot", json={"reboot": False}, cookies=ADMIN
    ).status_code == 200

    response = _fetch_config(client, key, identity)

    assert response.status_code == 200
    assert policy.REBOOT_FILE not in response.json()["files"], (
        "the reboot was called off and the device was still told to reboot"
    )


def test_cancelling_a_reboot_is_never_blocked_by_revocation(state, tmp_path):
    """The one place arming and cancelling deliberately behave differently -
    see the reboot route's own docstring."""
    client, key, identity, key_id = _reboot_requested_device(state, tmp_path)
    assert client.post(
        f"/v1/kith/{key_id}/revoke", json={"revoked": True}, cookies=ADMIN
    ).status_code == 200

    response = client.post(
        f"/v1/kith/{key_id}/reboot", json={"reboot": False}, cookies=ADMIN
    )

    assert response.status_code == 200
    assert client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"][
        "reboot_requested_at"
    ] is None


def test_a_reboot_requested_device_can_acknowledge_it(state, tmp_path):
    """THE SECOND HALF OF THE ORDERING (muster#58). Once acknowledged, the
    flag clears - there is no second state to move into the way wipe moves
    into `revoked_at`, because a rebooted device is expected back."""
    client, key, identity, key_id = _reboot_requested_device(state, tmp_path)

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    response = client.post(
        "/v1/device/reboot",
        json=_signed_answer(
            key, identity.certificate_pem.decode(), nonce, path="/v1/device/reboot"
        ),
    )

    assert response.status_code == 200
    assert response.json() == {"key_id": key_id, "reboot_acknowledged": True}
    assert client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"][
        "reboot_requested_at"
    ] is None


def test_acknowledging_a_reboot_that_was_never_requested_is_a_409(state, tmp_path):
    client, _apk = _published_and_proving(state, tmp_path)
    _key_id, key = _enrolled_device(client, state, tmp_path)
    identity = _collect_identity(client, state)

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    response = client.post(
        "/v1/device/reboot",
        json=_signed_answer(
            key, identity.certificate_pem.decode(), nonce, path="/v1/device/reboot"
        ),
    )

    assert response.status_code == 409
    assert "reboot" in response.json()["detail"]


@pytest.mark.parametrize("method,path", sorted(DEVICE_PROVEN))
def test_a_revoked_device_is_refused_on_every_route_it_can_reach(
    state, tmp_path, method, path
):
    """THE PROPERTY, and it is deliberately parametrized over the whole set.

    A revocation enforced on the routes somebody remembered is a revocation with
    a hole in it, and the hole would be whichever route was added last. Because
    the check lives in `_proven_device` - the one place a device is
    authenticated - this test grows by itself when a route is added to
    DEVICE_PROVEN, which is the same list the audience tests above already
    require every new route to join.
    """
    import base64

    client, key, identity, _key_id = _revoked_device(state, tmp_path)

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    response = client.request(
        method,
        path,
        json=_signed_answer(
            key,
            identity.certificate_pem.decode(),
            nonce,
            path=path,
            method=method,
            diagnostics=[],
            steps=[],
            packages=[],
        ),
    )

    assert response.status_code == 403, (
        f"{method} {path} answered {response.status_code} to a revoked device"
    )
    assert "revoked" in response.json()["detail"]


def test_a_revoked_device_holds_a_certificate_that_is_still_perfectly_valid(
    state, tmp_path
):
    """The distinction the whole design rests on, pinned.

    Revocation does not and cannot invalidate a signature. The certificate stays
    exactly as valid as it was - `proofs.verify` still says OK - and the device
    is refused anyway, because "is this the key we issued to" and "is this key
    still one of ours" are different questions with different answers. If this
    test ever fails it means revocation was implemented in the proof layer,
    where it would be indistinguishable from a broken CA.
    """
    from muster.proof import Verdict

    client, key, identity, _key_id = _revoked_device(state, tmp_path)

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    digest = payload_digest({})
    signature = key.sign(
        signing_message(nonce, "POST", "/v1/auth/verify", digest),
        ec.ECDSA(hashes.SHA256()),
    )
    assert state.proofs.verify(
        nonce,
        signature,
        identity.certificate_pem,
        method="POST",
        path="/v1/auth/verify",
        payload_sha256=digest,
        proof_version=2,
    ) is Verdict.OK


def test_an_unreachable_store_refuses_a_device_rather_than_admitting_it(
    state, tmp_path, monkeypatch
):
    """FAIL CLOSED, and this is the test that says so out loud.

    A revocation check that answers "not revoked" when it cannot read the store
    is a revocation any attacker can defeat by making the database unreachable -
    and the database is the one dependency a stolen device's holder might
    plausibly be able to disturb. So an unreadable kith is a 503, not an allow.

    ON THE ASSET ROUTE, AND THAT IS THE WHOLE POINT OF THE TEST. Written against
    /v1/device/config it passes whether the check fails open or closed, because
    that route makes its OWN `state.kith.member` call for the policy scope and
    answers 503 on its own account - so the assertion would be satisfied by a
    mechanism this change did not add. Measured: with the check deleted
    entirely, the config version of this test still passed. /v1/device/asset
    touches the kith ONLY through `_proven_device`, so with an asset present a
    fail-open answers 200 and there is nowhere for a false pass to come from.

    The cost of failing closed is stated rather than hidden: while the store is
    down NO device can refresh or renew. That is survivable precisely because
    muster issues at a third of certificate life, so a device has sixty days of
    slack before an outage could cost it anything - and `musterwrt.py` on the
    router treats this channel as a refresher and never as a precondition.
    """
    from muster import kith as kith_store

    state.assets = _asset_store(tmp_path)
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state)

    # It works before the outage, so a 503 after it cannot be the setup.
    assert _fetch_asset(client, key, identity, "wall.png").status_code == 200

    def unreadable(_key_id):
        raise kith_store.Unreachable("the kith store cannot be read")

    monkeypatch.setattr(state.kith, "member", unreadable)

    response = _fetch_asset(client, key, identity, "wall.png")
    assert response.status_code == 503, (
        f"got {response.status_code} - an unreadable kith was treated as "
        "'this device was not revoked' and the asset was served anyway"
    )
    assert "still enrolled" in response.json()["detail"]


def test_a_readmitted_device_is_answered_again(state, tmp_path):
    """Reversible, because an administrator can revoke the wrong key_id.

    Without a way back the remedy for a typo is wiping a device and enrolling it
    again with a person present - which is the exact cost this whole channel
    exists to remove. Same argument the empty role makes.
    """
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client, key, identity, key_id = _revoked_device(state, tmp_path)

    assert _fetch_config(client, key, identity).status_code == 403
    assert client.post(
        f"/v1/kith/{key_id}/revoke", json={"revoked": False}, cookies=ADMIN
    ).status_code == 200
    assert _fetch_config(client, key, identity).status_code == 200


def test_a_new_certificate_does_not_readmit_a_revoked_device(state, tmp_path):
    """The load-bearing OMISSION, tested because omissions are invisible.

    `record_issuance`'s ON CONFLICT DO UPDATE SET list has no `revoked_at`, so
    issuing again - a renewal, or a deferred write replaying after an outage -
    leaves the revocation standing. Nothing in the code says that out loud at
    the point where it matters, and the obvious "tidy up" is to add the column
    to that list. This test is what makes that tidy-up fail.
    """
    client, key, identity, key_id = _revoked_device(state, tmp_path)

    # Same key, a second certificate - which is exactly what renewal will be.
    from muster import kith as kith_store
    from muster.enroll import key_id as _key_id_of_der

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pixel")]))
        .sign(key, hashes.SHA256())
    )
    fresh = state.authority.issue(csr.public_bytes(serialization.Encoding.DER), "pixel")
    state.kith.issued(
        kith_store.Device(
            key_id=key_id,
            fingerprint="ff",
            name="pixel",
            first_seen=state.kith.now(),
            last_seen=state.kith.now(),
        ),
        kith_store.Certificate(
            serial=str(fresh.serial),
            request_id="r2",
            not_before=fresh.not_before,
            not_after=fresh.not_after,
            issued_at=state.kith.now(),
            certificate_pem=fresh.certificate_pem.decode(),
        ),
    )
    assert _key_id_of_der  # the import documents that the key is unchanged

    assert _fetch_config(client, key, identity).status_code == 403, (
        "a new certificate readmitted a revoked device - check that "
        "record_issuance still leaves revoked_at out of its DO UPDATE SET"
    )


def test_revoking_a_key_the_kith_never_heard_of_is_a_404(state):
    """An administrator typing a key_id by hand needs "no such device" to be
    distinguishable from "done". Reporting success for a key that does not exist
    is how somebody believes a stolen handset is cut off."""
    client = _proof_client(state)
    assert client.post(
        "/v1/kith/deadbeef/revoke", json={"revoked": True}, cookies=ADMIN
    ).status_code == 404


def test_revoking_needs_an_administrator(state):
    """A device that could revoke another device could island the estate; a
    device that could readmit ITSELF would make the whole mechanism decorative."""
    client = _proof_client(state)
    _key, _identity, key_id = _enrolled(state)
    assert client.post(
        f"/v1/kith/{key_id}/revoke", json={"revoked": True}
    ).status_code == 401


def test_an_unreachable_store_never_reports_a_revocation_as_done(
    state, monkeypatch
):
    """SYNCHRONOUS, NOT DEFERRED, and of every write in `Kith` this is the one
    where the difference is worst.

    `seen` and `collected` are deliberately queued: losing one costs a
    timestamp. A revocation that quietly joined the same backlog would return
    200 to an administrator who is standing there deciding whether to also go
    and rotate a key at the other end - and the device would still be answered.
    """
    from muster import kith as kith_store

    client = _proof_client(state)
    _key, _identity, key_id = _enrolled(state)

    def unwritable(_records):
        raise kith_store.Unreachable("the kith store cannot be written")

    monkeypatch.setattr(state.kith, "_write_now", unwritable)

    response = client.post(
        f"/v1/kith/{key_id}/revoke", json={"revoked": True}, cookies=ADMIN
    )
    assert response.status_code == 503, (
        f"got {response.status_code} - a revocation that could not be written "
        "reported success"
    )


def test_the_device_view_shows_that_it_is_revoked(state, tmp_path):
    """An administrator looking at a device has to be able to see this. A
    revocation nothing displays is one somebody undoes by re-enrolling, having
    concluded the device is broken."""
    client, _key, _identity, key_id = _revoked_device(state, tmp_path)
    body = client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()
    assert body["device"]["revoked_at"] is not None


def test_a_device_with_no_kith_row_yet_is_still_answered(state, tmp_path):
    """THE DEFERRED-WRITE WINDOW, pinned so nobody closes it.

    `record_issuance` is deferred like every other kith write, so between muster
    signing a certificate and the backlog draining there is a real device
    holding a real identity with no row. Refusing on `member is None` reads as
    the safer choice and is not: it makes every issuance a race, and a store
    outage during enrollment a handset that has to be factory reset.

    `_enrolled` builds exactly that device - a certificate straight off the
    authority, no kith row - which is why the revocation tests above could not
    use it and why it is the right helper here.
    """
    state.assets = _asset_store(tmp_path)
    client = _proof_client(state)
    key, identity, key_id = _enrolled(state, record=False)

    assert state.kith.member(key_id) is None, "this test needs a device with no row"
    assert _fetch_asset(client, key, identity, "wall.png").status_code == 200


# ---- a certificate muster signed and never wrote down (muster#166) --------
#
# The first device muster enrolled did so before the store existed: it holds a
# certificate this CA signed, and the kith had no row for it, so it could not be
# listed or revoked. The device already proves possession on every boot, and
# `_proven_device` has checked the CA signed the certificate before it reads
# the kith, so that proof is the evidence. It needs no new trust.


def _prove(client, key, certificate_pem: bytes):
    """One proof of possession, the way a device makes it at boot."""
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    return client.post(
        "/v1/auth/verify",
        json=_signed_answer(key, certificate_pem.decode(), nonce),
    )


def _reissued(authority, key, name="pixel"):
    """Another certificate over the SAME key, signed by `authority` and recorded nowhere."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .sign(key, hashes.SHA256())
    )
    return authority.issue(csr.public_bytes(serialization.Encoding.DER), name)


def test_a_device_the_kith_never_recorded_is_recorded_by_its_proof(state):
    """Its REAL serial and dates, read off the certificate it presented."""
    client = _proof_client(state)
    key, identity, key_id = _enrolled(state, name="Pixel 6a", record=False)

    assert _prove(client, key, identity.certificate_pem).status_code == 200

    body = client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()
    assert body["device"]["name"] == "Pixel 6a"
    assert body["device"]["serial"] == f"{identity.serial:X}"
    assert body["device"]["not_after"] == identity.not_after.isoformat()
    [certificate] = body["certificates"]
    assert certificate["serial"] == f"{identity.serial:X}"
    assert certificate["not_before"] == identity.not_before.isoformat()
    assert certificate["not_after"] == identity.not_after.isoformat()
    assert certificate["certificate_pem"] == identity.certificate_pem.decode()


def test_a_recorded_device_joined_when_its_certificate_was_signed(state):
    """first_seen is when it joined the kith, which is the signing, not this proof.

    The CA backdates not_before for devices with no clock, so the signing time
    is not_before plus that allowance, and that is what the lost write would
    have recorded.
    """
    from muster.ca import BACKDATE

    client = _proof_client(state)
    key, identity, key_id = _enrolled(state, record=False)

    _prove(client, key, identity.certificate_pem)

    member = state.kith.member(key_id)
    assert member.device.first_seen == identity.not_before + BACKDATE
    assert state.kith.history(key_id)[0].issued_at == identity.not_before + BACKDATE


def test_a_certificate_recorded_from_a_proof_cannot_be_collected_again(state):
    """It is recorded as collected: the device is holding it."""
    client = _proof_client(state)
    key, identity, key_id = _enrolled(state, record=False)

    _prove(client, key, identity.certificate_pem)

    [certificate] = state.kith.history(key_id)
    assert certificate.collected_at is not None
    assert state.kith.awaiting_collection(certificate.request_id) is None


def test_a_certificate_another_ca_signed_writes_no_row(state):
    """NOTHING CAN WRITE A ROW FOR A CERTIFICATE THIS CA DID NOT ISSUE.

    A real certificate from a real CA, with a real signature from its key: the
    only thing wrong with it is who signed it, which is the only thing that
    decides whether it is ours.
    """
    from muster.ca import Authority as _Authority

    client = _proof_client(state)
    stranger = _Authority.create("not muster")
    key = ec.generate_private_key(ec.SECP256R1())
    identity = _reissued(stranger, key)

    assert _prove(client, key, identity.certificate_pem).status_code == 401
    assert client.get("/v1/kith", cookies=ADMIN).json()["devices"] == []


def test_a_failed_proof_over_our_own_certificate_writes_no_row(state):
    """Holding a copy of a certificate is not holding its key.

    Certificates are public, so a stranger can present a real one of ours. Only
    a signature over the nonce with the matching key may record it.
    """
    client = _proof_client(state)
    _key, identity, _key_id = _enrolled(state, record=False)
    impostor = ec.generate_private_key(ec.SECP256R1())

    assert _prove(client, impostor, identity.certificate_pem).status_code == 401
    assert client.get("/v1/kith", cookies=ADMIN).json()["devices"] == []


def test_a_device_that_proves_twice_is_still_one_device(state):
    client = _proof_client(state)
    key, identity, key_id = _enrolled(state, record=False)

    _prove(client, key, identity.certificate_pem)
    _prove(client, key, identity.certificate_pem)

    devices = client.get("/v1/kith", cookies=ADMIN).json()["devices"]
    assert [(d["key_id"], d["certificates"]) for d in devices] == [(key_id, 1)]


def test_an_unrecorded_certificate_for_a_recorded_device_joins_its_history(state):
    """The device has a row and the certificate it holds is not on it.

    A renewal signed during an outage, lost with the pod that held the backlog,
    is the same gap one certificate later: the device works and the roll
    describes a certificate it no longer carries.
    """
    client = _proof_client(state)
    key, first, key_id = _enrolled(state, record=True)
    second = _reissued(state.authority, key)

    assert _prove(client, key, second.certificate_pem).status_code == 200

    member = state.kith.member(key_id)
    assert member.certificates == 2
    assert {c.serial for c in state.kith.history(key_id)} == {
        f"{first.serial:X}", f"{second.serial:X}"
    }


def test_an_older_certificate_recorded_late_does_not_become_the_current_one(state):
    """Ordered by when it was SIGNED, so a late record cannot jump the queue.

    The fixture's CA clock stands still, which would sign both on the same
    instant and leave the order to the serials; this one moves a week.
    """
    signing = [dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc)]
    state.authority = Authority.create("muster test CA", clock=lambda: signing[0])
    client = _proof_client(state)
    key, older, key_id = _enrolled(state, record=False)
    signing[0] += dt.timedelta(days=7)
    state.enrollment.clock.advance(7 * 86_400)
    newer = _reissued(state.authority, key)
    _prove(client, key, newer.certificate_pem)

    _prove(client, key, older.certificate_pem)

    assert state.kith.member(key_id).current_serial == f"{newer.serial:X}"


def test_a_recorded_certificate_costs_no_extra_read_on_the_next_proof(state):
    """The ordinary case - the certificate on the row - asks the store once."""
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    calls = []
    original = state.kith.certificate_status
    state.kith.certificate_status = lambda serial: calls.append(serial) or original(serial)

    _prove(client, key, identity.certificate_pem)

    assert calls == []


def test_a_revoked_device_presenting_an_unrecorded_certificate_puts_it_on_the_crl(state):
    """Refused, AND written down, because the CRL is built from these rows.

    A certificate the kith never recorded is a certificate no revocation list
    names - a relying party outside muster would keep accepting it from a
    device an administrator cut off.
    """
    client = _proof_client(state)
    key, _first, key_id = _enrolled(state, record=True)
    assert client.post(
        f"/v1/kith/{key_id}/revoke", json={"revoked": True}, cookies=ADMIN
    ).status_code == 200
    unrecorded = _reissued(state.authority, key)

    assert _prove(client, key, unrecorded.certificate_pem).status_code == 403

    status = state.kith.certificate_status(f"{unrecorded.serial:X}")
    assert status is not None and status.revoked_at is not None


def test_a_revoked_device_presenting_an_unrecorded_certificate_with_trailing_nul_puts_it_on_the_crl(
    state,
):
    """Trailing NUL bytes in caller PEM are stripped to canonical PEM before storage.

    x509.load_pem_x509_certificate ignores trailing bytes, so storing raw
    caller PEM would put a NUL byte into kith_certificate.certificate_pem and
    poison the deferred database write, keeping the serial off the CRL.
    """
    client = _proof_client(state)
    key, _first, key_id = _enrolled(state, record=True)
    assert client.post(
        f"/v1/kith/{key_id}/revoke", json={"revoked": True}, cookies=ADMIN
    ).status_code == 200
    unrecorded = _reissued(state.authority, key)

    assert _prove(client, key, unrecorded.certificate_pem + b"\x00").status_code == 403

    status = state.kith.certificate_status(f"{unrecorded.serial:X}")
    assert status is not None and status.revoked_at is not None
    assert "\x00" not in status.certificate.certificate_pem
    assert status.certificate.certificate_pem == unrecorded.certificate_pem.decode("ascii")


def test_a_device_recorded_by_its_proof_can_renew(state, monkeypatch):
    """Renewal needs a row, and the proof that opens renewal writes one."""
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=False)
    _past_renew_after(state, monkeypatch, identity)

    assert _renew(client, key, identity).status_code == 201


def test_a_proof_while_the_store_is_down_refuses_and_records_nothing():
    """The store could not be asked whether the certificate is recorded, so it is 503."""
    from tests.test_kith import Breakable

    records = Breakable()
    state, _ = _kith_state(records=records)
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=False)
    records.up = False

    assert _prove(client, key, identity.certificate_pem).status_code == 503
    assert state.kith.unrecorded() == []


# ---- seeing what is not on the roll (muster#166) -------------------------


def test_an_issuance_during_an_outage_is_listed_by_device_while_the_roll_is_503():
    from muster.enroll import key_id as _key_id
    from tests.test_kith import Breakable

    records = Breakable()
    state, _ = _kith_state(records=records)
    client = pooled_client(state)
    records.up = False
    key, _presented, issued = _enroll(client, name="Pixel 6a")

    assert client.get("/v1/kith", cookies=ADMIN).status_code == 503
    response = client.get("/v1/kith/unrecorded", cookies=ADMIN)

    assert response.status_code == 200, response.text
    [owed] = response.json()["unrecorded"]
    assert owed["key_id"] == _key_id(
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    assert owed["name"] == "Pixel 6a"
    assert owed["serial"] == f"{issued['serial']:X}"
    assert owed["state"] == "deferred"
    assert owed["not_after"]


def test_an_issuance_dropped_in_an_outage_is_on_the_roll_once_the_store_is_back():
    """The roll answers again; the device it never got is named beside it."""
    from tests.test_kith import Breakable

    records = Breakable()
    state, _ = _kith_state(records=records)
    state.kith = kith_store.Kith(records, clock=state.kith.now, backlog_max=1, cooldown_s=0)
    client = pooled_client(state)
    records.up = False
    _enroll(client, name="first", collect=False)
    _enroll(client, name="second", collect=False)
    records.up = True

    body = client.get("/v1/kith", cookies=ADMIN).json()

    assert [d["name"] for d in body["devices"]] == ["second"]
    assert [(u["name"], u["state"]) for u in body["unrecorded"]] == [("first", "dropped")]


def test_the_unrecorded_list_is_for_administrators(client):
    assert client.get("/v1/kith/unrecorded").status_code == 401


# ---- against a real PostgreSQL (muster#166) ---------------------------------
#
# Set MUSTER_TEST_DATABASE_URL to a database you can write to. The test touches
# only the rows for the fresh key it generates and deletes them afterwards.

_LIVE_DSN = os.environ.get("MUSTER_TEST_DATABASE_URL", "").strip()


@pytest.mark.skipif(not _LIVE_DSN, reason="MUSTER_TEST_DATABASE_URL is not set")
def test_an_unrecorded_device_is_recorded_once_in_a_real_store():
    import psycopg

    state, _ = _kith_state(records=kith_store.PostgresRecords(_LIVE_DSN))
    client = _proof_client(state)
    key, identity, key_id = _enrolled(state, name="Pixel 6a", record=False)
    try:
        assert _prove(client, key, identity.certificate_pem).status_code == 200
        assert _prove(client, key, identity.certificate_pem).status_code == 200

        body = client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()
        [certificate] = body["certificates"]
        assert certificate["serial"] == f"{identity.serial:X}"
        assert dt.datetime.fromisoformat(certificate["not_before"]) == identity.not_before
        assert dt.datetime.fromisoformat(certificate["not_after"]) == identity.not_after
        with psycopg.connect(_LIVE_DSN) as connection:
            rows = connection.execute(
                "SELECT count(*) FROM kith_device WHERE key_id = %s", (key_id,)
            ).fetchone()
        assert rows == (1,)
    finally:
        with psycopg.connect(_LIVE_DSN) as connection:
            connection.execute("DELETE FROM kith_device WHERE key_id = %s", (key_id,))


# ---- the public revocation surface: CRL and OCSP (muster#17) ------------
#
# Standard answers for relying parties outside muster. `_proven_device`
# remains the check muster itself enforces; these endpoints answer the
# different question a third-party PKI client can ask about one serial. The
# whole audience is the internet, so the tests that matter are the ones about
# what the endpoints say during a kith outage - the moment a wrong answer is
# actually possible.

# NAMED HOSTNAMES, NOT THE ca.py MODULE DEFAULTS. A test that used the
# defaults on both sides would keep passing while a deployment stamped an
# unreachable example URI into every certificate - the exact gap
# app_from_env now refuses to start about. The URLs are the contract under
# test: the certificate extensions, the Host routers and the cache headers
# all have to agree with them.
#
# PLAIN HTTP, and that is the contract too. A verifier checking a certificate
# cannot fetch its CRL over TLS without first verifying the CRL host's own
# certificate, so the standards put these URIs on http and the verifiers that
# follow them only follow http. See the comment on the scheme check in
# routes_revocation.register.
REVOCATION_CRL_URL = "http://crl.muster.example.test/"
REVOCATION_OCSP_URL = "http://ocsp.muster.example.test/"


@pytest.mark.parametrize(
    ("crl", "ocsp"),
    [
        ("https://crl.muster.example.test/", REVOCATION_OCSP_URL),
        (REVOCATION_CRL_URL, "https://ocsp.muster.example.test/"),
        ("crl.muster.example.test/", REVOCATION_OCSP_URL),
        (REVOCATION_CRL_URL, "http:///"),
    ],
    ids=["https crl", "https ocsp", "no scheme", "no host"],
)
def test_revocation_urls_must_be_plain_http_with_a_host(crl, ocsp):
    """Anything but http:// with a hostname refuses to build the app.

    On 2026-09-01 the live deployment was given https:// URLs and the pod
    crashed on start, which was the right outcome for the wrong rule: the
    check then insisted on https, the scheme no CRL or OCSP client will
    follow. This pins the rule the other way round, and pins that the
    refusal happens at startup rather than in a certificate nobody reads.
    """
    state = State(
        enrollment=Enrollment(clock=Clock()),
        authority=Authority.create(
            "muster test CA",
            clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
            crl_url=crl,
            ocsp_url=ocsp,
        ),
        sign_in=_ADMIN_PROVIDER.sign_in(),
        kith=kith_store.Kith(kith_store.MemoryRecords()),
    )
    with pytest.raises(ValueError, match="plain http"):
        create_app(state)


def test_revocation_urls_over_plain_http_build_the_app():
    """The accepted shape, so the refusal above cannot quietly widen."""
    state = _revocation_state()
    assert TestClient(create_app(state)).get("/readyz").status_code == 200


def _revocation_state(clock_=None):
    """A State whose authority publishes revocations on named hostnames."""
    at = clock_ or (lambda: dt.datetime(2026, 8, 19, tzinfo=dt.timezone.utc))
    state = State(
        enrollment=Enrollment(clock=Clock()),
        authority=Authority.create(
            "muster test CA",
            clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
            crl_url=REVOCATION_CRL_URL,
            ocsp_url=REVOCATION_OCSP_URL,
        ),
        sign_in=_ADMIN_PROVIDER.sign_in(),
        kith=kith_store.Kith(kith_store.MemoryRecords(), clock=at),
    )
    # Proofs wired so a device can renew before it is revoked - a revoked
    # device cannot renew, so that order matters to the tests below.
    state.proofs = Proofs(
        clock=state.enrollment.clock,
        ca_certificate=x509.load_pem_x509_certificate(
            state.authority.certificate_pem
        ),
    )
    return state


def _key_id_of(key):
    from muster.enroll import key_id as _key_id

    return _key_id(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def _revoke(client, key):
    """Through the administrator route, not by writing the store directly."""
    response = client.post(
        f"/v1/kith/{_key_id_of(key)}/revoke",
        json={"revoked": True},
        cookies=ADMIN,
    )
    assert response.status_code == 200, response.text


def _collect_pem(client, presented):
    """The issued certificate's PEM, over the route the handset uses."""
    response = client.get(
        f"/v1/enroll/requests/{presented['request_id']}/identity"
    )
    assert response.status_code == 200, response.text
    return response.json()["certificate_pem"]


def _fetch_crl(client, state):
    """Ask the hostname the certificates point at, and no other."""
    host = urllib.parse.urlsplit(state.authority.crl_url).hostname
    return client.get("/", headers={"Host": host})


def _ocsp_request_der(state, certificate_pem):
    """One request as a relying party builds it, for one issued certificate."""
    ca_cert = x509.load_pem_x509_certificate(state.authority.certificate_pem)
    cert = x509.load_pem_x509_certificate(certificate_pem.encode())
    return (
        ocsp.OCSPRequestBuilder()
        .add_certificate(cert, ca_cert, hashes.SHA256())
        .build()
        .public_bytes(serialization.Encoding.DER)
    )


def _ask_ocsp(client, state, request_der):
    host = urllib.parse.urlsplit(state.authority.ocsp_url).hostname
    return client.post(
        "/",
        content=request_der,
        headers={"Host": host, "Content-Type": "application/ocsp-request"},
    )


def test_issued_certificates_point_at_the_configured_revocation_urls():
    """The extensions a relying party follows carry the configured URLs. If
    these fell back to the module defaults the suite would still pass and
    every certificate would carry an unreachable muster.example URI - the
    failure app_from_env now refuses to start about."""
    state = _revocation_state()
    client = pooled_client(state)

    _key, presented, _vouched = _enroll(client, name="pixel", collect=False)
    cert = x509.load_pem_x509_certificate(_collect_pem(client, presented).encode())

    [point] = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    assert [name.value for name in point.full_name] == [REVOCATION_CRL_URL]
    [access] = cert.extensions.get_extension_for_class(
        x509.AuthorityInformationAccess
    ).value
    assert access.access_location.value == REVOCATION_OCSP_URL


def test_the_crl_lists_exactly_the_revoked_devices_certificate():
    """A relying party downloads one artifact and trusts it for the whole
    estate, so the assertions are the wire contract: it parses, it is signed
    by the CA that issued the certificates it revokes, and it names exactly
    the serial an administrator revoked - not the live device beside it, and
    not nothing."""
    state = _revocation_state()
    client = pooled_client(state)

    stolen_key, presented, stolen = _enroll(client, name="stolen", collect=False)
    _collect_pem(client, presented)
    _enroll(client, name="still-ours")
    _revoke(client, stolen_key)

    response = _fetch_crl(client, state)

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pkix-crl"
    crl = x509.load_der_x509_crl(response.content)
    ca_cert = x509.load_pem_x509_certificate(state.authority.certificate_pem)
    assert crl.is_signature_valid(ca_cert.public_key())
    assert [entry.serial_number for entry in crl] == [stolen["serial"]]


def test_a_renewed_device_has_every_live_certificate_listed():
    """Revocation is on the KEY, and a key that renewed holds two live
    certificates. The list must name both: a relying party that checked only
    the newest serial would keep accepting the one before it - the exact
    hole the serial-to-key join exists to close."""
    state = _revocation_state()
    client = pooled_client(state)

    key, presented, _vouched = _enroll(client, name="stolen", collect=False)
    first = x509.load_pem_x509_certificate(_collect_pem(client, presented).encode())

    # A renewal the way the renew route records one: the SAME key, a new
    # serial, through the same kith write. The route itself is covered by
    # the renewal section; the question here is what the CRL says once the
    # store holds both certificates.
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
    )
    renewed = state.authority.issue(
        csr.public_bytes(serialization.Encoding.DER), "stolen"
    )
    member = state.kith.member(_key_id_of(key))
    state.kith.issued(
        member.device,
        kith_store.Certificate(
            serial=f"{renewed.serial:X}",
            request_id="renewal",
            not_before=renewed.not_before,
            not_after=renewed.not_after,
            issued_at=state.kith.now(),
            certificate_pem=renewed.certificate_pem.decode(),
        ),
    )
    _revoke(client, key)

    crl = x509.load_der_x509_crl(_fetch_crl(client, state).content)
    assert sorted(entry.serial_number for entry in crl) == sorted(
        [first.serial_number, renewed.serial]
    )


def test_an_expired_certificate_drops_off_the_crl_rather_than_accumulating():
    """Expiry already answers for a dead certificate. Carrying its serial
    forever would grow the artifact with entries nothing can present, until
    the list was nothing but them."""
    moving = [dt.datetime(2026, 8, 19, tzinfo=dt.timezone.utc)]
    state = _revocation_state(clock_=lambda: moving[0])
    client = pooled_client(state)

    key, presented, _vouched = _enroll(client, name="stolen", collect=False)
    cert = x509.load_pem_x509_certificate(_collect_pem(client, presented).encode())
    _revoke(client, key)

    while_it_lives = x509.load_der_x509_crl(_fetch_crl(client, state).content)
    assert [entry.serial_number for entry in while_it_lives] == [cert.serial_number]

    moving[0] = cert.not_valid_after_utc + dt.timedelta(seconds=1)

    after_expiry = x509.load_der_x509_crl(_fetch_crl(client, state).content)
    assert len(after_expiry) == 0


def test_ocsp_answers_good_for_a_live_device_and_revoked_for_a_revoked_one():
    state = _revocation_state()
    client = pooled_client(state)

    stolen_key, stolen_presented, _stolen = _enroll(client, name="stolen", collect=False)
    stolen_pem = _collect_pem(client, stolen_presented)
    _live_key, live_presented, _live = _enroll(client, name="still-ours", collect=False)
    live_pem = _collect_pem(client, live_presented)
    _revoke(client, stolen_key)

    response = _ask_ocsp(client, state, _ocsp_request_der(state, stolen_pem))
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/ocsp-response"
    parsed = ocsp.load_der_ocsp_response(response.content)
    assert parsed.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert parsed.certificate_status == ocsp.OCSPCertStatus.REVOKED
    # The time a relying party sees is the administrator's act, not the
    # moment somebody happened to ask.
    assert parsed.revocation_time_utc is not None

    parsed = ocsp.load_der_ocsp_response(
        _ask_ocsp(client, state, _ocsp_request_der(state, live_pem)).content
    )
    assert parsed.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD


def test_ocsp_get_answers_the_same_as_the_post():
    """RFC 5019's GET form, for clients that cannot POST. Same request in a
    path segment, same signed answer - a divergence between the two would be
    a second responder nobody tested."""
    state = _revocation_state()
    client = pooled_client(state)

    key, presented, _vouched = _enroll(client, name="stolen", collect=False)
    pem = _collect_pem(client, presented)
    _revoke(client, key)

    encoded = base64.b64encode(_ocsp_request_der(state, pem)).decode()
    host = urllib.parse.urlsplit(state.authority.ocsp_url).hostname
    response = client.get(
        f"/{urllib.parse.quote(encoded, safe='')}", headers={"Host": host}
    )

    parsed = ocsp.load_der_ocsp_response(response.content)
    assert parsed.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert parsed.certificate_status == ocsp.OCSPCertStatus.REVOKED


def test_ocsp_says_unknown_for_a_serial_the_kith_has_no_record_of():
    """NOT 'good'. Issued by this CA but never written down - an issuance
    whose deferred kith write was lost in an outage is exactly this shape -
    and 'good' would be a positive claim about a row that does not exist."""
    state = _revocation_state()
    client = pooled_client(state)

    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
    )
    unrecorded = state.authority.issue(
        csr.public_bytes(serialization.Encoding.DER), "unrecorded"
    )

    response = _ask_ocsp(
        client, state, _ocsp_request_der(state, unrecorded.certificate_pem.decode())
    )
    parsed = ocsp.load_der_ocsp_response(response.content)
    assert parsed.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert parsed.certificate_status == ocsp.OCSPCertStatus.UNKNOWN


def _asking_about_two_certificates(single_request_der: bytes) -> bytes:
    """One request's CertID, twice, in a requestList the parser will not read.

    `OCSPRequestBuilder` refuses to build this, so it is spliced by hand: the
    `Request` element is lifted out of a one-certificate request and repeated.
    """

    def element(der: bytes, at: int) -> tuple[int, int]:
        length = der[at + 1]
        if length < 0x80:
            return at + 2, at + 2 + length
        width = length & 0x7F
        length = int.from_bytes(der[at + 2 : at + 2 + width], "big")
        return at + 2 + width, at + 2 + width + length

    def sequence(content: bytes) -> bytes:
        assert len(content) < 256
        length = bytes([len(content)]) if len(content) < 0x80 else b"\x81" + bytes([len(content)])
        return b"\x30" + length + content

    start, _ = element(single_request_der, 0)  # OCSPRequest
    start, _ = element(single_request_der, start)  # tbsRequest
    start, end = element(single_request_der, start)  # requestList
    one = single_request_der[start:end]
    return sequence(sequence(sequence(one + one)))


def test_ocsp_answers_malformed_for_a_request_about_two_certificates():
    """Legal DER the parser declines to read raised NotImplementedError, which
    nothing caught: a 500 with a traceback in the CA process's log, available
    to anyone on the internet. RFC 6960 has a signed answer for it."""
    state = _revocation_state()
    client = pooled_client(state)
    _, identity, _ = _enrolled(state)

    response = _ask_ocsp(
        client, state,
        _asking_about_two_certificates(
            _ocsp_request_der(state, identity.certificate_pem.decode())
        ),
    )

    assert response.status_code == 200
    parsed = ocsp.load_der_ocsp_response(response.content)
    assert parsed.response_status == ocsp.OCSPResponseStatus.MALFORMED_REQUEST
    assert response.headers["Cache-Control"] == "no-store"


def _hashed_with_sha3_256(request_der: bytes) -> bytes:
    """The same request with its CertID hash named SHA3-256, a real algorithm the
    library has no OCSP mapping for. The hashes themselves are left as they were:
    the parser refuses on the name before it compares anything."""
    sha256 = bytes.fromhex("0609608648016503040201")  # 2.16.840.1.101.3.4.2.1
    assert request_der.count(sha256) == 1
    return request_der.replace(sha256, bytes.fromhex("0609608648016503040208"))


def test_ocsp_answers_malformed_for_a_certid_hash_it_does_not_support():
    """muster#294. `request.hash_algorithm` raises `UnsupportedAlgorithm` for a
    hash the library does not map, and the responder caught only ValueError and
    NotImplementedError: a 500 for anyone on the internet, on both forms."""
    state = _revocation_state()
    client = pooled_client(state, raise_server_exceptions=False)
    _, identity, _ = _enrolled(state)
    request_der = _hashed_with_sha3_256(
        _ocsp_request_der(state, identity.certificate_pem.decode())
    )
    host = urllib.parse.urlsplit(state.authority.ocsp_url).hostname
    encoded = urllib.parse.quote(base64.b64encode(request_der).decode(), safe="")

    for response in (
        _ask_ocsp(client, state, request_der),
        client.get(f"/{encoded}", headers={"Host": host}),
    ):
        assert response.status_code == 200, response.text
        parsed = ocsp.load_der_ocsp_response(response.content)
        assert parsed.response_status == ocsp.OCSPResponseStatus.MALFORMED_REQUEST
        assert response.headers["Cache-Control"] == "no-store"


def _asking_about_a_negative_serial(state) -> bytes:
    """A request for this CA's issuer whose serial INTEGER is negative. The
    builder refuses to write one, so a positive serial is written and its one
    content byte flipped past the sign bit: legal DER that parses as -5."""
    ca_cert = x509.load_pem_x509_certificate(state.authority.certificate_pem)
    issuer = (
        ocsp.OCSPRequestBuilder()
        .add_certificate(ca_cert, ca_cert, hashes.SHA256())
        .build()
    )
    request_der = (
        ocsp.OCSPRequestBuilder()
        .add_certificate_by_hash(
            issuer.issuer_name_hash, issuer.issuer_key_hash, 0x7A, hashes.SHA256()
        )
        .build()
        .public_bytes(serialization.Encoding.DER)
    )
    assert request_der.count(b"\x02\x01\x7a") == 1
    negative = request_der.replace(b"\x02\x01\x7a", b"\x02\x01\xfb")
    assert ocsp.load_der_ocsp_request(negative).serial_number == -5
    return negative


def test_ocsp_answers_malformed_for_a_negative_serial(monkeypatch):
    """muster#298. A negative serial parses, the kith has no record of it, and
    the response builder then refused to sign it with a ValueError nothing
    caught: a 500 for anyone on the internet, on both forms. No certificate
    can carry one, so the store is not asked either."""
    state = _revocation_state()
    client = pooled_client(state, raise_server_exceptions=False)
    asked = []
    real_status = state.kith.certificate_status
    monkeypatch.setattr(
        state.kith,
        "certificate_status",
        lambda serial: asked.append(serial) or real_status(serial),
    )
    request_der = _asking_about_a_negative_serial(state)
    host = urllib.parse.urlsplit(state.authority.ocsp_url).hostname
    encoded = urllib.parse.quote(base64.b64encode(request_der).decode(), safe="")

    for response in (
        _ask_ocsp(client, state, request_der),
        client.get(f"/{encoded}", headers={"Host": host}),
    ):
        assert response.status_code == 200, response.text
        parsed = ocsp.load_der_ocsp_response(response.content)
        assert parsed.response_status == ocsp.OCSPResponseStatus.MALFORMED_REQUEST
        assert response.headers["Cache-Control"] == "no-store"
    assert asked == []


def test_ocsp_refuses_to_answer_for_another_ca():
    """The request names a different issuer. Answering it at all - even
    'unknown' - would be speaking for certificates this CA never signed."""
    state = _revocation_state()
    client = pooled_client(state)

    stranger_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "stranger CA")])
    stranger_ca = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(stranger_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime(2026, 8, 1, tzinfo=dt.timezone.utc))
        .not_valid_after(dt.datetime(2036, 8, 1, tzinfo=dt.timezone.utc))
        .sign(stranger_key, hashes.SHA256())
    )
    _key, presented, _vouched = _enroll(client, name="pixel", collect=False)
    cert = x509.load_pem_x509_certificate(_collect_pem(client, presented).encode())
    request_der = (
        ocsp.OCSPRequestBuilder()
        .add_certificate(cert, stranger_ca, hashes.SHA256())
        .build()
        .public_bytes(serialization.Encoding.DER)
    )

    response = _ask_ocsp(client, state, request_der)
    parsed = ocsp.load_der_ocsp_response(response.content)
    assert parsed.response_status == ocsp.OCSPResponseStatus.UNAUTHORIZED


def test_a_kith_outage_is_503_for_the_crl_not_an_empty_list(monkeypatch):
    """AN EMPTY CRL IS AN AUTHORITATIVE LIE. During a store outage the only
    safe answer is no artifact: a signed list with nothing in it says
    'nobody is revoked', and a cache could serve it in place of the complete
    list it replaces."""
    state = _revocation_state()
    client = pooled_client(state)
    key, presented, _vouched = _enroll(client, name="stolen", collect=False)
    _collect_pem(client, presented)
    _revoke(client, key)
    assert len(x509.load_der_x509_crl(_fetch_crl(client, state).content)) == 1

    def unreachable(*_args, **_kwargs):
        raise kith_store.Unreachable("the kith store cannot be read")

    monkeypatch.setattr(state.kith, "unexpired_revocations", unreachable)

    response = _fetch_crl(client, state)
    assert response.status_code == 503, (
        f"got {response.status_code} - an outage degraded into an answer"
    )
    assert response.headers["cache-control"] == "no-store"


def test_the_public_crl_does_not_leak_the_stores_error_to_the_internet(monkeypatch):
    """THE REASON GOES TO THE LOG, NOT DOWN THE WIRE.

    Every other route that puts `str(unreachable)` in its detail sits behind an
    administrator session or a device proof. This one is open to the internet,
    and `Unreachable` wraps the driver's error - which carries the DSN host,
    port and database name. Flagged by CodeQL as information exposure through
    an exception, and it was right.
    """
    state = _revocation_state()
    client = pooled_client(state)

    store_detail = "postgres-rw.internal.example:5432 dbname=muster user=muster"

    def unreachable(*_args, **_kwargs):
        raise kith_store.Unreachable(f"connection failed: {store_detail}")

    monkeypatch.setattr(state.kith, "unexpired_revocations", unreachable)

    response = _fetch_crl(client, state)
    assert response.status_code == 503
    body = response.text
    assert store_detail not in body, (
        f"the store's error reached a stranger: {body!r}"
    )
    for fragment in ("postgres", "5432", "dbname", "user="):
        assert fragment not in body, (
            f"{fragment!r} leaked to an unauthenticated caller: {body!r}"
        )


def test_ocsp_is_trylater_during_a_kith_outage_rather_than_good(monkeypatch):
    """RFC 6960 has a signed answer for exactly this condition, and anything
    else is a lie: 'unknown' says the serial was never issued, and 'good'
    turns loss of the revocation database into permission."""
    state = _revocation_state()
    client = pooled_client(state)
    key, presented, _vouched = _enroll(client, name="stolen", collect=False)
    pem = _collect_pem(client, presented)
    _revoke(client, key)
    request_der = _ocsp_request_der(state, pem)

    parsed = ocsp.load_der_ocsp_response(_ask_ocsp(client, state, request_der).content)
    assert parsed.certificate_status == ocsp.OCSPCertStatus.REVOKED

    def unreachable(*_args, **_kwargs):
        raise kith_store.Unreachable("the kith store cannot be read")

    monkeypatch.setattr(state.kith, "certificate_status", unreachable)

    response = _ask_ocsp(client, state, request_der)
    assert response.status_code == 200, (
        "an unsuccessful OCSP response is still an answer, not an error page"
    )
    parsed = ocsp.load_der_ocsp_response(response.content)
    assert parsed.response_status == ocsp.OCSPResponseStatus.TRY_LATER
    # Deliberately not cached: the store may recover before the next poll.
    assert response.headers["cache-control"] == "no-store"


def test_revocation_answers_are_cacheable_until_their_signed_next_update():
    """THE HEADER AND THE SIGNED TIME ARE ONE CONTRACT. A proxy serving
    either artifact past its signed nextUpdate would extend the revocation
    window beyond what a relying party can verify, and a shorter max-age
    would multiply store reads for no better answer."""
    state = _revocation_state()
    client = pooled_client(state)
    _key, presented, _vouched = _enroll(client, name="pixel", collect=False)
    pem = _collect_pem(client, presented)

    crl_response = _fetch_crl(client, state)
    crl = x509.load_der_x509_crl(crl_response.content)
    # thisUpdate is backdated for relying-party clock skew (muster#230), so
    # the signed window is FRESHNESS plus the backdate while max-age, measured
    # from signing, stays FRESHNESS.
    assert crl.next_update_utc - crl.last_update_utc == FRESHNESS + CLOCK_SKEW
    assert crl_response.headers["cache-control"] == (
        f"public, max-age={int(FRESHNESS.total_seconds())}, must-revalidate"
    )
    assert crl_response.headers["expires"] == format_datetime(
        crl.next_update_utc, usegmt=True
    )

    ocsp_response = _ask_ocsp(client, state, _ocsp_request_der(state, pem))
    parsed = ocsp.load_der_ocsp_response(ocsp_response.content)
    assert parsed.next_update_utc - parsed.this_update_utc == FRESHNESS + CLOCK_SKEW
    assert ocsp_response.headers["cache-control"] == (
        f"public, max-age={int(FRESHNESS.total_seconds())}, must-revalidate"
    )
    assert ocsp_response.headers["expires"] == format_datetime(
        parsed.next_update_utc, usegmt=True
    )


# ---- renewal (muster#10) ------------------------------------------------
#
# The whole point: a device replaces its own certificate over the identity it
# already holds, with nobody present. Everything here is about the ways that
# must NOT work.



def _renew(client, key, identity, csr_key=None, path="/v1/enroll/renew", **extra):
    """The exchange a device makes to renew: challenge, sign, present a CSR.

    `csr_key` defaults to the device's own key, which is renewal. Passing a
    different one is ROTATION, and the route must refuse it.
    """
    import base64

    signing = csr_key if csr_key is not None else key
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "whatever")]))
        .sign(signing, hashes.SHA256())
    )
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    fields = {"csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode(), **extra}
    return client.post(
        path,
        json=_signed_answer(
            key,
            identity.certificate_pem.decode(),
            nonce,
            path=path,
            **fields,
        ),
    )


def _past_renew_after(state, monkeypatch, identity):
    """Move muster's clock to the day this certificate may be renewed.

    THE CLOCK MOVES, NOT THE CERTIFICATE. Issuing a deliberately short-lived one
    would put the test at the mercy of how long it takes to run, and a renewal
    window that is seconds wide is a flaky test pretending to be a fixture.
    """
    from muster.ca import RENEW_AFTER_FRACTION

    # OFF THE CERTIFICATE, NOT OFF THE Identity. `_collect_identity` fills
    # not_before and not_after with `now` as placeholders, because the handset
    # path it models does not need them - so trusting them here computes a
    # zero-length life and a renewal window in the past, and the test fails
    # against a route that is working correctly. The route reads the real dates
    # out of the presented PEM, so the test has to as well.
    real = x509.load_pem_x509_certificate(identity.certificate_pem)
    life = real.not_valid_after_utc - real.not_valid_before_utc
    when = (
        real.not_valid_before_utc
        + life * RENEW_AFTER_FRACTION
        + dt.timedelta(minutes=1)
    )
    monkeypatch.setattr(state.kith, "now", lambda: when)
    return when


def test_a_device_renews_itself_with_nobody_present(state, monkeypatch):
    """THE POINT OF muster#10.

    No pairing code, no administrator, no console. The device signs a nonce with
    the key muster already vouched for and gets its next certificate - which is
    the property `key_id` was chosen for and, until this route, could never be
    used.
    """
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)

    response = _renew(client, key, identity)

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["certificate_pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert body["certificate_pem"] != identity.certificate_pem.decode()
    assert body["not_after"] and body["renew_after"]


def test_renewal_is_available_at_enroll_renew(state, monkeypatch):
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)

    response = _renew(client, key, identity, path="/v1/enroll/renew")

    assert response.status_code == 201, response.text


def test_the_renewed_certificate_actually_works(state, tmp_path, monkeypatch):
    """A certificate that comes back and cannot be used is worse than none: the
    device discards a working identity for it. So the test does not stop at 201
    - it proves the new bytes authenticate."""
    from muster.ca import Identity

    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)

    renewed = _renew(client, key, identity).json()
    monkeypatch.undo()  # back to real time, where the new certificate is current

    fresh = Identity(
        certificate_pem=renewed["certificate_pem"].encode(),
        not_before=dt.datetime.now(dt.timezone.utc),
        not_after=dt.datetime.now(dt.timezone.utc),
        serial=0,
    )
    assert _fetch_config(client, key, fresh).status_code == 200


def test_renewal_will_not_swap_the_key(state, monkeypatch):
    """RENEWAL, NOT ROTATION, and this is the check that keeps them apart.

    A new key is a new key_id, and key_id is what every policy scope, role and
    kith row is filed under. A device that could swap its key here would
    silently become a DIFFERENT device carrying another device's policy, with
    nobody having vouched for the new key. CONTEXT.md states the rule this
    enforces: a device presenting a new key is a new device.
    """
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)

    other = ec.generate_private_key(ec.SECP256R1())
    response = _renew(client, key, identity, csr_key=other)

    assert response.status_code == 403, response.text
    assert "different public key" in response.json()["detail"]


def test_renewal_answers_a_csr_whose_key_type_cannot_be_read_with_400(state, monkeypatch):
    """muster#294, on the renewal route: the same `csr.public_key()` sat outside
    the parse's `try`, so a proven device sending this CSR got a 500."""
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "whatever")]))
        .sign(key, hashes.SHA256())
    )

    response = _renew(
        client, key, identity,
        csr_pem=_with_an_unknown_key_type(
            csr.public_bytes(serialization.Encoding.PEM).decode()
        ),
    )

    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert detail.startswith("unreadable CSR")
    assert "PEM-encoded" in detail and "P-256" in detail
    assert "https://" not in detail
    assert "cryptography" not in detail.lower()
    assert "MalformedFraming" not in detail


def test_renewal_malformed_pem_csr_returns_safe_uncached_400(state, monkeypatch):
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)

    response = _renew(client, key, identity, csr_pem="not-a-valid-pem-csr")

    assert response.status_code == 400, response.text
    assert response.headers["Cache-Control"] == "no-store"
    detail = response.json()["detail"]
    assert detail.startswith("unreadable CSR")
    assert "PEM-encoded" in detail and "P-256" in detail
    assert "https://" not in detail
    assert "cryptography" not in detail.lower()
    assert "MalformedFraming" not in detail


def test_a_device_cannot_renew_before_muster_said_it_may(state, monkeypatch):
    """`renew_after` was advisory - a number handed to devices with nothing
    enforcing it. Enforced here it bounds kith_certificate against a client
    looping, and keeps "when may a device renew" in one place: ca.Identity.

    THE CLOCK IS PINNED, for the reason `_past_renew_after` gives. The test CA
    dates its certificates from a fixed day, and this test used to read the
    wall clock instead - so it passed until real time crossed that
    certificate's renew_after (2026-09-16) and failed on every run after.
    """
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)
    one_minute_early = state.kith.now() - dt.timedelta(minutes=2)
    monkeypatch.setattr(state.kith, "now", lambda: one_minute_early)

    response = _renew(client, key, identity)

    assert response.status_code == 409, response.text
    assert "too early" in response.json()["detail"]


def test_a_revoked_device_cannot_renew_itself_back_to_life(state, tmp_path, monkeypatch):
    """THE ORDERING THAT MADE muster#11 A PREREQUISITE.

    If renewal ran before the revocation check, a revoked device would extend
    its own certificate for another ninety days and keep doing so forever, and
    lapse - muster's original revocation mechanism - cannot catch a device that
    never lapses. The parametrized audience test above covers this route too;
    this one exists because the CLAIM is about ordering and deserves to fail by
    name if the check ever moves below the body.
    """
    client, key, identity, _key_id = _revoked_device(state, tmp_path)
    _past_renew_after(state, monkeypatch, identity)

    response = _renew(client, key, identity)

    assert response.status_code == 403
    assert "revoked" in response.json()["detail"]


def test_a_lapsed_device_is_told_to_enroll_again(state, monkeypatch):
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    certificate = x509.load_pem_x509_certificate(identity.certificate_pem)
    monkeypatch.setattr(
        state.proofs, "_now", lambda: certificate.not_valid_after_utc.timestamp() + 1
    )

    response = _renew(client, key, identity)

    assert response.status_code == 409
    assert "enroll again" in response.json()["detail"].lower()


def test_other_proof_routes_keep_the_unchanged_expiry_refusal(
    state, monkeypatch
):
    """Only renewal overrides expiry detail; other proof routes use the default actionable message."""
    from fastapi import HTTPException, Request

    from muster.device_channel import _proven_device
    from muster.proof import Verdict

    _proof_client(state)
    monkeypatch.setattr(state.proofs, "verify", lambda *_, **__: Verdict.CERT_EXPIRED)
    fake_request = Request(
        {"type": "http", "method": "POST", "path": "/v1/auth/verify", "headers": []}
    )
    with pytest.raises(HTTPException) as refused:
        _proven_device(state, fake_request, "nonce", "c2ln", "certificate")

    assert refused.value.status_code == 409
    assert refused.value.detail == "device certificate has expired; renew or re-enroll this device"


def test_a_key_missing_from_the_kith_cannot_renew(state, monkeypatch):
    """Renewal still needs a row, when the proof could not write one.

    A proof records a certificate the kith did not hold (muster#166), so the
    only device that reaches renewal with no row is one whose record the store
    refused. That device is still told to enroll.
    """
    from tests.test_kith import Rejecting

    key, identity, _key_id = _enrolled(state, record=False)
    state.kith = kith_store.Kith(Rejecting(f"{identity.serial:X}"))
    client = _proof_client(state)
    _past_renew_after(state, monkeypatch, identity)

    response = _renew(client, key, identity)

    assert response.status_code == 403
    assert "not in the kith" in response.json()["detail"].lower()


def test_renewal_keeps_the_device_and_its_role_rather_than_making_a_new_one(
    state, tmp_path, monkeypatch
):
    """ONE DEVICE, TWO CERTIFICATES - the shape kith_device's own comment argues
    for at length ("a table keyed on the certificate would grow a second device
    every renewal cycle"). Nothing had ever renewed, so nothing had tested it.

    The role has to survive too, and it does so by NOT being written: an empty
    incoming role never overwrites a set one, which `record_issuance` does
    deliberately so a re-enrolment cannot strip a handset.
    """
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, key = _enrolled_device(client, state, tmp_path, role="zippie")
    identity = _collect_identity(client, state)
    _past_renew_after(state, monkeypatch, identity)

    assert _renew(client, key, identity).status_code == 201
    monkeypatch.undo()

    roll = client.get("/v1/kith", cookies=ADMIN).json()["devices"]
    assert len(roll) == 1, "renewal created a second device"
    assert roll[0]["key_id"] == key_id
    assert roll[0]["role"] == "zippie", "renewal stripped the device's role"
    assert client.get(
        f"/v1/kith/{key_id}", cookies=ADMIN
    ).json()["device"]["certificates"] == 2


def test_a_proof_names_the_certificate_that_made_it(state, tmp_path, monkeypatch):
    """muster#66. After a renewal the old certificate stays valid for months,
    so a device still proving with it looks exactly like one using the new
    one. The only way to tell from the server is for each proof to say which
    serial it was made with - and for that to be the serial actually presented,
    not the newest one the kith holds.
    """
    import io
    import json as _json
    import types

    from muster import telemetry as _telemetry

    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)
    renewed_pem = _renew(client, key, identity).json()["certificate_pem"]
    renewed = types.SimpleNamespace(certificate_pem=renewed_pem.encode())

    def serial_of(pem: bytes) -> str:
        return f"{x509.load_pem_x509_certificate(pem).serial_number:X}"

    stream = io.StringIO()
    _telemetry.configure_logging(stream)
    assert _fetch_config(client, key, renewed).status_code == 200
    assert _fetch_config(client, key, identity).status_code == 200

    proven = [
        _json.loads(line) for line in stream.getvalue().splitlines()
        if _json.loads(line)["message"] == "device proven"
    ]
    assert [p["serial"] for p in proven] == [
        serial_of(renewed.certificate_pem),
        serial_of(identity.certificate_pem),
    ]
    assert {p["key_id"] for p in proven} == {key_id_}


def test_renewal_needs_a_csr_but_asks_for_the_proof_first(state):
    """A required Body field is answered by FastAPI's own validation BEFORE the
    endpoint runs, so a caller with no identity would learn the shape of this
    request without ever proving anything - and a revoked device would be told
    its CSR was missing rather than that it is revoked. `device_asset` documents
    the same trap for `name`; the parametrized audience test caught this route
    falling into it."""
    client = _proof_client(state)
    # The proof fields are present and WRONG, and csr_pem is simply absent. If
    # csr_pem were a required Body field this is a 422 from FastAPI; because it
    # is defaulted, the request reaches the endpoint and the proof is judged.
    # Posting an empty body instead would prove nothing - that is a 422 on every
    # device route, from the proof fields, which are required on purpose.
    response = client.post("/v1/device/renew", json={
        "nonce": "n" * 43,
        "signature_b64": "AAAA",
        "certificate_pem": "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n",
    })
    assert response.status_code != 422, (
        "csr_pem is a required Body field again - FastAPI answered before the "
        "endpoint ran, so an unidentified caller learned the request shape "
        "without proving anything"
    )
    # THE PROOF LAYER ANSWERED, and that is the property. Which verdict it
    # reaches is not this test's business - a stale nonce and a bad signature
    # are different numbers and both mean "you were asked to prove yourself".
    # Pinning one of them here would make this test fail the day an unrelated
    # verdict is re-mapped, for a reason that has nothing to do with what it
    # guards. What must never appear is a complaint about the CSR.
    assert "csr" not in response.text.lower(), (
        f"the CSR was judged before the identity was: {response.text}"
    )


# ---- reported check-in interval (muster#77) ------------------------------


def _in_the_kith(state, key_id_):
    """Record the device the way an issuance would, with a last_seen in the
    past so the proof's `seen` write is newer and applies."""
    from muster import kith as kith_store

    long_ago = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    state.kith.issued(
        kith_store.Device(
            key_id=key_id_, fingerprint="x", name="pixel",
            first_seen=long_ago, last_seen=long_ago,
        ),
        kith_store.Certificate(
            serial="AB", request_id="r", not_before=long_ago,
            not_after=long_ago, issued_at=long_ago, certificate_pem="x",
        ),
    )


def _fetch_config_reporting(client, key, identity, interval):
    import base64

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    extra = {}
    if interval is not None:
        extra["check_in_interval_s"] = interval
    return client.post(
        "/v1/device/config",
        json=_signed_answer(
            key,
            identity.certificate_pem.decode(),
            nonce,
            path="/v1/device/config",
            **extra,
        ),
    )


def test_a_device_reports_how_often_it_checks_in(state, tmp_path):
    """The console judges "inside its cycle" from what the device says, not a
    page constant: the agent asks every 15 minutes, the travel router hourly."""
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state)
    _in_the_kith(state, key_id_)

    assert _fetch_config_reporting(client, key, identity, 3600).status_code == 200
    assert state.kith.member(key_id_).device.check_in_interval_s == 3600

    # A fetch that carries no interval (an older agent, or another route) says
    # nothing about cadence and must not erase what was reported.
    assert _fetch_config_reporting(client, key, identity, None).status_code == 200
    assert state.kith.member(key_id_).device.check_in_interval_s == 3600


@pytest.mark.parametrize("nonsense", [0, 5, 86_401, -900])
def test_an_implausible_interval_is_ignored_not_refused(state, tmp_path, nonsense):
    """A cosmetic field must never cost a device its configuration."""
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state)
    _in_the_kith(state, key_id_)

    assert _fetch_config_reporting(client, key, identity, nonsense).status_code == 200
    assert state.kith.member(key_id_).device.check_in_interval_s is None


# ---- a per-device wifi policy (muster#195) --------------------------------

_WIFI_PASSPHRASE = "pw-7f3a91c4e08b46d2a5"  # noqa: S105 - a fixture, not a credential


def _wifi_file(ssid="relay-net", security="WPA", passphrase=_WIFI_PASSPHRASE):
    return f"ssid {ssid}\nsecurity {security}\npassphrase {passphrase}\n"


def test_a_wifi_file_is_served_to_that_device_only_and_kith_wifi_is_refused(
    state, tmp_path
):
    """The wifi file holds a passphrase, so it reaches the device it names and
    nobody else, and a shared `kith.wifi` is refused and logged, never served."""
    import io
    import json as _json

    from muster import telemetry as _telemetry

    state.policies = _policy_root(tmp_path)
    client = _proof_client(state)
    key_a, identity_a, key_id_a = _enrolled(state, name="relay-a")
    key_b, identity_b, _key_id_b = _enrolled(state, name="relay-b")
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    (tmp_path / f"{key_id_a}.wifi").write_text(_wifi_file())
    (tmp_path / "kith.wifi").write_text(_wifi_file(ssid="everyone"))

    stream = io.StringIO()
    _telemetry.configure_logging(stream)
    mine = _fetch_config(client, key_a, identity_a).json()["files"]
    theirs = _fetch_config(client, key_b, identity_b).json()["files"]

    assert mine["wifi"] == _wifi_file(), "the named device gets its own file"
    assert "wifi" not in theirs, "another device never gets it"
    assert "everyone" not in repr(mine) + repr(theirs), "kith.wifi is never served"

    refusals = [
        _json.loads(line) for line in stream.getvalue().splitlines()
        if "refuses a shared wifi file" in _json.loads(line)["message"]
    ]
    assert refusals, "a refused kith.wifi must be logged"
    assert {r["refused_file"] for r in refusals} == {"kith.wifi"}


def test_the_wifi_file_agrees_with_what_the_qr_encodes(state, tmp_path):
    """The QR and the policy describe one network. They are built from the same
    fields, so a phone provisioned by QR and then reconciled by policy cannot
    flap between two descriptions of it."""
    from muster import policy, provisioning

    network = policy.WifiNetwork.parse(_wifi_file(ssid="relay-net", security="WEP"))
    client, _apk = _published(state, tmp_path)

    # The QR's own field names, filled from the parsed file. The old
    # `WifiNetwork.qr_fields` helper had no caller outside the tests and is
    # gone (muster#230); the agreement it stood for is what this asserts.
    fields = {
        "wifi_ssid": network.ssid,
        "wifi_security": network.security,
        "wifi_password": network.passphrase,
    }
    described = client.post("/v1/provision/qr", json=fields, cookies=ADMIN).json()

    assert described["wifi"]["ssid"] == network.ssid == "relay-net"
    assert described["wifi"]["security"] == network.security == "WEP"
    extras = provisioning.payload(
        component="c", download_url="https://x", checksum="k", **fields
    )
    assert extras[provisioning.WIFI_SSID] == network.ssid
    assert extras[provisioning.WIFI_SECURITY] == network.security


def test_the_wifi_passphrase_never_reaches_a_log_or_a_metric(state, tmp_path):
    """The device is served the file, and nothing else ever sees the passphrase:
    not the log, not a metric, not the printed form of the parsed network."""
    import io

    from muster import policy, telemetry as _telemetry

    state.policies = _policy_root(tmp_path)
    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state)
    (tmp_path / f"{key_id_}.wifi").write_text(_wifi_file())
    (tmp_path / "kith.wifi").write_text(_wifi_file())  # refused: also logged
    (tmp_path / f"{'b' * 64}.wifi").write_text("ssid x\nbogus " + _WIFI_PASSPHRASE)

    stream = io.StringIO()
    _telemetry.configure_logging(stream)
    response = _fetch_config(client, key, identity)
    assert _WIFI_PASSPHRASE in response.text, "the DEVICE still gets it"

    assert _WIFI_PASSPHRASE not in stream.getvalue(), "the passphrase reached a log"
    assert _WIFI_PASSPHRASE not in "\n".join(state.telemetry.sent), "and a metric"
    network = policy.WifiNetwork.parse(_wifi_file())
    for rendered in (str(network), repr(network), f"{network}"):
        assert _WIFI_PASSPHRASE not in rendered


# ---- the operator's one short renewal (muster#22) -------------------------
#
# Proving renewal on a handset means watching its scheduled check-in cross
# renew_after, and at 90 days that is a month away. An administrator arms ONE
# device; its next check-in is told it may renew now, that renewal comes back
# short with the 14-day floor waived, and the renewal after it is standard.

# The test CA signs as of this instant (the `state` fixture's authority clock).
_CA_NOW = dt.datetime(2026, 8, 18, tzinfo=dt.UTC)


def _at(state, monkeypatch, when):
    monkeypatch.setattr(state.kith, "now", lambda: when)


def _arm(client, key_id, **body):
    return client.post(
        f"/v1/kith/{key_id}/short-renewal", json=body, cookies=ADMIN
    )


def _as_identity(renewed):
    """A renewal response as the device stores it."""
    from muster.ca import Identity

    certificate = x509.load_pem_x509_certificate(renewed["certificate_pem"].encode())
    return Identity(
        certificate_pem=renewed["certificate_pem"].encode(),
        not_before=certificate.not_valid_before_utc,
        not_after=certificate.not_valid_after_utc,
        serial=certificate.serial_number,
    )


def test_an_armed_check_in_tells_the_device_it_may_renew_now(state, monkeypatch, tmp_path):
    """The field the agent stores is renew_after, so that is the one that moves.

    Unarmed, a check-in reports the presented certificate's own renew_after;
    armed, it reports now; cancelled, it goes back."""
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state, record=True)
    now = _CA_NOW + dt.timedelta(minutes=5)
    _at(state, monkeypatch, now)
    natural = _as_identity(
        {"certificate_pem": identity.certificate_pem.decode()}
    ).renew_after()

    before = _fetch_config(client, key, identity).json()["renew_after"]
    assert _arm(client, key_id_).status_code == 200
    armed = _fetch_config(client, key, identity).json()["renew_after"]
    assert _arm(client, key_id_, armed=False).status_code == 200
    after = _fetch_config(client, key, identity).json()["renew_after"]

    assert before == natural.isoformat()
    assert armed == now.isoformat()
    assert after == natural.isoformat()


def test_an_armed_renewal_is_short_lived_with_the_floor_waived(state, monkeypatch):
    from muster.ca import MIN_RENEWAL_RUNWAY

    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state, record=True)
    # Five minutes after issuance: a month before this certificate's own
    # renew_after, so only the armed request can let this renewal through.
    _at(state, monkeypatch, _CA_NOW + dt.timedelta(minutes=5))
    assert _renew(client, key, identity).status_code == 409

    armed = _arm(client, key_id_, lifetime_hours=36)
    response = _renew(client, key, identity, trigger="check-in")

    assert armed.status_code == 200, armed.text
    assert armed.json()["short_renewal"]["lifetime_hours"] == 36
    assert response.status_code == 201, response.text
    short = _as_identity(response.json())
    assert short.not_after == _CA_NOW + dt.timedelta(hours=36)
    # renew_after = t + (L - 24h) / 3 with the 12h backdate: 4h after issuance.
    assert short.renew_after() == _CA_NOW + dt.timedelta(hours=4)
    assert response.json()["renew_after"] == short.renew_after().isoformat()
    assert short.not_after - short.renew_after() < MIN_RENEWAL_RUNWAY


def test_a_short_renewal_armed_on_one_replica_is_used_on_another(
    clock, monkeypatch, tmp_path
):
    """The arm and the renewal are separate requests, and with two replicas
    behind one Service they land independently. While the armed request lived
    in one process's memory, a check-in on the other replica was told the
    natural date, its renewal was refused as too early, and the operator's
    request sat unused on a replica the device might not reach for days."""
    records = kith_store.MemoryRecords()
    authority = Authority.create("muster test CA", clock=lambda: _CA_NOW)
    state_a, client_a = _proving_replica(clock, records, authority)
    state_b, client_b = _proving_replica(clock, records, authority)
    now = _CA_NOW + dt.timedelta(minutes=5)
    for replica in (state_a, state_b):
        _at(replica, monkeypatch, now)
        replica.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    key, identity, key_id_ = _enrolled(state_a, record=True)

    assert _arm(client_a, key_id_, lifetime_hours=36).status_code == 200

    told = _fetch_config(client_b, key, identity)
    assert told.status_code == 200, told.text
    assert told.json()["renew_after"] == now.isoformat()
    renewed = _renew(client_b, key, identity)
    assert renewed.status_code == 201, renewed.text
    assert _as_identity(renewed.json()).not_after == _CA_NOW + dt.timedelta(hours=36)

    # Still one shot across replicas: the replica that armed it has nothing left.
    assert state_a.short_renewals.peek(key_id_) is None
    assert _renew(client_a, key, identity).status_code == 409


def test_a_short_renewal_cancelled_on_one_replica_is_cancelled_on_another(
    clock, monkeypatch
):
    """The other direction: an operator who cancels on whichever replica served
    the console has cancelled it everywhere."""
    records = kith_store.MemoryRecords()
    authority = Authority.create("muster test CA", clock=lambda: _CA_NOW)
    state_a, client_a = _proving_replica(clock, records, authority)
    state_b, client_b = _proving_replica(clock, records, authority)
    for replica in (state_a, state_b):
        _at(replica, monkeypatch, _CA_NOW + dt.timedelta(minutes=5))
    key, identity, key_id_ = _enrolled(state_a, record=True)

    assert _arm(client_a, key_id_).status_code == 200
    assert _arm(client_b, key_id_, armed=False).status_code == 200

    assert _renew(client_a, key, identity).status_code == 409


class _UnreachableShortRenewals(kith_store.MemoryRecords):
    """A store whose short renewal table does not answer."""

    def _gone(self, *_args):
        raise OSError("server closed the connection unexpectedly")

    arm_short_renewal = disarm_short_renewal = peek_short_renewal = _gone
    take_short_renewal = spend_short_renewal = put_back_short_renewal = _gone


def test_an_unreachable_short_renewal_store_is_a_503_not_a_local_answer(
    clock, monkeypatch, tmp_path
):
    """Arming into one replica's memory because the store did not answer is the
    defect the shared store replaced, so the arm, the cancel and the renewal
    say 503. The check-in keeps its configuration: renew_after is advisory, and
    an absent value is one the agent already keeps its own date for."""
    records = _UnreachableShortRenewals()
    authority = Authority.create("muster test CA", clock=lambda: _CA_NOW)
    state, client = _proving_replica(clock, records, authority)
    _at(state, monkeypatch, _CA_NOW + dt.timedelta(minutes=5))
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    key, identity, key_id_ = _enrolled(state, record=True)

    armed = _arm(client, key_id_)
    assert armed.status_code == 503, armed.text
    assert "Nothing was armed" in armed.json()["detail"]
    assert "server closed" not in armed.text, "a driver error reached the response"
    cancelled = _arm(client, key_id_, armed=False)
    assert cancelled.status_code == 503, cancelled.text
    assert "Nothing was cancelled" in cancelled.json()["detail"]

    renewed = _renew(client, key, identity)
    assert renewed.status_code == 503, renewed.text
    assert renewed.headers["cache-control"] == "no-store"

    told = _fetch_config(client, key, identity)
    assert told.status_code == 200, told.text
    assert told.json()["renew_after"] is None
    assert told.json()["files"], "the configuration was lost over an advisory field"


def test_a_short_renewal_that_cannot_be_marked_spent_still_returns_the_certificate(
    clock, monkeypatch
):
    """The certificate is signed by then, so a store that fails the spend must
    not turn a successful renewal into an error. The request stays taken, which
    no check-in or renewal reads again."""

    class SpendFails(kith_store.MemoryRecords):
        def spend_short_renewal(self, key_id, token):
            raise OSError("server closed the connection unexpectedly")

    records = SpendFails()
    authority = Authority.create("muster test CA", clock=lambda: _CA_NOW)
    state, client = _proving_replica(clock, records, authority)
    _at(state, monkeypatch, _CA_NOW + dt.timedelta(minutes=5))
    key, identity, key_id_ = _enrolled(state, record=True)
    assert _arm(client, key_id_, lifetime_hours=36).status_code == 200

    renewed = _renew(client, key, identity)

    assert renewed.status_code == 201, renewed.text
    assert _as_identity(renewed.json()).not_after == _CA_NOW + dt.timedelta(hours=36)
    # The row itself, not the store's own answer about it: still there, still
    # taken, so a fresh take finds nothing and the next renewal is refused.
    held, taken = records._short_renewals[key_id_]
    assert taken is True
    assert held.lifetime == dt.timedelta(hours=36)
    assert records.take_short_renewal(key_id_) is None
    assert _renew(client, key, identity).status_code == 409


def test_a_short_renewal_that_cannot_be_put_back_is_counted_as_lost(
    clock, monkeypatch
):
    """Issuance failed and the store cannot take the request back, so the arm
    is gone. That must show on a series, not only in a log line, or an operator
    waits for a short certificate that will never come."""
    from muster.ca import Untrusted

    class PutBackFails(kith_store.MemoryRecords):
        def put_back_short_renewal(self, key_id, token):
            raise OSError("server closed the connection unexpectedly")

    records = PutBackFails()
    authority = Authority.create("muster test CA", clock=lambda: _CA_NOW)
    state, client = _proving_replica(clock, records, authority)
    _at(state, monkeypatch, _CA_NOW + dt.timedelta(minutes=5))
    key, identity, key_id_ = _enrolled(state, record=True)
    assert _arm(client, key_id_).status_code == 200

    def refuse(*_args, **_kwargs):
        raise Untrusted("refused for this test")

    monkeypatch.setattr(state.authority, "issue", refuse)
    refused = _renew(client, key, identity)

    assert refused.status_code == 422, refused.text
    assert any("kith.short_renewal.lost" in line for line in state.telemetry.sent)


def test_the_short_renewal_is_used_once(state, monkeypatch, tmp_path):
    """One-shot: the flag clears on use, so the same early request is refused
    again and the next check-in reports the short certificate's own date."""
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state, record=True)
    _at(state, monkeypatch, _CA_NOW + dt.timedelta(minutes=5))
    _arm(client, key_id_)

    first = _renew(client, key, identity)
    second = _renew(client, key, identity)
    short = _as_identity(first.json())

    assert first.status_code == 201
    assert state.short_renewals.peek(key_id_) is None
    assert second.status_code == 409, second.text
    assert _fetch_config(client, key, short).json()["renew_after"] == (
        short.renew_after().isoformat()
    )


def test_two_renewals_racing_on_one_armed_request_get_one_short_and_one_409(
    state, monkeypatch
):
    """The gate and the one-shot are ONE decision. With a peek at the gate and
    a take at issuance, the request that lost the take was issued a standard
    certificate before renew_after. Here the loser is refused.

    The race is forced, not hoped for: when the first request reaches the
    one-shot store, a second request for the same device runs to completion
    before the first is allowed to take."""
    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state, record=True)
    _at(state, monkeypatch, _CA_NOW + dt.timedelta(minutes=5))
    _arm(client, key_id_, lifetime_hours=36)
    real_take = state.short_renewals.take
    raced, started = [], []

    def take_after_another_renewal(key_id):
        if not started:
            started.append(True)
            raced.append(_renew(client, key, identity))
        return real_take(key_id)

    monkeypatch.setattr(state.short_renewals, "take", take_after_another_renewal)
    responses = [_renew(client, key, identity), *raced]

    statuses = sorted(r.status_code for r in responses)
    assert statuses == [201, 409], [r.text for r in responses]
    short = next(r for r in responses if r.status_code == 201)
    refused = next(r for r in responses if r.status_code == 409)
    assert _as_identity(short.json()).not_after == _CA_NOW + dt.timedelta(hours=36)
    assert "too early" in refused.json()["detail"]


def test_the_renewal_after_the_short_one_is_standard(state, monkeypatch):
    """The device ends back on the standard lifetime with nobody acting."""
    from muster.ca import DEFAULT_VALIDITY_DAYS

    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state, record=True)
    _at(state, monkeypatch, _CA_NOW + dt.timedelta(minutes=5))
    _arm(client, key_id_, lifetime_hours=36)
    short = _as_identity(_renew(client, key, identity).json())

    _at(state, monkeypatch, short.renew_after() - dt.timedelta(minutes=1))
    too_early = _renew(client, key, short)
    _at(state, monkeypatch, short.renew_after() + dt.timedelta(minutes=1))
    response = _renew(client, key, short, trigger="check-in")

    assert too_early.status_code == 409
    assert response.status_code == 201, response.text
    standard = _as_identity(response.json())
    assert standard.not_after == _CA_NOW + dt.timedelta(days=DEFAULT_VALIDITY_DAYS)


def test_arming_one_device_does_not_shorten_another(state, monkeypatch, tmp_path):
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    _key_a, _identity_a, key_id_a = _enrolled(state, name="a", record=True)
    key_b, identity_b, _key_id_b = _enrolled(state, name="b", record=True)
    _arm(client, key_id_a, lifetime_hours=6)
    _past_renew_after(state, monkeypatch, identity_b)

    other = _renew(client, key_b, identity_b)

    assert other.status_code == 201, other.text
    assert _as_identity(other.json()).not_after == _CA_NOW + dt.timedelta(days=90)
    assert state.short_renewals.peek(key_id_a) is not None
    natural_b = _as_identity(
        {"certificate_pem": identity_b.certificate_pem.decode()}
    ).renew_after()
    assert _fetch_config(client, key_b, identity_b).json()["renew_after"] == (
        natural_b.isoformat()
    )


def test_only_an_administrator_can_arm_a_short_renewal(state):
    client = _proof_client(state)
    _key, _identity, key_id_ = _enrolled(state, record=True)

    response = client.post(
        f"/v1/kith/{key_id_}/short-renewal", json={"lifetime_hours": 6}
    )

    assert response.status_code in (401, 403), response.text
    assert state.short_renewals.peek(key_id_) is None


def test_a_short_renewal_names_a_real_device_and_a_bounded_lifetime(state):
    client = _proof_client(state)
    _key, _identity, key_id_ = _enrolled(state, record=True)

    assert _arm(client, "0" * 64).status_code == 404
    assert _arm(client, key_id_, lifetime_hours=1).status_code == 422
    assert _arm(client, key_id_, lifetime_hours=24 * 14).status_code == 422
    assert state.short_renewals.peek(key_id_) is None


def test_a_failed_short_issuance_leaves_the_request_armed(state, monkeypatch):
    """Nothing was issued, so the device still holds the certificate it had and
    the one-shot request is not spent on a failure."""
    from muster.ca import Untrusted

    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state, record=True)
    _at(state, monkeypatch, _CA_NOW + dt.timedelta(minutes=5))
    _arm(client, key_id_)

    def refuse(*_args, **_kwargs):
        raise Untrusted("refused for the test")

    monkeypatch.setattr(state.authority, "issue", refuse)
    response = _renew(client, key, identity)

    assert response.status_code == 422
    assert state.short_renewals.peek(key_id_) is not None
    assert state.kith.history(key_id_)[-1].serial == f"{identity.serial:X}"


def test_a_renewal_logs_scheduled_check_in_evidence(state, monkeypatch, caplog):
    """Record device, certificate serials, trigger, and short issuance status."""
    import logging

    caplog.set_level(logging.INFO, logger="muster")
    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state, record=True)
    _at(state, monkeypatch, _CA_NOW + dt.timedelta(minutes=5))
    _arm(client, key_id_, lifetime_hours=36)

    response = _renew(client, key, identity, trigger="check-in", direct_boot=True)
    untrusted_word = _renew(
        client, key, identity, trigger="anything a client likes"
    )

    renewed = [r for r in caplog.records if r.message == "device renewed"]
    refused = [r for r in caplog.records if r.message == "renewal refused as too early"]
    fields = renewed[-1].fields
    assert fields["key_id"] == key_id_
    assert fields["old_serial"] == f"{identity.serial:X}"
    assert fields["new_serial"] == f"{_as_identity(response.json()).serial:X}"
    assert fields["trigger"] == "check-in"
    assert "direct_boot" not in fields
    assert fields["short_lived_hours"] == 36
    assert untrusted_word.status_code == 409
    assert refused[-1].fields["trigger"] == "other"


# ---- renewal spacing (muster#228) ---------------------------------------
#
# The too-early check reads the certificate the device PRESENTED. A device that
# renewed and then failed to keep the result presents the old one again, so
# that check passes every time and each check-in mints another certificate.
# The spacing check reads what muster itself last recorded for the key.


def test_two_renewals_inside_the_spacing_bound_mint_one_certificate(state, monkeypatch):
    """THE STORM IN muster#228: a renewal whose answer never landed on the
    device. The second request presents the same old certificate, and is
    refused without a second certificate being signed."""
    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state, record=True)
    when = _past_renew_after(state, monkeypatch, identity)
    before = len(state.kith.history(key_id_))

    first = _renew(client, key, identity)
    _at(state, monkeypatch, when + dt.timedelta(minutes=15))
    second = _renew(client, key, identity)

    assert first.status_code == 201, first.text
    assert second.status_code == 409, second.text
    assert "recently" in second.json()["detail"]
    assert len(state.kith.history(key_id_)) == before + 1
    assert (
        "custom.muster.device.renew.refused:1|c|#reason:recently-issued"
        in state.telemetry.sent
    ), state.telemetry.sent


def test_a_renewal_past_the_spacing_bound_is_signed(state, monkeypatch):
    """The bound spaces renewals out; it does not end them. A device whose
    write failed gets another chance once the bound has passed."""
    from muster.device_channel import RENEWAL_SPACING

    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state, record=True)
    when = _past_renew_after(state, monkeypatch, identity)

    first = _renew(client, key, identity)
    _at(state, monkeypatch, when + RENEWAL_SPACING + dt.timedelta(minutes=1))
    second = _renew(client, key, identity)

    assert first.status_code == 201, first.text
    assert second.status_code == 201, second.text


def test_the_spacing_bound_fails_closed_when_the_kith_cannot_answer(state, monkeypatch):
    """Reads raise, never lie: an unreadable history is a 503, not a pass."""
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)

    def unreachable(_key_id, _at):
        raise kith_store.Unreachable("down")

    monkeypatch.setattr(state.kith, "latest_issued", unreachable)
    response = _renew(client, key, identity)

    assert response.status_code == 503, response.text


def _pause_first_issuance(state, monkeypatch):
    """Wrap `state.authority.issue` so the first call pauses until released."""
    import threading

    in_issue = threading.Event()
    release_issue = threading.Event()
    real_issue = state.authority.issue
    first_entered = threading.Lock()
    paused_first = False

    def issue_pausing_first(*args, **kwargs):
        nonlocal paused_first
        should_pause = False
        with first_entered:
            if not paused_first:
                paused_first = True
                should_pause = True
        if should_pause:
            in_issue.set()
            assert release_issue.wait(timeout=5)
        return real_issue(*args, **kwargs)

    monkeypatch.setattr(state.authority, "issue", issue_pausing_first)
    return in_issue, release_issue


def _wait_for_renewal_waiters(state, key_id_, target, timeout=2.0):
    """Wait until `target` renewal requests are registered for `key_id_`."""
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with state.renewal_lock:
            entry = state.renewal_locks.get(key_id_)
            waiters = entry[1] if entry is not None else 0
        if waiters >= target:
            return
        time.sleep(0.01)


def _run_concurrent_renewals(
    state, client, key, identity, key_id_, in_issue, release_issue, total=5
):
    """Send one renewal that pauses in signing, then `total - 1` concurrent ones."""
    import threading

    responses = []
    responses_lock = threading.Lock()

    def send_renewal():
        thread_client = TestClient(client.app)
        response = _renew(thread_client, key, identity)
        with responses_lock:
            responses.append(response)

    first = threading.Thread(target=send_renewal)
    first.start()
    assert in_issue.wait(timeout=5)

    others = [threading.Thread(target=send_renewal) for _ in range(total - 1)]
    for thread in others:
        thread.start()

    _wait_for_renewal_waiters(state, key_id_, target=total)
    release_issue.set()

    all_threads = [first, *others]
    for thread in all_threads:
        thread.join(timeout=5)
    assert all(not thread.is_alive() for thread in all_threads)
    return responses


def test_concurrent_renewals_inside_the_spacing_bound_mint_one_certificate(
    state, monkeypatch
):
    """Concurrent renewals for one device inside the spacing bound must mint
    a single certificate, refusing the rest with 409 and cleaning up the
    per-device lock registry afterward."""
    client = _proof_client(state)
    key, identity, key_id_ = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)
    before = len(state.kith.history(key_id_))

    in_issue, release_issue = _pause_first_issuance(state, monkeypatch)
    responses = _run_concurrent_renewals(
        state, client, key, identity, key_id_, in_issue, release_issue, total=5
    )

    statuses = [r.status_code for r in responses]
    created = [r for r in responses if r.status_code == 201]
    refused = [r for r in responses if r.status_code == 409]
    assert len(created) == 1, statuses
    assert len(refused) == 4, statuses
    assert all("recently" in r.json()["detail"] for r in refused), [
        r.text for r in refused
    ]
    assert len(state.kith.history(key_id_)) == before + 1
    assert (
        state.telemetry.sent.count(
            "custom.muster.device.renew.refused:1|c|#reason:recently-issued"
        )
        == 4
    ), state.telemetry.sent
    assert state.renewal_locks == {}


def test_the_roll_offers_the_verbs_standing_allows(state, tmp_path):
    """The console draws its buttons from `offered` (muster#217), so the roll
    and the single-device view must carry `standing.offered` for each device,
    and it must follow the device through a change of standing."""
    client, _apk = _published_and_proving(state, tmp_path)
    key_id, _key = _enrolled_device(client, state, tmp_path)

    def offered():
        roll = client.get("/v1/kith", cookies=ADMIN).json()["devices"]
        one = client.get(f"/v1/kith/{key_id}", cookies=ADMIN).json()["device"]
        assert [d["offered"] for d in roll if d["key_id"] == key_id] == [one["offered"]]
        return one["offered"]

    assert offered() == ["reboot", "wipe", "revoke"]
    assert client.post(
        f"/v1/kith/{key_id}/revoke", json={"revoked": True}, cookies=ADMIN
    ).status_code == 200
    assert offered() == ["wipe", "readmit", "forget"]
    assert client.post(
        f"/v1/kith/{key_id}/wipe", json={"wipe": True}, cookies=ADMIN
    ).status_code == 200
    assert offered() == ["reboot", "call_off_wipe"]


def test_a_stored_role_that_is_not_a_role_is_a_503_not_a_500(state, tmp_path, monkeypatch):
    """muster#230 item 5. A role reaches policy from a kith row, so a
    hand-edited row or a pattern tightened after rows exist is a role policy
    refuses. That refusal was a ValueError nothing caught: an unhandled 500
    on the device's own config route. It is the same uncached 503 an
    unreadable policy file answers."""
    import dataclasses

    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)
    real_member = state.kith.member

    def member_with_a_bad_role(key_id):
        held = real_member(key_id)
        assert held is not None
        return dataclasses.replace(
            held, device=dataclasses.replace(held.device, role="Not.A.Role")
        )

    monkeypatch.setattr(state.kith, "member", member_with_a_bad_role)

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    response = client.post(
        "/v1/device/config",
        json=_signed_answer(
            key, identity.certificate_pem.decode(), nonce, path="/v1/device/config"
        ),
    )

    assert response.status_code == 503
    assert "DISALLOW_SAFE_BOOT" not in response.text
    assert response.headers["Cache-Control"] == "no-store"


def test_gzip_compresses_large_responses_and_preserves_middleware_order(state):
    app = create_app(state)
    console.assert_middleware_order(app)

    with TestClient(app) as client:
        large_gzip = client.get("/", headers={"Accept-Encoding": "gzip"})
        large_plain = client.get("/", headers={"Accept-Encoding": "identity"})
        small_gzip = client.get("/livez", headers={"Accept-Encoding": "gzip"})

    assert large_gzip.status_code == 200
    assert len(large_plain.content) >= 1000
    assert large_gzip.headers.get("content-encoding") == "gzip"
    assert "accept-encoding" in large_gzip.headers.get("vary", "").lower()
    assert large_plain.headers.get("content-encoding") is None
    assert small_gzip.status_code == 200
    assert len(small_gzip.content) < 1000
    assert small_gzip.headers.get("content-encoding") is None


# Over GZipMiddleware's minimum_size and highly compressible, so the only thing
# that can keep these bodies uncompressed is the content-type exclusion.
_LARGE_BODY = b"\x00" * 8192


def test_revocation_artifacts_and_the_apk_are_never_gzipped(
    state, tmp_path, monkeypatch
):
    from muster import revocation  # noqa: PLC0415

    def large(*_args):
        return revocation.Artifact(_LARGE_BODY, None, None)

    monkeypatch.setattr(revocation.Responder, "crl", large)
    monkeypatch.setattr(revocation.Responder, "ocsp", large)
    apk = tmp_path / "agent.apk"
    apk.write_bytes(_LARGE_BODY)
    state.agent_apk = str(apk)
    crl_url = urllib.parse.urlsplit(state.authority.crl_url)
    ocsp_url = urllib.parse.urlsplit(state.authority.ocsp_url)
    gzip = {"Accept-Encoding": "gzip"}

    client = pooled_client(state)
    responses = {
        "application/pkix-crl": client.get(
            crl_url.path or "/",
            headers={**gzip, "host": crl_url.hostname or ""},
        ),
        "application/ocsp-response": client.post(
            ocsp_url.path or "/",
            content=b"\x30\x00",
            headers={
                **gzip,
                "host": ocsp_url.hostname or "",
                "content-type": "application/ocsp-request",
            },
        ),
        "application/vnd.android.package-archive": client.get(
            "/agent.apk", headers=gzip
        ),
    }
    json_route = client.get("/openapi.json", headers=gzip)

    for media_type, response in responses.items():
        assert response.status_code == 200, media_type
        assert response.headers["content-type"] == media_type
        assert response.headers.get("content-encoding") is None, media_type
        assert response.content == _LARGE_BODY, media_type
    assert json_route.status_code == 200
    assert json_route.headers["content-type"] == "application/json"
    assert json_route.headers.get("content-encoding") == "gzip"


def _signed_proof(
    client, key, identity, path="/v1/auth/verify", method="POST", **extra
) -> dict:
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    return _signed_answer(
        key,
        identity.certificate_pem.decode(),
        nonce,
        path=path,
        method=method,
        **extra,
    )


def _assert_revoked_in_pki(client, state, certificate_pem: str, serial: int) -> None:
    parsed = ocsp.load_der_ocsp_response(
        _ask_ocsp(client, state, _ocsp_request_der(state, certificate_pem)).content
    )
    assert parsed.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert parsed.certificate_status == ocsp.OCSPCertStatus.REVOKED

    crl = x509.load_der_x509_crl(_fetch_crl(client, state).content)
    assert serial in [entry.serial_number for entry in crl]


def test_wipe_pending_device_is_refused_everywhere_except_wipe_delivery_and_ack(
    tmp_path,
):
    """Queueing a wipe on a revoked device keeps revocation effective across
    all non-wipe device routes, short-renewal, OCSP, and CRL while still
    allowing wipe delivery on /v1/device/config and acknowledgement on
    /v1/device/wipe."""
    from muster import policy

    state = _revocation_state()
    client, key, identity, key_id_ = _revoked_device(state, tmp_path)
    cert_pem = identity.certificate_pem.decode()
    serial = x509.load_pem_x509_certificate(identity.certificate_pem).serial_number

    # Revoked before wipe: OCSP and CRL report revoked.
    _assert_revoked_in_pki(client, state, cert_pem, serial)

    # Queue wipe over the revoked device.
    assert client.post(
        f"/v1/kith/{key_id_}/wipe", json={"wipe": True}, cookies=ADMIN
    ).status_code == 200

    # Console JSON contract remains mutually exclusive.
    view = client.get(f"/v1/kith/{key_id_}", cookies=ADMIN).json()["device"]
    assert view["revoked_at"] is None
    assert view["wipe_pending_at"] is not None

    # OCSP and CRL still report revoked while wipe is pending.
    _assert_revoked_in_pki(client, state, cert_pem, serial)

    # Non-wipe device routes all return 403 with Cache-Control: no-store.
    refused_requests = [
        ("/v1/auth/verify", {}),
        ("/v1/enroll/renew", {"csr_pem": ""}),
        ("/v1/device/renew", {"csr_pem": ""}),
        ("/v1/device/asset", {"name": "wallpaper.png"}),
        ("/v1/device/diagnostics", {"diagnostics": ["ok"]}),
        ("/v1/device/report", {"steps": [], "packages": []}),
        ("/v1/device/reboot", {}),
    ]
    for path, extra in refused_requests:
        response = client.post(
            path, json=_signed_proof(client, key, identity, path=path, **extra)
        )
        assert response.status_code == 403, f"{path} returned {response.status_code}"
        assert response.headers.get("cache-control") == "no-store", path

    # Arming short renewal is refused with 409 while wipe is pending.
    short_resp = _arm(client, key_id_, lifetime_hours=24)
    assert short_resp.status_code == 409

    # /v1/device/config delivers only the wipe file and suppresses renew_after.
    config_resp = _fetch_config(client, key, identity)
    assert config_resp.status_code == 200
    body = config_resp.json()
    assert set(body["files"]) == {policy.WIPE_FILE}
    assert body["renew_after"] is None

    # /v1/device/wipe acknowledges the wipe and transitions to revoked.
    ack_resp = _acknowledge_wipe(client, key, identity)
    assert ack_resp.status_code == 200
    assert ack_resp.json()["revoked"] is True

    # After acknowledgement, /v1/device/config is refused and PKI stays revoked.
    after_ack = _fetch_config(client, key, identity)
    assert after_ack.status_code == 403
    assert after_ack.headers.get("cache-control") == "no-store"
    _assert_revoked_in_pki(client, state, cert_pem, serial)


def test_calling_off_wipe_on_revoked_device_keeps_pki_revoked(tmp_path):
    """Cancelling a wipe on a previously revoked device restores revoked_at
    and keeps OCSP and CRL reporting the certificate as revoked."""
    state = _revocation_state()
    client, _key, identity, key_id_ = _revoked_device(state, tmp_path)
    cert_pem = identity.certificate_pem.decode()
    serial = x509.load_pem_x509_certificate(identity.certificate_pem).serial_number

    assert client.post(
        f"/v1/kith/{key_id_}/wipe", json={"wipe": True}, cookies=ADMIN
    ).status_code == 200
    _assert_revoked_in_pki(client, state, cert_pem, serial)

    _call_off_wipe(client, key_id_)
    _assert_revoked_in_pki(client, state, cert_pem, serial)


def _instrument_x509_and_ca(monkeypatch) -> dict[str, int]:
    import muster.proof as proof_mod

    counts = {"parse": 0, "validate_ca_chain": 0}
    real_load = x509.load_pem_x509_certificate
    real_validate = proof_mod.validate_ca_chain

    def counting_load(data):
        counts["parse"] += 1
        return real_load(data)

    def counting_validate(certificates, now=None):
        counts["validate_ca_chain"] += 1
        return real_validate(certificates, now=now)

    monkeypatch.setattr(x509, "load_pem_x509_certificate", counting_load)
    monkeypatch.setattr(proof_mod, "validate_ca_chain", counting_validate)
    return counts


@pytest.mark.parametrize("record", [True, False])
def test_device_config_parses_certificate_once_and_skips_ca_revalidation(
    state, tmp_path, monkeypatch, record
):
    """POST /v1/device/config parses the presented PEM once and skips validate_ca_chain."""
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=record)

    counts = _instrument_x509_and_ca(monkeypatch)
    response = _fetch_config(client, key, identity)

    assert response.status_code == 200, response.text
    assert response.headers.get("cache-control") == "no-store"
    assert counts["parse"] == 1
    assert counts["validate_ca_chain"] == 0


def test_enroll_renew_parses_certificate_once_and_skips_ca_revalidation(
    state, monkeypatch
):
    """POST /v1/enroll/renew parses the presented PEM once and skips validate_ca_chain."""
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)

    counts = _instrument_x509_and_ca(monkeypatch)
    response = _renew(client, key, identity)

    assert response.status_code == 201, response.text
    assert response.headers.get("cache-control") == "no-store"
    assert counts["parse"] == 1
    assert counts["validate_ca_chain"] == 0


def test_unparseable_pem_consumes_nonce_and_returns_cert_unreadable(state):
    """Unparseable PEM bytes still consume the issued nonce and return 400 cert-unreadable."""
    client = _proof_client(state)
    nonce = client.post("/v1/auth/challenge").json()["nonce"]
    payload = {
        "nonce": nonce,
        "signature_b64": base64.b64encode(b"ignored-signature").decode(),
        "certificate_pem": "not a valid PEM certificate",
        "proof_version": 2,
    }

    first = client.post("/v1/device/config", json=payload)
    assert first.status_code == 400
    assert first.headers.get("cache-control") == "no-store"
    assert "could not be parsed as pem" in first.json()["detail"].lower()

    replay = client.post("/v1/device/config", json=payload)
    assert replay.status_code == 400
    assert replay.headers.get("cache-control") == "no-store"
    assert "not recognized or was already used" in replay.json()["detail"].lower()


def _assert_bound_relay_config(answer, row, rows):
    assert answer.status_code == 200
    files = answer.json()["files"]
    assert "relay-roster" not in files
    assert files["wifi"] == f"ssid {row['wifi_ssid']}\nsecurity NONE\n"
    own = files["app-config"]
    assert f"listenPort {row['listen_port']}" in own
    assert f"homePort {row['home_port']}" in own
    assert f"relayName {row['name']}" in own
    assert "autoStartRelay true" in own
    assert row["announce_token"] in own
    assert all(other["announce_token"] not in own for other in rows if other != row)


def _assert_relay_binding_waits_for_matching_wifi(client, phone, tmp_path):
    key, identity, phone_id = phone
    wifi_file = tmp_path / f"{phone_id}.wifi"
    wifi_file.unlink()
    missing = _fetch_config(client, key, identity)
    assert missing.status_code == 200
    assert missing.json()["files"] == {"restrictions": ""}
    wifi_file.write_text("ssid another-network\nsecurity NONE\n")
    mismatched = _fetch_config(client, key, identity)
    assert mismatched.status_code == 200
    assert "app-config" not in mismatched.json()["files"]


def _assert_revoked_relay_leaves_router_roster(client, phone, router, rows):
    revoked_key, revoked_identity, revoked_id = phone
    assert client.post(
        f"/v1/kith/{revoked_id}/revoke", json={"revoked": True}, cookies=ADMIN
    ).status_code == 200
    assert _fetch_config(client, revoked_key, revoked_identity).status_code == 403
    router_key, router_identity, _ = router
    after = _fetch_config(client, router_key, router_identity).json()
    assert rows[0]["announce_token"] not in after["files"]["relay-roster"]
    assert rows[1]["announce_token"] in after["files"]["relay-roster"]
    assert _fetch_config(client, router_key, router_identity).json()["revision"] == after["revision"]


def test_proven_relay_policy_serves_only_the_bound_phone_and_router(state, tmp_path):
    from muster import policy

    state.policies = policy.Policies(root=tmp_path)
    (tmp_path / "kith.restrictions").write_text("")
    client = _proof_client(state)
    router_key, router_identity, router_id = _enrolled(state, "router", record=True)
    other_key, other_identity, _ = _enrolled(state, "other", record=True)
    phones = [_enrolled(state, f"relay-{n}", record=True) for n in range(1, 4)]
    rows = [
        {
            "phone": phone_id,
            "router": router_id,
            "name": f"relay-{n}",
            "home_host": "home.example",
            "listen_port": 51999,
            "home_port": 51902,
            "announce_token": f"fixture-announcement-{n:032d}",
            "console_host": "127.0.0.1:9443",
            "wifi_ssid": f"relay-network-{n}",
        }
        for n, (_, _, phone_id) in enumerate(phones, 1)
    ]
    (tmp_path / "zippie-relays.json").write_text(json.dumps(rows))

    for row in rows:
        wifi = f"ssid {row['wifi_ssid']}\nsecurity NONE\n"
        (tmp_path / f"{row['phone']}.wifi").write_text(wifi)

    for (key, identity, _), row in zip(phones, rows, strict=True):
        _assert_bound_relay_config(_fetch_config(client, key, identity), row, rows)

    router_files = _fetch_config(client, router_key, router_identity).json()["files"]
    assert "wifi" not in router_files
    assert [row["name"] for row in json.loads(router_files["relay-roster"])] == [
        row["name"] for row in rows
    ]
    other_files = _fetch_config(client, other_key, other_identity).json()["files"]
    assert other_files == {"restrictions": ""}

    _assert_relay_binding_waits_for_matching_wifi(client, phones[1], tmp_path)
    _assert_revoked_relay_leaves_router_roster(
        client, phones[0], (router_key, router_identity, router_id), rows
    )


def test_relay_pin_follows_the_assigned_console_through_rotation(state, tmp_path):
    """The phone receives one pin per revision, isolated from other devices."""
    from muster import policy

    state.policies = policy.Policies(root=tmp_path)
    (tmp_path / "kith.restrictions").write_text("")
    client = _proof_client(state)
    router_key, router_identity, router_id = _enrolled(state, "router", record=True)
    phone_key, phone_identity, phone_id = _enrolled(state, "relay", record=True)
    other_key, other_identity, _ = _enrolled(state, "other", record=True)
    (tmp_path / f"{phone_id}.wifi").write_text("ssid relay-network\nsecurity NONE\n")
    (tmp_path / f"{phone_id}.app-config").write_text(
        "set app.zippie.companion consoleSpkiSha256 old\n"
        "set app.zippie.companion keepSetting true\n"
    )
    row = {
        "phone": phone_id, "router": router_id, "name": "relay-a",
        "home_host": "home.example", "listen_port": 51999, "home_port": 51902,
        "announce_token": "a" * 40, "console_host": "127.0.0.1:8788",
        "wifi_ssid": "relay-network",
    }
    revisions = set()
    for n in (1, 2):
        pin = base64.b64encode(bytes([n]) * 32).decode()
        row["console_spki_sha256"] = pin
        (tmp_path / "zippie-relays.json").write_text(json.dumps([row]))
        response = _fetch_config(client, phone_key, phone_identity)
        assert response.status_code == 200
        answer = response.json()
        lines = answer["files"]["app-config"].splitlines()
        assert [line for line in lines if "consoleSpkiSha256" in line] == [
            f"set app.zippie.companion consoleSpkiSha256 {pin}"
        ]
        assert "set app.zippie.companion keepSetting true" in lines
        assert pin not in _fetch_config(client, other_key, other_identity).text
        assert pin not in _fetch_config(client, router_key, router_identity).text
        revisions.add(answer["revision"])
    assert len(revisions) == 2

    # A legacy binding leaves the phone's separately assigned trust in place.
    del row["console_spki_sha256"]
    (tmp_path / "zippie-relays.json").write_text(json.dumps([row]))
    config = _fetch_config(client, phone_key, phone_identity).json()["files"]["app-config"]
    assert "set app.zippie.companion consoleSpkiSha256 old" in config.splitlines()


@pytest.mark.parametrize("bad", ["", "not-a-pin", None, 1, "YQ==", "a" * 44])
def test_declared_relay_rejects_malformed_pins(tmp_path, bad):
    """An invalid pin invalidates the entire roster before distribution."""
    from muster import policy

    row = _test_binding(1)
    row["console_spki_sha256"] = bad
    (tmp_path / "zippie-relays.json").write_text(json.dumps([row]))
    with pytest.raises(policy.Unreadable, match="invalid declaration"):
        policy.Policies(root=tmp_path)._relay_declarations()


def _test_binding(index):
    return {
        "phone": str(index) * 64, "router": "d" * 64, "name": f"relay-{index}",
        "home_host": "home.example", "listen_port": 51999, "home_port": 51902,
        "announce_token": str(index) * 40, "console_host": "127.0.0.1:8788",
        "wifi_ssid": "relay-network",
        "console_spki_sha256": base64.b64encode(bytes([index]) * 32).decode(),
    }


def test_phones_on_a_router_need_consistent_trust_and_usable_names(tmp_path):
    """Bindings on a router must agree on trust and pass its name validator."""
    from muster import policy

    registry = policy.Policies(root=tmp_path)
    declaration = tmp_path / "zippie-relays.json"
    first, second = _test_binding(1), _test_binding(2)
    declaration.write_text(json.dumps([first, second]))
    with pytest.raises(policy.Unreadable, match="conflicting"):
        registry._relay_declarations()
    second["console_spki_sha256"] = first["console_spki_sha256"]
    declaration.write_text(json.dumps([first, second]))
    assert len(registry._relay_declarations()) == 2
    second["name"] = "relay-"
    declaration.write_text(json.dumps([first, second]))
    with pytest.raises(policy.Unreadable, match="invalid declaration"):
        registry._relay_declarations()
