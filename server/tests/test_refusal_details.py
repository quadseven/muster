"""Regression tests for plain-language, actionable refusal detail messages."""
from __future__ import annotations

import base64
import datetime as dt

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from muster import standing, telemetry
from muster.api import State, create_app
from muster.ca import Authority
from muster.enroll import MAX_ATTEMPTS, Enrollment, Outcome
from muster.proof import Verdict
from tests.test_api import (
    _ADMIN_PROVIDER,
    ADMIN,
    Clock,
    _csr_pem,
    _device_holding,
    _signed_answer,
)
from tests.test_device_channel import _enrolled, _past_renew_after, _proof_client, _signed


@pytest.fixture()
def state():
    clock = Clock()
    start = dt.datetime.fromtimestamp(clock(), dt.timezone.utc)
    return State(
        enrollment=Enrollment(clock=clock),
        authority=Authority.create("muster test CA", clock=lambda: start),
        sign_in=_ADMIN_PROVIDER.sign_in(),
        telemetry=telemetry.Telemetry(record=True),
    )


def _sign_b64(key, nonce: str) -> str:
    sig = key.sign(nonce.encode(), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(sig).decode()


def _present(client: TestClient, code: str) -> object:
    csr_pem, _key = _csr_pem()
    return client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": csr_pem, "device_name": "handset-test"},
    )


def _admin_client(state: State) -> TestClient:
    client = TestClient(create_app(state))
    client.cookies.update(ADMIN)
    return client


def _assert_present_refusal(
    state: State,
    response,
    *,
    status: int,
    outcome: Outcome,
    guidance: str,
) -> None:
    assert response.status_code == status
    detail = response.json()["detail"]
    assert detail != outcome.value
    assert guidance in detail
    assert f"reason:{outcome.value}" in "\n".join(state.telemetry.sent)


def test_present_unknown_code_returns_actionable_detail_and_tag(state):
    client = _admin_client(state)
    no_code = _present(client, "000000")
    _assert_present_refusal(
        state,
        no_code,
        status=403,
        outcome=Outcome.NO_SUCH_CODE,
        guidance="mint a new one",
    )


def test_present_expired_code_returns_actionable_detail_and_tag(state):
    client = _admin_client(state)
    expired_code = client.post("/v1/enroll/codes", json={"ttl_s": 60}).json()["code"]
    state.enrollment.clock.advance(61)
    expired = _present(client, expired_code)
    _assert_present_refusal(
        state,
        expired,
        status=410,
        outcome=Outcome.CODE_EXPIRED,
        guidance="mint a new code",
    )


def test_present_used_code_returns_actionable_detail_and_tag(state):
    client = _admin_client(state)
    used_code = client.post("/v1/enroll/codes", json={"ttl_s": 60}).json()["code"]
    assert _present(client, used_code).status_code == 202
    reused = _present(client, used_code)
    _assert_present_refusal(
        state,
        reused,
        status=409,
        outcome=Outcome.CODE_USED,
        guidance="mint a new code",
    )


def test_present_too_many_attempts_returns_actionable_detail_and_tag(state):
    client = _admin_client(state)
    locked_code = client.post("/v1/enroll/codes", json={"ttl_s": 60}).json()["code"]
    for _ in range(MAX_ATTEMPTS):
        assert _present(client, "999999").status_code == 403
    locked = _present(client, locked_code)
    _assert_present_refusal(
        state,
        locked,
        status=429,
        outcome=Outcome.TOO_MANY_ATTEMPTS,
        guidance="mint a new code",
    )


def test_vouch_not_pending_and_collect_missing_return_actionable_details(state):
    client = TestClient(create_app(state))
    client.cookies.update(ADMIN)

    vouch = client.post(
        "/v1/enroll/requests/no-such-id/vouch",
        json={"fingerprint": "AAAA-BBBB-CCCC-DDDD"},
    )
    assert vouch.status_code == 404
    assert vouch.json()["detail"] != Outcome.NOT_PENDING.value
    assert "refresh the queue" in vouch.json()["detail"]

    collect = client.get("/v1/enroll/requests/no-such-id/identity")
    assert collect.status_code == 404
    assert collect.json()["detail"] != "no such request"
    assert "new enrollment" in collect.json()["detail"]


def test_verify_proof_distinguishes_unreadable_pem_from_untrusted_ca(state):
    client = _proof_client(state)
    key, _cert_pem = _device_holding(state.authority)

    # Unparseable PEM -> 400 with cert-unreadable verdict tag
    nonce_bad_pem = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    bad_pem = client.post(
        "/v1/auth/verify",
        json={
            "nonce": nonce_bad_pem,
            "signature_b64": _sign_b64(key, nonce_bad_pem),
            "certificate_pem": "not a pem certificate",
        },
    )
    assert bad_pem.status_code == 400
    assert bad_pem.headers["Cache-Control"] == "no-store"
    assert bad_pem.json()["detail"] != Verdict.CERT_UNREADABLE.value
    assert "PEM" in bad_pem.json()["detail"]

    # Valid PEM signed by a different CA -> 401 with cert-not-ours verdict tag
    other_ca = Authority.create(
        "other test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    other_key, other_cert_pem = _device_holding(other_ca)
    nonce_other = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    not_ours = client.post(
        "/v1/auth/verify",
        json=_signed_answer(other_key, other_cert_pem, nonce_other),
    )
    assert not_ours.status_code == 401
    assert not_ours.headers["Cache-Control"] == "no-store"
    assert not_ours.json()["detail"] != Verdict.CERT_NOT_OURS.value
    assert "pairing code" in not_ours.json()["detail"]

    sent = "\n".join(state.telemetry.sent)
    assert "verdict:cert-unreadable" in sent
    assert "verdict:cert-not-ours" in sent


def test_verify_proof_returns_actionable_details_for_nonce_signature_and_expiry(state):
    client = _proof_client(state)
    key, cert_pem = _device_holding(state.authority)

    # NONCE_EXPIRED -> 408
    exp_nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    state.proofs.clock.advance(121)
    expired_nonce = client.post(
        "/v1/auth/verify", json=_signed_answer(key, cert_pem, exp_nonce)
    )
    assert expired_nonce.status_code == 408
    assert expired_nonce.json()["detail"] != Verdict.NONCE_EXPIRED.value
    assert "new challenge" in expired_nonce.json()["detail"]

    # BAD_SIGNATURE -> 401
    wrong_key = ec.generate_private_key(ec.SECP256R1())
    sig_nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    bad_sig = client.post(
        "/v1/auth/verify", json=_signed_answer(wrong_key, cert_pem, sig_nonce)
    )
    assert bad_sig.status_code == 401
    assert bad_sig.json()["detail"] != Verdict.BAD_SIGNATURE.value
    assert "enrolled key" in bad_sig.json()["detail"]

    # CERT_EXPIRED -> 409
    state.proofs.clock.advance(91 * 86_400)
    cert_exp_nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    expired_cert = client.post(
        "/v1/auth/verify", json=_signed_answer(key, cert_pem, cert_exp_nonce)
    )
    assert expired_cert.status_code == 409
    assert expired_cert.json()["detail"] != Verdict.CERT_EXPIRED.value
    assert "renew" in expired_cert.json()["detail"]


def test_invalid_server_ca_chain_returns_503_with_operator_guidance(state):
    client = _proof_client(state)
    key, cert_pem = _device_holding(state.authority)
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]

    # Corrupt the server's CA chain after construction.
    state.proofs.ca_chain = ()
    response = client.post(
        "/v1/auth/verify", json=_signed_answer(key, cert_pem, nonce)
    )
    assert response.status_code == 503
    assert response.headers["Cache-Control"] == "no-store"
    assert "CA" in response.json()["detail"]
    assert "retry" in response.json()["detail"]


def test_unconfigured_proofs_refusals_include_next_steps(state):
    state.proofs = None
    unconfigured = TestClient(create_app(state))
    ch = unconfigured.post("/v1/auth/challenge", json={})
    assert ch.status_code == 503
    assert ch.json()["detail"] != "proofs are not configured"
    assert "configure" in ch.json()["detail"]

    vf = unconfigured.post(
        "/v1/auth/verify",
        json={"nonce": "n", "signature_b64": "", "certificate_pem": ""},
    )
    assert vf.status_code == 503
    assert vf.json()["detail"] == ch.json()["detail"]


def test_non_utf8_certificate_refusal_includes_next_steps(state):
    client = _proof_client(state)
    bad_utf8 = client.post(
        "/v1/auth/verify",
        content=(
            '{"nonce":"n","signature_b64":"c2ln","certificate_pem":"\\ud800"}'
        ).encode(),
        headers={"Content-Type": "application/json"},
    )
    assert bad_utf8.status_code == 400
    assert bad_utf8.json()["detail"] != "certificate is not UTF-8 text"
    assert "UTF-8" in bad_utf8.json()["detail"]
    assert "retry" in bad_utf8.json()["detail"]


def test_missing_csr_on_renewal_includes_next_steps(state, monkeypatch):
    client = _proof_client(state)
    key, identity, _key_id = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)
    no_csr = _signed(client, key, identity, "/v1/enroll/renew")
    assert no_csr.status_code == 400
    assert no_csr.json()["detail"] != "no CSR in this request"
    assert "CSR" in no_csr.json()["detail"]
    assert "retry" in no_csr.json()["detail"]


def test_revoked_device_refusal_includes_readmit_and_reenroll_guidance(state):
    client = _proof_client(state)
    key, identity, key_id = _enrolled(state, record=True)
    assert state.kith.set_revoked(key_id, True)
    revoked = _signed(client, key, identity, "/v1/auth/verify")
    assert revoked.status_code == 403
    assert revoked.json()["detail"] == standing.REVOKED_DETAIL
    assert "readmit" in revoked.json()["detail"]
    assert "re-enroll" in revoked.json()["detail"]
