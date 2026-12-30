"""The device channel at its interface: proof first, honest refusals, never cached.

muster#218 moved the device routes out of api.py into muster/device_channel.py.
The tests in the first half of this file were written against api.py BEFORE the
move and passed there, so they pin behavior the move had to keep: the proof is
checked before any field a route adds, the CRL and OCSP answer by hostname, and
each 503 keeps the sentence that tells a device what its existing state is.

The second half pins what the shared interface added: every refusal on a device
route is uncached, not only the ones a route remembered to mark, and every
device route is registered through that one interface.
"""
from __future__ import annotations

import base64
import hashlib
import urllib.parse

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from muster import kith as kith_store
from muster import standing, telemetry
from muster.api import State, create_app
from muster.ca import Authority
from muster.enroll import Enrollment
from muster.proof import payload_digest, signing_message
from tests.test_api import (
    _ADMIN_PROVIDER,
    DEVICE_PROVEN,
    Clock,
    _enrolled,
    _past_renew_after,
    _policy_root,
    _proof_client,
)


@pytest.fixture()
def state():
    """The same state test_api.py's fixture builds, so its helpers apply."""
    import datetime as dt

    return State(
        enrollment=Enrollment(clock=Clock()),
        authority=Authority.create(
            "muster test CA",
            clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
        ),
        sign_in=_ADMIN_PROVIDER.sign_in(),
        telemetry=telemetry.Telemetry(record=True),
    )


def _signed(client, key, identity, path, **extra):
    """One proven POST to a device route: challenge, sign v2 bound message, send."""
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    digest = payload_digest(extra)
    signature = key.sign(
        signing_message(nonce, "POST", path, digest), ec.ECDSA(hashes.SHA256())
    )
    return client.post(path, json={
        "nonce": nonce,
        "signature_b64": base64.b64encode(signature).decode(),
        "certificate_pem": identity.certificate_pem.decode(),
        "proof_version": 2,
        **extra,
    })


def _csr_pem(key, name="whatever"):
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )


def _unreachable_after(state, monkeypatch, method, calls=1):
    """Let `calls` reads of `method` through, then make the store unreachable.

    The proof reads the kith before a route does, so a store that is down from
    the start answers the proof's 503 and never reaches the route's own.
    """
    real = getattr(state.kith, method)
    seen = {"n": 0}

    def flaky(*args, **kwargs):
        seen["n"] += 1
        if seen["n"] > calls:
            raise kith_store.Unreachable("the kith store cannot be read")
        return real(*args, **kwargs)

    monkeypatch.setattr(state.kith, method, flaky)


def _count(state, line):
    return f"custom.muster.{line}" in state.telemetry.sent


# ---- characterization: these passed against api.py before the move -------


@pytest.mark.parametrize("path", ["/v1/enroll/renew", "/v1/device/renew", "/v1/device/asset"])
def test_a_revoked_device_is_told_it_is_revoked_before_any_field_is_read(state, path):
    """PROOF BEFORE BODY VALIDATION. The route's own fields are defaulted, so
    a revoked device with no CSR or name hears it is revoked, not 422."""
    client = _proof_client(state)
    key, identity, key_id = _enrolled(state, record=True)
    assert state.kith.set_revoked(key_id, True)

    response = _signed(client, key, identity, path)

    assert response.status_code == 403, response.text
    assert response.json()["detail"] == standing.REVOKED_DETAIL
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("path", ["/v1/enroll/renew", "/v1/device/renew", "/v1/device/asset"])
def test_a_caller_with_no_proof_is_refused_by_the_proof_and_not_by_the_schema(
    state, path
):
    client = _proof_client(state)

    response = client.post(path, json={
        "nonce": "a-nonce-nobody-issued",
        "signature_b64": "",
        "certificate_pem": "not a certificate",
    })

    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert detail != "no-such-nonce"
    assert "new challenge" in detail
    assert response.headers["Cache-Control"] == "no-store"


def test_the_crl_and_ocsp_answer_on_their_own_hostnames_and_nowhere_else(state):
    client = TestClient(create_app(state))
    crl_host = urllib.parse.urlsplit(state.authority.crl_url).hostname
    ocsp_host = urllib.parse.urlsplit(state.authority.ocsp_url).hostname

    crl = client.get("/", headers={"Host": crl_host})
    console_root = client.get("/")
    ocsp = client.post(
        "/", content=b"", headers={"Host": ocsp_host,
                                   "Content-Type": "application/ocsp-request"}
    )

    assert crl.headers["content-type"] == "application/pkix-crl"
    assert console_root.headers["content-type"].startswith("text/html")
    assert ocsp.headers["content-type"] == "application/ocsp-response"
    assert client.post("/", content=b"").headers["content-type"] != (
        "application/ocsp-response"
    )


@pytest.mark.parametrize("method,path", sorted(DEVICE_PROVEN))
def test_a_refused_proof_is_uncached_on_every_device_route(state, method, path):
    client = _proof_client(state)

    response = client.request(method, path, json={
        "nonce": "a-nonce-nobody-issued",
        "signature_b64": "not base64!!",
        "certificate_pem": "x",
        "diagnostics": [],
        "steps": [],
        "packages": [],
    })

    assert response.status_code == 400, response.text
    assert response.headers["Cache-Control"] == "no-store"


def test_an_unreachable_store_during_the_proof_keeps_its_explanation(
    state, monkeypatch
):
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)
    _unreachable_after(state, monkeypatch, "member", calls=0)

    response = _signed(client, key, identity, "/v1/device/config")

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "the kith store is unreachable, so this device cannot be confirmed as "
        "still enrolled. Retry."
    )
    assert response.headers["Cache-Control"] == "no-store"
    assert _count(state, "proof.revocation.unreachable:1|c")


def test_config_with_no_policy_source_keeps_its_explanation(state):
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)

    response = _signed(client, key, identity, "/v1/device/config")

    assert response.status_code == 503
    assert response.json()["detail"].endswith(
        " Retry - this device's existing configuration is unaffected and stays "
        "in force."
    )
    assert response.headers["Cache-Control"] == "no-store"
    assert _count(state, "device.config.refused:1|c|#reason:no-source")


def test_a_report_the_store_cannot_keep_keeps_its_explanation(state, monkeypatch):
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)

    def down(*_args, **_kwargs):
        raise kith_store.Unreachable("the kith store cannot be written")

    monkeypatch.setattr(state.kith, "reported", down)

    response = _signed(
        client, key, identity, "/v1/device/report", steps=[], packages=[]
    )

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "the kith store cannot be written. The report was not kept; send the "
        "next one."
    )
    assert response.headers["Cache-Control"] == "no-store"
    assert _count(state, "device.report.refused:1|c|#reason:unreachable")


@pytest.mark.parametrize("path,noun,arm,write_method", [
    ("/v1/device/wipe", "wipe", "set_wipe_pending", "acknowledged_wipe"),
    ("/v1/device/reboot", "reboot", "set_reboot_requested", "acknowledged_reboot"),
])
def test_an_acknowledgement_the_store_cannot_record_keeps_its_explanation(
    state, monkeypatch, path, noun, arm, write_method
):
    client = _proof_client(state)
    key, identity, key_id = _enrolled(state, record=True)
    assert getattr(state.kith, arm)(key_id, True)
    _unreachable_after(state, monkeypatch, write_method, calls=0)

    response = _signed(client, key, identity, path)

    assert response.status_code == 503
    assert response.json()["detail"] == (
        f"the kith store cannot be read. The device is unaffected: nothing has "
        f"acted on the {noun} instruction, whichever state it turns out to be in."
    )
    assert response.headers["Cache-Control"] == "no-store"
    assert _count(state, "kith.read.refused:1|c")


@pytest.mark.parametrize("path", ["/v1/enroll/renew", "/v1/device/renew"])
def test_a_renewal_the_store_cannot_confirm_keeps_its_explanation(
    state, monkeypatch, path
):
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=False)
    _unreachable_after(state, monkeypatch, "member")

    response = _signed(client, key, identity, path, csr_pem=_csr_pem(key))

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "the kith store is unreachable, so this device cannot be confirmed as "
        "enrolled. Retry."
    )
    assert response.headers["Cache-Control"] == "no-store"


def test_a_renewal_the_store_cannot_space_keeps_its_explanation(state, monkeypatch):
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)
    _past_renew_after(state, monkeypatch, identity)
    _unreachable_after(state, monkeypatch, "latest_issued", calls=0)

    response = _signed(
        client, key, identity, "/v1/enroll/renew", csr_pem=_csr_pem(key)
    )

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "the kith store is unreachable, so muster cannot tell when this device "
        "last renewed. Retry."
    )
    assert response.headers["Cache-Control"] == "no-store"


def test_an_asset_with_no_store_keeps_its_explanation(state):
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)

    response = _signed(client, key, identity, "/v1/device/asset", name="wall.png")

    assert response.status_code == 503
    assert response.json()["detail"]
    assert response.headers["Cache-Control"] == "no-store"
    assert _count(state, "device.asset.refused:1|c|#reason:no-source")


# ---- what the shared interface adds (muster#218) ------------------------


def test_every_device_route_is_registered_through_the_device_channel(state):
    """ONE INTERFACE, NOT A HABIT. A device route registered any other way
    would have to remember no-store on its own refusals again."""
    from muster import device_channel

    app = create_app(state)
    registered = {
        (method, route.path): route
        for route in app.routes
        for method in getattr(route, "methods", set())
    }
    for method, path in sorted(DEVICE_PROVEN | {("POST", "/v1/auth/verify")}):
        route = registered[(method, path)]
        assert isinstance(route, device_channel.UncachedRoute), (method, path)
        assert route.endpoint.__module__ == "muster.device_channel", (method, path)


@pytest.mark.parametrize("method,path", sorted(DEVICE_PROVEN))
def test_a_body_the_schema_refuses_is_uncached_too(state, method, path):
    client = _proof_client(state)

    response = client.request(method, path)

    assert response.status_code == 422
    assert response.headers["Cache-Control"] == "no-store"


def test_a_route_refusal_after_the_proof_is_uncached(state):
    """Refusals a route raises for its own reasons, which used to go out with
    no cache header because each route marked only the ones it remembered."""
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)
    stranger = ec.generate_private_key(ec.SECP256R1())

    answers = [
        _signed(client, key, identity, "/v1/device/diagnostics",
                diagnostics=["x" * 100_000]),
        _signed(client, key, identity, "/v1/device/diagnostics", diagnostics=["a"]),
        _signed(client, key, identity, "/v1/device/diagnostics", diagnostics=["b"]),
        _signed(client, key, identity, "/v1/device/report", steps=[], packages=[]),
        _signed(client, key, identity, "/v1/device/report", steps=[], packages=[]),
        _signed(client, key, identity, "/v1/enroll/renew"),
        _signed(client, key, identity, "/v1/enroll/renew",
                csr_pem=_csr_pem(stranger)),
        _signed(client, key, identity, "/v1/enroll/renew", csr_pem=_csr_pem(key)),
    ]

    assert [a.status_code for a in answers] == [413, 202, 429, 202, 429, 400, 403, 409]
    assert answers[2].headers["Retry-After"] == "60"
    for answer in answers:
        assert answer.headers["Cache-Control"] == "no-store", answer.text


def test_oversized_device_report_does_not_burn_rate_limit_slot(state):
    """An oversized report returns 413 before taking the 60-second slot, so an
    immediate valid retry returns 202."""
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)

    oversized_steps = [
        {"name": f"step-{i}", "outcome": "ok", "concerns": ["x" * 240] * 4}
        for i in range(32)
    ]
    refused = _signed(
        client,
        key,
        identity,
        "/v1/device/report",
        steps=oversized_steps,
        packages=[],
    )
    assert refused.status_code == 413, refused.text

    retry = _signed(
        client,
        key,
        identity,
        "/v1/device/report",
        steps=[{"name": "step-0", "outcome": "ok", "concerns": []}],
        packages=[],
    )
    assert retry.status_code == 202, retry.text


def test_the_refusal_helper_maps_an_outage_to_an_uncached_503(state):
    from fastapi import HTTPException

    from muster import device_channel

    outage = kith_store.Unreachable("the kith store cannot be read")
    with pytest.raises(HTTPException) as refused:
        with device_channel.refusing(
            state,
            kith_store.Unreachable,
            detail=lambda exc: f"{exc}. Nothing changed.",
            counter="kith.read.refused",
            event="muster cannot say",
            key_id="k",
        ):
            raise outage

    assert refused.value.status_code == 503
    assert refused.value.detail == "the kith store cannot be read. Nothing changed."
    assert refused.value.headers == {"Cache-Control": "no-store"}
    assert refused.value.__cause__ is outage
    assert _count(state, "kith.read.refused:1|c")


@pytest.mark.parametrize("route", [
    "/v1/device/config",
    "/v1/device/wipe",
    "/v1/device/reboot",
    "/v1/enroll/renew",
    "/v1/device/renew",
])
def test_device_routes_query_member_once_per_enrolled_request(
    state, tmp_path, monkeypatch, route
):
    """`_proven_device` returns the member it already read so routes do not re-query."""
    state.policies = _policy_root(tmp_path)
    (tmp_path / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    client = _proof_client(state)
    key, identity, key_id = _enrolled(state, record=True)
    if route == "/v1/device/wipe":
        assert state.kith.set_wipe_pending(key_id, True)
    elif route == "/v1/device/reboot":
        assert state.kith.set_reboot_requested(key_id, True)
    elif route in ("/v1/enroll/renew", "/v1/device/renew"):
        _past_renew_after(state, monkeypatch, identity)

    real_member = state.kith.member
    member_calls = 0

    def counting_member(target_key_id):
        nonlocal member_calls
        member_calls += 1
        return real_member(target_key_id)

    monkeypatch.setattr(state.kith, "member", counting_member)

    extra = (
        {"csr_pem": _csr_pem(key)}
        if route in ("/v1/enroll/renew", "/v1/device/renew")
        else {}
    )
    response = _signed(client, key, identity, route, **extra)

    expected_status = 201 if route in ("/v1/enroll/renew", "/v1/device/renew") else 200
    assert response.status_code == expected_status, response.text
    assert member_calls == 1, f"{route} issued {member_calls} state.kith.member calls"


def test_renewal_recovers_unrecorded_certificate_with_fallback_member_read(
    state, monkeypatch
):
    """When `_proven_device` sees no row and queues `_record_presented`, renewal drains it."""
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=False)
    _past_renew_after(state, monkeypatch, identity)

    real_member = state.kith.member
    member_calls = 0

    def counting_member(target_key_id):
        nonlocal member_calls
        member_calls += 1
        return real_member(target_key_id)

    monkeypatch.setattr(state.kith, "member", counting_member)

    response = _signed(client, key, identity, "/v1/enroll/renew", csr_pem=_csr_pem(key))

    assert response.status_code == 201, response.text
    assert member_calls == 2


def test_proof_signed_for_verify_cannot_be_replayed_to_config_or_asset(state, tmp_path):
    """A v2 proof signed for /v1/auth/verify is refused on /v1/device/config and /v1/device/asset."""
    from muster import assets as asset_store
    from muster import policy

    state.policies = policy.Policies(root=_policy_root(tmp_path))
    assets_dir = tmp_path / "assets"
    assets_dir.mkdir()
    (assets_dir / "wallpaper.png").write_bytes(b"png-bytes")
    state.assets = asset_store.Assets(root=assets_dir)
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)

    for target_path, extra in (
        ("/v1/device/config", {}),
        ("/v1/device/asset", {"name": "wallpaper.png"}),
    ):
        nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
        digest = payload_digest(extra)
        signature = key.sign(
            signing_message(nonce, "POST", "/v1/auth/verify", digest),
            ec.ECDSA(hashes.SHA256()),
        )
        response = client.post(
            target_path,
            json={
                "nonce": nonce,
                "signature_b64": base64.b64encode(signature).decode(),
                "certificate_pem": identity.certificate_pem.decode(),
                "proof_version": 2,
                **extra,
            },
        )
        assert response.status_code == 401, response.text
        assert response.headers["Cache-Control"] == "no-store"
        assert _count(state, "proof.refused:1|c|#verdict:bad-signature")


APK = b"0123456789"


@pytest.fixture
def ask_from(state, tmp_path):
    """Ask for a stored asset of ten bytes, as an enrolled device, with these fields."""
    from muster import assets as asset_store

    (tmp_path / "agent.apk").write_bytes(APK)
    state.assets = asset_store.Assets(root=tmp_path)
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)
    return lambda **fields: _signed(
        client, key, identity, "/v1/device/asset", name="agent.apk", **fields
    )


def test_a_device_gets_the_rest_of_an_asset_from_the_byte_it_names(ask_from):
    """A phone on a line that breaks keeps what came and asks for the rest (muster#416)."""
    rest = ask_from(start=7)
    assert (rest.status_code, rest.content) == (206, b"789")
    assert rest.headers["content-range"] == "bytes 7-9/10"
    assert rest.headers["cache-control"] == "no-store"
    # Of the whole file: a digest of the rest would help nobody check anything.
    assert rest.headers["x-muster-digest"] == hashlib.sha256(APK).hexdigest()


def test_a_start_behind_the_end_of_an_asset_is_refused_by_name(ask_from):
    for start in (10, 11, 10**30):
        refused = ask_from(start=start)
        assert refused.status_code == 416
        assert refused.json()["detail"] == "start is behind the end of the asset"
        assert refused.headers["content-range"] == "bytes */10"
        assert refused.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("start", [-1, True, 1.5, "7", [7]])
def test_a_start_that_is_not_a_byte_number_is_refused_after_the_proof(ask_from, state, start):
    refused = ask_from(start=start)
    assert (refused.status_code, refused.json()["detail"]) == (422, "start must be a byte number")

    stranger = {"nonce": "x", "signature_b64": "x", "certificate_pem": "x", "name": "agent.apk"}
    client = _proof_client(state)
    plain, odd = (
        client.post("/v1/device/asset", json=body) for body in (stranger, {**stranger, "start": start})
    )
    assert (odd.status_code, odd.text) == (plain.status_code, plain.text)
    assert "start" not in odd.text


def test_an_agent_that_names_no_start_gets_the_whole_asset(ask_from):
    for whole in (ask_from(), ask_from(start=0), ask_from(start=None)):
        assert (whole.status_code, whole.content) == (200, APK)
        assert "content-range" not in whole.headers


def test_the_log_says_which_part_of_an_asset_a_device_took(ask_from, monkeypatch):
    """The proof on a real phone is read from these lines: the first try's and the second's."""
    from muster import device_channel

    said = []
    monkeypatch.setattr(
        device_channel.telemetry, "event", lambda message, **facts: said.append((message, facts))
    )
    ask_from(start=7)
    [facts] = [facts for message, facts in said if message == "device asset served"]
    assert (facts["start"], facts["bytes"], facts["size"]) == (7, 3, 10)


def test_tampered_asset_name_is_refused_as_bad_signature(state, tmp_path):
    """Altering an unsigned payload field invalidates the v2 proof signature."""
    from muster import assets as asset_store

    assets_dir = tmp_path / "assets"
    assets_dir.mkdir()
    (assets_dir / "wallpaper.png").write_bytes(b"png-bytes")
    (assets_dir / "other.apk").write_bytes(b"apk-bytes")
    state.assets = asset_store.Assets(root=assets_dir)
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)

    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    signed_digest = payload_digest({"name": "wallpaper.png"})
    signature = key.sign(
        signing_message(nonce, "POST", "/v1/device/asset", signed_digest),
        ec.ECDSA(hashes.SHA256()),
    )
    response = client.post(
        "/v1/device/asset",
        json={
            "nonce": nonce,
            "signature_b64": base64.b64encode(signature).decode(),
            "certificate_pem": identity.certificate_pem.decode(),
            "proof_version": 2,
            "name": "other.apk",
        },
    )

    assert response.status_code == 401, response.text
    assert response.headers["Cache-Control"] == "no-store"
    assert _count(state, "proof.refused:1|c|#verdict:bad-signature")


def test_legacy_unbound_proof_requires_rollout_flag(state):
    """A v1 bare-nonce proof is rejected by default and counted when allowed."""
    client = _proof_client(state)
    key, identity, _ = _enrolled(state, record=True)

    def send_legacy():
        nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
        sig = key.sign(nonce.encode(), ec.ECDSA(hashes.SHA256()))
        return client.post(
            "/v1/auth/verify",
            json={
                "nonce": nonce,
                "signature_b64": base64.b64encode(sig).decode(),
                "certificate_pem": identity.certificate_pem.decode(),
            },
        )

    refused = send_legacy()
    assert refused.status_code == 401, refused.text
    assert refused.headers["Cache-Control"] == "no-store"
    assert _count(state, "proof.refused:1|c|#verdict:bad-signature")
    assert not _count(state, "proof.legacy_unbound:1|c")

    state.proofs.allow_legacy_unbound = True
    allowed = send_legacy()
    assert allowed.status_code == 200, allowed.text
    assert allowed.json() == {"verdict": "ok"}
    assert _count(state, "proof.legacy_unbound:1|c")


_DEEP_JSON_ARRAY = b"[" * 10_000 + b"]" * 10_000
_DEEP_JSON_OBJECT = b'{"a":' * 10_000 + b"1" + b"}" * 10_000
_ALL_DEVICE_POST_ROUTES = (
    "/v1/auth/challenge",
    "/v1/auth/verify",
    "/v1/device/config",
    "/v1/device/asset",
    "/v1/device/diagnostics",
    "/v1/device/report",
    "/v1/device/renew",
    "/v1/enroll/renew",
    "/v1/device/wipe",
    "/v1/device/reboot",
)


@pytest.mark.parametrize(
    "raw_body",
    [_DEEP_JSON_ARRAY, _DEEP_JSON_OBJECT],
    ids=["deep-array", "deep-object"],
)
def test_extract_proof_binding_handles_deeply_nested_json(raw_body):
    from muster.device_channel import _extract_proof_binding

    assert _extract_proof_binding(raw_body) == (None, None)


def test_extract_proof_binding_handles_payload_digest_recursion_error(monkeypatch):
    from muster import device_channel

    def explode(_parsed):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(device_channel, "payload_digest", explode)

    assert device_channel._extract_proof_binding(b'{"proof_version": 2}') == (None, 2)


@pytest.mark.parametrize("path", _ALL_DEVICE_POST_ROUTES)
def test_deeply_nested_json_never_returns_500_and_sets_no_store(state, path):
    client = _proof_client(state)

    response = client.post(
        path,
        content=_DEEP_JSON_ARRAY,
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code != 500, response.text
    assert response.headers["Cache-Control"] == "no-store"
    if path == "/v1/auth/challenge":
        assert response.status_code == 201, response.text
    else:
        assert response.status_code == 400, response.text
        assert response.json()["code"] == "bad-request"
