"""Tests for the shared JSON error envelope and central HTTP secret scrubbing."""
from __future__ import annotations

import datetime as dt

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from muster import errors, telemetry
from muster.errors import scrub_error_text, scrub_error_value
from muster.api import State, create_app
from muster.ca import Authority
from muster.enroll import Enrollment
from tests.test_api import _ADMIN_PROVIDER, ADMIN, Clock, _csr_pem
from tests.test_device_channel import _enrolled, _proof_client, _signed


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


@pytest.mark.parametrize(
    "message",
    [
        "a | b",
        "enrollment request was not found or was already collected; start a new enrollment",
        "certificate was not issued by this muster CA; enroll this device with a pairing code",
        "muster refuses a shared wifi file: it holds a passphrase",
        "no such device",
    ],
)
def test_scrub_error_text_leaves_ordinary_operator_prose_unchanged(message):
    """Ordinary error prose — including bare pipes, 'file:', and 'pairing code' —
    must come back unchanged so scrubbing never mangles operator guidance."""
    assert scrub_error_text(message) == message


@pytest.mark.parametrize(
    "value",
    [
        "a | b",
        "no such device",
        ["body", "device_name", "a | b"],
        {"loc": ["body", "device_name"], "msg": "Field required", "type": "missing"},
    ],
)
def test_scrub_error_value_leaves_ordinary_values_unchanged(value):
    """Ordinary text, lists, and dicts without `_NEVER_LOG` keys come back unchanged."""
    assert scrub_error_value(value) == value


@pytest.mark.parametrize(
    ("raw", "leaked"),
    [
        ("bad pairing_code=987654", "987654"),
        ("rejected pairing_code: 987654", "987654"),
        ("failed admin_token=adm-tok-999", "adm-tok-999"),
        ("leak announceToken=ann-tok-111", "ann-tok-111"),
        ("leak ddClientToken: dd-tok-222", "dd-tok-222"),
        ("auth header Bearer eyJhbGciOiJub25lIn0.secret", "eyJhbGciOiJub25lIn0"),
        ("dsn https://dbuser:dbpass99@db.invalid/muster", "dbpass99"),
        ("key -----BEGIN PRIVATE KEY-----MIIEvgIBADAN", "MIIEvgIBADAN"),
        ("csr -----BEGIN CERTIFICATE REQUEST-----MIICvDCCA", "MIICvDCCA"),
        ('json {"code": "654321"}', "654321"),
        ("assign code=654321", "654321"),
        ("assign config=super-managed-val", "super-managed-val"),
    ],
)
def test_scrub_error_text_redacts_credentials_and_never_log_patterns(raw, leaked):
    scrubbed = errors.scrub_error_text(raw)
    assert leaked not in scrubbed
    assert "[REDACTED" in scrubbed


@pytest.mark.parametrize(
    ("hostile", "expected"),
    [
        # Source: telemetry.sanitize_diagnostic maps each non-printable char to one space.
        ("a\x1b[31m\nb\x00c", "a [31m b c"),
        # Source: sendable() escapes a lone surrogate so the body stays valid UTF-8.
        ("x \ud800 y", "x \\ud800 y"),
    ],
)
def test_scrub_error_text_neutralises_control_characters_and_surrogates(hostile, expected):
    """Hostile input is stripped of control characters and made UTF-8 safe."""
    assert scrub_error_text(hostile) == expected
    scrub_error_text(hostile).encode("utf-8")


def test_scrub_error_value_strips_control_characters_and_drops_secret_keys():
    # Source: same printable-only rule as above; `pairing_code` is in telemetry._NEVER_LOG.
    assert scrub_error_value({"pairing_code": "1", "k": "a\x00b"}) == {"k": "a b"}


def test_scrub_error_value_drops_never_log_keys_and_preserves_safe_fields():
    raw = {
        "loc": ["body", "device_name"],
        "msg": "Field required",
        "pairing_code": "123456",
        "announceToken": "tok-abc",
        "files": {"app-config": "write-token-xyz"},
    }
    cleaned = errors.scrub_error_value(raw)
    assert cleaned == {"loc": ["body", "device_name"], "msg": "Field required"}


def test_central_http_handler_scrubs_secrets_from_route_exceptions(state):
    app = create_app(state)

    @app.get("/_test/leak")
    def _leaky_route():
        raise HTTPException(
            status_code=500,
            detail=(
                "upstream failed with Bearer top-secret-bearer "
                "and pairing_code=445566 and https://u:p99@db.invalid/x"
            ),
        )

    client = TestClient(app)
    response = client.get("/_test/leak")
    body = response.json()
    assert response.status_code == 500
    assert body["code"] == "internal-error"
    assert body["retryable"] is False
    for leaked in ("top-secret-bearer", "445566", "p99"):
        assert leaked not in response.text


def test_enrollment_and_admin_errors_carry_closed_set_codes(state):
    client = TestClient(create_app(state))

    unauth = client.get("/v1/enroll/requests")
    assert unauth.status_code == 401
    assert unauth.json()["code"] == "admin-sign-in-required"
    assert unauth.json()["retryable"] is False

    csr_pem, _key = _csr_pem()
    wrong_code = client.post(
        "/v1/enroll/requests",
        json={"code": "000000", "csr_pem": csr_pem, "device_name": "pixel-test"},
    )
    assert wrong_code.status_code == 403
    assert wrong_code.json()["code"] == "no-such-code"
    assert isinstance(wrong_code.json()["detail"], str)

    missing_route = client.get("/v1/does-not-exist")
    assert missing_route.status_code == 404
    assert missing_route.json()["code"] == "not-found"


def test_422_and_middleware_errors_carry_structured_envelope(state):
    client = TestClient(create_app(state))

    bad_422 = client.post("/v1/enroll/requests", json={"code": ["secret-9911"]})
    body_422 = bad_422.json()
    assert bad_422.status_code == 422
    assert body_422["code"] == "validation-error"
    assert body_422["retryable"] is False
    assert "secret-9911" not in bad_422.text

    cross_origin = client.post(
        "/v1/enroll/codes",
        json={"ttl_s": 60},
        cookies=ADMIN,
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert cross_origin.status_code == 403
    assert cross_origin.json()["code"] == "cross-origin-refused"

    too_large = client.post(
        "/v1/enroll/requests",
        content=b"x" * 16,
        headers={"Content-Length": str(300 * 1024), "Content-Type": "application/json"},
    )
    assert too_large.status_code == 413
    assert too_large.json()["code"] == "payload-too-large"


def test_device_channel_errors_preserve_no_store_and_emit_codes(state):
    client = _proof_client(state)
    key, identity, key_id = _enrolled(state, record=True)
    assert state.kith.set_revoked(key_id, True)

    revoked = _signed(client, key, identity, "/v1/auth/verify")
    assert revoked.status_code == 403
    assert revoked.headers["Cache-Control"] == "no-store"
    assert revoked.json()["code"] == "device-revoked"
    assert revoked.json()["retryable"] is False

    state.proofs = None
    unconfigured = TestClient(create_app(state))
    down = unconfigured.post("/v1/auth/challenge", json={})
    assert down.status_code == 503
    assert down.headers["Cache-Control"] == "no-store"
    assert down.json()["code"] == "service-unavailable"
    assert down.json()["retryable"] is True


def test_docs_disabled_and_openapi_valid(state):
    client = TestClient(create_app(state))
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    spec = client.get("/openapi.json")
    assert spec.status_code == 200
    assert spec.json()["info"]["title"] == "muster"


def test_unhandled_route_exception_returns_json_500_without_leaking_message(state):
    app = create_app(state)

    @app.get("/_test/boom")
    def _boom_route():
        raise RuntimeError(
            "unexpected failure with secret-token-xyz and pairing_code=998877"
        )

    client = TestClient(app, raise_server_exceptions=False)
    response = client.get("/_test/boom")
    assert response.status_code == 500
    assert response.headers["content-type"].startswith("application/json")
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json() == {
        "code": "internal-error",
        "detail": "internal server error",
        "retryable": False,
    }
    for leaked in ("secret-token-xyz", "998877", "RuntimeError"):
        assert leaked not in response.text


def test_unhandled_route_exception_preserves_server_error_reraise(state):
    app = create_app(state)

    @app.get("/_test/boom")
    def _boom_route():
        raise RuntimeError("boom")

    client = TestClient(app)
    with pytest.raises(RuntimeError, match="boom"):
        client.get("/_test/boom")
