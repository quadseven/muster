"""Tests for JSON UTF-8 surrogate validation, route control-char checks,
provisioning QR input ordering, and Postgres UnicodeEncodeError classification."""
from __future__ import annotations

import datetime as dt
import json

import pytest
from fastapi.testclient import TestClient

from muster import assets, kith as kith_store, routes_agent, telemetry, validation
from muster.api import State, create_app
from muster.ca import Authority
from muster.enroll import Enrollment
from muster.kith import Kith, MemoryRecords, PostgresRecords
from tests.test_api import _ADMIN_PROVIDER, ADMIN, Clock, _published
from tests.test_device_channel import _enrolled, _proof_client, _signed
from tests.test_kith import FakeConnection, a_certificate, a_device


def _make_state(*, kith: Kith | None = None, tmp_path=None) -> State:
    clock = Clock()
    start = dt.datetime.fromtimestamp(clock(), dt.timezone.utc)
    asset_store = None
    if tmp_path is not None:
        asset_dir = tmp_path / "assets"
        asset_dir.mkdir(exist_ok=True)
        asset_store = assets.Assets(root=asset_dir)
    return State(
        enrollment=Enrollment(clock=clock),
        authority=Authority.create("muster test CA", clock=lambda: start),
        sign_in=_ADMIN_PROVIDER.sign_in(),
        kith=kith if kith is not None else Kith(MemoryRecords()),
        assets=asset_store,
        telemetry=telemetry.Telemetry(record=True),
    )


def _assert_surrogate_400(response, omitted_text: str = "") -> None:
    assert response.status_code == 400, response.text
    assert response.headers["Cache-Control"] == "no-store"
    body = response.json()
    assert body["code"] == "malformed-request"
    assert body["retryable"] is False
    assert "UTF-8" in body["detail"]
    if omitted_text:
        assert omitted_text not in response.text


# ---- unit tests: contains_lone_surrogate & reject_control_and_surrogate_chars


@pytest.mark.parametrize(
    "value",
    [
        "plain device name",
        "cafe\u0301 \u4e2d\u6587 \U0001f600",
        {"name": "kitchen-tablet", "tags": ["a", "b", 1, True, None]},
        json.loads('{"emoji": "\\ud83d\\ude00"}'),
    ],
)
def test_contains_lone_surrogate_returns_false_for_valid_utf8(value):
    assert validation.contains_lone_surrogate(value) is False


@pytest.mark.parametrize(
    "value",
    [
        "\ud800",
        "\udfff",
        ["ok", {"nested": "prefix-\ud800-suffix"}],
        {"bad-\udc00-key": "ok"},
    ],
)
def test_contains_lone_surrogate_detects_surrogates_recursively(value):
    assert validation.contains_lone_surrogate(value) is True


@pytest.mark.parametrize("text", ["", "Kitchen Tablet", "2026-08-05", "AP2A.240805.005"])
def test_reject_control_and_surrogate_chars_accepts_ordinary_text(text):
    validation.reject_control_and_surrogate_chars(text, "field")


@pytest.mark.parametrize("bad", ["a\x00b", "a\nb", "a\x1b[31mb", "a\u009bb", "a\ud800b"])
def test_reject_control_and_surrogate_chars_rejects_control_and_surrogates(bad):
    with pytest.raises(ValueError):
        validation.reject_control_and_surrogate_chars(bad, "field")


# ---- all four endpoints reject lone UTF-16 surrogates with 400 ---------------


def test_kith_name_rejects_lone_surrogate_and_keeps_kith_reads_healthy():
    state = _make_state()
    _key, _identity, dev_key_id = _enrolled(state, record=True)
    client = TestClient(create_app(state), raise_server_exceptions=False)

    res = client.post(
        f"/v1/kith/{dev_key_id}/name",
        content=b'{"name": "secret-label-\\ud800"}',
        headers={"Content-Type": "application/json"},
        cookies=ADMIN,
    )
    _assert_surrogate_400(res, omitted_text="secret-label-")

    roll = client.get("/v1/kith", cookies=ADMIN)
    assert roll.status_code == 200
    detail = client.get(f"/v1/kith/{dev_key_id}", cookies=ADMIN)
    assert detail.status_code == 200
    assert detail.json()["device"]["admin_name"] is None


def test_device_diagnostics_rejects_lone_surrogate_with_400():
    state = _make_state()
    client = _proof_client(state)
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    raw = (
        '{"nonce": %s, "signature_b64": "AAAA", "certificate_pem": "PEM",'
        ' "diagnostics": ["diag-secret-\\ud800"]}' % json.dumps(nonce)
    ).encode()

    res = client.post(
        "/v1/device/diagnostics",
        content=raw,
        headers={"Content-Type": "application/json"},
    )
    _assert_surrogate_400(res, omitted_text="diag-secret-")


def test_device_report_rejects_lone_surrogate_and_keeps_kith_reads_healthy():
    state = _make_state()
    _key, _identity, dev_key_id = _enrolled(state, record=True)
    client = _proof_client(state)
    nonce = client.post("/v1/auth/challenge", json={}).json()["nonce"]
    raw = (
        '{"nonce": %s, "signature_b64": "AAAA", "certificate_pem": "PEM",'
        ' "steps": [], "packages": [], "security_patch": "2026-08-\\ud800",'
        ' "build_id": "AP2A"}' % json.dumps(nonce)
    ).encode()

    res = client.post(
        "/v1/device/report",
        content=raw,
        headers={"Content-Type": "application/json"},
    )
    _assert_surrogate_400(res, omitted_text="2026-08-")

    roll = client.get("/v1/kith", cookies=ADMIN)
    assert roll.status_code == 200
    detail = client.get(f"/v1/kith/{dev_key_id}", cookies=ADMIN)
    assert detail.status_code == 200
    assert detail.json()["report"] is None


@pytest.mark.parametrize("field", ["wifi_ssid", "wifi_security", "wifi_password"])
def test_provision_qr_rejects_lone_surrogate_and_mints_zero_codes(tmp_path, field):
    state = _make_state(tmp_path=tmp_path)
    client, _apk = _published(state, tmp_path)
    before = len(state.enrollment.store.list_codes())
    raw = (
        '{"hands_free": true, "%s": "wifi-secret-\\ud800"}' % field
    ).encode()

    res = client.post(
        "/v1/provision/qr",
        content=raw,
        headers={"Content-Type": "application/json"},
        cookies=ADMIN,
    )
    _assert_surrogate_400(res, omitted_text="wifi-secret-")
    assert len(state.enrollment.store.list_codes()) == before


def test_provision_qr_helper_validates_wifi_and_role_before_minting(tmp_path):
    state = _make_state(tmp_path=tmp_path)
    _client, apk = _published(state, tmp_path)

    with pytest.raises(ValueError):
        routes_agent._provision_qr(
            state, apk, hands_free=True, wifi_ssid="home\x00net"
        )
    with pytest.raises(ValueError):
        routes_agent._provision_qr(
            state, apk, hands_free=True, wifi_security="WPA\ud800"
        )
    with pytest.raises(ValueError):
        routes_agent._provision_qr(
            state, apk, hands_free=True, role="../escape"
        )

    assert state.enrollment.store.list_codes() == []


# ---- NUL byte and control-character checks on routes -------------------------


@pytest.mark.parametrize("bad_name", ["\x00", "phone\x00one", "phone\x1b[31m", "phone\u009b"])
def test_set_device_name_rejects_nul_and_control_chars(bad_name):
    state = _make_state()
    _key, _identity, dev_key_id = _enrolled(state, record=True)
    client = TestClient(create_app(state), raise_server_exceptions=False)

    res = client.post(
        f"/v1/kith/{dev_key_id}/name",
        json={"name": bad_name},
        cookies=ADMIN,
    )
    assert res.status_code == 400, res.text
    detail = client.get(f"/v1/kith/{dev_key_id}", cookies=ADMIN)
    assert detail.status_code == 200
    assert detail.json()["device"]["admin_name"] is None


def test_set_device_name_accepts_ordinary_label():
    state = _make_state()
    _key, _identity, dev_key_id = _enrolled(state, record=True)
    client = TestClient(create_app(state), raise_server_exceptions=False)

    res = client.post(
        f"/v1/kith/{dev_key_id}/name",
        json={"name": "  Hallway Tablet  "},
        cookies=ADMIN,
    )
    assert res.status_code == 200, res.text
    assert res.json() == {"key_id": dev_key_id, "admin_name": "Hallway Tablet"}
    detail = client.get(f"/v1/kith/{dev_key_id}", cookies=ADMIN)
    assert detail.status_code == 200
    assert detail.json()["device"]["admin_name"] == "Hallway Tablet"


@pytest.mark.parametrize(
    ("patch", "build"),
    [
        ("2026-08-05\x00", "AP2A.240805.005"),
        ("2026-08-05", "AP2A\x00.005"),
        ("2026\x1b[31m", "AP2A.240805.005"),
        ("2026-08-05", "AP2A\u009b"),
    ],
)
def test_device_report_rejects_nul_and_control_chars_without_writing_kith(patch, build):
    state = _make_state()
    key, identity, dev_key_id = _enrolled(state, record=True)
    client = _proof_client(state)

    res = _signed(
        client,
        key,
        identity,
        "/v1/device/report",
        steps=[],
        packages=[],
        security_patch=patch,
        build_id=build,
    )
    assert res.status_code == 400, res.text
    assert res.headers["Cache-Control"] == "no-store"
    assert res.json()["code"] == "malformed-request"
    assert state.kith.report(dev_key_id) is None


def test_device_report_accepts_ordinary_security_patch_and_build_id():
    state = _make_state()
    key, identity, dev_key_id = _enrolled(state, record=True)
    client = _proof_client(state)

    res = _signed(
        client,
        key,
        identity,
        "/v1/device/report",
        steps=[],
        packages=[],
        security_patch="2026-08-05",
        build_id="AP2A.240805.005",
    )
    assert res.status_code == 202, res.text
    stored = state.kith.report(dev_key_id)
    assert stored is not None
    assert stored.security_patch == "2026-08-05"
    assert stored.build_id == "AP2A.240805.005"


# ---- middleware passthrough & RequestBodyLimit ordering ----------------------


def test_non_json_binary_upload_passes_through_unchanged(tmp_path):
    state = _make_state(tmp_path=tmp_path)
    client = TestClient(create_app(state), raise_server_exceptions=False)
    raw_bytes = b"\x89PNG\r\n\x1a\n\xed\xa0\x80binary-payload"

    res = client.put(
        "/v1/assets/wallpaper.png",
        content=raw_bytes,
        headers={"Content-Type": "application/octet-stream"},
        cookies=ADMIN,
    )
    assert res.status_code == 200, res.text
    assert (tmp_path / "assets" / "wallpaper.png").read_bytes() == raw_bytes


def test_an_asset_upload_is_raw_bytes_whatever_its_content_type(tmp_path):
    """An asset is raw bytes whatever its content type says, so nothing reads
    it as JSON on the way."""
    state = _make_state(tmp_path=tmp_path)
    client = TestClient(create_app(state), raise_server_exceptions=False)
    payload = b'{"raw": "' + (b"x" * (300 * 1024)) + b'\\ud800"}'

    unauth = client.put(
        "/v1/assets/config.json",
        content=payload,
        headers={"Content-Type": "application/json"},
    )
    assert unauth.status_code == 401, unauth.text
    assert unauth.json()["code"] == "admin-sign-in-required"

    authed = client.put(
        "/v1/assets/config.json",
        content=payload,
        headers={"Content-Type": "application/json"},
        cookies=ADMIN,
    )
    assert authed.status_code == 200, authed.text
    assert (tmp_path / "assets" / "config.json").read_bytes() == payload


def test_malformed_json_and_empty_body_pass_through_to_fastapi():
    state = _make_state()
    client = _proof_client(state)

    malformed = client.post(
        "/v1/enroll/requests",
        content=b"{not valid json",
        headers={"Content-Type": "application/json"},
    )
    assert malformed.status_code == 422
    assert malformed.json()["code"] == "validation-error"

    empty = client.post(
        "/v1/auth/challenge",
        content=b"",
        headers={"Content-Type": "application/json"},
    )
    assert empty.status_code == 201


def test_oversized_json_with_surrogate_returns_413_before_json_parsing():
    state = _make_state()
    client = TestClient(create_app(state), raise_server_exceptions=False)
    oversized = (
        b'{"code": "123456", "csr_pem": "' + (b"A" * (300 * 1024)) + b'\\ud800"}'
    )

    res = client.post(
        "/v1/enroll/requests",
        content=oversized,
        headers={"Content-Type": "application/json"},
    )
    assert res.status_code == 413
    assert res.headers["Cache-Control"] == "no-store"
    assert res.json()["code"] == "payload-too-large"


# ---- PostgresRecords.permanent(UnicodeEncodeError) & Kith breaker/drain ------


def test_postgres_records_classifies_unicode_encode_error_as_permanent():
    records = PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: FakeConnection()
    )
    err = UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")
    assert records.permanent(err) is True


class _SurrogateRejectingRecords(MemoryRecords):
    """Test double behaving like PostgresRecords for UnicodeEncodeError."""

    def permanent(self, exc: BaseException) -> bool:
        records = PostgresRecords(
            "postgresql://x", connect=lambda dsn, timeout: FakeConnection()
        )
        return records.permanent(exc)

    def record_issuance(self, device, certificate):
        device.name.encode("utf-8")
        super().record_issuance(device, certificate)

    def record_admin_name(self, key_id: str, name: str | None) -> bool:
        if name is not None:
            name.encode("utf-8")
        return super().record_admin_name(key_id, name)


def test_kith_read_and_drain_handle_unicode_encode_error_without_opening_breaker():
    records = _SurrogateRejectingRecords()
    metrics = telemetry.Telemetry(record=True)
    kith = Kith(records, emitter=metrics)

    good_dev = a_device(b"good-key", name="Good Phone")
    kith.issued(good_dev, a_certificate("1111"))

    # A synchronous write/read raising UnicodeEncodeError must NOT trip the breaker.
    with pytest.raises(kith_store.Unreachable):
        kith.set_admin_name(good_dev.key_id, "bad-\ud800")
    assert kith.status()["state"] == "ok"
    assert len(kith.roll()) == 1
    assert "custom.muster.kith.read.poison:1|c" in metrics.sent

    # A deferred issuance with a lone surrogate is dropped as poison rather than
    # wedging the backlog behind it.
    bad_dev = a_device(b"bad-key", name="Bad\ud800Phone")
    kith.issued(bad_dev, a_certificate("2222"))
    second_good = a_device(b"good-key-2", name="Second Good")
    kith.issued(second_good, a_certificate("3333"))

    assert kith.status()["deferred"] == 0
    assert kith.status()["state"] == "ok"
    assert {m.device.key_id for m in kith.roll()} == {
        good_dev.key_id,
        second_good.key_id,
    }
    assert "custom.muster.kith.write.poison:1|c" in metrics.sent
