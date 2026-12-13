"""End-to-end tests for the local quickstart helper tools."""
from __future__ import annotations

import stat
import urllib.parse
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from muster.api import State, create_app
from muster.ca import Authority
from muster.enroll import Enrollment
from tools import enroll_device, local_ca


def _sign_in_admin(client: TestClient, provider) -> None:
    started = client.get("/auth/signin", follow_redirects=False)
    assert started.status_code == 303
    code, flow = provider.redeem(started.headers["location"])
    landed = client.get(
        f"/auth/callback?code={code}&state={urllib.parse.quote(flow)}",
        follow_redirects=False,
    )
    assert landed.status_code == 303, landed.text
    assert landed.headers["location"] == "/"


def test_local_ca_creates_loadable_ca_and_refuses_overwrite_without_force(
    tmp_path: Path, capsys
) -> None:
    ca_dir = tmp_path / "ca"

    exit_code = local_ca.main(["--out-dir", str(ca_dir)])
    assert exit_code == 0

    key_path = ca_dir / "key.pem"
    cert_path = ca_dir / "cert.pem"
    assert key_path.is_file()
    assert cert_path.is_file()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600

    authority = Authority.load(key_path, cert_path)
    original_key = key_path.read_bytes()
    original_cert = cert_path.read_bytes()
    assert authority.certificate_pem == original_cert

    # Second run without --force refuses and preserves existing files.
    refused = local_ca.main(["--out-dir", str(ca_dir)])
    assert refused == 1
    captured = capsys.readouterr()
    assert "Refusing to overwrite" in captured.err
    assert key_path.read_bytes() == original_key
    assert cert_path.read_bytes() == original_cert

    # Explicit --force replaces the CA and produces a new loadable key pair.
    forced = local_ca.main(
        ["--out-dir", str(ca_dir), "--common-name", "muster replaced root", "--force"]
    )
    assert forced == 0
    assert key_path.read_bytes() != original_key
    assert cert_path.read_bytes() != original_cert
    replaced = Authority.load(key_path, cert_path)
    cn = replaced.certificate_chain[0].subject.get_attributes_for_oid(
        NameOID.COMMON_NAME
    )[0].value
    assert cn == "muster replaced root"


def _assert_issued_identity(device_dir: Path) -> None:
    cert_path = device_dir / "cert.pem"
    key_path = device_dir / "key.pem"
    ca_path = device_dir / "ca.pem"
    assert cert_path.is_file()
    assert key_path.is_file()
    assert ca_path.is_file()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600

    # Verify the issued certificate matches the generated key, device name, and CA.
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate(ca_path.read_bytes())

    cert.verify_directly_issued_by(ca_cert)
    assert cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) == private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    subject_cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert subject_cn == "test-device"


def test_local_ca_and_enroll_device_end_to_end_against_create_app(
    tmp_path: Path, provider, capsys
) -> None:
    ca_dir = tmp_path / "ca"
    device_dir = tmp_path / "device"

    assert local_ca.main(["--out-dir", str(ca_dir)]) == 0
    authority = Authority.load(ca_dir / "key.pem", ca_dir / "cert.pem")

    app = create_app(
        State(
            enrollment=Enrollment(clock=lambda: 1000.0),
            authority=authority,
            sign_in=provider.sign_in(),
            cookie_secure=False,
            base_url="http://127.0.0.1:8000",
        )
    )

    admin_client = TestClient(app, base_url="http://127.0.0.1:8000")
    device_client = TestClient(app, base_url="http://127.0.0.1:8000")

    # Health endpoints work with the locally generated CA.
    assert admin_client.get("/livez").json() == {"status": "ok"}
    assert admin_client.get("/readyz").json()["status"] == "ok"

    # Administrator signs in and mints a typed pairing code.
    _sign_in_admin(admin_client, provider)
    minted = admin_client.post("/v1/enroll/codes", json={})
    assert minted.status_code == 201
    pairing_code = minted.json()["code"]

    presented: dict[str, str] = {}
    polls_before_vouch = 0

    def on_presented(request_id: str, fingerprint: str) -> None:
        presented["request_id"] = request_id
        presented["fingerprint"] = fingerprint

    def sleep_and_vouch(_seconds: float) -> None:
        nonlocal polls_before_vouch
        polls_before_vouch += 1
        if polls_before_vouch == 1:
            # Confirm the pending request appears in the console list with the
            # same fingerprint printed by enroll_device.py, then vouch for it.
            pending = admin_client.get("/v1/enroll/requests").json()["pending"]
            assert len(pending) == 1
            assert pending[0]["request_id"] == presented["request_id"]
            assert pending[0]["fingerprint"] == presented["fingerprint"]
            vouch = admin_client.post(
                f"/v1/enroll/requests/{presented['request_id']}/vouch",
                json={"fingerprint": presented["fingerprint"]},
            )
            assert vouch.status_code == 200, vouch.text

    exit_code = enroll_device.main(
        [
            "--server",
            "http://127.0.0.1:8000",
            "--code",
            pairing_code,
            "--name",
            "test-device",
            "--out-dir",
            str(device_dir),
            "--poll-interval",
            "0.01",
            "--timeout",
            "5",
        ],
        client=device_client,
        sleep=sleep_and_vouch,
        on_presented=on_presented,
    )
    assert exit_code == 0
    assert polls_before_vouch == 1

    stdout = capsys.readouterr().out
    assert f"request_id:  {presented['request_id']}" in stdout
    assert f"fingerprint: {presented['fingerprint']}" in stdout

    _assert_issued_identity(device_dir)

    # Verify the enrolled device is present in the kith.
    kith = admin_client.get("/v1/kith").json()["devices"]
    assert len(kith) == 1
    assert kith[0]["name"] == "test-device"


def test_enroll_device_refuses_bad_code_and_existing_output(
    tmp_path: Path, provider, capsys
) -> None:
    ca_dir = tmp_path / "ca"
    device_dir = tmp_path / "device"
    assert local_ca.main(["--out-dir", str(ca_dir)]) == 0
    authority = Authority.load(ca_dir / "key.pem", ca_dir / "cert.pem")

    app = create_app(
        State(
            enrollment=Enrollment(clock=lambda: 1000.0),
            authority=authority,
            sign_in=provider.sign_in(),
            cookie_secure=False,
            base_url="http://127.0.0.1:8000",
        )
    )
    device_client = TestClient(app, base_url="http://127.0.0.1:8000")

    bad = enroll_device.main(
        [
            "--server",
            "http://127.0.0.1:8000",
            "--code",
            "000000",
            "--name",
            "test-device",
            "--out-dir",
            str(device_dir),
        ],
        client=device_client,
    )
    assert bad == 1
    assert "enrollment request refused" in capsys.readouterr().err

    # Existing output files are refused before contacting the server.
    device_dir.mkdir(parents=True)
    (device_dir / "cert.pem").write_text("existing", encoding="utf-8")
    clobber = enroll_device.main(
        [
            "--server",
            "http://127.0.0.1:8000",
            "--code",
            "000000",
            "--name",
            "test-device",
            "--out-dir",
            str(device_dir),
        ],
        client=device_client,
    )
    assert clobber == 1
    assert "Refusing to overwrite" in capsys.readouterr().err


def test_enroll_device_times_out_when_unvouched(
    tmp_path: Path, provider, capsys
) -> None:
    ca_dir = tmp_path / "ca"
    device_dir = tmp_path / "device"
    assert local_ca.main(["--out-dir", str(ca_dir)]) == 0
    authority = Authority.load(ca_dir / "key.pem", ca_dir / "cert.pem")

    app = create_app(
        State(
            enrollment=Enrollment(clock=lambda: 1000.0),
            authority=authority,
            sign_in=provider.sign_in(),
            cookie_secure=False,
            base_url="http://127.0.0.1:8000",
        )
    )
    admin_client = TestClient(app, base_url="http://127.0.0.1:8000")
    device_client = TestClient(app, base_url="http://127.0.0.1:8000")

    _sign_in_admin(admin_client, provider)
    pairing_code = admin_client.post("/v1/enroll/codes", json={}).json()["code"]

    now = [0.0]

    def fake_clock() -> float:
        return now[0]

    def fake_sleep(seconds: float) -> None:
        now[0] += seconds

    exit_code = enroll_device.main(
        [
            "--server",
            "http://127.0.0.1:8000",
            "--code",
            pairing_code,
            "--name",
            "waiting-device",
            "--out-dir",
            str(device_dir),
            "--poll-interval",
            "1.0",
            "--timeout",
            "2.0",
        ],
        client=device_client,
        sleep=fake_sleep,
        clock=fake_clock,
    )
    assert exit_code == 1
    assert "timed out" in capsys.readouterr().err
    assert not (device_dir / "cert.pem").exists()
