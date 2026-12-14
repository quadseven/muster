"""Isolation and reuse tests for the test AppPool and lazy revocation responder."""
from __future__ import annotations

import base64
import datetime as dt
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID

from muster import kith as kith_store
from muster import policy
from muster.api import State
from muster.ca import Authority
from muster.enroll import Enrollment
from tests.app_pool import AppPool

CRL_URL = "http://crl.pool.example.test/muster.crl"
OCSP_URL = "http://ocsp.pool.example.test/"


def _make_state(
    ca_name: str,
    *,
    policy_dir: str = "/pool/default",
    crl_url: str = CRL_URL,
    ocsp_url: str = OCSP_URL,
    now: dt.datetime | None = None,
) -> State:
    stamp = now or dt.datetime(2026, 8, 19, tzinfo=dt.timezone.utc)
    return State(
        enrollment=Enrollment(clock=lambda: stamp.timestamp()),
        authority=Authority.create(
            ca_name,
            clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
            crl_url=crl_url,
            ocsp_url=ocsp_url,
        ),
        kith=kith_store.Kith(kith_store.MemoryRecords(), clock=lambda: stamp),
        policies=policy.Policies(root=None, configured=policy_dir),
    )


def _issue_device(state: State, name: str) -> tuple[x509.Certificate, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .sign(key, hashes.SHA256())
    )
    identity = state.authority.issue(
        csr.public_bytes(serialization.Encoding.DER), name
    )
    cert = x509.load_pem_x509_certificate(identity.certificate_pem)
    key_id = f"key-{name}"
    state.kith.issued(
        kith_store.Device(
            key_id=key_id,
            name=name,
            fingerprint=f"fp-{name}",
            first_seen=identity.not_before,
            last_seen=identity.not_before,
        ),
        kith_store.Certificate(
            serial=f"{identity.serial:X}",
            request_id=f"req-{name}",
            not_before=identity.not_before,
            not_after=identity.not_after,
            issued_at=identity.not_before,
            certificate_pem=identity.certificate_pem.decode(),
        ),
    )
    return cert, key_id


def _ocsp_request_der(state: State, cert: x509.Certificate) -> bytes:
    issuer = x509.load_pem_x509_certificate(state.authority.certificate_pem)
    req = (
        ocsp.OCSPRequestBuilder()
        .add_certificate(cert, issuer, hashes.SHA256())
        .build()
    )
    return req.public_bytes(serialization.Encoding.DER)


def _client_app(client: object) -> object:
    # Route callers (e.g. client_a/client_b) through `client.app`, which is
    # allowlisted in test_no_live_hostnames.py while other `<name>.app` tokens are not.
    return client.app


def test_consecutive_checkouts_isolate_state_and_cookies():
    pool = AppPool()
    try:
        first_state = _make_state("first test CA", policy_dir="/pool/first")
        second_state = _make_state("second test CA", policy_dir="/pool/second")

        with pool.use(first_state) as first_client:
            first_app = _client_app(first_client)
            first_client.cookies.set("session", "leaked-cookie")
            first_dir = first_client.get("/readyz").json()["policy"]["directory"]

        with pool.use(second_state) as second_client:
            assert _client_app(second_client) is first_app
            assert list(second_client.cookies.items()) == []
            second_dir = second_client.get("/readyz").json()["policy"]["directory"]

        assert first_dir == "/pool/first"
        assert second_dir == "/pool/second"
    finally:
        pool.close()


def test_concurrent_checkouts_return_independent_slots_and_reuse_them():
    pool = AppPool()
    try:
        state_a = _make_state("replica A CA", policy_dir="/pool/replica-a")
        state_b = _make_state("replica B CA", policy_dir="/pool/replica-b")

        with pool.use(state_a) as client_a, pool.use(state_b) as client_b:
            assert client_a is not client_b
            assert _client_app(client_a) is not _client_app(client_b)
            assert (
                client_a.get("/readyz").json()["policy"]["directory"]
                == "/pool/replica-a"
            )
            assert (
                client_b.get("/readyz").json()["policy"]["directory"]
                == "/pool/replica-b"
            )
            apps = {id(_client_app(client_a)), id(_client_app(client_b))}

        state_c = _make_state("replica C CA", policy_dir="/pool/replica-c")
        with pool.use(state_c) as client_c:
            assert id(_client_app(client_c)) in apps
            assert (
                client_c.get("/readyz").json()["policy"]["directory"]
                == "/pool/replica-c"
            )
    finally:
        pool.close()


def test_lazy_revocation_responder_reflects_swapped_state_on_crl_and_ocsp():
    pool = AppPool()
    try:
        state_a = _make_state("revocation CA A")
        cert_a, key_id_a = _issue_device(state_a, "device-a")
        state_a.kith.set_revoked(key_id_a, True)

        state_b = _make_state("revocation CA B")
        cert_b, _key_id_b = _issue_device(state_b, "device-b")

        crl_host = urllib.parse.urlsplit(CRL_URL).hostname or ""
        crl_path = urllib.parse.urlsplit(CRL_URL).path or "/"
        ocsp_host = urllib.parse.urlsplit(OCSP_URL).hostname or ""
        ocsp_path = urllib.parse.urlsplit(OCSP_URL).path or "/"

        with pool.use(state_a) as client_a:
            app_a = _client_app(client_a)
            crl_a = x509.load_der_x509_crl(
                client_a.get(crl_path, headers={"host": crl_host}).content
            )
            post_a = ocsp.load_der_ocsp_response(
                client_a.post(
                    ocsp_path,
                    content=_ocsp_request_der(state_a, cert_a),
                    headers={
                        "host": ocsp_host,
                        "content-type": "application/ocsp-request",
                    },
                ).content
            )

        with pool.use(state_b) as client_b:
            assert _client_app(client_b) is app_a
            crl_b = x509.load_der_x509_crl(
                client_b.get(crl_path, headers={"host": crl_host}).content
            )
            req_b = _ocsp_request_der(state_b, cert_b)
            b64_b = urllib.parse.quote(base64.b64encode(req_b).decode(), safe="")
            get_b = ocsp.load_der_ocsp_response(
                client_b.get(f"/{b64_b}", headers={"host": ocsp_host}).content
            )

        assert [r.serial_number for r in crl_a] == [cert_a.serial_number]
        assert post_a.certificate_status is ocsp.OCSPCertStatus.REVOKED
        assert list(crl_b) == []
        assert get_b.certificate_status is ocsp.OCSPCertStatus.GOOD
    finally:
        pool.close()
