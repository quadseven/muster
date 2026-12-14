"""Every request body has a ceiling, and it is enforced before the body is read.

THE ROUTES BOUNDED WHAT THEY KEPT, NOT WHAT THEY READ. The presentation route
checks the device name, the diagnostics route counts lines, and the OCSP route
drops a request over 16 KiB - but each of those checks runs after the whole
body is already in memory. FastAPI reads a JSON body to the end before the
route runs, and the OCSP route calls `request.body()` before it measures. So an
unauthenticated stranger could make the process that holds the CA key buffer
as large a body as anything in front of it allows, once per request.

These tests drive the app directly over ASGI where it matters, so they can
count how much of a body was actually pulled, not only what status came back.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import urllib.parse

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from muster import assets, console, telemetry
from muster.api import State, create_app
from muster.ca import Authority
from muster.enroll import Enrollment
from tests.conftest import FakeProvider

_PROVIDER = FakeProvider()
ADMIN = {console.SESSION_COOKIE: _PROVIDER.id_token()}

# Far past anything a device or the console sends, and far under what a proxy
# in front would let through.
OVERSIZED = 2 * 1024 * 1024
CHUNK = 16 * 1024


def _state() -> State:
    return State(
        enrollment=Enrollment(clock=lambda: 1000.0),
        authority=Authority.create(
            "muster test CA",
            clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
        ),
        sign_in=_PROVIDER.sign_in(),
        telemetry=telemetry.Telemetry(record=True),
    )


def _csr_pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def _drive(app, *, method, path, chunks, headers=(), host="testserver"):
    """Send `chunks` as one request body and report what came back.

    Returns (status, chunks_pulled). `chunks_pulled` is how many body messages
    the app asked for, which is the number the bound is about: a ceiling that
    reads the whole body before saying no is not a ceiling.
    """
    pulled = 0
    sent: list[dict] = []

    async def receive():
        nonlocal pulled
        if pulled < len(chunks):
            body = chunks[pulled]
            pulled += 1
            return {
                "type": "http.request",
                "body": body,
                "more_body": pulled < len(chunks),
            }
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", host.encode()), *headers],
        "client": ("192.0.2.10", 50000),
        "server": (host, 80),
    }
    asyncio.run(app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    return start["status"], pulled


def _oversized_presentation_chunks() -> list[bytes]:
    """A valid-looking presentation whose CSR field is two megabytes of text."""
    body = json.dumps(
        {"code": "123456", "csr_pem": "A" * OVERSIZED, "device_name": "pixel"}
    ).encode()
    return [body[i:i + CHUNK] for i in range(0, len(body), CHUNK)]


def test_an_oversized_presentation_is_refused_by_its_declared_length():
    """A client that says how big its body is gets told no before sending it."""
    state = _state()
    client = TestClient(create_app(state))
    body = json.dumps(
        {"code": "123456", "csr_pem": "A" * OVERSIZED, "device_name": "pixel"}
    )

    response = client.post(
        "/v1/enroll/requests",
        content=body,
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 413
    assert response.headers["cache-control"] == "no-store"
    assert state.enrollment.pending == {}
    assert state.telemetry.sent.count(
        "custom.muster.request.body.too_large:1|c"
    ) == 1


def test_a_streamed_body_is_cut_off_without_reading_the_rest():
    """No Content-Length, so the only bound is the one counted on the way in."""
    state = _state()
    app = create_app(state)
    chunks = _oversized_presentation_chunks()

    status, pulled = _drive(
        app,
        method="POST",
        path="/v1/enroll/requests",
        chunks=chunks,
        headers=[(b"content-type", b"application/json")],
    )

    assert status == 413
    assert pulled < len(chunks) // 2, (
        f"the app read {pulled} of {len(chunks)} chunks before refusing"
    )
    assert state.telemetry.sent.count(
        "custom.muster.request.body.too_large:1|c"
    ) == 1


def test_a_body_longer_than_its_declared_length_is_still_cut_off():
    """A Content-Length that lies low does not buy an unbounded read."""
    app = create_app(_state())
    chunks = _oversized_presentation_chunks()

    status, pulled = _drive(
        app,
        method="POST",
        path="/v1/enroll/requests",
        chunks=chunks,
        headers=[
            (b"content-type", b"application/json"),
            (b"content-length", b"100"),
        ],
    )

    assert status == 413
    assert pulled < len(chunks) // 2


def test_an_oversized_ocsp_request_is_refused_before_it_is_buffered():
    """The OCSP route's own 16 KiB check ran after `request.body()` had read
    everything, so it bounded the DER parser and not the memory."""
    state = _state()
    app = create_app(state)
    ocsp_url = urllib.parse.urlsplit(state.authority.ocsp_url)
    chunks = [b"\x30" * CHUNK] * (OVERSIZED // CHUNK)

    status, pulled = _drive(
        app,
        method="POST",
        path=ocsp_url.path or "/",
        chunks=chunks,
        headers=[(b"content-type", b"application/ocsp-request")],
        host=ocsp_url.hostname or "",
    )

    assert status == 413
    assert pulled < len(chunks) // 2


def test_an_ordinary_presentation_is_not_affected():
    """The bound is a ceiling for strangers, not a new rule for devices."""
    state = _state()
    client = TestClient(create_app(state))
    client.cookies.update(ADMIN)
    code = client.post("/v1/enroll/codes", json={}).json()["code"]
    client.cookies.clear()

    response = client.post(
        "/v1/enroll/requests",
        json={"code": code, "csr_pem": _csr_pem(), "device_name": "pixel"},
    )

    assert response.status_code == 202


def test_an_ordinary_ocsp_request_is_not_affected():
    state = _state()
    client = TestClient(create_app(state))
    ocsp_url = urllib.parse.urlsplit(state.authority.ocsp_url)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
    )
    identity = state.authority.issue(
        csr.public_bytes(serialization.Encoding.DER), "pixel"
    )
    request_der = (
        ocsp.OCSPRequestBuilder()
        .add_certificate(
            x509.load_pem_x509_certificate(identity.certificate_pem),
            x509.load_pem_x509_certificate(state.authority.certificate_pem),
            hashes.SHA256(),
        )
        .build()
        .public_bytes(serialization.Encoding.DER)
    )

    response = client.post(
        ocsp_url.path or "/",
        content=request_der,
        headers={
            "host": ocsp_url.hostname or "",
            "content-type": "application/ocsp-request",
        },
    )

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/ocsp-response"


def test_an_asset_upload_keeps_its_own_larger_bound(tmp_path):
    """Assets are the one body that is meant to be large. The route already
    streams and stops at `assets.MAX_BYTES`, so the general ceiling must not
    turn a wallpaper away."""
    from muster.request_limits import MAX_REQUEST_BYTES

    state = _state()
    root = tmp_path / "assets"
    root.mkdir()
    state.assets = assets.Assets(root=root, configured=str(root))
    client = TestClient(create_app(state))
    client.cookies.update(ADMIN)
    content = b"\x89PNG\r\n\x1a\n" + b"x" * (MAX_REQUEST_BYTES * 2)

    response = client.put(
        "/v1/assets/new.png",
        content=content,
        headers={"content-type": "application/octet-stream"},
    )

    assert response.status_code == 200
    assert response.json()["bytes"] == len(content)


def test_an_asset_upload_past_its_own_bound_is_refused_unread():
    """Not exempt: the asset route's ceiling is the larger one, but it is one."""
    app = create_app(_state())
    over = assets.MAX_BYTES + CHUNK
    status, pulled = _drive(
        app,
        method="PUT",
        path="/v1/assets/new.png",
        chunks=[b"x"],
        headers=[
            (b"content-type", b"application/octet-stream"),
            (b"content-length", str(over).encode()),
        ],
    )

    assert status == 413
    assert pulled == 0


@pytest.mark.parametrize("extra", [0, 1])
def test_the_bound_is_exact(extra):
    """At the limit is allowed through to the route; one byte past is not."""
    from muster.request_limits import MAX_REQUEST_BYTES

    app = create_app(_state())
    size = MAX_REQUEST_BYTES + extra
    status, _ = _drive(
        app,
        method="POST",
        path="/v1/auth/verify",
        chunks=[b" " * size],
        headers=[(b"content-type", b"application/json")],
    )

    if extra:
        assert status == 413
    else:
        # Whitespace is not JSON, so the route answers for itself.
        assert status == 422


def _drive_full(app, *, method, path, chunks, headers=(), host="testserver"):
    """Drive the ASGI app and return (status, response_headers, body_bytes, pulled)."""
    pulled = 0
    sent: list[dict] = []

    async def receive():
        nonlocal pulled
        if pulled < len(chunks):
            body = chunks[pulled]
            pulled += 1
            return {
                "type": "http.request",
                "body": body,
                "more_body": pulled < len(chunks),
            }
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", host.encode()), *headers],
        "client": ("192.0.2.10", 50000),
        "server": (host, 80),
    }
    asyncio.run(app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    resp_headers = {k.lower(): v for k, v in start.get("headers", ())}
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], resp_headers, body, pulled


@pytest.mark.parametrize(
    "cl_headers",
    [
        [(b"content-length", b"-1")],
        [(b"content-length", b"+10")],
        [(b"content-length", b"10_000")],
        [(b"content-length", b"abc")],
        [(b"content-length", b"")],
        [(b"content-length", "\u00b2".encode())],
        [(b"content-length", b"10"), (b"content-length", b"10")],
        [(b"content-length", b"10"), (b"content-length", b"20")],
    ],
)
def test_malformed_or_duplicate_content_length_is_refused_with_400(cl_headers):
    """Negative, non-ASCII-digit, or duplicate Content-Length headers are
    rejected before reading the body or invoking downstream handlers."""
    state = _state()
    app = create_app(state)
    status, resp_headers, body, pulled = _drive_full(
        app,
        method="POST",
        path="/v1/enroll/requests",
        chunks=[b"{}"],
        headers=[(b"content-type", b"application/json"), *cl_headers],
    )

    assert status == 400
    assert pulled == 0
    assert resp_headers.get(b"cache-control") == b"no-store"
    payload = json.loads(body)
    assert payload["code"] == "malformed-request"
    assert state.telemetry.sent.count(
        "custom.muster.request.body.too_large:1|c"
    ) == 0


