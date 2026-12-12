#!/usr/bin/env python3
"""Enroll a local test device against a running muster server.

Generates an EC P-256 key pair and PEM-encoded CSR, submits the CSR with a
pairing code to `POST /v1/enroll/requests`, prints the returned `request_id`
and `fingerprint` for out-of-band comparison in the console, polls
`GET /v1/enroll/requests/{request_id}/identity` until vouched, and saves the
issued certificate PEM, private key PEM, and CA certificate PEM to disk.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


@dataclass(frozen=True)
class EnrollmentResult:
    request_id: str
    fingerprint: str
    key_path: Path
    cert_path: Path
    ca_path: Path | None
    not_after: str
    renew_after: str


def _write_private_file(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def _generate_key_and_csr(device_name: str) -> tuple[bytes, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_name)])
        )
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return key_pem, csr_pem


def _response_detail(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return response.text.strip() or f"HTTP {response.status_code}"
    if isinstance(body, dict) and "detail" in body:
        return str(body["detail"])
    return str(body)


def enroll(
    *,
    server: str,
    code: str,
    device_name: str,
    out_dir: Path,
    poll_interval: float = 2.0,
    timeout: float = 300.0,
    force: bool = False,
    client: httpx.Client | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    on_presented: Callable[[str, str], None] | None = None,
) -> EnrollmentResult:
    """Run the typed enrollment ceremony and save the issued identity."""
    if poll_interval <= 0:
        raise ValueError("poll_interval must be positive")
    if timeout <= 0:
        raise ValueError("timeout must be positive")

    key_path = out_dir / "key.pem"
    cert_path = out_dir / "cert.pem"
    ca_path = out_dir / "ca.pem"

    existing = [p for p in (key_path, cert_path, ca_path) if p.exists()]
    if existing and not force:
        names = ", ".join(str(p) for p in existing)
        raise FileExistsError(
            f"Refusing to overwrite existing output file(s): {names}. "
            "Pass --force to overwrite."
        )

    key_pem, csr_pem = _generate_key_and_csr(device_name)
    base = server.rstrip("/")

    owns_client = client is None
    http = client if client is not None else httpx.Client(timeout=30.0)
    try:
        present = http.post(
            f"{base}/v1/enroll/requests",
            json={"code": code, "csr_pem": csr_pem, "device_name": device_name},
        )
        if present.status_code != 202:
            raise RuntimeError(
                f"enrollment request refused ({present.status_code}): "
                f"{_response_detail(present)}"
            )

        presented = present.json()
        request_id = str(presented["request_id"])
        fingerprint = str(presented["fingerprint"])

        print(f"request_id:  {request_id}", flush=True)
        print(f"fingerprint: {fingerprint}", flush=True)
        print("Waiting for an administrator to vouch in the console...", flush=True)

        if on_presented is not None:
            on_presented(request_id, fingerprint)

        deadline = clock() + timeout
        issued: dict | None = None
        while True:
            poll = http.get(f"{base}/v1/enroll/requests/{request_id}/identity")
            if poll.status_code == 200:
                issued = poll.json()
                break
            if poll.status_code in (202, 503):
                remaining = deadline - clock()
                if remaining <= 0:
                    raise TimeoutError(
                        f"timed out after {timeout:g}s waiting for request "
                        f"{request_id} to be vouched"
                    )
                sleep(min(poll_interval, remaining))
                continue
            raise RuntimeError(
                f"identity collection failed ({poll.status_code}): "
                f"{_response_detail(poll)}"
            )
    finally:
        if owns_client:
            http.close()

    certificate_pem = str(issued["certificate_pem"])
    ca_pem = issued.get("ca_pem")
    not_after = str(issued.get("not_after", ""))
    renew_after = str(issued.get("renew_after", ""))

    out_dir.mkdir(parents=True, exist_ok=True)
    _write_private_file(key_path, key_pem)
    cert_path.write_text(certificate_pem, encoding="utf-8")

    written_ca: Path | None = None
    if ca_pem:
        ca_path.write_text(str(ca_pem), encoding="utf-8")
        written_ca = ca_path

    return EnrollmentResult(
        request_id=request_id,
        fingerprint=fingerprint,
        key_path=key_path,
        cert_path=cert_path,
        ca_path=written_ca,
        not_after=not_after,
        renew_after=renew_after,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Submit a CSR to muster, wait for vouching, and save the issued certificate."
    )
    parser.add_argument(
        "--server",
        required=True,
        help="Base URL of the muster server (e.g. http://127.0.0.1:8000).",
    )
    parser.add_argument(
        "--code",
        required=True,
        help="Single-use pairing code minted in the console.",
    )
    parser.add_argument(
        "--name",
        required=True,
        help="Device name to request during enrollment.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("device-identity"),
        help="Directory to write key.pem, cert.pem, and ca.pem (default: ./device-identity).",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=2.0,
        help="Seconds between identity polls (default: 2.0).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Seconds to wait for vouching before giving up (default: 300.0).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing key.pem, cert.pem, or ca.pem in --out-dir.",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    client: httpx.Client | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    on_presented: Callable[[str, str], None] | None = None,
) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        result = enroll(
            server=args.server,
            code=args.code,
            device_name=args.name,
            out_dir=args.out_dir,
            poll_interval=args.poll_interval,
            timeout=args.timeout,
            force=args.force,
            client=client,
            sleep=sleep,
            clock=clock,
            on_presented=on_presented,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (FileExistsError, RuntimeError, TimeoutError, httpx.HTTPError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print("Certificate issued and saved.")
    print(f"  cert:        {result.cert_path.resolve()}")
    print(f"  key:         {result.key_path.resolve()}")
    if result.ca_path is not None:
        print(f"  ca:          {result.ca_path.resolve()}")
    if result.not_after:
        print(f"  not_after:   {result.not_after}")
    if result.renew_after:
        print(f"  renew_after: {result.renew_after}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
