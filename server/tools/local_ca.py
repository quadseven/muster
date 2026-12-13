#!/usr/bin/env python3
"""Generate a local muster CA key pair on disk without AWS SSM.

Intended for local development and self-hosted quickstart setups. Writes a
PEM-encoded private key (`key.pem`, mode 0600) and self-signed CA certificate
(`cert.pem`) that `Authority.load` in `muster.ca` accepts.

Refuses to overwrite existing CA files unless `--force` is passed: replacing
an active CA orphans every device certificate it issued.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from muster.ca import Authority


def _write_private_file(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def create_local_ca(
    out_dir: Path,
    *,
    common_name: str = "muster local root",
    valid_days: int = 3650,
    force: bool = False,
) -> tuple[Path, Path, x509.Certificate]:
    """Create `key.pem` and `cert.pem` in `out_dir`.

    Raises `FileExistsError` if either file already exists and `force` is False.
    """
    if valid_days <= 0:
        raise ValueError("valid_days must be a positive integer")

    key_path = out_dir / "key.pem"
    cert_path = out_dir / "cert.pem"

    existing = [p for p in (key_path, cert_path) if p.exists()]
    if existing and not force:
        names = ", ".join(str(p) for p in existing)
        raise FileExistsError(
            f"Refusing to overwrite existing CA file(s): {names}. "
            "Replacing a CA orphans every device it issued to. "
            "Pass --force to overwrite."
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    authority = Authority.create(common_name, valid_days=valid_days)
    key_pem = authority._key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    _write_private_file(key_path, key_pem)
    cert_path.write_bytes(authority.certificate_pem)

    cert = x509.load_pem_x509_certificate(authority.certificate_pem)
    return key_path, cert_path, cert


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate local muster CA key.pem and cert.pem files."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("local-ca"),
        help="Directory to write key.pem and cert.pem into (default: ./local-ca).",
    )
    parser.add_argument(
        "--common-name",
        default="muster local root",
        help="Common Name for the CA certificate (default: 'muster local root').",
    )
    parser.add_argument(
        "--valid-days",
        type=int,
        default=3650,
        help="Certificate validity in days (default: 3650).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing key.pem or cert.pem files.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        key_path, cert_path, cert = create_local_ca(
            args.out_dir,
            common_name=args.common_name,
            valid_days=args.valid_days,
            force=args.force,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileExistsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print("Local CA created.")
    print(f"  key:      {key_path.resolve()}")
    print(f"  cert:     {cert_path.resolve()}")
    print(f"  subject:  {cert.subject.rfc4514_string()}")
    print(f"  serial:   {cert.serial_number}")
    print(f"  expires:  {cert.not_valid_after_utc.date()}")
    print(f"  sha256:   {cert.fingerprint(hashes.SHA256()).hex()[:32]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
