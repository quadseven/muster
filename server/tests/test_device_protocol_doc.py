"""Contract tests pinning docs/device-protocol.md and cross-doc links to live routes.

Prevents the non-Android device protocol guide, README.md, ARCHITECTURE.md, and
docs/policy.md from drifting away from the live enrollment, challenge/verify,
and renewal endpoints in server/muster/.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / "README.md"
ARCHITECTURE = ROOT / "ARCHITECTURE.md"
POLICY_DOC = ROOT / "docs" / "policy.md"
PROTOCOL_DOC = ROOT / "docs" / "device-protocol.md"
API_PY = ROOT / "server" / "muster" / "api.py"


def _fold(text: str) -> str:
    return " ".join(text.split())


def test_readme_links_device_protocol_and_policy_docs() -> None:
    text = README.read_text(encoding="utf-8")
    assert "(docs/device-protocol.md)" in text
    assert "(docs/policy.md)" in text

    # Both should be linked from Status (non-Android note) and Docs index.
    assert text.count("(docs/device-protocol.md)") >= 2
    assert text.count("(docs/policy.md)") >= 2


def test_architecture_documents_post_challenge_verify_and_p256_curve() -> None:
    text = ARCHITECTURE.read_text(encoding="utf-8")
    folded = _fold(text)

    assert re.search(r"\bGET\s+/v1/auth/challenge\b", text) is None, (
        "ARCHITECTURE.md must not diagram GET /v1/auth/challenge"
    )
    assert "POST /v1/auth/challenge" in folded
    assert "POST /v1/auth/verify" in folded
    for field in ("nonce", "signature_b64", "certificate_pem"):
        assert field in folded, f"ARCHITECTURE.md missing auth field: {field}"

    assert "P-256" in text
    assert "SECP256R1" in text


def test_policy_doc_notes_non_p256_curve_rejection_and_links_protocol_guide() -> None:
    text = POLICY_DOC.read_text(encoding="utf-8")
    folded = _fold(text)

    assert "SECP256R1" in text
    assert "other EC curves" in folded
    assert "(device-protocol.md)" in text


def test_device_protocol_doc_covers_live_endpoints_fields_and_rules() -> None:
    text = PROTOCOL_DOC.read_text(encoding="utf-8")
    folded = _fold(text)

    # All five device wire endpoints.
    for endpoint in (
        "POST /v1/enroll/requests",
        "GET /v1/enroll/requests/{request_id}/identity",
        "POST /v1/auth/challenge",
        "POST /v1/auth/verify",
        "POST /v1/enroll/renew",
    ):
        assert endpoint in folded, f"missing endpoint in docs/device-protocol.md: {endpoint}"

    # Key rule: ECDSA P-256 (SECP256R1) and 422 rejections.
    assert "SECP256R1" in text
    assert "P-256" in text
    assert "prime256v1" in text
    for rejected in ("RSA", "Ed25519", "422"):
        assert rejected in text, f"missing key rejection note: {rejected}"

    # Exact JSON request and response fields across enrollment, polling, auth, renew.
    for field in (
        "code",
        "csr_pem",
        "device_name",
        "request_id",
        "fingerprint",
        "certificate_pem",
        "ca_pem",
        "not_after",
        "renew_after",
        "nonce",
        "ttl_s",
        "signature_b64",
        "verdict",
    ):
        assert f"`{field}`" in text, f"missing field documentation: {field}"

    # Status codes for enrollment and polling.
    for status in ("202", "200", "201", "400", "401", "403", "404", "408", "409", "410", "422", "429", "503"):
        assert f"`{status}`" in text or f"HTTP {status}" in text, (
            f"missing status code documentation: {status}"
        )

    # Signing without trailing newline and non-default User-Agent rule.
    assert "printf '%s'" in text
    assert "no trailing newline" in folded.lower()
    assert "User-Agent" in text


def test_interactive_api_docs_remain_disabled() -> None:
    api_text = API_PY.read_text(encoding="utf-8")
    assert "docs_url=None" in api_text
    assert "redoc_url=None" in api_text
