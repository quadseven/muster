"""Contract tests pinning docs/provisioning-a-pixel.md to live server behavior.

Prevents the Pixel provisioning guide from drifting away from live enrollment
constants (DEFAULT_SCANNED_CODE_TTL_S, Shape.SCANNED.self_vouching), browser
OIDC administrator sign-in, control-plane policy delivery, and standalone adb
commands.
"""
from __future__ import annotations

import re
from pathlib import Path

from muster.enroll import DEFAULT_SCANNED_CODE_TTL_S, Shape

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs" / "provisioning-a-pixel.md"


def _text() -> str:
    return GUIDE.read_text(encoding="utf-8")


def _fold(text: str) -> str:
    return " ".join(text.split())


def _subsection(text: str, prefix: str) -> str:
    """Return the heading and body of the first `### ` section matching prefix."""
    lines = text.splitlines()
    fenced = False
    start = None
    for idx, line in enumerate(lines):
        if line.startswith(("```", "~~~")):
            fenced = not fenced
            continue
        if fenced:
            continue
        if line.startswith("### "):
            if start is not None:
                return "\n".join(lines[start:idx])
            if line.startswith(prefix):
                start = idx
        elif start is not None and line.startswith("## "):
            return "\n".join(lines[start:idx])
    if start is None:
        raise AssertionError(f"missing subsection starting with {prefix!r}")
    return "\n".join(lines[start:])


def test_scanned_qr_ttl_matches_enroll_constant():
    ttl_seconds = int(DEFAULT_SCANNED_CODE_TTL_S)
    ttl_minutes = ttl_seconds // 60
    assert DEFAULT_SCANNED_CODE_TTL_S == ttl_minutes * 60, (
        "DEFAULT_SCANNED_CODE_TTL_S is no longer a whole number of minutes; "
        "update docs/provisioning-a-pixel.md and this contract test"
    )

    folded = _fold(_text())
    lowered = folded.lower()

    assert f"{ttl_seconds} seconds" in lowered, (
        f"guide must state scanned QR TTL in seconds ({ttl_seconds} seconds)"
    )
    assert (
        f"{ttl_minutes} minutes" in lowered or f"{ttl_minutes}-minute" in lowered
    ), f"guide must state scanned QR TTL in minutes ({ttl_minutes} minutes)"

    for retired in ("five minutes", "5 minutes", "5-minute"):
        assert retired not in lowered, (
            f"retired scanned QR expiry phrase still present: {retired!r}"
        )


def test_scanned_qr_self_vouching_matches_enroll_shape():
    assert Shape.SCANNED.self_vouching is True, (
        "Shape.SCANNED.self_vouching changed; update Section A4 of "
        "docs/provisioning-a-pixel.md and this contract test"
    )

    a4 = _fold(_subsection(_text(), "### A4.")).lower()
    assert "self-vouched" in a4
    assert "immediately" in a4

    for retired in (
        "vouch for it, without touching the phone",
        "go to the console and vouch for it",
        "pending request on the console",
        "not measured on a handset",
    ):
        assert retired not in a4, f"retired Section A4 phrase still present: {retired!r}"


def test_prerequisites_require_browser_oidc_not_admin_token():
    folded = _fold(_text()).lower()
    assert "administrator token" not in folded
    assert "oidc" in folded
    assert "browser" in folded
    assert "administrator-sign-in.md" in folded


def test_no_shell_qr_endpoint_instructions():
    text = _text()
    folded = _fold(text).lower()
    assert "from a shell, if the console is not reachable" not in folded
    assert "/v1/provision/qr.svg" not in text
    assert "/v1/provision/qr" not in text

    a1 = _fold(_subsection(text, "### A1.")).lower()
    assert "console" in a1
    assert "provisioning" in a1


def test_typed_code_fallback_preserved_in_a4b():
    a4b = _fold(_subsection(_text(), "### A4b.")).lower()
    assert "hands_free=false" in a4b
    assert "fingerprint" in a4b
    assert "expire" in a4b


def test_release_policy_delivery_and_debug_only_cli_in_b4c_and_b4d():
    text = _text()
    for prefix, subcommand in (
        ("### B4c.", "visible-apps"),
        ("### B4d.", "app-config"),
    ):
        section = _fold(_subsection(text, prefix))
        lowered = section.lower()
        assert "POST /v1/device/config" in section, (
            f"{prefix} must document POST /v1/device/config for release builds"
        )
        assert f"muster.cli {subcommand}" in section
        assert re.search(r"debug[- ]only", lowered) is not None, (
            f"{prefix} must label muster.cli {subcommand} as debug-only"
        )


def test_charge_cap_uses_standalone_adb_not_external_zippie_script():
    text = _text()
    assert "../zippie" not in text
    assert "provision-device.sh" not in text

    b5 = _fold(_subsection(text, "### B5."))
    assert "adb shell settings put secure charge_optimization_mode 1" in b5


def test_preserved_operational_sections():
    text = _text()
    a4c = _fold(_subsection(text, "### A4c."))
    assert "adb shell dumpsys deviceidle whitelist +<package>" in a4c
    assert "muster.cli verify" in text
    assert "adb connect 127.0.0.1:5556" in text
