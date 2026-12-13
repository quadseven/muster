"""Contract tests pinning onboarding clarity across Muster's five setup docs.

Ensures README.md, .env.example, docs/administrator-sign-in.md,
docs/what-is-deployed.md, and docs/provisioning-a-pixel.md keep concise inline
definitions for Muster domain vocabulary and technical acronyms, keep generic
self-hosting steps free of private-estate tool dependencies, isolate maintainer
details in labeled reference callouts, and preserve major headings.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / "README.md"
ENV_EXAMPLE = ROOT / ".env.example"
ADMIN_SIGN_IN = ROOT / "docs" / "administrator-sign-in.md"
WHAT_IS_DEPLOYED = ROOT / "docs" / "what-is-deployed.md"
PROVISIONING_PIXEL = ROOT / "docs" / "provisioning-a-pixel.md"


def _fold(text: str) -> str:
    return " ".join(text.split())


def _section(text: str, heading: str) -> str:
    """Return the body of a level-2 Markdown section, ignoring fenced code."""
    lines = text.splitlines()
    collecting = False
    fenced = False
    body: list[str] = []
    for line in lines:
        if line.startswith(("```", "~~~")):
            fenced = not fenced
        if not fenced and line.startswith("## "):
            if collecting:
                break
            if line[3:].strip() == heading:
                collecting = True
            continue
        if collecting:
            body.append(line)
    assert collecting, f"missing section: {heading}"
    return "\n".join(body)


def _split_callouts(text: str) -> tuple[str, str]:
    """Split Markdown text into (non_callout_text, callout_text)."""
    non_callout: list[str] = []
    callout: list[str] = []
    for line in text.splitlines():
        if line.lstrip().startswith(">"):
            callout.append(line)
        else:
            non_callout.append(line)
    return "\n".join(non_callout), "\n".join(callout)


def _comment_block_for_env_var(text: str, var_name: str) -> str:
    """Return the contiguous `#` comment lines immediately preceding `var_name=`."""
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if line.startswith(f"{var_name}="):
            comments: list[str] = []
            cursor = idx - 1
            while cursor >= 0 and lines[cursor].startswith("#"):
                comments.append(lines[cursor])
                cursor -= 1
            comments.reverse()
            return "\n".join(comments)
    raise AssertionError(f"missing {var_name} in .env.example")


def test_readme_links_context_before_kith_and_defines_domain_terms() -> None:
    text = README.read_text(encoding="utf-8")
    folded = _fold(text)
    lowered = folded.lower()

    context_pos = folded.find("[CONTEXT.md](CONTEXT.md)")
    kith_pos = lowered.find("kith")
    assert context_pos != -1, "README.md must link to CONTEXT.md"
    assert kith_pos != -1, "README.md must mention kith"
    assert context_pos < kith_pos, "README.md must link to CONTEXT.md before the first use of kith"

    assert re.search(r"\*\*vouches\*\*\s*\([^)]*authoriz", lowered), (
        "README.md must define vouch inline on first mention"
    )
    assert re.search(r"\*\*kith\*\*\s*\([^)]*set of devices", lowered), (
        "README.md must define kith inline on first mention"
    )
    assert re.search(r"\*\*asset store\*\*\s*\([^)]*wallpapers and apks", lowered), (
        "README.md must define asset store inline on first mention"
    )


def test_readme_qualifies_maintainer_workflow_tools() -> None:
    folded = _fold(README.read_text(encoding="utf-8")).lower()

    for pattern, label in (
        (r"maintainer'?s companion project \[zippie\]", "zippie"),
        (r"maintainer'?s loom validation check", "Loom validation check"),
        (r"maintainer workflow, loom runs", "Loom agent workflow"),
        (r"maintainer'?s self-hosted mac runner", "self-hosted Mac"),
        (r"maintainer workflow, `main` requires `server tests` and the `grug - chief`", "Grug - Chief"),
        (r"maintainer'?s reference setup,.*pulumi infrastructure stack", "Pulumi"),
    ):
        assert re.search(pattern, folded), (
            f"README.md must qualify maintainer tool {label!r} as maintainer/reference workflow"
        )


def test_env_example_explains_fernet_kith_assets_and_dogstatsd() -> None:
    text = ENV_EXAMPLE.read_text(encoding="utf-8")

    flow_comment = _comment_block_for_env_var(text, "MUSTER_OIDC_FLOW_KEY").lower()
    assert "fernet" in flow_comment
    assert "encrypt" in flow_comment
    assert "cookie" in flow_comment

    db_comment = _comment_block_for_env_var(text, "MUSTER_DATABASE_URL").lower()
    assert "kith store" in db_comment
    assert "database" in db_comment
    assert "device" in db_comment

    asset_comment = _comment_block_for_env_var(text, "MUSTER_ASSET_DIR").lower()
    assert "asset store" in asset_comment
    assert "wallpapers" in asset_comment
    assert "apks" in asset_comment

    dd_comment = _comment_block_for_env_var(text, "DD_AGENT_HOST").lower()
    assert "dogstatsd" in dd_comment
    assert "metrics daemon" in dd_comment


def test_administrator_sign_in_expands_acronyms_and_separates_callouts() -> None:
    text = ADMIN_SIGN_IN.read_text(encoding="utf-8")
    folded = _fold(text)

    assert "SRP (Secure Remote Password)" in folded
    assert "SSM (Systems Manager Parameter Store)" in folded

    manual_section = _section(text, "What an operator must apply, by hand")
    generic_steps, callouts = _split_callouts(manual_section)
    generic_lower = _fold(generic_steps).lower()
    callouts_lower = _fold(callouts).lower()

    for maintainer_term in ("pulumi", "cognito", "ssm", "deploy/oke/muster.yaml"):
        assert maintainer_term not in generic_lower, (
            f"generic OIDC steps in docs/administrator-sign-in.md must not depend on {maintainer_term!r}"
        )

    assert "reference household deployment" in callouts_lower
    assert "pulumi" in callouts_lower
    assert "deploy/oke/muster.yaml" in callouts_lower

    deployed_section = _section(text, "What is actually deployed, as of 2026-08-21")
    _, deployed_callouts = _split_callouts(deployed_section)
    deployed_callouts_lower = _fold(deployed_callouts).lower()
    assert "reference household deployment" in deployed_callouts_lower
    assert "cognito" in deployed_callouts_lower
    assert "pulumi" in deployed_callouts_lower


def test_what_is_deployed_generic_steps_callouts_and_role_definition() -> None:
    text = WHAT_IS_DEPLOYED.read_text(encoding="utf-8")

    order_section = _section(text, "The order it has to be done in")
    generic_steps, callouts = _split_callouts(order_section)
    generic_lower = _fold(generic_steps).lower()
    callouts_lower = _fold(callouts).lower()

    for forbidden in ("nextdns", "ssm", "cloudnativepg", "tailnet", "pulumi"):
        assert forbidden not in generic_lower, (
            f"generic numbered setup steps in docs/what-is-deployed.md must not require {forbidden!r}"
        )

    assert "reference household deployment" in callouts_lower
    for term in ("ssm", "nextdns", "cloudnativepg", "tailnet"):
        assert term in callouts_lower, (
            f"docs/what-is-deployed.md should preserve {term!r} inside a Reference household deployment callout"
        )

    _, full_callouts = _split_callouts(text)
    full_callouts_lower = _fold(full_callouts).lower()
    assert "pulumi" in full_callouts_lower
    assert "mac mini" in full_callouts_lower

    unreachable_section = _fold(_section(text, "What happens when the kith store is unreachable"))
    assert re.search(
        r"\*\*role\*\*\s*\([^)]*policy-scope[^)]*\[CONTEXT\.md\]\(\.\./CONTEXT\.md",
        unreachable_section,
    ), "docs/what-is-deployed.md must define role inline with a link to CONTEXT.md"


def test_provisioning_pixel_expands_dpc_defines_kith_and_isolates_zippie() -> None:
    text = PROVISIONING_PIXEL.read_text(encoding="utf-8")
    folded = _fold(text)
    non_callout, callouts = _split_callouts(text)
    non_callout_folded = _fold(non_callout)
    callouts_lower = _fold(callouts).lower()

    assert "DPC (Device Policy Controller)" in folded
    assert re.search(
        r"`kith\.wallpaper`\s*\(the `kith\.` prefix scopes a policy to every enrolled device",
        folded,
    ), "docs/provisioning-a-pixel.md must define the kith. prefix inline for kith.wallpaper"
    assert re.search(
        r"`kith\.restrictions`\s*\(the `kith\.` prefix applies the restrictions to every enrolled device",
        folded,
    ), "docs/provisioning-a-pixel.md must define the kith. prefix inline for kith.restrictions"

    assert "app.zippie.companion" not in non_callout_folded
    assert "zippie-companion.apk" not in non_callout_folded
    assert "<app.package.name>" in non_callout_folded

    assert "reference household example" in callouts_lower
    assert "app.zippie.companion" in callouts_lower
    assert "zippie" in callouts_lower
    assert "commercial mdm" in callouts_lower


def test_major_section_headings_preserved() -> None:
    expected_headings = {
        ADMIN_SIGN_IN: [
            "## Browser-only, by decision (2026-09-01)",
            "## What is actually deployed, as of 2026-08-21",
            "## What an operator must apply, by hand",
            "## How it works, in the order it happens",
            "## What sign-in must never touch",
            "## What gets recorded",
            "## What the page may load",
        ],
        WHAT_IS_DEPLOYED: [
            "## The live state",
            "## Device certificate trust chain",
            "## The splash page's infrastructure, applied by hand and unmanaged",
            "## The order it has to be done in",
            "## The asset store, and how to put something in it",
            "## Things that cost time on the first run",
            "## How the agent APK reaches the pod",
            "## What happens when the kith store is unreachable",
            "## Why replicas: 1, and what it would take to change",
            "## What is NOT done yet",
        ],
        PROVISIONING_PIXEL: [
            "## What this gets you, and what it does not",
            "## Before you start, either route",
            "## 1. Free the device from its current owner",
            "## Route A: the QR, no cable",
            "## Route B: the cable",
            "## Reaching a phone that is not on this network",
        ],
    }

    for path, headings in expected_headings.items():
        lines = set(path.read_text(encoding="utf-8").splitlines())
        for heading in headings:
            assert heading in lines, f"{path.name} missing preserved heading: {heading}"
