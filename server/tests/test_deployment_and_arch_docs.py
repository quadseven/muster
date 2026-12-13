"""Contract tests pinning reconciled deployment and architecture docs to live code.

Prevents docs/what-is-deployed.md, ARCHITECTURE.md, and README.md from drifting
back to stale claims about repository visibility, secret templates, Postgres
kith store status, Pulumi tunnel route coverage, or revocation mechanics.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / "README.md"
ARCHITECTURE = ROOT / "ARCHITECTURE.md"
DEPLOYED_DOC = ROOT / "docs" / "what-is-deployed.md"
ROUTES_KITH = ROOT / "server" / "muster" / "routes_kith.py"
DEVICE_CHANNEL = ROOT / "server" / "muster" / "device_channel.py"
REVOCATION = ROOT / "server" / "muster" / "revocation.py"
ROUTES_REVOCATION = ROOT / "server" / "muster" / "routes_revocation.py"


def _fold(text: str) -> str:
    return " ".join(text.split())


def _section(text: str, heading: str) -> str:
    """Return the body of a level-2 Markdown section."""
    lines = text.splitlines()
    collecting = False
    body: list[str] = []
    for line in lines:
        if line.startswith("## "):
            if collecting:
                break
            if line[3:].strip() == heading:
                collecting = True
            continue
        if collecting:
            body.append(line)
    assert collecting, f"missing section: {heading}"
    return "\n".join(body)


def test_deployed_doc_distinguishes_public_repo_from_private_ghcr_package() -> None:
    text = DEPLOYED_DOC.read_text(encoding="utf-8")
    folded = _fold(text)

    assert "muster is a private repo" not in folded.lower()
    assert "git repository is public" in folded.lower()
    assert "ghcr" in folded.lower()
    assert "private" in folded.lower()
    assert "read:packages" in text
    assert "create secret docker-registry ghcr" in folded


def test_deployed_doc_references_real_secret_docs_and_four_secrets() -> None:
    text = DEPLOYED_DOC.read_text(encoding="utf-8")
    folded = _fold(text)

    assert "secret.template.yaml.example" not in text
    assert "five secrets" not in folded.lower()
    assert ".env.example" in text
    assert "docs/administrator-sign-in.md" in text
    assert "four secrets" in folded.lower()
    for secret in ("muster-ca", "muster-sign-in", "ghcr", "muster-db"):
        assert secret in text, f"missing secret name in docs/what-is-deployed.md: {secret}"


def test_deployed_doc_marks_postgres_kith_store_active() -> None:
    text = DEPLOYED_DOC.read_text(encoding="utf-8")

    assert "NOT CREATED YET" not in text
    assert "NOT YET RUN" not in text

    live_state = _fold(_section(text, "The live state"))
    assert "postgres" in live_state.lower()
    assert "active" in live_state.lower()

    order = _fold(_section(text, "The order it has to be done in"))
    assert "active in production" in order.lower()


def test_deployed_doc_reconciles_pulumi_tunnel_routes_and_unmanaged_splash_page() -> None:
    text = DEPLOYED_DOC.read_text(encoding="utf-8")
    not_done = _fold(_section(text, "What is NOT done yet"))

    assert "Nothing is in Pulumi." not in not_done
    assert "would remove these routes" not in not_done.lower()
    for route in ("`enroll`", "`crl`", "`ocsp`"):
        assert route in not_done, f"missing Pulumi-managed route {route} in What is NOT done yet"
    assert "tunnel_public_ingress" in not_done
    assert "splash page" in not_done.lower()


def test_architecture_doc_aligns_revocation_prose_with_server_code() -> None:
    text = ARCHITECTURE.read_text(encoding="utf-8")
    opening = _fold(text.split("## 1. The problem", 1)[0])
    section_4 = _fold(_section(text, "4. Proving possession afterward"))

    # Opening summary distinguishes passive lapse from explicit revoke.
    assert "revocation is simply not renewing it" not in opening.lower()
    assert "lapse" in opening.lower()
    assert "POST /v1/kith/{key_id}/revoke" in opening

    # Section 4 states _proven_device refuses both lapsed and revoked certificates
    # and references signed CRL and OCSP views.
    assert "not renewing **is** the revocation mechanism" not in section_4.lower()
    assert "_proven_device" in section_4
    assert "lapsed and revoked" in section_4.lower()
    assert "server/muster/revocation.py" in section_4
    assert "server/muster/routes_revocation.py" in section_4
    assert "CRL" in section_4
    assert "OCSP" in section_4

    # Historical explanation in Section 3 stays intact.
    assert "### Lapse, revoke, and what neither can do" in text

    # Cross-check live server code referenced by the architecture doc.
    assert '@app.post("/v1/kith/{key_id}/revoke"' in ROUTES_KITH.read_text(encoding="utf-8")
    assert "def _proven_device(" in DEVICE_CHANNEL.read_text(encoding="utf-8")
    revocation_src = REVOCATION.read_text(encoding="utf-8")
    assert "class Responder:" in revocation_src
    assert "def crl(self)" in revocation_src
    assert "def ocsp(self, request_der: bytes)" in revocation_src
    assert "def register(app: FastAPI, state: State)" in ROUTES_REVOCATION.read_text(
        encoding="utf-8"
    )


def test_readme_removes_stale_warning_for_what_is_deployed_doc() -> None:
    text = README.read_text(encoding="utf-8")
    docs_section = _fold(_section(text, "Docs"))
    assert "[docs/what-is-deployed.md](docs/what-is-deployed.md)" in docs_section
    assert "Parts are stale." not in docs_section


def test_referenced_local_paths_in_deployment_and_architecture_docs_exist() -> None:
    # Markdown links in ARCHITECTURE.md and docs/what-is-deployed.md.
    link_re = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)")
    for doc in (ARCHITECTURE, DEPLOYED_DOC):
        doc_text = doc.read_text(encoding="utf-8")
        for target in link_re.findall(doc_text):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (doc.parent / target).resolve()
            assert resolved.exists(), f"{doc.name} links to missing path: {target}"

    # Explicit repo-relative file references pinned in prose and layout blocks.
    expected_paths = (
        ".env.example",
        "CONTEXT.md",
        "DECISIONS.md",
        "docs/administrator-sign-in.md",
        "docs/android-constraints.md",
        "site/README.md",
        "server/tools/bootstrap_ca.py",
        "server/muster/sql/0001_kith.sql",
        "server/muster/enroll.py",
        "server/muster/ca.py",
        "server/muster/proof.py",
        "server/muster/kith.py",
        "server/muster/policy.py",
        "server/muster/assets.py",
        "server/muster/administrator.py",
        "server/muster/console.py",
        "server/muster/api.py",
        "server/muster/provisioning.py",
        "server/muster/cli.py",
        "server/muster/short_renewal.py",
        "server/muster/revocation.py",
        "server/muster/routes_revocation.py",
        "agent/android",
        "agent/tools/jvm-tests.sh",
    )
    for rel in expected_paths:
        assert (ROOT / rel).exists(), f"referenced repo path does not exist: {rel}"
