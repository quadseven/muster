"""The image workflow's comments must describe this repo truthfully (muster#225).

build.server-image.yml is read by strangers: the repo is public. Its header
comments once named the operator's secret-store parameter path, said the repo
was private, and repeated a claim about psycopg's musl wheels that
server/pyproject.toml and server/Dockerfile both correct at length. None of
that changes what the workflow does, so no other test would notice it coming
back. These checks read only comment lines, so a step that legitimately reads
a parameter is not affected.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
IMAGE_WORKFLOW = REPO / ".github/workflows/build.server-image.yml"

# A secret-store parameter path: two or more lowercase path segments after a
# leading slash, the shape `/a/b/c` that names where a credential lives.
PARAM_PATH = re.compile(r"(?<![\w.:])/[a-z0-9_-]+(?:/[a-z0-9_-]+){2,}")


def _comments() -> list[str]:
    lines = IMAGE_WORKFLOW.read_text().splitlines()
    return [line.split("#", 1)[1] for line in lines if line.lstrip().startswith("#")]


def test_the_comment_scan_reads_something() -> None:
    assert len(_comments()) > 50, "the workflow lost its comments, or the scan broke"


def test_no_comment_names_a_secret_store_path() -> None:
    hits = [c.strip() for c in _comments() if PARAM_PATH.search(c)]
    assert not hits, f"a comment names a parameter path: {hits}"


def test_the_path_detector_fires_on_the_old_shape() -> None:
    assert PARAM_PATH.search(" needs the push password at /infra/a/b_c")
    assert not PARAM_PATH.search(" see server/pyproject.toml and /app")


def test_no_comment_calls_the_repo_private() -> None:
    text = " ".join(_comments())
    assert not re.search(r"\bis a\s+private\s+repo", text, re.IGNORECASE)


def test_no_comment_repeats_the_corrected_musl_wheel_claim() -> None:
    text = re.sub(r"\s+", " ", " ".join(_comments()))
    assert "publishes no musllinux" not in text
    assert "from `apk add`" not in text
