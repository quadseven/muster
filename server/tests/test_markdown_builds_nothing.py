"""A guide beside the code is in no image and no app, so it starts no build.

`server/Dockerfile` copies named files and the `muster` package; the agent build
packs no Markdown. GitHub reads a `paths:` list from top to bottom and the last
pattern that matches a file decides, so the `!` line stands below its include.
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize(
    ("workflow", "folder"),
    [("build.server-image.yml", "server"), ("check.agent-android.yml", "agent/android")],
)
def test_markdown_is_left_out_below_the_folder(workflow, folder, event):
    parsed = yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))
    # YAML 1.1 reads the bare key `on` as True.
    paths = parsed[True][event]["paths"]
    assert paths.index(f"!{folder}/**/*.md") > paths.index(f"{folder}/**")
