"""The published server image must run on both worker architectures (muster#249).

The image used to be built and smoke-tested on one x64 runner. Scheduled onto an
arm64 worker, that digest fails with "exec format error", and a deployment can
look healthy until a restart lands the next pod on the other architecture.

build.server-image.yml now builds each architecture natively in a matrix, runs
every smoke test on each image, records the agent each one baked, and only then
joins them into one OCI index whose platform list it reads back. These tests
hold that shape, so a later edit cannot quietly drop a leg, skip a smoke test on
one of them, or publish an index before both legs agree on the agent.
"""
from __future__ import annotations

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
IMAGE_WORKFLOW = REPO / ".github/workflows/build.server-image.yml"
DEPLOY_DOC = REPO / "docs/what-is-deployed.md"

SMOKE_TESTS = (
    "The image must refuse to start without administrator sign-in",
    "The kith store's driver must actually load inside the image",
    "The baked APK must have a certificate we can read",
)


def _jobs() -> dict:
    return yaml.safe_load(IMAGE_WORKFLOW.read_text())["jobs"]


def _names(job: dict) -> list[str]:
    return [str(step.get("name", step.get("uses", ""))) for step in job["steps"]]


def _step(job: dict, name: str) -> dict:
    found = [step for step in job["steps"] if step.get("name") == name]
    assert len(found) == 1, f"expected one step named {name!r}"
    return found[0]


def test_each_architecture_builds_on_its_own_pinned_runner() -> None:
    build = _jobs()["build"]
    legs = {leg["arch"]: leg["runner"] for leg in build["strategy"]["matrix"]["include"]}
    assert legs == {"amd64": "ubuntu-24.04", "arm64": "ubuntu-24.04-arm"}
    assert build["runs-on"] == "${{ matrix.runner }}"


def test_every_smoke_test_runs_on_every_leg() -> None:
    build = _jobs()["build"]
    names = _names(build)
    for smoke in SMOKE_TESTS:
        assert smoke in names, f"{smoke!r} no longer runs on each architecture"
    # The smoke tests read the per-arch tag the Build step produced.
    assert "${{ matrix.arch }}" in str(_step(build, "Resolve image ref and whether to publish")["env"])
    assert 'tag=sha-${sha:0:12}-$ARCH' in _step(build, "Resolve image ref and whether to publish")["run"]


def test_the_build_checks_the_platform_it_produced() -> None:
    run = _step(_jobs()["build"], "Build")["run"]
    assert "{{.Os}}/{{.Architecture}}" in run
    assert '"linux/$ARCH"' in run


def test_each_leg_records_the_agent_it_baked() -> None:
    run = _step(_jobs()["build"], "Record the baked agent for the cross-architecture check")["run"]
    for field in ("apk_sha256=", "signing_checksum=", "version_code="):
        assert field in run
    uploads = [s for s in _jobs()["build"]["steps"] if "actions/upload-artifact" in str(s.get("uses"))]
    assert len(uploads) == 1 and uploads[0]["with"]["name"] == "agent-record-${{ matrix.arch }}"


def test_the_index_waits_for_both_legs_and_matching_agents() -> None:
    index = _jobs()["index"]
    assert index["needs"] == "build"
    names = _names(index)
    agree = names.index("Both architectures must carry the same agent")
    publish = names.index("Publish the multi-arch index and verify its platforms")
    assert agree < publish
    assert "cmp -s agent-amd64.txt agent-arm64.txt" in _step(index, names[agree])["run"]


def test_the_index_joins_both_tags_and_reads_back_its_platforms() -> None:
    run = _step(_jobs()["index"], "Publish the multi-arch index and verify its platforms")["run"]
    assert 'imagetools create -t "$IMAGE:$TAG" "$IMAGE:$TAG-amd64" "$IMAGE:$TAG-arm64"' in run
    assert "imagetools inspect --raw" in run
    assert '"linux/amd64 linux/arm64"' in run


def test_deployment_guidance_checks_the_platforms_before_repinning() -> None:
    text = DEPLOY_DOC.read_text()
    assert "imagetools inspect" in text
    assert "linux/amd64" in text and "linux/arm64" in text
