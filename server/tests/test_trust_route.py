"""Checks run on hosted runners; only the signing build reaches the mac mini.

`.github/workflows/_route.yml` is the one place that decides trust. Its step
computes TRUSTED from the event, and its script turns that into a runs-on
value. The agent build (signing key, persistent machine) calls it as job
`route` and takes the routed runner only for a trusted push to main; every
other run of it, and the server tests always, run on a GitHub-hosted runner
(#304).

These tests evaluate the TRUSTED expression against sample events, run the
route script itself, and read every job of both workflows.

Note: PyYAML parses the GitHub Actions `on:` key as boolean True.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github/workflows"
ROUTE = WORKFLOWS / "_route.yml"

REPO = "quadseven/muster"
OWNER = "quadseven"
APPS = [
    "agent-anthropic-claude-code[bot]",
    "agent-meta-muse[bot]",
    "agent-openai-dot[bot]",
    "agent-openai-codex[bot]",
]
# Not on the list: they run hosted and skip the agent build.
UNTRUSTED_APPS = [
    "agent-free-models[bot]",
    "agent-google-gemini[bot]",
    "datadog[bot]",
    "github-actions[bot]",
    # The App of the stopped Loom: off the list since 2026-12-29.
    "loom-lanes[bot]",
]
FREE = "agent-free-models[bot]"
MAC_MINI = ["self-hosted", "macOS", "ARM64", "mac-mini"]
HOSTED = "ubuntu-24.04"

HOSTED_ONLY = {"check.server.yml": "pytest"}
SIGNING = {"check.agent-android.yml": "assemble"}


def _route_step() -> dict:
    steps = yaml.safe_load(ROUTE.read_text())["jobs"]["route"]["steps"]
    assert len(steps) == 1
    return steps[0]


def _expression() -> str:
    found = re.fullmatch(r"\$\{\{ (.*) \}\}", _route_step()["env"]["TRUSTED"])
    assert found, "TRUSTED must be one expression"
    expr = found.group(1).replace("&&", " and ").replace("||", " or ")
    return re.sub(r"!(?!=)", " not ", expr)


def _trusted(
    author: str,
    *,
    event: str = "pull_request",
    actor: str = "",
    triggering: str = "",
    head: str = REPO,
    association: str = "CONTRIBUTOR",
    ref: str = "refs/heads/main",
) -> bool:
    github = NS(
        event_name=event,
        ref=ref,
        repository=REPO,
        repository_owner=OWNER,
        actor=actor or author,
        triggering_actor=triggering or actor or author,
        event=NS(
            pull_request=NS(
                author_association=association,
                user=NS(login=author),
                head=NS(repo=NS(full_name=head)),
            )
        ),
    )
    scope = {
        "github": github,
        "contains": lambda items, item: item in items,
        "fromJSON": json.loads,
    }
    # eval on purpose, with no builtins: the input is this repository's own
    # workflow line, and the point is to evaluate the real expression.
    return eval(_expression(), {"__builtins__": {}}, scope) is True  # noqa: S307


@pytest.mark.parametrize("app", APPS)
def test_fleet_app_is_trusted_on_its_own_pr(app: str) -> None:
    assert _trusted(app)
    assert _trusted(app, triggering=OWNER)


@pytest.mark.parametrize(
    "app", UNTRUSTED_APPS + ["someone-else", "agent-anthropic-claude-code-x[bot]"]
)
def test_other_authors_are_untrusted_even_on_a_branch_of_this_repo(app: str) -> None:
    assert not _trusted(app)
    assert not _trusted(app, triggering=OWNER)


def test_app_pr_is_untrusted_from_a_fork_or_an_outside_actor() -> None:
    app = APPS[0]
    assert not _trusted(app, head="someone-else/muster")
    assert not _trusted(app, actor="someone-else", triggering=app)
    assert not _trusted(app, triggering="someone-else")


# Written by hand from the rule in _route.yml's header, not derived from the
# expression: (author, association, pusher, run starter, head, trusted?).
# An empty pusher means the author; an empty starter means the pusher.
C = "a-collaborator"
FORK = "a-collaborator/muster"
PR_TABLE = [
    # A collaborator's own push, on a branch of this repo.
    (C, "OWNER", "", "", REPO, True),
    (C, "MEMBER", "", "", REPO, True),
    (C, "COLLABORATOR", "", "", REPO, True),
    # The same from a fork: never trusted.
    (C, "COLLABORATOR", "", "", FORK, False),
    # The owner or a fleet App may push or re-run a collaborator PR.
    (C, "COLLABORATOR", OWNER, "", REPO, True),
    (C, "COLLABORATOR", APPS[0], "", REPO, True),
    (C, "COLLABORATOR", "loom-lanes[bot]", "", REPO, False),
    (C, "COLLABORATOR", "", APPS[0], REPO, True),
    # Anyone else pushing or re-running makes it untrusted, each on its own.
    (C, "COLLABORATOR", FREE, "", REPO, False),
    (C, "COLLABORATOR", FREE, C, REPO, False),
    (C, "COLLABORATOR", C, FREE, REPO, False),
    (C, "COLLABORATOR", "someone-else", "", REPO, False),
    (C, "COLLABORATOR", "other-collaborator", "", REPO, False),
    # A contributor author is never trusted.
    ("a-contributor", "CONTRIBUTOR", "", "", REPO, False),
    # A fleet App on its own PR, with the same pusher and starter rule.
    (APPS[0], "NONE", "", "", REPO, True),
    (APPS[0], "NONE", "", OWNER, REPO, True),
    (APPS[0], "NONE", FREE, "", REPO, False),
    (APPS[0], "NONE", "", "someone-else", REPO, False),
    (APPS[0], "NONE", "", "", "someone-else/muster", False),
]


@pytest.mark.parametrize(
    "author, association, actor, triggering, head, expected", PR_TABLE
)
def test_collaborators_and_fleet_apps_are_trusted_only_on_a_branch_of_this_repo(
    author: str,
    association: str,
    actor: str,
    triggering: str,
    head: str,
    expected: bool,
) -> None:
    got = _trusted(
        author, association=association, actor=actor, triggering=triggering, head=head
    )
    assert got is expected


def test_only_writer_started_events_are_trusted_outside_a_pull_request() -> None:
    for event in ("push", "schedule"):
        assert _trusted("someone-else", event=event)
    # A manual dispatch counts only on main, and only from the owner or a listed App.
    for actor in (OWNER, *APPS):
        assert _trusted("unused", event="workflow_dispatch", actor=actor)
        assert not _trusted(
            "unused", event="workflow_dispatch", actor=actor, ref="refs/heads/topic"
        )
        assert not _trusted(
            "unused", event="workflow_dispatch", actor=actor, ref="refs/tags/main"
        )
    for actor in (FREE, "loom-lanes[bot]", "someone-else", "a-collaborator"):
        assert not _trusted("unused", event="workflow_dispatch", actor=actor)
    for event in (
        "pull_request_target",
        "issue_comment",
        "workflow_run",
        "merge_group",
    ):
        assert not _trusted(APPS[0], event=event)


@pytest.mark.parametrize(
    "value, trusted",
    [
        ("true", True),
        ("false", False),
        ("", False),
        ("True", False),
        ("true ", False),
        ("1", False),
    ],
)
def test_route_script_picks_the_mac_mini_only_for_exactly_true(
    tmp_path: Path, value: str, trusted: bool
) -> None:
    out = tmp_path / "out"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "TRUSTED": value,
        "GITHUB_OUTPUT": str(out),
    }
    subprocess.run(
        ["bash", "-c", _route_step()["run"]], env=env, check=True, capture_output=True
    )  # noqa: S603, S607
    outputs = dict(line.split("=", 1) for line in out.read_text().splitlines())
    assert outputs["trusted"] == str(trusted).lower()
    assert json.loads(outputs["runner"]) == (MAC_MINI if trusted else HOSTED)


def test_route_job_runs_hosted_with_no_token_and_no_checkout() -> None:
    workflow = yaml.safe_load(ROUTE.read_text())
    job = workflow["jobs"]["route"]
    assert job["runs-on"] == HOSTED
    assert job["permissions"] == {} and workflow["permissions"] == {}
    assert all("uses" not in step for step in job["steps"])
    assert "secrets." not in ROUTE.read_text()


def _jobs(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text())["jobs"]


def _needs(job: dict) -> list:
    needs = job.get("needs", [])
    return [needs] if isinstance(needs, str) else needs


def test_every_self_hosted_pull_request_workflow_is_routed() -> None:
    for path in sorted(WORKFLOWS.glob("*.yml")):
        workflow = yaml.safe_load(path.read_text())
        on = workflow.get(True) or workflow.get("on") or {}
        if "pull_request" not in on and "pull_request_target" not in on:
            continue
        runners = [str(job.get("runs-on", "")) for job in workflow["jobs"].values()]
        if any(
            "self-hosted" in r or "mac-mini" in r or "fromJSON" in r for r in runners
        ):
            assert path.name in SIGNING, (
                f"{path.name}: self-hosted on pull_request, not routed"
            )


@pytest.mark.parametrize("workflow", sorted(SIGNING))
def test_each_workflow_calls_the_route(workflow: str) -> None:
    route = _jobs(workflow)["route"]
    assert route["uses"] == "./.github/workflows/_route.yml"
    assert route["permissions"] == {}


@pytest.mark.parametrize("workflow, name", sorted(HOSTED_ONLY.items()))
def test_hosted_job_runs_hosted_with_no_secret_and_read_only(
    workflow: str, name: str
) -> None:
    # #304: a check with no secret and no device runs on a GitHub-hosted
    # runner for every run. The repository is public, so it costs nothing,
    # and the mac mini is shared capacity.
    job = _jobs(workflow)[name]
    assert job["runs-on"] == HOSTED
    assert "route" not in _needs(job)
    assert job["permissions"] == {"contents": "read"}
    text = yaml.safe_dump(job)
    assert not re.search(r"\$\{\{[^}]*\bsecrets\b", text)
    assert "id-token" not in text
    workflow_perms = yaml.safe_load((WORKFLOWS / workflow).read_text()).get(
        "permissions", {}
    )
    assert "write" not in str(workflow_perms)


def _signing_runner(
    job: dict, event: str, ref: str, trusted: str, runner: str
) -> object:
    found = re.fullmatch(r"\$\{\{ (.*) \}\}", job["runs-on"])
    assert found, "runs-on must be one expression"
    expr = found.group(1).replace("&&", " and ").replace("||", " or ")
    scope = {
        "github": NS(event_name=event, ref=ref),
        "needs": NS(route=NS(outputs=NS(trusted=trusted, runner=runner))),
        "fromJSON": json.loads,
    }
    # eval on purpose, with no builtins, as in _trusted above: the input is
    # this repository's own runs-on line, and ast.literal_eval cannot evaluate
    # a boolean expression over names.
    return eval(expr, {"__builtins__": {}}, scope)  # noqa: S307 - own workflow expression, no builtins


@pytest.mark.parametrize("workflow, name", sorted(SIGNING.items()))
def test_only_a_trusted_push_to_main_reaches_the_mac_mini(
    workflow: str, name: str
) -> None:
    # The signing build takes the mac mini for the one run that signs, a
    # trusted push to main, and a hosted runner for everything else: pull
    # requests from any author, dispatches, other branches. A wrong runner
    # output alone can never put a pull request on the mac mini.
    job = _jobs(workflow)[name]
    assert "route" in _needs(job)
    assert "if" not in job, "untrusted pull requests build hosted, not skip"
    mac = json.dumps(MAC_MINI)
    main = "refs/heads/main"
    cases = [
        ("push", main, "true", mac, MAC_MINI),
        ("push", main, "false", mac, HOSTED),
        ("push", main, "True", mac, HOSTED),
        ("push", "refs/heads/topic", "true", mac, HOSTED),
        ("pull_request", "refs/pull/1/merge", "true", mac, HOSTED),
        ("pull_request", main, "true", mac, HOSTED),
        ("pull_request", "refs/pull/1/merge", "false", json.dumps(HOSTED), HOSTED),
        ("workflow_dispatch", main, "true", mac, HOSTED),
        ("schedule", main, "true", mac, HOSTED),
    ]
    for event, ref, trusted, runner, expected in cases:
        got = _signing_runner(job, event, ref, trusted, runner)
        assert got == expected, (event, ref, trusted)


def test_the_release_key_is_handed_only_to_a_push_to_main() -> None:
    # The runs-on above is what keeps the key off hosted runners: every step
    # that reads a signing secret must be gated on the same event, so a run
    # that lands hosted is never handed it.
    text = (WORKFLOWS / "check.agent-android.yml").read_text()
    uses = re.findall(r"\$\{\{[^}]*\bsecrets\.MUSTER_[A-Z_]+[^}]*\}\}", text)
    assert uses, "the signing secrets moved; re-read this test"
    gate = "(github.event_name == 'push' && github.ref == 'refs/heads/main') &&"
    for expr in uses:
        assert gate in expr, expr


@pytest.mark.parametrize("workflow", sorted({**HOSTED_ONLY, **SIGNING}))
def test_no_other_job_can_reach_the_mac_mini(workflow: str) -> None:
    for name, job in _jobs(workflow).items():
        if "mac-mini" in str(job.get("runs-on", "")) or "fromJSON" in str(
            job.get("runs-on", "")
        ):
            assert workflow in SIGNING and name == SIGNING[workflow], (
                f"{workflow}: {name}"
            )
