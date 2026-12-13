"""The cross-language check on device-facing enrollment HTTP status codes.

`check.agent-android.yml` runs `tools/check_status_map.py` against the JSON map
that `EnrollmentClientTest` writes. It lives in tools/ and is not a package, so
it is loaded from its path here.
"""
from __future__ import annotations

import importlib.util
import json
import pathlib

import pytest
from muster import routes_enroll

_TOOL = pathlib.Path(__file__).resolve().parent.parent / "tools" / "check_status_map.py"
_spec = importlib.util.spec_from_file_location("check_status_map", _TOOL)
assert _spec is not None and _spec.loader is not None
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

_EXPECTED_STATUSES = {
    400: "malformed-request",
    403: "no-such-code",
    409: "code-used",
    410: "code-expired",
    422: "untrusted-csr",
    429: "too-many-attempts",
    503: "service-unavailable",
}


def _run(tmp_path: pathlib.Path, agent: dict[int, str]) -> int:
    status_map = tmp_path / "agent-status-map.json"
    status_map.write_text(json.dumps({str(k): v for k, v in agent.items()}))
    return tool.main(["check_status_map.py", str(status_map)])


def test_device_status_meanings_covers_every_device_facing_code():
    assert routes_enroll.DEVICE_STATUS_MEANINGS == _EXPECTED_STATUSES


def test_the_agent_and_the_server_agree_on_all_seven_statuses(tmp_path, capsys):
    assert _run(tmp_path, _EXPECTED_STATUSES) == 0
    out = capsys.readouterr().out
    assert "agree on 7 status codes" in out


@pytest.mark.parametrize("missing", [400, 422, 503])
def test_a_missing_status_fails(tmp_path, capsys, missing):
    partial = {k: v for k, v in _EXPECTED_STATUSES.items() if k != missing}
    assert _run(tmp_path, partial) == 1
    assert f"server returns {missing}" in capsys.readouterr().err


def test_a_mismatched_meaning_fails(tmp_path, capsys):
    wrong = dict(_EXPECTED_STATUSES)
    wrong[422] = "wrong-meaning"
    assert _run(tmp_path, wrong) == 1
    err = capsys.readouterr().err
    assert "422:" in err and "untrusted-csr" in err and "wrong-meaning" in err


def test_an_extra_agent_status_fails(tmp_path, capsys):
    extra = {**_EXPECTED_STATUSES, 502: "bad-gateway"}
    assert _run(tmp_path, extra) == 1
    assert "agent handles 502" in capsys.readouterr().err


def test_the_agent_map_being_missing_is_a_failure(tmp_path):
    assert tool.main(["check_status_map.py", str(tmp_path / "absent.json")]) == 1


@pytest.mark.parametrize("argv", [["tool"], ["tool", "a", "b"]])
def test_the_wrong_arguments_are_a_usage_error(argv):
    assert tool.main(argv) == 2
