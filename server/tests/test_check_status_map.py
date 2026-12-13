"""The cross-language check on device-facing HTTP status and error code maps.

`check.agent-android.yml` runs `tools/check_status_map.py` against the JSON map
that `EnrollmentClientTest` writes. It lives in tools/ and is not a package, so
it is loaded from its path here.
"""
from __future__ import annotations

import importlib.util
import json
import pathlib

import pytest
from muster import device_channel, routes_enroll

_TOOL = pathlib.Path(__file__).resolve().parent.parent / "tools" / "check_status_map.py"
_spec = importlib.util.spec_from_file_location("check_status_map", _TOOL)
assert _spec is not None and _spec.loader is not None
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

_EXPECTED_ENROLLMENT = {
    400: "malformed-request",
    403: "no-such-code",
    409: "code-used",
    410: "code-expired",
    422: "untrusted-csr",
    429: "too-many-attempts",
    503: "service-unavailable",
}

_EXPECTED_PROOF = {
    400: ["cert-unreadable", "malformed-request", "no-such-nonce"],
    401: ["bad-signature", "cert-not-ours"],
    403: ["device-revoked"],
    408: ["nonce-expired"],
    409: ["cert-expired"],
    429: ["rate-limited"],
    503: ["service-unavailable"],
}

_EXPECTED_RENEWAL = {
    400: ["cert-unreadable", "malformed-request", "no-such-nonce"],
    401: ["bad-signature", "cert-not-ours"],
    403: ["device-revoked", "key-mismatch", "not-enrolled"],
    408: ["nonce-expired"],
    409: ["cert-expired", "renewal-recently-issued", "renewal-too-early"],
    422: ["untrusted-csr"],
    503: ["service-unavailable"],
}


def _full_payload() -> dict:
    return {
        "enrollment": {str(k): v for k, v in _EXPECTED_ENROLLMENT.items()},
        "proof": {str(k): list(v) for k, v in _EXPECTED_PROOF.items()},
        "renewal": {str(k): list(v) for k, v in _EXPECTED_RENEWAL.items()},
    }


def _run(tmp_path: pathlib.Path, payload: dict) -> int:
    status_map = tmp_path / "agent-status-map.json"
    status_map.write_text(json.dumps(payload))
    return tool.main(["check_status_map.py", str(status_map)])


def test_device_status_meanings_covers_every_device_facing_code():
    assert routes_enroll.DEVICE_STATUS_MEANINGS == _EXPECTED_ENROLLMENT


def test_proof_and_renewal_status_maps_match_expected_contracts():
    assert device_channel.PROOF_STATUS_CODES == _EXPECTED_PROOF
    assert device_channel.RENEWAL_STATUS_CODES == _EXPECTED_RENEWAL


def test_the_agent_and_the_server_agree_on_all_seven_statuses(tmp_path, capsys):
    assert _run(tmp_path, _full_payload()) == 0
    out = capsys.readouterr().out
    assert "enrollment (7)" in out
    assert "proof (7)" in out
    assert "renewal (7)" in out


@pytest.mark.parametrize("missing", [400, 422, 503])
def test_a_missing_status_fails(tmp_path, capsys, missing):
    payload = _full_payload()
    del payload["enrollment"][str(missing)]
    assert _run(tmp_path, payload) == 1
    assert f"enrollment: server returns {missing}" in capsys.readouterr().err


def test_a_mismatched_meaning_fails(tmp_path, capsys):
    payload = _full_payload()
    payload["enrollment"]["422"] = "wrong-meaning"
    assert _run(tmp_path, payload) == 1
    err = capsys.readouterr().err
    assert "422:" in err and "untrusted-csr" in err and "wrong-meaning" in err


def test_an_extra_agent_status_fails(tmp_path, capsys):
    payload = _full_payload()
    payload["enrollment"]["502"] = "bad-gateway"
    assert _run(tmp_path, payload) == 1
    assert "agent handles 502" in capsys.readouterr().err


@pytest.mark.parametrize("missing", [408, 409, 503])
def test_missing_proof_status_fails(tmp_path, capsys, missing):
    payload = _full_payload()
    del payload["proof"][str(missing)]
    assert _run(tmp_path, payload) == 1
    assert f"proof: server returns {missing}" in capsys.readouterr().err


def test_mismatched_proof_codes_fail(tmp_path, capsys):
    payload = _full_payload()
    payload["proof"]["401"] = ["bad-signature"]
    assert _run(tmp_path, payload) == 1
    err = capsys.readouterr().err
    assert "proof 401:" in err and "cert-not-ours" in err


@pytest.mark.parametrize("missing", [409, 422, 503])
def test_missing_renewal_status_fails(tmp_path, capsys, missing):
    payload = _full_payload()
    del payload["renewal"][str(missing)]
    assert _run(tmp_path, payload) == 1
    assert f"renewal: server returns {missing}" in capsys.readouterr().err


def test_mismatched_renewal_codes_fail(tmp_path, capsys):
    payload = _full_payload()
    payload["renewal"]["409"] = ["cert-expired"]
    assert _run(tmp_path, payload) == 1
    err = capsys.readouterr().err
    assert "renewal 409:" in err and "renewal-too-early" in err


def test_missing_surface_section_fails(tmp_path, capsys):
    payload = _full_payload()
    del payload["proof"]
    assert _run(tmp_path, payload) == 1
    assert "missing 'proof' object" in capsys.readouterr().err


def test_the_agent_map_being_missing_is_a_failure(tmp_path):
    assert tool.main(["check_status_map.py", str(tmp_path / "absent.json")]) == 1


@pytest.mark.parametrize("argv", [["tool"], ["tool", "a", "b"]])
def test_the_wrong_arguments_are_a_usage_error(argv):
    assert tool.main(argv) == 2
