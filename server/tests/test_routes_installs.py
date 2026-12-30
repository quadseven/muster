"""The one read a publishing job has: narrow, behind its own token, read-only."""
from __future__ import annotations

import dataclasses
import datetime as dt

import pytest
from fastapi.testclient import TestClient

from muster import kith as kith_store
from muster import routes_installs, telemetry
from muster.api import State, create_app
from muster.ca import Authority
from muster.enroll import Enrollment

TOKEN = "a-token-only-this-test-holds-0123456789"
LISTED, SILENT, OTHER = "a" * 64, "b" * 64, "c" * 64
PACKAGE = "com.example.companion"
AT = dt.datetime(2026, 12, 22, 17, 0, tzinfo=dt.timezone.utc)
ENV = {
    "MUSTER_REPORTED_TOKEN": TOKEN,
    "MUSTER_REPORTED_PACKAGE": PACKAGE,
    "MUSTER_REPORTED_DEVICES": f"{LISTED} {SILENT}",
}


def _report(version):
    return kith_store.Report(
        received_at=AT,
        steps=(kith_store.StepReport("wifi", "joined the-network-name", ("a concern",)),),
        packages=(
            kith_store.PackageReport("com.example.other", 7),
            kith_store.PackageReport(PACKAGE, version),
        ),
        security_patch="2026-12-01",
        build_id="BUILD",
        pending_update=True,
    )


def _state(env=ENV):
    records = kith_store.MemoryRecords()
    records._reports.update({LISTED: _report(520), OTHER: _report(519)})
    return State(
        enrollment=Enrollment(clock=lambda: 0.0),
        authority=Authority.create("muster test CA"),
        kith=kith_store.Kith(records),
        telemetry=telemetry.Telemetry(record=True),
        reported_builds=routes_installs.from_env(env),
    )


def _ask(state, authorization=f"Bearer {TOKEN}"):
    headers = {} if authorization is None else {"Authorization": authorization}
    return TestClient(create_app(state)).get(routes_installs.PATH, headers=headers)


def test_it_answers_the_version_and_the_time_and_nothing_else():
    response = _ask(_state())
    assert response.status_code == 200
    assert response.json() == {
        "devices": {LISTED: {"version_code": 520, "reported_at": "2026-12-22T17:00:00+00:00"}}
    }
    assert response.headers["cache-control"] == "no-store"


def test_a_device_outside_the_list_looks_like_one_nobody_knows():
    """SILENT is listed and unknown, OTHER is known and not listed."""
    with_other = _ask(_state()).text
    state = _state()
    del state.kith.records._reports[OTHER]
    assert _ask(state).text == with_other
    assert OTHER not in with_other and SILENT not in with_other


def test_a_package_that_is_not_installed_has_no_version():
    state = _state()
    state.kith.records._reports[LISTED] = _report(None)
    assert _ask(state).json()["devices"][LISTED]["version_code"] is None


@pytest.mark.parametrize(
    "authorization",
    [None, "", "Bearer", "Bearer ", TOKEN, f"Basic {TOKEN}", f"Bearer {TOKEN}x",
     f"Bearer {TOKEN[:-1]}", "Bearer \u00e9".encode("latin-1")],
)
def test_any_other_token_is_refused_and_told_nothing(authorization):
    response = _ask(_state(), authorization)
    assert response.status_code == 401
    assert LISTED not in response.text and TOKEN not in response.text


def test_the_token_is_compared_in_constant_time(monkeypatch):
    seen = []
    real = routes_installs.hmac.compare_digest
    monkeypatch.setattr(
        routes_installs.hmac, "compare_digest", lambda a, b: seen.append((a, b)) or real(a, b)
    )
    assert _ask(_state(), "Bearer wrong").status_code == 401
    assert seen == [(b"Bearer wrong", f"Bearer {TOKEN}".encode())]


@pytest.mark.parametrize(
    "change",
    [
        dict.fromkeys(ENV, ""),
        {"MUSTER_REPORTED_TOKEN": ""},
        {"MUSTER_REPORTED_TOKEN": "x" * (routes_installs.MIN_TOKEN_CHARS - 1)},
        {"MUSTER_REPORTED_TOKEN": "\u00e9" * 40},
        {"MUSTER_REPORTED_PACKAGE": ""},
        {"MUSTER_REPORTED_PACKAGE": "two packages.here"},
        {"MUSTER_REPORTED_DEVICES": ""},
        {"MUSTER_REPORTED_DEVICES": f"{LISTED} not-a-key-id"},
    ],
)
def test_without_all_three_settings_there_is_no_route(change):
    state = _state(ENV | change)
    assert state.reported_builds is None
    paths = {getattr(route, "path", None) for route in create_app(state).routes}
    assert routes_installs.PATH not in paths
    asked, unknown = _ask(state), TestClient(create_app(state)).get("/v1/installs/nothing")
    assert (asked.status_code, asked.text) == (unknown.status_code, unknown.text) == (404, asked.text)


def test_it_only_reads():
    routes = [r for r in create_app(_state()).routes if getattr(r, "path", "") == routes_installs.PATH]
    assert [sorted(r.methods) for r in routes] == [["GET"]]


def test_a_store_that_cannot_be_read_is_not_an_empty_answer():
    state = _state()

    class Gone(kith_store.MemoryRecords):
        def report(self, key_id):
            raise kith_store.NoConnection("the store is away")

    state.kith = kith_store.Kith(Gone())
    response = _ask(state)
    assert response.status_code == 503
    assert "devices" not in response.json()


def test_the_token_is_not_in_anything_that_prints_the_state():
    reader = _state().reported_builds
    assert TOKEN not in repr(reader)
    assert reader == dataclasses.replace(reader)
