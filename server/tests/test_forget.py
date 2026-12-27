"""Forgetting a revoked device (muster#370).

A revoked device can be forgotten: it leaves the Recognized devices roster, its
key stays refused, and its certificates stay on the revocation list until their
own expiry. The row is kept as a tombstone rather than deleted, because a delete
would cascade to the certificates (and drop their serials from the CRL), and
because a presented certificate with no row is written back by proof
(muster#166), which would make a forgotten device active again.

Every test here fails on the code before this change.
"""
from __future__ import annotations

import datetime as dt
import secrets

import pytest

from dataclasses import dataclass

from muster import policy, standing
from muster.kith import Certificate
from muster.standing import Refusal, Stamps, Standing, Transition
from tests.test_api import (
    ADMIN,
    _collect_identity,
    _enrolled_device,
    _fetch_config,
    _kith_state,
    _published_and_proving,
)
from tests.test_standing import START, Ticking, _on_route, held  # noqa: F401

REVOKED = Standing(revoked=True)
FORGOTTEN = Standing(revoked=True, forgotten=True)
LATER = START + dt.timedelta(minutes=5)


# --- the standing table -----------------------------------------------------

@pytest.mark.parametrize(
    "now",
    [
        Standing(),
        Standing(wipe_pending=True),
        Standing(reboot_requested=True),
        Standing(wipe_pending=True, reboot_requested=True),
    ],
)
def test_forget_is_refused_unless_the_device_is_revoked(now):
    answer = standing.permits(now, standing.FORGET)
    assert isinstance(answer, Refusal)
    assert answer.status == 409


def test_forget_is_permitted_from_a_revoked_device():
    assert standing.permits(REVOKED, standing.FORGET) == Transition(standing.FORGET)
    assert standing.permits(Standing(revoked=True, reboot_requested=True), standing.FORGET) == (
        Transition(standing.FORGET)
    )


@pytest.mark.parametrize("verb", standing.VERBS)
def test_a_forgotten_device_refuses_every_verb(verb):
    answer = standing.permits(FORGOTTEN, verb)
    assert isinstance(answer, Refusal)
    assert answer.status == (403 if verb in standing.DEVICE_VERBS else 409)


def test_a_forgotten_device_is_served_refused_even_if_a_racing_erase_lifted_its_revocation():
    assert standing.served(FORGOTTEN) == standing.Served(refused=True, wipe=False, reboot=False)
    assert standing.served(Standing(wipe_pending=True, forgotten=True)).refused


def test_only_a_revoked_device_is_offered_forget():
    assert "forget" in standing.offered(REVOKED)
    assert "forget" not in standing.offered(Standing())
    assert "forget" not in standing.offered(Standing(wipe_pending=True))
    assert standing.offered(FORGOTTEN) == ()


def test_forget_stamps_the_time_on_a_revoked_row_and_nothing_else_changes():
    after = standing.written(standing.FORGET, Stamps(revoked_at=START), LATER)
    assert after == Stamps(revoked_at=START, forgotten_at=LATER)
    assert standing.written(standing.FORGET, Stamps(), LATER) is None


@pytest.mark.parametrize("verb", standing.VERBS)
def test_no_verb_changes_a_forgotten_row(verb):
    stamps = Stamps(revoked_at=START, forgotten_at=START)
    assert standing.written(verb, stamps, LATER) is None


# --- the store (both adapters, when a database is available) ----------------

def test_forgetting_a_revoked_device_takes_it_off_the_roll_and_keeps_its_serial_revoked(held):
    kith, key, clock = held
    serial = kith.history(key)[0].serial
    assert kith.set_revoked(key, True)

    assert kith.set_forgotten(key)

    assert key not in {m.device.key_id for m in kith.roll()}
    member = kith.member(key)
    assert member is not None
    assert member.device.forgotten_at is not None
    assert member.device.revoked_at is not None
    assert serial in {s.certificate.serial for s in kith.unexpired_revocations(clock())}


def test_a_forgotten_device_cannot_be_readmitted_forgotten_again_or_woken_by_a_wipe(held):
    kith, key, _clock = held
    assert kith.set_revoked(key, True)
    assert kith.set_forgotten(key)

    assert kith.set_revoked(key, False) is False
    assert kith.set_forgotten(key) is False
    assert kith.set_wipe_pending(key, True) is False
    device = kith.member(key).device
    assert device.revoked_at is not None
    assert device.wipe_pending_at is None


def test_forget_needs_a_revoked_device_in_the_store(held):
    kith, key, _clock = held
    assert kith.set_forgotten(key) is False
    assert kith.member(key).device.forgotten_at is None


def test_a_renewal_cannot_bring_a_forgotten_device_back_to_the_roll(held):
    kith, key, clock = held
    device = kith.member(key).device
    assert kith.set_revoked(key, True)
    assert kith.set_forgotten(key)

    public_serial = secrets.token_hex(8).upper()
    renewed = Certificate(
        serial=public_serial,
        request_id=secrets.token_hex(8),
        not_before=START,
        not_after=START + dt.timedelta(days=90),
        issued_at=clock(),
        certificate_pem="not a real certificate",
    )
    kith.issued(device, renewed)

    assert key not in {m.device.key_id for m in kith.roll()}
    assert kith.member(key).device.revoked_at is not None
    assert public_serial in {s.certificate.serial for s in kith.unexpired_revocations(clock())}


# --- the routes and the device channel ---------------------------------------

@dataclass
class Forgettable:
    client: object
    key: str
    device_key: object
    identity: object
    clock: Ticking
    state: object
    policy_root: object


@pytest.fixture()
def forgettable(tmp_path):
    """A really-enrolled device, with the kith and policy directory it writes to."""
    root = tmp_path / "policy"
    root.mkdir()
    (root / "kith.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    clock = Ticking()
    state, _records = _kith_state(clock_=clock)
    state.policies = policy.Policies(root=root)
    client, _apk = _published_and_proving(state, tmp_path)
    key, device_key = _enrolled_device(client, state, tmp_path)
    return Forgettable(
        client, key, device_key, _collect_identity(client, state), clock, state, root
    )


def _forget(enrolled):
    return enrolled.client.post(f"/v1/kith/{enrolled.key}/forget", json={}, cookies=ADMIN)


def test_forget_is_a_conflict_on_a_device_that_is_not_revoked(forgettable):
    response = _forget(forgettable)
    assert response.status_code == 409


def test_forget_is_not_found_for_a_key_the_kith_never_heard_of(forgettable):
    response = forgettable.client.post(
        "/v1/kith/" + "0" * 64 + "/forget", json={}, cookies=ADMIN
    )
    assert response.status_code == 404


def test_a_forgotten_device_leaves_the_roster_and_is_refused_with_its_old_certificate(forgettable):
    assert _on_route(forgettable, "revoke").status_code == 200

    response = _forget(forgettable)

    assert response.status_code == 200
    assert response.json()["forgotten"] is True
    roster = forgettable.client.get("/v1/kith", cookies=ADMIN).json()
    listed = {d["key_id"] for d in roster["devices"]}
    assert forgettable.key not in listed
    assert _fetch_config(forgettable.client, forgettable.device_key, forgettable.identity).status_code == 403
    # Refused, and not written back: proof must not re-record a presented
    # certificate of a forgotten device as a fresh, listed device (muster#166).
    roster = forgettable.client.get("/v1/kith", cookies=ADMIN).json()
    assert forgettable.key not in {d["key_id"] for d in roster["devices"]}


def test_a_forgotten_device_cannot_be_readmitted_through_the_route(forgettable):
    assert _on_route(forgettable, "revoke").status_code == 200
    assert _forget(forgettable).status_code == 200

    assert _on_route(forgettable, "readmit").status_code == 409
    assert _fetch_config(forgettable.client, forgettable.device_key, forgettable.identity).status_code == 403


def test_forget_reports_the_device_policy_files_it_orphans(forgettable):
    root = forgettable.policy_root
    (root / f"{forgettable.key}.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    assert _on_route(forgettable, "revoke").status_code == 200

    response = _forget(forgettable)

    assert response.status_code == 200
    assert response.json()["orphaned_policy_files"] == [f"{forgettable.key}.restrictions"]
    assert (root / f"{forgettable.key}.restrictions").exists()


def test_forget_is_refused_before_anything_is_written_when_the_policy_directory_is_unreadable(
    forgettable,
):
    assert _on_route(forgettable, "revoke").status_code == 200
    forgettable.policy_root.chmod(0)
    try:
        response = _forget(forgettable)
    finally:
        forgettable.policy_root.chmod(0o755)
    if response.status_code == 200:
        pytest.skip("this process can read a directory with mode 000 (root)")
    assert response.status_code == 503
    assert forgettable.state.kith.member(forgettable.key).device.forgotten_at is None


def test_a_forgotten_device_cannot_change_role_name_or_arm_short_renewal(forgettable):
    assert _on_route(forgettable, "revoke").status_code == 200
    assert _forget(forgettable).status_code == 200

    role_res = forgettable.client.post(
        f"/v1/kith/{forgettable.key}/role",
        json={"role": "relay"},
        cookies=ADMIN,
    )
    assert role_res.status_code == 409, role_res.text
    assert role_res.json()["detail"] == standing.FORGOTTEN_DETAIL
    assert forgettable.state.kith.member(forgettable.key).device.role == ""

    name_res = forgettable.client.post(
        f"/v1/kith/{forgettable.key}/name",
        json={"name": "still-renamed"},
        cookies=ADMIN,
    )
    assert name_res.status_code == 409, name_res.text
    assert name_res.json()["detail"] == standing.FORGOTTEN_DETAIL
    assert forgettable.state.kith.member(forgettable.key).device.admin_name is None

    short_res = forgettable.client.post(
        f"/v1/kith/{forgettable.key}/short-renewal",
        json={"lifetime_hours": 36},
        cookies=ADMIN,
    )
    assert short_res.status_code == 409, short_res.text
    assert short_res.json()["detail"] == standing.FORGOTTEN_DETAIL
    assert forgettable.state.short_renewals.peek(forgettable.key) is None


def test_store_and_postgres_sql_guard_forgotten_rows_on_every_mutation():
    from muster.kith import Kith, MemoryRecords, PostgresRecords
    from tests.test_kith import FakeConnection, a_certificate, a_device

    records = MemoryRecords()
    kith = Kith(records, clock=Ticking())
    dev = a_device(b"forget-guard-key", name="Tablet")
    kith.issued(dev, a_certificate("F001"))
    assert kith.set_revoked(dev.key_id, True)
    assert kith.set_forgotten(dev.key_id)

    assert kith.set_role(dev.key_id, "relay") is False
    assert kith.set_admin_name(dev.key_id, "Hallway") is False
    assert kith.member(dev.key_id).device.role == ""
    assert kith.member(dev.key_id).device.admin_name is None

    connection = FakeConnection(rows=[])
    pg = PostgresRecords("postgresql://x", connect=lambda dsn, timeout: connection)
    pg.record_role("abc", "relay")
    pg.record_admin_name("abc", "Hallway")
    pg.record_reboot_requested("abc", START)
    pg.record_wipe_acknowledged("abc", START)
    pg.record_reboot_acknowledged("abc")

    updates = [sql for sql, _ in connection.log if sql.lstrip().startswith("UPDATE kith_device")]
    assert len(updates) == 5, updates
    for sql in updates:
        assert "forgotten_at IS NULL" in sql, sql
