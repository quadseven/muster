"""The kith as a record, and what it does when the record cannot be reached.

Two groups of tests, and they are testing opposite properties.

The first group is about IDENTITY: a device is its key, so a renewal has to land
on the device that already exists rather than beside it. Read
`test_a_renewal_updates_the_same_device` first - it is the reason the tables are
shaped the way they are, and the reason the device table is not keyed on the
certificate.

The second group is about AVAILABILITY, and it is the one that would be easy to
leave untested because everything in it is a failure path. muster holds a CA. If
a database outage stops it signing, devices stop renewing, and a device that
stops renewing LAPSES - which is not a retry, it is a human, a pairing code and,
on a Device Owner phone, a factory reset. So `test_issuing_carries_on_when_the
_store_is_down` is not an edge case; it is the property the store was allowed to
exist on condition of.
"""
from __future__ import annotations

import datetime as dt
import os
import threading
import time

import pytest

from muster import kith as kith_store
from muster.enroll import fingerprint, key_id
from muster.kith import Certificate, Device, Kith, MemoryRecords, Unreachable

START = dt.datetime(2026, 8, 19, 12, 0, tzinfo=dt.timezone.utc)


class Clock:
    """A clock a test can move, because every rule below is about time."""

    def __init__(self) -> None:
        self.t = START

    def __call__(self) -> dt.datetime:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += dt.timedelta(seconds=seconds)


class Breakable(MemoryRecords):
    """A real store that can be told to stop answering, and counts attempts.

    Subclasses MemoryRecords rather than faking the interface, so a test that
    breaks it and then mends it is checking that the SAME store recovers - which
    is what a database coming back looks like. Counting attempts is how the
    cooldown is tested at all: "it did not fail" and "it did not try" look
    identical from the outside.
    """

    def __init__(self) -> None:
        super().__init__()
        self.up = True
        self.attempts = 0

    def _check(self) -> None:
        self.attempts += 1
        if not self.up:
            raise OSError("connection refused")

    def describe(self) -> str:
        return "breakable"

    def record_issuance(self, device, certificate) -> None:
        self._check()
        super().record_issuance(device, certificate)

    def record_seen(self, key_id_, at, interval_s=None) -> None:
        self._check()
        super().record_seen(key_id_, at, interval_s)

    def record_collected(self, request_id, at) -> None:
        self._check()
        super().record_collected(request_id, at)

    def record_report(self, key_id_, report) -> None:
        self._check()
        super().record_report(key_id_, report)

    def report(self, key_id_):
        self._check()
        return super().report(key_id_)

    def reports(self):
        self._check()
        return super().reports()

    def report_summaries(self):
        self._check()
        return super().report_summaries()

    def roll(self):
        self._check()
        return super().roll()

    def member(self, key_id_):
        self._check()
        return super().member(key_id_)

    def history(self, key_id_):
        self._check()
        return super().history(key_id_)

    def latest_issued(self, key_id_, at):
        self._check()
        return super().latest_issued(key_id_, at)

    def awaiting_collection(self, request_id):
        self._check()
        return super().awaiting_collection(request_id)


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def records():
    return Breakable()


@pytest.fixture()
def kith(records, clock):
    return Kith(records, clock=clock)


def a_device(key: bytes = b"device-one", name: str = "Pixel 6a", at=START) -> Device:
    return Device(
        key_id=key_id(key),
        fingerprint=fingerprint(key),
        name=name,
        first_seen=at,
        last_seen=at,
    )


def a_certificate(serial: str, request_id: str = "req-1", at=START) -> Certificate:
    return Certificate(
        serial=serial,
        request_id=request_id,
        not_before=at,
        not_after=at + dt.timedelta(days=90),
        issued_at=at,
        certificate_pem=f"-----BEGIN CERTIFICATE-----{serial}",
    )


# ---- identity: a device is its key --------------------------------------


def test_a_renewal_updates_the_same_device(kith, clock):
    """THE test for the shape of the tables.

    Renewal issues a NEW certificate to the SAME device: the device keeps the
    key it generated in its own hardware and asks for a fresh certificate over
    it. A store keyed on the certificate would answer "two devices" here, and
    the device list would silently become a certificate list - growing an extra
    phone every ninety days for a fleet that had not changed.
    """
    kith.issued(a_device(), a_certificate("AAAA", request_id="req-1"))

    clock.advance(60 * 60 * 24 * 60)  # sixty days later, renewal time
    kith.issued(
        a_device(at=clock()), a_certificate("BBBB", request_id="req-2", at=clock())
    )

    roll = kith.roll()
    assert len(roll) == 1, f"a renewal created a second device: {roll}"
    assert roll[0].certificates == 2
    assert roll[0].current_serial == "BBBB", "the newest certificate is the current one"

    serials = [c.serial for c in kith.history(roll[0].device.key_id)]
    assert serials == ["AAAA", "BBBB"], "the history is both certificates, in order"


def test_a_renewal_does_not_move_first_seen(kith, clock):
    """When a device joined the kith is not when it last renewed.

    Overwriting first_seen would make every device look like it enrolled at its
    most recent renewal, so the one column that answers "how long has this been
    here" would only ever say "about ninety days" for the whole estate.
    """
    kith.issued(a_device(), a_certificate("AAAA"))
    clock.advance(60 * 60 * 24 * 60)
    kith.issued(a_device(at=clock()), a_certificate("BBBB", at=clock()))

    device = kith.roll()[0].device
    assert device.first_seen == START
    assert device.last_seen == clock()


def test_a_new_key_is_a_new_device(kith):
    """A device that generates a fresh key has to be vouched for again.

    Not a limitation to work around - the same rule from the other end. The
    administrator vouched for a FINGERPRINT (CONTEXT.md), so a different key is
    something nobody has approved, and it must not inherit an existing device's
    row and its history.
    """
    kith.issued(a_device(key=b"device-one"), a_certificate("AAAA"))
    kith.issued(a_device(key=b"device-two"), a_certificate("BBBB", request_id="req-2"))

    assert len(kith.roll()) == 2


def test_the_short_fingerprint_is_a_rendering_of_the_key_id():
    """The console and the table must be talking about the same key.

    The fingerprint on screen is deliberately truncated so a human can read it
    aloud; the kith is keyed on the whole digest. If those two ever stopped
    being the same hash of the same bytes, an operator would search for what
    they read off a phone and find nothing.
    """
    key = b"some-public-key-der"
    assert fingerprint(key).replace(" ", "") == key_id(key).upper()[:16]


def test_replaying_a_write_does_not_duplicate_a_certificate(kith, records):
    """A deferred write may be applied twice; the record must not double.

    The backlog is replayed on recovery, and a drain that failed halfway can
    replay an entry the store had actually accepted. Making that free is why
    both implementations key certificates on the serial.
    """
    kith.issued(a_device(), a_certificate("AAAA"))
    records.record_issuance(a_device(), a_certificate("AAAA"))

    assert kith.roll()[0].certificates == 1


def test_certificate_status_follows_the_device_across_renewals(kith, clock):
    """Revocation is on the key, while relying parties ask about serials.

    Both issued certificates have to inherit the one device decision. Looking
    up only the current certificate would let an older, still-valid identity
    answer good after the administrator revoked the device that holds it.
    """
    kith.issued(a_device(), a_certificate("AAAA", request_id="req-1"))
    clock.advance(3600)
    kith.issued(
        a_device(at=clock()), a_certificate("BBBB", request_id="req-2", at=clock())
    )
    kith.set_revoked(key_id(b"device-one"), True)

    assert kith.certificate_status("AAAA").revoked_at == clock()
    assert kith.certificate_status("BBBB").revoked_at == clock()


def test_expired_certificates_drop_out_of_the_revocation_list(kith, clock):
    expired = a_certificate("AAAA")
    current = a_certificate(
        "BBBB", request_id="req-2", at=START + dt.timedelta(days=1)
    )
    kith.issued(a_device(), expired)
    kith.issued(a_device(at=current.issued_at), current)
    kith.set_revoked(key_id(b"device-one"), True)

    clock.t = expired.not_after

    assert [
        status.certificate.serial
        for status in kith.unexpired_revocations(clock())
    ] == ["BBBB"]


def test_wipe_pending_device_stays_revoked_for_pki_queries(kith, clock):
    """Queueing a wipe clears revoked_at on the row, but OCSP and CRL must
    keep reporting the certificate as revoked until the wipe is called off on
    a previously active device or the device is readmitted."""
    device_key = key_id(b"device-one")
    kith.issued(a_device(), a_certificate("AAAA"))

    clock.advance(60)
    revoked_at = clock()
    kith.set_revoked(device_key, True)
    assert kith.certificate_status("AAAA").revoked_at == revoked_at
    assert [s.certificate.serial for s in kith.unexpired_revocations(clock())] == ["AAAA"]

    clock.advance(60)
    kith.set_wipe_pending(device_key, True)
    # Preserves the original revocation timestamp while the wipe is pending.
    assert kith.certificate_status("AAAA").revoked_at == revoked_at
    revocations = kith.unexpired_revocations(clock())
    assert [(s.certificate.serial, s.revoked_at) for s in revocations] == [
        ("AAAA", revoked_at)
    ]

    clock.advance(60)
    kith.set_wipe_pending(device_key, False)
    assert kith.certificate_status("AAAA").revoked_at == revoked_at
    assert [s.certificate.serial for s in kith.unexpired_revocations(clock())] == ["AAAA"]


def test_wipe_pending_active_device_is_revoked_for_pki_until_called_off(kith, clock):
    """An active device queued for wipe is reported revoked at wipe_pending_at,
    and returns to good if the wipe is called off."""
    device_key = key_id(b"device-one")
    kith.issued(a_device(), a_certificate("AAAA"))

    clock.advance(60)
    wipe_at = clock()
    kith.set_wipe_pending(device_key, True)
    assert kith.certificate_status("AAAA").revoked_at == wipe_at
    assert [(s.certificate.serial, s.revoked_at) for s in kith.unexpired_revocations(clock())] == [
        ("AAAA", wipe_at)
    ]

    clock.advance(60)
    kith.set_wipe_pending(device_key, False)
    assert kith.certificate_status("AAAA").revoked_at is None
    assert kith.unexpired_revocations(clock()) == []


def test_last_seen_only_moves_forward(kith, clock):
    """A deferred touch that drains late must not drag last_seen backwards."""
    kith.issued(a_device(), a_certificate("AAAA"))
    clock.advance(3600)
    kith.seen(key_id(b"device-one"))
    later = clock()

    records_view = kith.roll()[0].device
    assert records_view.last_seen == later

    clock.t = START  # a stale entry, drained out of order
    kith.seen(key_id(b"device-one"))
    assert kith.roll()[0].device.last_seen == later


def test_a_proof_from_a_device_the_store_never_heard_of_is_not_an_error(kith):
    """Exactly what happens after an outage swallowed a device's issuance.

    The device holds a real certificate - that is its membership - so proving
    possession must not blow up because no row was ever written for it.
    """
    kith.seen(key_id(b"never-recorded"))
    assert kith.roll() == []


# ---- availability: the store is allowed to fail, issuance is not --------


def test_issuing_carries_on_when_the_store_is_down(kith, records):
    """THE test the whole design exists for.

    A write that raised here would propagate to the vouch endpoint, and an
    administrator standing next to a phone would get a 500 for a certificate
    that had already been signed. Worse, the same failure on renewal means every
    device whose certificate expires during a database outage LAPSES, and lapse
    is not a retry - it is a wipe and a re-enrollment with a human present.
    """
    records.up = False

    kith.issued(a_device(), a_certificate("AAAA"))  # must not raise
    kith.seen(key_id(b"device-one"))
    kith.collected("req-1")

    assert kith.status()["state"] == "deferring"
    assert kith.status()["deferred"] == 3


def test_what_happened_during_an_outage_is_written_when_the_store_returns(
    kith, records, clock
):
    records.up = False
    kith.issued(a_device(), a_certificate("AAAA", request_id="req-1"))
    kith.collected("req-1")

    records.up = True
    clock.advance(kith_store.COOLDOWN_S)

    assert kith.flush() == 0, "the backlog was not replayed"
    roll = kith.roll()
    assert len(roll) == 1
    assert kith.history(roll[0].device.key_id)[0].collected_at is not None


def test_a_read_during_an_outage_refuses_rather_than_saying_the_kith_is_empty(
    kith, records
):
    """An empty list is a lie that reads exactly like a fleet that vanished.

    The console would render "no devices" and the operator's next move would be
    to go looking for phones rather than for a database.
    """
    records.up = False
    kith.issued(a_device(), a_certificate("AAAA"))

    with pytest.raises(Unreachable):
        kith.roll()
    with pytest.raises(Unreachable):
        kith.member(key_id(b"device-one"))
    with pytest.raises(Unreachable):
        kith.awaiting_collection("req-1")
    with pytest.raises(Unreachable):
        kith.reports()
    with pytest.raises(Unreachable):
        kith.report_summaries()


def test_a_failed_store_is_left_alone_for_the_cooldown(kith, records, clock):
    """"It does not fail" is not enough; it must not BLOCK either.

    Without a cooldown every request during an outage pays a full connect
    timeout, so issuing a certificate would take seconds each. A control plane
    that is merely very slow gets debugged as though it were down.
    """
    records.up = False
    kith.issued(a_device(), a_certificate("AAAA"))
    attempts_after_first_failure = records.attempts

    for _ in range(10):
        kith.issued(a_device(), a_certificate("BBBB"))
    with pytest.raises(Unreachable):
        kith.roll()

    assert records.attempts == attempts_after_first_failure, (
        "the store was touched again while it was known to be down"
    )


def test_the_cooldown_ends_and_the_store_is_tried_again(records, clock):
    from muster import telemetry

    emitter = telemetry.Telemetry(record=True)
    kith = Kith(records, clock=clock, emitter=emitter)
    records.up = False
    kith.issued(a_device(), a_certificate("AAAA"))
    quiet = records.attempts

    clock.advance(kith_store.COOLDOWN_S)
    records.up = True
    kith.seen(key_id(b"device-one"))

    assert records.attempts > quiet
    assert kith.status()["state"] == "ok"
    assert kith.status()["deferred"] == 0
    assert "custom.muster.kith.store.recovered:1|c" in emitter.sent, emitter.sent


def test_recovery_is_declared_on_a_success_and_never_on_the_clock(records, clock):
    """The cooldown expiring says the store is worth TRYING, not that it is back.

    Written as a test because the obvious implementation gets it wrong in a way
    that never shows up: if the breaker clears itself when the clock passes, the
    recovery log and metric can never fire - the flag they key off is already
    gone - and `/readyz` reports a healthy store nothing has spoken to. Both
    failures are invisible precisely while somebody is trying to find out
    whether the database came back.
    """
    from muster import telemetry

    emitter = telemetry.Telemetry(record=True)
    kith = Kith(records, clock=clock, emitter=emitter)
    records.up = False
    kith.issued(a_device(), a_certificate("AAAA"))

    clock.advance(kith_store.COOLDOWN_S * 10)  # the clock alone
    assert kith.status()["state"] == "deferring", "it healed itself on a timer"
    assert not [line for line in emitter.sent if "kith.store.recovered" in line]

    records.up = True
    assert kith.flush() == 0
    assert kith.status()["state"] == "ok"
    assert "custom.muster.kith.store.recovered:1|c" in emitter.sent


def test_an_outage_with_nothing_owed_does_not_announce_recovery_each_retry(
    records, clock
):
    """Draining an EMPTY backlog proves nothing about the store.

    The case is an outage that only ever hit reads - a console being reloaded
    while nobody is enrolling - so there is nothing owed. Treating "the backlog
    is empty" as "the store answered" would log a recovery and then an outage on
    every single retry, which is precisely the alternating noise the once-per-
    outage guard exists to avoid, with a false metric on top.
    """
    from muster import telemetry

    emitter = telemetry.Telemetry(record=True)
    kith = Kith(records, clock=clock, emitter=emitter)
    records.up = False

    with pytest.raises(Unreachable):
        kith.roll()
    clock.advance(kith_store.COOLDOWN_S)
    with pytest.raises(Unreachable):
        kith.roll()

    assert not [line for line in emitter.sent if "kith.store.recovered" in line], (
        "it announced a recovery while the store was still down"
    )
    assert kith.status()["state"] == "deferring"


def test_the_backlog_is_bounded_and_says_when_it_drops_something(records, clock):
    """An unbounded backlog turns a store outage into an OOM kill.

    Which would stop issuance by the back door - the exact outcome the deferral
    exists to prevent. Every dropped entry is counted rather than merely
    dropped: a bound nobody can see is a fleet quietly ceasing to be listed.
    """
    from muster import telemetry

    emitter = telemetry.Telemetry(record=True)
    kith = Kith(records, clock=clock, emitter=emitter, backlog_max=3)
    records.up = False

    for n in range(6):
        kith.issued(a_device(), a_certificate(f"CERT{n}", request_id=f"req-{n}"))

    assert kith.status()["deferred"] == 3
    dropped = [line for line in emitter.sent if "kith.write.dropped" in line]
    assert len(dropped) == 3, emitter.sent


def test_a_drain_stops_at_the_first_refusal_and_keeps_the_order(records, clock):
    """Replay is oldest-first and stops, so a renewal never lands before an issue.

    Applying a later entry over a failed earlier one would try to record a
    renewal for a device whose first issuance had not been written, which the
    foreign key refuses - one row at a time, forever.
    """
    kith = Kith(records, clock=clock)
    records.up = False
    kith.issued(a_device(), a_certificate("AAAA", request_id="req-1"))
    kith.issued(a_device(at=clock()), a_certificate("BBBB", request_id="req-2"))

    # The store comes back but refuses the FIRST entry once more.
    calls = {"n": 0}
    original = records.record_issuance

    def flaky(device, certificate):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("still settling")
        original(device, certificate)

    records.up = True
    records.record_issuance = flaky  # type: ignore[method-assign]
    clock.advance(kith_store.COOLDOWN_S)

    assert kith.flush() == 2, "a failed head must not let the tail through"

    clock.advance(kith_store.COOLDOWN_S)
    assert kith.flush() == 0
    assert [c.serial for c in kith.history(key_id(b"device-one"))] == ["AAAA", "BBBB"]


def test_the_background_flusher_drains_with_no_other_traffic(records, clock):
    """Otherwise the backlog is decoration.

    Deferred writes are replayed by the next enrollment, proof or console load,
    and muster is quiet by design - devices renew every ninety days. A store that
    came back an hour after it left would hold the rows in memory until something
    happened to knock on it, and a pod restarted first would lose them.
    """
    import time

    kith = Kith(records, clock=clock, cooldown_s=0)
    records.up = False
    kith.issued(a_device(), a_certificate("AAAA"))
    assert kith.status()["deferred"] == 1

    records.up = True
    kith.start_flushing(0.01)
    try:
        deadline = time.monotonic() + 5.0
        while kith.status()["deferred"] and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        kith.stop_flushing()

    assert kith.status()["deferred"] == 0, "the flusher never replayed the backlog"
    assert len(records.roll()) == 1


class Rejecting(MemoryRecords):
    """A store that refuses ONE row on its merits and is otherwise healthy.

    The real one is a device name carrying a NUL byte: PostgreSQL `text` cannot
    hold one, so that row is undeliverable no matter how long anybody waits.
    """

    def __init__(self, refuse_serial: str) -> None:
        super().__init__()
        self._refuse = refuse_serial

    def describe(self) -> str:
        return "rejecting"

    def permanent(self, exc: BaseException) -> bool:
        return isinstance(exc, ValueError)

    def record_issuance(self, device, certificate) -> None:
        if certificate.serial == self._refuse:
            raise ValueError("text cannot hold a NUL byte")
        super().record_issuance(device, certificate)


def test_a_row_the_store_will_never_accept_is_dropped_rather_than_retried_forever(clock):
    """The wedge, and it is worse than losing the row.

    An ordered backlog retrying an undeliverable head blocks every later write
    behind it AND opens the breaker, so reads start answering "the store is
    unreachable" while the database is perfectly healthy. Recovery would need
    512 more writes to evict it, or a restart that discards the lot.
    """
    from muster import telemetry

    emitter = telemetry.Telemetry(record=True)
    kith = Kith(Rejecting("BAD"), clock=clock, emitter=emitter)

    kith.issued(a_device(key=b"device-one"), a_certificate("BAD", request_id="r1"))
    kith.issued(a_device(key=b"device-two"), a_certificate("GOOD", request_id="r2"))

    assert kith.status()["deferred"] == 0, "the refused row blocked the queue"
    assert kith.status()["state"] == "ok", "a refused row was reported as an outage"
    assert "custom.muster.kith.write.poison:1|c" in emitter.sent, emitter.sent

    # The healthy device got through, and reads still work.
    assert [m.device.key_id for m in kith.roll()] == [key_id(b"device-two")]


def test_a_store_that_cannot_classify_a_failure_still_cannot_fail_a_vouch(clock):
    """The last unguarded call on the write path, closed.

    `permanent()` hands control back to the store from inside an exception
    handler. If it raised, that would come out of `_defer`, into the vouch
    endpoint, and turn a certificate that had already been signed into a 500 -
    breaking the one promise this module exists to make, through the code that
    was added to keep it.
    """
    class Confused(MemoryRecords):
        def permanent(self, exc):
            raise RuntimeError("the classifier itself is broken")

        def record_issuance(self, device, certificate):
            raise OSError("connection refused")

    kith = Kith(Confused(), clock=clock)

    kith.issued(a_device(), a_certificate("AAAA"))  # must not raise

    # Kept, not dropped: an entry that might be undeliverable is recoverable,
    # one that was fine and got thrown away is not.
    assert kith.status()["deferred"] == 1
    assert kith.status()["state"] == "deferring"


def test_status_answers_while_another_thread_is_inside_a_slow_store(records, clock):
    """/readyz must never queue behind a database call.

    Doing no I/O is not enough. A read holding the lock through a query that has
    gone silent would block this for as long as the query took; the probe allows
    one second by default and three failures remove the pod from the Service. A
    slow database would have stopped issuance without anything consulting it.
    """
    import threading
    import time

    kith = Kith(records, clock=clock)
    inside = threading.Event()
    release = threading.Event()

    def slow_roll():
        inside.set()
        release.wait(5.0)
        return []

    records.roll = slow_roll  # type: ignore[method-assign]
    reader = threading.Thread(target=kith.roll, daemon=True)
    reader.start()
    assert inside.wait(5.0), "the slow read never started"

    started = time.monotonic()
    answer = kith.status()
    elapsed = time.monotonic() - started

    release.set()
    reader.join(5.0)

    assert elapsed < 0.5, f"status queued behind the store for {elapsed:.2f}s"
    assert answer["records"] == "breakable"


def test_shutdown_makes_one_last_attempt_to_write_what_is_owed(records, clock):
    """Everything deferred dies with this process, so shutdown is the last chance.

    And the cooldown is cleared first on purpose: a deploy landing inside those
    thirty seconds would otherwise throw the backlog away without ever asking a
    store that may well be answering again.
    """
    kith = Kith(records, clock=clock)
    records.up = False
    kith.issued(a_device(), a_certificate("AAAA"))
    assert kith.status()["deferred"] == 1

    records.up = True  # back, but still inside the cooldown
    kith.stop_flushing()

    assert kith.status()["deferred"] == 0, "the backlog was discarded at shutdown"
    assert len(records.roll()) == 1


def test_a_stale_replay_does_not_revert_the_device_name(kith, clock):
    """`name = EXCLUDED.name` is order-dependent, and replay is where order is lost.

    A deferred issuance draining after a live one would quietly put a device's
    old name back - during recovery from an outage, which is exactly when nobody
    is looking at the device list for that.
    """
    kith.issued(a_device(name="Pixel 6a"), a_certificate("AAAA", request_id="r1"))
    clock.advance(3600)
    kith.issued(
        a_device(name="hall thermostat", at=clock()),
        a_certificate("BBBB", request_id="r2", at=clock()),
    )
    # An entry from BEFORE the rename, draining late.
    kith.issued(
        a_device(name="Pixel 6a", at=START), a_certificate("CCCC", request_id="r3")
    )

    assert kith.roll()[0].device.name == "hall thermostat"


def test_the_current_certificate_is_settled_when_the_timestamps_tie(kith):
    """Two certificates drained from one backlog can share a timestamp.

    The roll reads the current serial and its expiry as two independent
    subqueries, so an unsettled order lets one line describe two different
    certificates. Serial is unique, which makes the order total.
    """
    for serial in ("AAAA", "FFFF", "BBBB"):
        kith.issued(a_device(), a_certificate(serial, request_id=f"r-{serial}"))

    member = kith.roll()[0]
    assert member.certificates == 3
    assert member.current_serial == "FFFF"
    assert [c.serial for c in kith.history(member.device.key_id)] == [
        "AAAA", "BBBB", "FFFF"
    ]


def test_status_never_touches_the_store(kith, records):
    """`/readyz` calls this every ten seconds; it must not become load.

    And, more importantly, it must not be able to fail - a readiness probe that
    consults the database is a readiness probe that takes the pod out of the
    Service when the database goes away, which stops issuance through the health
    check rather than through the code.
    """
    records.up = False
    kith.issued(a_device(), a_certificate("AAAA"))
    before = records.attempts

    assert kith.status()["state"] == "deferring"
    assert kith.status()["records"] == "breakable"
    assert records.attempts == before


def test_with_no_database_configured_the_kith_is_memory_and_says_so(monkeypatch):
    """Running without a store is a supported mode, not an error.

    Refusing to start would make the database a hard dependency of a process
    that must keep signing when the database is gone. What is NOT acceptable is
    doing it silently, so the mode is on /readyz and in the boot log.
    """
    monkeypatch.delenv("MUSTER_DATABASE_URL", raising=False)
    assert kith_store.from_env().status()["records"] == "memory"


def test_a_dsn_with_a_trailing_newline_is_stripped(monkeypatch):
    """The trap that has already cost this estate a live lockout, once.

    `kubectl create secret --from-file` fed by `print()` stores the newline, and
    a DSN with one in it fails to connect in a way that names neither the
    newline nor the secret. api.py strips the admin token for the same reason; a
    fix in one place only is a fix the next copy-paste undoes.

    Asserted on what reaches the DRIVER, not on the mode the store reports: the
    mode would say "postgres" whether or not the newline had been dealt with.
    """
    monkeypatch.setenv("MUSTER_DATABASE_URL", "  postgresql://muster@host/muster\n")
    assert kith_store.from_env().status()["records"] == "postgres"

    seen = []
    records = kith_store.PostgresRecords(
        "postgresql://muster@host/muster\n",
        connect=lambda dsn, timeout: seen.append(dsn) or FakeConnection(),
    )
    records.record_seen("abc", START)
    assert seen == ["postgresql://muster@host/muster"]


# ---- the SQL, as far as it can be checked without a Postgres ------------


class FakeCursor:
    rowcount = 1

    def __init__(self, log: list, rows: list) -> None:
        self.log = log
        self._rows = rows

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.log.append((sql, params))

    def fetchall(self):
        return self._rows

    def fetchone(self):
        return self._rows[0] if self._rows else None


class FakeConnection:
    """Enough of a DBAPI connection to prove the wiring, and nothing more.

    THIS DOES NOT PROVE THE SQL IS VALID. There is no Postgres on the workstation
    or on the CI runner, so what these tests check is that the right statements
    are issued, in the right order, with the values passed as PARAMETERS rather
    than interpolated. Whether Postgres accepts them is settled by an operator
    running sql/0001_kith.sql, and docs/what-is-deployed.md says so.
    """

    def __init__(self, rows=None, fail_cursor_calls=()) -> None:
        self.log: list = []
        self.rows = rows or []
        self.commits = 0
        self.closed = False
        self.cursor_calls = 0
        # 1-based indices of the cursor() calls that should fail. Call 1 on a
        # fresh connection is the schema; the work comes after it. Indices
        # rather than a flag, because "the schema failed" and "a statement on an
        # established connection failed" are different code paths and a test has
        # to be able to pick one.
        self.fail_cursor_calls = set(fail_cursor_calls)

    def cursor(self):
        self.cursor_calls += 1
        if self.cursor_calls in self.fail_cursor_calls:
            raise OSError("server closed the connection unexpectedly")
        return FakeCursor(self.log, self.rows)

    def commit(self):
        self.commits += 1

    def close(self):
        self.closed = True


def test_the_schema_is_applied_when_a_connection_is_opened():
    """A store that came back empty must start working without a human.

    A restored volume, a recreated cluster, a database nobody remembered to run
    the SQL against - all of them otherwise send every write to the backlog
    forever, with the pod perfectly healthy.
    """
    opened = []

    def connect(dsn, timeout):
        opened.append((dsn, timeout))
        return FakeConnection()

    records = kith_store.PostgresRecords("postgresql://x", connect=connect)
    records.record_seen("abc", START)

    assert opened == [("postgresql://x", kith_store.CONNECT_TIMEOUT_S)]
    assert "CREATE TABLE IF NOT EXISTS kith_device" in records._connection.log[0][0]


def test_a_renewal_upserts_the_device_and_leaves_first_seen_alone():
    """The one clause that makes renewal update rather than insert.

    Asserted on the statement text because the alternative is a Postgres, and
    there is not one here. It is worth asserting anyway: an ON CONFLICT list
    that grew `first_seen = EXCLUDED.first_seen` would pass every other test in
    this file and quietly rewrite when each device joined the kith.
    """
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    records.record_issuance(a_device(), a_certificate("AAAA"))

    device_sql = next(sql for sql, _ in connection.log if "INSERT INTO kith_device" in sql)
    assert "ON CONFLICT (key_id) DO UPDATE" in device_sql
    assert "first_seen" not in device_sql.split("DO UPDATE")[1], (
        "first_seen must not be overwritten by a renewal"
    )

    certificate_sql = next(
        sql for sql, _ in connection.log if "INSERT INTO kith_certificate" in sql
    )
    assert "ON CONFLICT (serial) DO NOTHING" in certificate_sql

    # The name follows the NEWER row, not the last writer. A bare
    # `name = EXCLUDED.name` passes every behavioral test in this file against
    # MemoryRecords and still reverts a device's name during backlog replay.
    updates = device_sql.split("DO UPDATE")[1]
    # THE INVARIANT AGENTS.md NAMES. The behavioral test of it runs against
    # MemoryRecords, whose `replace` keeps `revoked_at` whatever the SQL says;
    # this is the only line that dies if a renewal on Postgres could readmit.
    assert "revoked_at" not in updates, (
        "a renewal must not be able to readmit a revoked device"
    )
    assert "GREATEST(kith_device.last_seen, EXCLUDED.last_seen)" in updates
    assert "CASE WHEN EXCLUDED.last_seen >= kith_device.last_seen" in updates


def test_a_seen_write_keeps_the_reported_interval_unless_it_carries_one():
    """muster#77, the SQL half. COALESCE is what keeps a proof on a route that
    reports no interval from wiping the one the configuration fetch reported."""
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    records.record_seen("abc", START, 900)

    sql, params = next(
        (sql, params) for sql, params in connection.log
        if sql.startswith("UPDATE kith_device SET last_seen")
    )
    assert "check_in_interval_s = COALESCE(%s, check_in_interval_s)" in sql
    assert params == (START, 900, "abc", START)


def test_a_renewed_certificate_is_stored_as_collected():
    """muster#65. Renewal hands the certificate over in its own response, so
    `/v1/device/renew` builds it with `collected_at` already set. The INSERT
    used to leave the column out, so every renewal landed as never collected
    in Postgres while MemoryRecords, which keeps the whole dataclass, passed.
    """
    import dataclasses

    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    collected = START + dt.timedelta(seconds=1)
    renewed = dataclasses.replace(a_certificate("BBBB"), collected_at=collected)
    records.record_issuance(a_device(), renewed)

    sql, params = next(
        (sql, params) for sql, params in connection.log
        if "INSERT INTO kith_certificate" in sql
    )
    columns = sql.split("(", 1)[1].split(")", 1)[0].replace(" ", "").split(",")
    assert "collected_at" in columns
    assert params[columns.index("collected_at")] == collected


def test_an_enrollment_certificate_is_stored_uncollected():
    """The other direction: enrollment issues before the device collects, and
    `record_collected` sets the column later. NULL must still go in as NULL."""
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    records.record_issuance(a_device(), a_certificate("CCCC"))

    sql, params = next(
        (sql, params) for sql, params in connection.log
        if "INSERT INTO kith_certificate" in sql
    )
    columns = sql.split("(", 1)[1].split(")", 1)[0].replace(" ", "").split(",")
    assert params[columns.index("collected_at")] is None


def test_the_roll_settles_which_certificate_is_current():
    """One lateral join settles both serial and expiry from the same winning row.

    On an issued_at tie - two certificates written from the same drained
    backlog - `ORDER BY n.issued_at DESC, n.serial DESC LIMIT 1` picks one
    deterministic row and returns both `serial` and `not_after` from it,
    matching `MemoryRecords._member()`.
    """
    connection = FakeConnection(rows=[])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    records.roll()
    records.member("abc")

    roll_sql, member_sql = [
        s for s, _ in connection.log if "FROM kith_device d" in s
    ]
    for sql in (roll_sql, member_sql):
        assert sql.count("ORDER BY n.issued_at DESC, n.serial DESC LIMIT 1") == 1, sql
        assert sql.count("LEFT JOIN LATERAL") == 2, sql
        assert "SELECT n.serial, n.not_after" in sql, sql
        assert "SELECT count(*) AS n" in sql, sql
        assert "GROUP BY" not in sql, sql
    assert roll_sql.endswith("ORDER BY d.first_seen"), roll_sql
    assert member_sql.endswith("WHERE d.key_id = %s"), member_sql


def test_revocation_queries_join_device_identity_to_certificate_serials():
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )

    records.certificate_status("AAAA")
    records.unexpired_revocations(START)

    statements = [
        sql for sql, _ in connection.log
        if "JOIN kith_device d ON d.key_id = c.key_id" in sql
    ]
    assert len(statements) == 2
    # forgotten_at last: a forgotten device keeps its serials on the CRL (muster#370).
    coalesced = (
        "COALESCE(d.revoked_at, d.revoked_before_wipe_at, d.wipe_pending_at, d.forgotten_at)"
    )
    assert coalesced in statements[0]
    assert "c.serial = %s" in statements[0]
    assert coalesced in statements[1]
    assert f"{coalesced} IS NOT NULL" in statements[1]
    assert "c.not_after > %s" in statements[1]


def test_values_are_passed_as_parameters_and_never_interpolated():
    """A device name comes from an operator's keyboard and lands in SQL."""
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    records.record_issuance(a_device(name="Robert'); DROP TABLE kith_device;--"),
                            a_certificate("AAAA"))

    for sql, _params in connection.log:
        assert "DROP TABLE" not in sql
    assert any(
        params and "Robert'); DROP TABLE kith_device;--" in params
        for _, params in connection.log
    )


# ---- the ceremony, in the same store (muster#243) -----------------------
#
# The same "the SQL, as far as it can be checked without a Postgres" idea:
# these assert the statements, their parameters, and the row mapping, because
# the ceremony is now where a cross-replica bug would hide.


def _code_row(code="123456", used=False, attempts=0, created=1000.0, ttl=300.0):
    return (code, created, ttl, used, attempts, "typed", "")


def _pending_row(request_id="req-1"):
    return (request_id, b"csr-der", b"pub-der", "pixel-6a", 1000.0, "typed", "kiosk")


def test_a_minted_code_is_stored_as_a_parameter():
    """A pairing code reaches SQL as a parameter, never interpolated: it
    arrives from an open endpoint, and muster#230's NUL byte showed what an
    unparameterized value in that position costs."""
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    stored = records.put_code(
        kith_store.PairingCode(code="123456", created_at=1000.0, ttl_s=300.0)
    )

    insert = next(sql for sql, _ in connection.log if "INSERT INTO ceremony_code" in sql)
    assert "ON CONFLICT (code) DO NOTHING" in insert
    assert "123456" not in insert
    assert any(params and "123456" in params for _, params in connection.log)
    assert stored is True


def test_claiming_a_code_locks_the_row_and_spends_it():
    """FOR UPDATE is what makes one code one certificate across replicas: the
    second presenter waits on the row and then sees `used`, rather than both
    reading it fresh and being issued."""
    connection = FakeConnection(rows=[_code_row()])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    record, spent = records.claim_code("123456", 1100.0)

    select = next(sql for sql, _ in connection.log if "FROM ceremony_code" in sql)
    assert "FOR UPDATE" in select
    update = next(
        sql for sql, _ in connection.log if "UPDATE ceremony_code SET used = true" in sql
    )
    assert "AND NOT used" in update
    assert record.used is True
    assert spent is True


def test_claiming_a_code_reports_unspent_when_update_changes_no_row():
    class ZeroRowcountCursor(FakeCursor):
        rowcount = 0

    class ZeroRowcountConnection(FakeConnection):
        def cursor(self):
            self.cursor_calls += 1
            return ZeroRowcountCursor(self.log, self.rows)

    connection = ZeroRowcountConnection(rows=[_code_row()])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    record, spent = records.claim_code("123456", 1100.0)

    assert record is not None
    assert record.used is True
    assert spent is False


class _StatefulCodeCursor:
    def __init__(self, conn: _StatefulCodeConnection) -> None:
        self._conn = conn
        self.rowcount = 1
        self._row = None
        self._schema_cursor = False

    def __enter__(self):
        with self._conn._state_lock:
            self._conn.active_tx += 1
            if self._conn.active_tx > 1:
                self._conn.overlapped = True
        return self

    def __exit__(self, *exc):
        return False

    def _select_code(self, sql: str) -> None:
        with self._conn._state_lock:
            current_used = self._conn.used
            if "FOR UPDATE" in sql:
                self._conn._selects += 1
                select_n = self._conn._selects
            else:
                select_n = 0
        self._row = (
            "scan-code-1",
            1000.0,
            300.0,
            current_used,
            0,
            "scanned",
            "",
        )
        if select_n == 1:
            self._conn.first_selected.set()
            # Open the contention window only once the second thread is
            # running, so a slow runner cannot make the test degrade into a
            # sequential run that proves nothing about the lock.
            self._conn.second_started.wait(timeout=5.0)
            self._conn.second_entered.wait(timeout=0.02)
        elif select_n >= 2:
            self._conn.second_entered.set()

    def _update_code(self, sql: str) -> None:
        with self._conn._state_lock:
            if "AND NOT used" in sql and self._conn.used:
                self.rowcount = 0
            else:
                self._conn.used = True
                self.rowcount = 1

    def execute(self, sql, params=None):
        if "CREATE TABLE" in sql:
            self._schema_cursor = True
            return
        if "SELECT" in sql and "FROM ceremony_code" in sql:
            self._select_code(sql)
            return
        if "UPDATE ceremony_code SET used = true" in sql:
            self._update_code(sql)

    def fetchone(self):
        return self._row


class _StatefulCodeConnection:
    def __init__(self) -> None:
        self._state_lock = threading.Lock()
        self.used = False
        self.active_tx = 0
        self.overlapped = False
        self.closed = False
        self._selects = 0
        self.first_selected = threading.Event()
        self.second_entered = threading.Event()
        self.second_started = threading.Event()

    def cursor(self):
        return _StatefulCodeCursor(self)

    def commit(self):
        with self._state_lock:
            self.active_tx = max(0, self.active_tx - 1)

    def close(self):
        with self._state_lock:
            self.closed = True
            self.active_tx = 0


class _ConcurrentErrorCursor:
    def __init__(self, conn: _ConcurrentErrorConnection) -> None:
        self._conn = conn
        self.rowcount = 1
        self._row = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        if "CREATE TABLE" in sql:
            return
        if "SELECT" in sql and "FROM ceremony_code" in sql:
            with self._conn._state_lock:
                self._conn.in_query = True
            if self._conn.armed:
                self._conn.query_started.set()
                self._conn.writer_started.wait(timeout=5.0)
                self._conn.error_attempted.wait(timeout=0.02)
            self._row = _code_row()
            return
        if "UPDATE kith_device" in sql:
            self._conn.error_attempted.set()
            raise OSError("connection reset by peer")

    def fetchone(self):
        return self._row


class _ConcurrentErrorConnection:
    def __init__(self) -> None:
        self._state_lock = threading.Lock()
        self.in_query = False
        self.closed = False
        self.closed_during_query = False
        self.armed = False
        self.query_started = threading.Event()
        self.writer_started = threading.Event()
        self.error_attempted = threading.Event()

    def cursor(self):
        return _ConcurrentErrorCursor(self)

    def commit(self):
        with self._state_lock:
            if self.closed:
                raise RuntimeError("connection closed mid-transaction")
            self.in_query = False

    def close(self):
        with self._state_lock:
            if self.in_query:
                self.closed_during_query = True
            self.closed = True


def test_concurrent_claim_code_calls_do_not_overlap_or_double_spend():
    """Two worker threads claiming the same scanned pairing code share one
    PostgresRecords connection and must serialize so only one spends it."""
    connection = _StatefulCodeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    # Warm up the shared connection so both threads contend on the open socket.
    initial = records.find_code("scan-code-1")
    assert initial is not None
    assert initial.used is False

    results: list[tuple[kith_store.PairingCode | None, bool]] = []
    errors: list[Exception] = []
    results_lock = threading.Lock()

    def worker():
        try:
            outcome = records.claim_code("scan-code-1", 1100.0)
            with results_lock:
                results.append(outcome)
        except Exception as exc:
            with results_lock:
                errors.append(exc)

    t1 = threading.Thread(target=worker)
    def second_worker():
        connection.second_started.set()
        worker()

    t2 = threading.Thread(target=second_worker)
    t1.start()
    assert connection.first_selected.wait(timeout=2.0)
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    assert not errors
    assert connection.second_started.is_set()
    assert not connection.overlapped
    assert len(results) == 2
    assert sorted(spent for _, spent in results) == [False, True]
    assert all(rec is not None and rec.used is True for rec, _ in results)


def test_concurrent_error_closes_connection_only_outside_active_transaction():
    """An OSError in one thread's _attempt must not close the shared connection
    while another thread is mid-transaction on it."""
    connections: list[object] = []

    def connect(dsn, timeout):
        conn = _ConcurrentErrorConnection() if not connections else FakeConnection()
        connections.append(conn)
        return conn

    records = kith_store.PostgresRecords("postgresql://x", connect=connect)
    # Open and cache the first connection before starting concurrent threads.
    assert records.find_code("warm") is not None

    first_conn = connections[0]
    assert isinstance(first_conn, _ConcurrentErrorConnection)
    first_conn.query_started.clear()
    first_conn.writer_started.clear()
    first_conn.error_attempted.clear()
    first_conn.armed = True

    query_result: list[kith_store.PairingCode | None] = []
    query_errors: list[Exception] = []
    write_errors: list[Exception] = []

    def reader():
        try:
            query_result.append(records.find_code("123456"))
        except Exception as exc:
            query_errors.append(exc)

    def failing_writer():
        first_conn.writer_started.set()
        try:
            records.record_seen("dev-1", START)
        except Exception as exc:
            write_errors.append(exc)

    t_read = threading.Thread(target=reader)
    t_write = threading.Thread(target=failing_writer)
    t_read.start()
    assert first_conn.query_started.wait(timeout=2.0)
    t_write.start()
    t_read.join(timeout=5.0)
    t_write.join(timeout=5.0)

    assert not query_errors
    assert not write_errors
    assert first_conn.closed is True
    assert first_conn.closed_during_query is False
    assert len(query_result) == 1 and query_result[0] is not None
    assert len(connections) == 2


def test_claiming_a_spent_code_spends_nothing():
    connection = FakeConnection(rows=[_code_row(used=True)])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    _record, spent = records.claim_code("123456", 1100.0)

    assert spent is False
    assert not any(
        "UPDATE ceremony_code SET used = true" in sql for sql, _ in connection.log
    )


def test_claiming_an_unknown_code_reads_nothing():
    connection = FakeConnection(rows=[])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    assert records.claim_code("000000", 1100.0) == (None, False)


def test_charging_attempts_touches_only_unused_typed_codes():
    """The budget is charged to every live TYPED code - that is what bounds a
    guessing run when a wrong guess names no code - and to no scanned one,
    whose 192 bits are not guessed and whose burn would kill a live
    provisioning run over the open internet."""
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    records.charge_attempts()

    update = next(sql for sql, _ in connection.log if "UPDATE ceremony_code" in sql)
    assert "attempts = attempts + 1" in update
    assert "NOT used" in update
    assert "shape = 'typed'" in update


def test_the_sweep_is_one_delete_with_the_window_as_parameters():
    """One DELETE, so two instances sweeping the same store cannot both count
    a code: the second deletes nothing. The window travels as parameters
    because the clock is a float from the caller, not a literal."""
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    deleted = records.sweep_codes(5000.0, 2400.0)

    delete = next(sql for sql, _ in connection.log if "DELETE FROM ceremony_code" in sql)
    assert "created_at + ttl_s + %s <= %s" in delete
    params = next(params for sql, params in connection.log if "DELETE FROM ceremony_code" in sql)
    assert params == (2400.0, 5000.0)
    assert deleted == 1


def test_a_proof_challenge_is_stored_with_its_nonce_as_a_parameter():
    """muster#274. The nonce travels as a parameter, never in the statement."""
    from muster.proof import Challenge

    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    records.put_challenge(Challenge(nonce="n-123", issued_at=1000.0, ttl_s=120.0))

    insert = next(sql for sql, _ in connection.log if "INSERT INTO proof_challenge" in sql)
    assert "n-123" not in insert
    assert ("n-123", 1000.0, 120.0) in [params for _, params in connection.log]


def test_taking_a_proof_challenge_is_one_delete_returning():
    """Get-and-remove in one statement, so two replicas answering one nonce at
    once get one row between them: the second DELETE returns nothing and that
    proof is NO_SUCH_NONCE."""
    connection = FakeConnection(rows=[("n-123", 1000.0, 120.0)])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    taken = records.take_challenge("n-123")

    delete = next(sql for sql, _ in connection.log if "FROM proof_challenge" in sql)
    assert delete.startswith("DELETE FROM proof_challenge WHERE nonce = %s")
    assert "RETURNING" in delete
    assert not any(
        sql.startswith("SELECT") and "proof_challenge" in sql for sql, _ in connection.log
    ), "a read before the delete is two steps, and two replicas could both pass it"
    assert (taken.nonce, taken.issued_at, taken.ttl_s) == ("n-123", 1000.0, 120.0)


def _short_armed():
    from muster.short_renewal import Armed

    return Armed(lifetime=dt.timedelta(hours=36), armed_at=START)


def test_taking_a_short_renewal_is_one_update_on_an_untaken_row():
    """muster#292. Check and mark in one statement, so two replicas renewing one
    device at once get the request on one of them: the other's UPDATE matches
    no row because the first already set `taken`."""
    connection = FakeConnection(rows=[(129600.0, START, "t-1")])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    taken = records.take_short_renewal("abc")

    update = next(sql for sql, _ in connection.log if "short_renewal" in sql and "UPDATE" in sql)
    assert update.startswith("UPDATE short_renewal SET taken = true")
    assert "WHERE key_id = %s AND NOT taken" in update
    assert "RETURNING" in update
    assert not any(
        sql.startswith("SELECT") and "short_renewal" in sql for sql, _ in connection.log
    ), "a read before the update is two steps, and two replicas could both pass it"
    assert (taken.lifetime, taken.armed_at, taken.token) == (
        dt.timedelta(hours=36), START, "t-1"
    )


def test_a_short_renewal_goes_back_or_is_spent_only_under_its_own_token():
    """A put-back after a cancel or a re-arm must not revive anything: the
    cancel deleted the row and the re-arm replaced the token, so both
    statements are conditioned on the token the renewal took."""
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    assert records.put_back_short_renewal("abc", "t-1") is False
    records.spend_short_renewal("abc", "t-1")

    for verb in ("UPDATE short_renewal SET taken = false", "DELETE FROM short_renewal"):
        sql, params = next(
            (sql, params) for sql, params in connection.log if sql.startswith(verb)
        )
        assert "key_id = %s AND token = %s AND taken" in sql, verb
        assert params == ("abc", "t-1")


def test_arming_a_short_renewal_replaces_any_request_and_clears_taken():
    """A re-arm is the operator's later word, including over a request a
    renewal holds right now, and its token is what makes the old put-back fail."""
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    armed = _short_armed()
    records.arm_short_renewal("abc", armed)

    insert = next(sql for sql, _ in connection.log if "INSERT INTO short_renewal" in sql)
    assert "ON CONFLICT (key_id) DO UPDATE SET" in insert
    assert "token = EXCLUDED.token" in insert
    assert "taken = false" in insert
    assert ("abc", 129600.0, START, armed.token) in [p for _, p in connection.log]
    assert "CREATE TABLE IF NOT EXISTS short_renewal" in kith_store.SCHEMA.read_text()


def test_the_challenge_sweep_is_one_delete_on_the_indexed_expiry():
    """One DELETE, so replicas sweeping together count each challenge once, on
    the same expression the schema indexes, so a sweep on an open route does
    not read the whole table."""
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    records.sweep_challenges(5000.0)

    delete = next(sql for sql, _ in connection.log if "DELETE FROM proof_challenge" in sql)
    assert "issued_at + ttl_s <= %s" in delete
    assert any(
        "DELETE FROM proof_challenge" in sql and params == (5000.0,)
        for sql, params in connection.log
    )
    assert "((issued_at + ttl_s))" in kith_store.SCHEMA.read_text()


def test_postgres_put_challenge_sweeps_and_enforces_cap_without_dropping_connection():
    """When active challenges reach the cap, PostgresRecords acquires a
    transaction-scoped advisory lock, sweeps expired rows, checks the bounded
    count, refuses with ChallengesFull, skips INSERT, and keeps the healthy
    connection open."""
    from muster.proof import Challenge, ChallengesFull

    full_conn = FakeConnection(rows=[(3,)])
    full_records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: full_conn, max_challenges=3
    )
    with pytest.raises(ChallengesFull):
        full_records.put_challenge(Challenge(nonce="n-full", issued_at=1000.0, ttl_s=120.0))

    lock_idx = next(
        i
        for i, (sql, _params) in enumerate(full_conn.log)
        if "pg_advisory_xact_lock(hashtext('muster.proof_challenge'))" in sql
    )
    sweep_idx = next(
        i
        for i, (sql, params) in enumerate(full_conn.log)
        if "DELETE FROM proof_challenge WHERE issued_at + ttl_s <= %s" in sql
        and params == (1000.0,)
    )
    count_idx = next(
        i
        for i, (sql, params) in enumerate(full_conn.log)
        if "SELECT COUNT(*)" in sql and "LIMIT %s" in sql and params == (1000.0, 3)
    )
    assert lock_idx < sweep_idx < count_idx
    assert not any("INSERT INTO proof_challenge" in sql for sql, _ in full_conn.log)
    assert not full_conn.closed

    ok_conn = FakeConnection(rows=[(2,)])
    ok_records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: ok_conn, max_challenges=3
    )
    ok_records.put_challenge(Challenge(nonce="n-ok", issued_at=1000.0, ttl_s=120.0))
    assert any(
        "pg_advisory_xact_lock(hashtext('muster.proof_challenge'))" in sql
        for sql, _ in ok_conn.log
    )
    assert any(
        "INSERT INTO proof_challenge" in sql and params == ("n-ok", 1000.0, 120.0)
        for sql, params in ok_conn.log
    )


def test_memory_challenge_cap_sweeps_expired_before_rejecting():
    from muster.proof import Challenge, ChallengesFull

    records = MemoryRecords(max_challenges=2)
    records.put_challenge(Challenge(nonce="n-1", issued_at=100.0, ttl_s=60.0))
    records.put_challenge(Challenge(nonce="n-2", issued_at=110.0, ttl_s=60.0))

    with pytest.raises(ChallengesFull):
        records.put_challenge(Challenge(nonce="n-3", issued_at=120.0, ttl_s=60.0))

    # Taking one frees a slot.
    taken = records.take_challenge("n-1")
    assert taken is not None and taken.nonce == "n-1"
    records.put_challenge(Challenge(nonce="n-3", issued_at=120.0, ttl_s=60.0))

    with pytest.raises(ChallengesFull):
        records.put_challenge(Challenge(nonce="n-4", issued_at=130.0, ttl_s=60.0))

    # Once n-2 expires at t=170, inserting at t=170 sweeps it before checking cap.
    records.put_challenge(Challenge(nonce="n-4", issued_at=170.0, ttl_s=60.0))
    assert sorted(c.nonce for c in records.list_challenges()) == ["n-3", "n-4"]


def test_memory_challenge_sweep_orders_mixed_ttls_and_handles_churn():
    from muster.proof import Challenge

    records = MemoryRecords(max_challenges=4)
    records.put_challenge(Challenge(nonce="long", issued_at=100.0, ttl_s=100.0))
    records.put_challenge(Challenge(nonce="short", issued_at=100.0, ttl_s=10.0))
    records.put_challenge(Challenge(nonce="mid", issued_at=100.0, ttl_s=50.0))

    assert records.sweep_challenges(105.0) == 0
    assert records.sweep_challenges(110.0) == 1
    assert sorted(c.nonce for c in records.list_challenges()) == ["long", "mid"]

    assert records.sweep_challenges(150.0) == 1
    assert [c.nonce for c in records.list_challenges()] == ["long"]

    assert records.sweep_challenges(200.0) == 1
    assert records.list_challenges() == []

    # High churn of put + take well beyond 2 * max_challenges stays bounded and healthy.
    for i in range(50):
        nonce = f"churn-{i}"
        records.put_challenge(Challenge(nonce=nonce, issued_at=300.0, ttl_s=120.0))
        assert records.take_challenge(nonce) is not None
    assert records.list_challenges() == []
    assert records.sweep_challenges(500.0) == 0


def test_memory_challenge_sweep_avoids_scanning_unexpired_entries():
    import time

    from muster.proof import Challenge

    records = MemoryRecords(max_challenges=5000)
    records.put_challenge(Challenge(nonce="soon", issued_at=1000.0, ttl_s=10.0))
    for i in range(4999):
        records.put_challenge(
            Challenge(nonce=f"active-{i}", issued_at=1000.0, ttl_s=120.0)
        )

    # Sweeping when nothing is expired should be O(1), not O(N).
    start = time.perf_counter()
    for _ in range(1000):
        assert records.sweep_challenges(1005.0) == 0
    elapsed = time.perf_counter() - start
    assert elapsed < 0.2, f"1000 no-op sweeps over 5000 challenges took {elapsed:.3f}s"

    # Sweeping when only one entry is expired removes exactly that entry.
    assert records.sweep_challenges(1010.0) == 1
    assert len(records.list_challenges()) == 4999


def test_records_reject_non_positive_challenge_cap():
    with pytest.raises(ValueError, match="max_challenges"):
        MemoryRecords(max_challenges=0)
    with pytest.raises(ValueError, match="max_challenges"):
        kith_store.PostgresRecords("postgresql://x", max_challenges=0)


def test_records_from_env_honors_max_active_challenges(monkeypatch):
    from muster.proof import Challenge, ChallengesFull

    monkeypatch.delenv("MUSTER_DATABASE_URL", raising=False)
    monkeypatch.setenv("MUSTER_MAX_ACTIVE_CHALLENGES", "2")
    records = kith_store.records_from_env()
    records.put_challenge(Challenge(nonce="a", issued_at=100.0, ttl_s=120.0))
    records.put_challenge(Challenge(nonce="b", issued_at=100.0, ttl_s=120.0))
    with pytest.raises(ChallengesFull):
        records.put_challenge(Challenge(nonce="c", issued_at=100.0, ttl_s=120.0))


def test_taking_a_pending_request_is_one_delete_returning():
    """Get-and-remove in one statement, so two administrators vouching for the
    same request cannot both take it: the second DELETE returns nothing and
    the voucher is refused NOT_PENDING."""
    connection = FakeConnection(rows=[_pending_row()])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    taken = records.take_pending("req-1")

    delete = next(sql for sql, _ in connection.log if "DELETE FROM ceremony_pending" in sql)
    assert "RETURNING" in delete
    assert taken.request_id == "req-1"
    assert taken.csr_der == b"csr-der"
    assert taken.role == "kiosk"
    assert taken.fingerprint == fingerprint(b"pub-der")


def test_pending_rows_become_pending_requests():
    connection = FakeConnection(rows=[_pending_row()])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    assert records.get_pending("req-1").device_name == "pixel-6a"
    assert records.list_pending()[0].shape is kith_store.Shape.TYPED

    empty = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: FakeConnection(rows=[])
    )
    assert empty.get_pending("nope") is None


def test_sweeping_pending_requests_is_one_parameterized_delete():
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    deleted = records.sweep_pending(90000.0, 86400.0)

    delete = next(
        sql for sql, _ in connection.log if "DELETE FROM ceremony_pending" in sql
    )
    assert "WHERE presented_at + %s <= %s" in delete
    params = next(
        params for sql, params in connection.log if "DELETE FROM ceremony_pending" in sql
    )
    assert params == (86400.0, 90000.0)
    assert deleted == 1


def test_memory_records_sweep_pending_deletes_only_expired():
    from muster.enroll import Pending

    records = MemoryRecords()
    records.put_pending(
        Pending(
            request_id="old",
            csr_der=b"csr",
            public_key_der=b"pub",
            device_name="old-dev",
            presented_at=100.0,
        )
    )
    records.put_pending(
        Pending(
            request_id="fresh",
            csr_der=b"csr",
            public_key_der=b"pub",
            device_name="fresh-dev",
            presented_at=50000.0,
        )
    )

    deleted = records.sweep_pending(86500.0, 86400.0)
    assert deleted == 1
    assert records.get_pending("old") is None
    assert records.get_pending("fresh") is not None


def test_kith_schema_indexes_ceremony_pending_presented_at():
    from pathlib import Path

    schema = (Path(kith_store.__file__).parent / "sql" / "0001_kith.sql").read_text()
    assert (
        "CREATE INDEX IF NOT EXISTS ceremony_pending_presented_at"
        " ON ceremony_pending (presented_at);"
    ) in schema
    assert "ADD COLUMN IF NOT EXISTS issuing_until double precision;" in schema


def test_postgres_claim_and_complete_pending_sql():
    connection = FakeConnection(rows=[(*_pending_row(), 1060.0)])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    claimed = records.claim_pending("req-1", 1000.0, 60.0)
    assert claimed is not None
    assert claimed.request_id == "req-1"
    assert claimed.issuing_until == 1060.0

    update_sql, update_params = next(
        (sql, params)
        for sql, params in connection.log
        if "UPDATE ceremony_pending" in sql
    )
    assert "issuing_until IS NULL OR issuing_until <= %s" in update_sql
    assert "RETURNING" in update_sql
    assert update_params == (1060.0, "req-1", 1000.0)

    records.complete_pending("req-1")
    delete_sql, delete_params = next(
        (sql, params)
        for sql, params in connection.log
        if "DELETE FROM ceremony_pending" in sql
    )
    assert "WHERE request_id = %s" in delete_sql
    assert delete_params == ("req-1",)


def test_postgres_record_reboot_acknowledged_guards_revoked_and_wipe_pending():
    connection = FakeConnection(rows=[])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    records.record_reboot_acknowledged("abc")
    sql = next(
        s for s, _ in connection.log if "SET reboot_requested_at = NULL" in s
    )
    assert "reboot_requested_at IS NOT NULL" in sql
    assert "revoked_at IS NULL" in sql
    assert "wipe_pending_at IS NULL" in sql


def test_a_stale_connection_is_retried_once_on_a_fresh_one():
    """The common case, because muster's one connection is almost always idle.

    A handful of devices renewing every ninety days means the socket sits unused
    for days, and an unused socket is the one a server, a CNPG switchover or a
    conntrack table drops without telling anybody. Reporting that as an outage
    would make muster answer 503 for thirty seconds every single time the
    database quietly closed a connection nobody was using.
    """
    connections = []

    def connect(dsn, timeout):
        connection = FakeConnection()
        connections.append(connection)
        return connection

    records = kith_store.PostgresRecords("postgresql://x", connect=connect)
    records.record_seen("abc", START)
    # Call 1 was the schema, call 2 the work; the next one is the work again on
    # the connection now being held.
    connections[0].fail_cursor_calls = {3}

    records.record_seen("abc", START)  # must NOT raise

    assert connections[0].closed, "the dead connection was kept"
    assert len(connections) == 2, "it did not open a fresh connection"


def test_a_failure_on_a_FRESH_connection_is_reported_rather_than_retried():
    """Retrying a connection that was already new just doubles time-to-notice.

    The retry above is for a socket that went stale while nobody was looking. If
    the connection was opened for this very call and still failed, the store
    really is unreachable and saying so promptly is the whole point of the
    cooldown.
    """
    connections = []

    def connect(dsn, timeout):
        # Call 1 is the schema, call 2 is the work: let the connection open and
        # the schema apply, then fail the statement.
        connection = FakeConnection(fail_cursor_calls={2})
        connections.append(connection)
        return connection

    records = kith_store.PostgresRecords("postgresql://x", connect=connect)
    with pytest.raises(OSError):
        records.record_seen("abc", START)

    assert len(connections) == 1, "it retried a connection that was already fresh"
    assert connections[0].closed


def test_the_connection_is_opened_with_every_timeout_that_defaults_to_forever():
    """connect_timeout alone leaves a query on an open socket unbounded.

    That is the failure that matters: not a refused connection, which returns
    instantly, but a peer that goes silent and leaves libpq in recv() until the
    kernel stops retransmitting - about fifteen minutes on Linux, inside a lock
    that /readyz would otherwise be queueing behind.
    """
    import psycopg

    seen = {}

    def fake_connect(dsn, **kwargs):
        seen.update(kwargs)
        seen["dsn"] = dsn
        return FakeConnection()

    original, psycopg.connect = psycopg.connect, fake_connect
    try:
        kith_store._connect_psycopg("postgresql://x", 3)
    finally:
        psycopg.connect = original

    assert seen["connect_timeout"] == 3
    assert f"statement_timeout={kith_store.STATEMENT_TIMEOUT_MS}" in seen["options"]
    assert seen["keepalives"] == 1
    assert seen["tcp_user_timeout"] == 3000
    assert seen["autocommit"] is False


def test_a_mistyped_dsn_defers_rather_than_discarding_every_device(clock):
    """The quietest failure this module could possibly have had.

    psycopg raises ProgrammingError for a connection string it cannot parse -
    the same class that otherwise means "the server refused this row and always
    will". Without the NoConnection wrapper, one typo in a secret nobody types
    twice would make muster drop every device it issued to, one at a time, as
    undeliverable, while /readyz reported a perfectly healthy store.
    """
    import psycopg

    from muster import telemetry

    def refuse_to_parse(dsn, timeout):
        raise psycopg.ProgrammingError(f"invalid connection option in {dsn!r}")

    emitter = telemetry.Telemetry(record=True)
    records = kith_store.PostgresRecords("nonsense://x", connect=refuse_to_parse)
    kith = Kith(records, clock=clock, emitter=emitter)

    kith.issued(a_device(), a_certificate("AAAA"))

    assert kith.status()["deferred"] == 1, "the device was thrown away"
    assert kith.status()["state"] == "deferring"
    assert not [line for line in emitter.sent if "kith.write.poison" in line]


def test_a_role_that_cannot_apply_the_schema_defers_rather_than_dropping(clock):
    """Same shape, different cause: the store is not ready, the rows are fine.

    A `muster` role created without CREATE on its own database fails the schema
    with ProgrammingError. That is a grant to fix, not two hundred devices to
    discard.
    """
    def connect(dsn, timeout):
        return FakeConnection(fail_cursor_calls={1})

    records = kith_store.PostgresRecords("postgresql://x", connect=connect)
    kith = Kith(records, clock=clock)
    kith.issued(a_device(), a_certificate("AAAA"))

    assert kith.status()["deferred"] == 1
    assert not records.permanent(kith_store.NoConnection("permission denied"))


def test_the_driver_says_which_failures_are_the_row_and_which_are_the_store():
    """The classification the whole deferral policy turns on.

    Retrying an OperationalError forever is correct - that is what the backlog
    is for. Retrying a DataError forever wedges the queue behind a row the
    server will refuse identically in an hour, and reports a healthy database as
    unreachable while it does it.
    """
    import psycopg

    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: FakeConnection()
    )
    assert records.permanent(psycopg.DataError("text cannot hold a NUL byte"))
    assert records.permanent(psycopg.IntegrityError("duplicate key"))
    assert records.permanent(psycopg.ProgrammingError("no such column"))

    assert not records.permanent(psycopg.OperationalError("connection refused"))
    assert not records.permanent(psycopg.InterfaceError("the connection is closed"))
    assert not records.permanent(OSError("network is unreachable"))


def test_a_connection_whose_schema_fails_is_closed_rather_than_leaked():
    """A role without CREATE would otherwise leak a socket every sixty seconds.

    The retry loop reopens on a timer, and this connection has not been stored
    yet when the schema runs - so the ordinary cleanup path cannot see it, and
    "the pod slowly runs out of file descriptors" is a long way from "the
    database role is missing a grant".
    """
    connections = []

    def connect(dsn, timeout):
        # Call 1 is the schema: it opens, then fails before it can be stored.
        connection = FakeConnection(fail_cursor_calls={1})
        connections.append(connection)
        return connection

    records = kith_store.PostgresRecords("postgresql://x", connect=connect)
    for _ in range(3):
        # NoConnection and not the driver's own class: a schema that will not
        # apply is a store that is not ready, never a verdict on a row.
        with pytest.raises(kith_store.NoConnection):
            records.record_seen("abc", START)

    assert len(connections) == 3, "it reused a connection it never made work"
    assert all(c.closed for c in connections), "a failed connection was left open"


def test_a_read_the_store_refuses_does_not_open_the_breaker():
    """A refusal is not an outage, on the read path as on the write path.

    `_drain` already asks the store whether a failed write is one it will
    always refuse. `_read` did not ask, so a question the server rejected on
    its merits opened the breaker: every device proof, the CRL and OCSP then
    answered 503 for the cooldown, and the request that did it arrived on an
    open route - so one unauthenticated request every 30 seconds held the
    whole estate at 503 while the database was healthy."""

    class Refusing(MemoryRecords):
        def member(self, key_id_):
            raise ValueError("PostgreSQL text fields cannot contain NUL bytes")

        def permanent(self, exc):
            return isinstance(exc, ValueError)

    from muster import telemetry

    emitter = telemetry.Telemetry(record=True)
    kith = kith_store.Kith(records=Refusing(), clock=Clock(), emitter=emitter)

    with pytest.raises(kith_store.Unreachable) as refused:
        kith.member("\x00")

    assert str(refused.value) == kith_store.REFUSED_READ
    assert kith.status()["state"] == "ok", "a refused read opened the breaker"
    assert kith.roll() == [], "the next read was refused for the cooldown"
    assert any("kith.read.poison" in line for line in emitter.sent)
    assert not any("kith.store.unreachable" in line for line in emitter.sent)


def test_a_read_the_store_cannot_answer_still_opens_the_breaker():
    """The other half of the split, so the fix above cannot have widened it."""

    class Gone(MemoryRecords):
        def member(self, key_id_):
            raise OSError("connection refused")

    from muster import telemetry

    kith = kith_store.Kith(records=Gone(), clock=Clock(), emitter=telemetry.Telemetry())

    with pytest.raises(kith_store.Unreachable):
        kith.member("abc")
    assert kith.status()["state"] == "deferring"


def test_every_statement_is_something_postgresql_can_actually_parse():
    """The nearest thing to a real database this repo has.

    pglast embeds PostgreSQL's own parser, so this is the actual grammar and not
    a lookalike. It settles the questions a fake connection cannot: whether
    `serial` is usable as a column name, whether `GREATEST` and the `CASE` in
    the ON CONFLICT list are well formed, whether a `GROUP BY` on the primary
    key parses with ungrouped columns beside it.

    IT PROVES SYNTAX AND NOT MEANING. A column that does not exist parses
    perfectly. What settles the rest is an operator running step 7 of
    docs/what-is-deployed.md once, and `/readyz` then saying "postgres" with
    state "ok" - the PR and that document both say so.
    """
    import pglast

    connection = FakeConnection(rows=[])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    # Every method that issues SQL, so a statement added later cannot avoid this
    # by being new.
    records.record_issuance(a_device(), a_certificate("AAAA"))
    records.record_seen("abc", START)
    records.record_collected("req-1", START)
    records.roll()
    records.member("abc")
    records.history("abc")
    records.latest_issued("abc", START)
    records.certificate_status("AAAA")
    records.unexpired_revocations(START)
    records.awaiting_collection("req-1")
    records.record_report("abc", kith_store.Report(START, *a_report()))
    records.report("abc")
    records.report_summaries()
    records.record_role("abc", "relay")
    records.record_admin_name("abc", "the one by the door")
    records.record_revocation("abc", START)
    records.record_wipe_pending("abc", START)
    records.record_wipe_pending("abc", None)
    records.record_wipe_acknowledged("abc", START)
    records.record_reboot_requested("abc", START)
    records.record_reboot_acknowledged("abc")
    armed = _short_armed()
    records.arm_short_renewal("abc", armed)
    records.peek_short_renewal("abc")
    records.take_short_renewal("abc")
    records.put_back_short_renewal("abc", armed.token)
    records.spend_short_renewal("abc", armed.token)
    records.disarm_short_renewal("abc")
    from muster.proof import Challenge

    records.put_challenge(Challenge(nonce="n-parse", issued_at=1000.0, ttl_s=120.0))
    records.take_challenge("n-parse")
    records.sweep_challenges(2000.0)
    records.list_challenges()
    records.claim_pending("req-1", 1000.0, 60.0)
    records.complete_pending("req-1")
    records.take_pending("req-1")
    records.take_pending("req-1", 1000.0)

    statements = [sql for sql, _ in connection.log]
    assert len(statements) >= 20, statements

    for sql in statements:
        # psycopg substitutes %s client-side, so the placeholder never reaches
        # a server and is not part of the grammar. NULL stands in for it here
        # and preserves the shape of every expression around it.
        parsed = pglast.parse_sql(sql.replace("%s", "NULL"))
        assert parsed, sql


def test_the_schema_keeps_the_serial_out_of_an_integer_column():
    """x509.random_serial_number() is up to 159 bits and bigint holds 63.

    So the wrong type here is not a rare overflow, it is every single row - and
    it would only be discovered by the first certificate ever issued against a
    real database.
    """
    # Comments stripped first: this file explains the trap in prose, and a test
    # that matched the explanation instead of the declaration would pass whatever
    # the column actually was.
    statements = "\n".join(
        line for line in kith_store.SCHEMA.read_text().splitlines()
        if not line.lstrip().startswith("--")
    )
    # THE SERIAL COLUMN ITSELF, not the whole file. This used to forbid the
    # words anywhere in the schema, which held until a column that really is a
    # small integer arrived (muster#77) and the guard stopped meaning "the
    # serial is text" and started meaning "no table may count anything".
    serial = [
        line.split() for line in statements.splitlines()
        if line.split()[:1] == ["serial"]
    ]
    assert serial, "no serial column declared"
    # Loud when the declaration is not "serial <type> ..." on one line, rather
    # than checking whichever word happens to be second (Grug Elder on #78).
    assert all(len(words) >= 2 for words in serial), (
        f"serial declared without a type on its line: {serial}"
    )
    assert all(words[1] == "text" for words in serial), serial


def test_the_roll_selects_exactly_the_columns_member_from_row_reads():
    """`_member_from_row` reads by POSITION, so the SELECT and the parser are a
    pair that nothing else holds together. A column added anywhere but the end,
    or dropped, would hand every later field a neighbour's value with no error
    (Grug Elder on #78). This pins the list, so either change fails here.
    """
    sql = kith_store.PostgresRecords._ROLL
    body = sql.split("SELECT", 1)[1].split("  FROM kith_device d", 1)[0]
    columns, depth, current = [], 0, ""
    for ch in body:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            columns.append(" ".join(current.split()))
            current = ""
        else:
            current += ch
    columns.append(" ".join(current.split()))

    assert columns == [
        "d.key_id", "d.fingerprint", "d.name", "d.first_seen", "d.last_seen",
        "cert_count.n", "latest.serial", "latest.not_after",
        "d.role", "d.revoked_at", "d.wipe_pending_at", "d.admin_name",
        "d.reboot_requested_at", "d.check_in_interval_s",
        # The forget tombstone (muster#370), last, for the same positional reason.
        "d.forgotten_at",
    ]


def test_the_schema_defines_the_covering_certificate_index_safely():
    """The covering index is additive, idempotent, and valid PostgreSQL DDL."""
    import pglast

    schema_text = kith_store.SCHEMA.read_text()
    statements = "\n".join(
        line for line in schema_text.splitlines()
        if not line.lstrip().startswith("--")
    )
    normalized = " ".join(statements.split())

    assert (
        "CREATE INDEX IF NOT EXISTS kith_certificate_key_id_issued_at_serial_idx "
        "ON kith_certificate (key_id, issued_at DESC, serial DESC) "
        "INCLUDE (not_after)"
    ) in normalized
    assert "CREATE INDEX IF NOT EXISTS kith_certificate_key_id_idx" in normalized
    assert "DROP INDEX" not in statements.upper()
    assert pglast.parse_sql(schema_text)


# ---- calling off an erase ------------------------------------------------


def test_calling_off_an_erase_restores_the_earlier_revocation(kith, clock):
    kith.issued(a_device(), a_certificate("AAAA"))
    key = a_device().key_id
    kith.set_revoked(key, True)
    revoked_at = kith.member(key).device.revoked_at
    kith.set_wipe_pending(key, True)
    assert kith.member(key).device.revoked_at is None

    kith.set_wipe_pending(key, False)

    device = kith.member(key).device
    assert device.revoked_at == revoked_at
    assert device.wipe_pending_at is None


def test_queueing_an_erase_twice_keeps_the_earlier_revocation(kith, clock):
    """The second request sees no revocation on the row. It must not overwrite
    what the first one set aside."""
    kith.issued(a_device(), a_certificate("AAAA"))
    key = a_device().key_id
    kith.set_revoked(key, True)
    revoked_at = kith.member(key).device.revoked_at
    kith.set_wipe_pending(key, True)
    kith.set_wipe_pending(key, True)

    kith.set_wipe_pending(key, False)

    assert kith.member(key).device.revoked_at == revoked_at


def test_calling_off_an_erase_leaves_an_active_device_active(kith):
    kith.issued(a_device(), a_certificate("AAAA"))
    key = a_device().key_id
    kith.set_wipe_pending(key, True)

    kith.set_wipe_pending(key, False)

    device = kith.member(key).device
    assert device.revoked_at is None
    assert device.wipe_pending_at is None


def test_calling_off_with_nothing_pending_keeps_a_revocation(kith):
    kith.issued(a_device(), a_certificate("AAAA"))
    key = a_device().key_id
    kith.set_revoked(key, True)
    revoked_at = kith.member(key).device.revoked_at

    kith.set_wipe_pending(key, False)

    assert kith.member(key).device.revoked_at == revoked_at


def test_an_acknowledged_erase_stays_revoked_after_a_late_call_off(kith):
    kith.issued(a_device(), a_certificate("AAAA"))
    key = a_device().key_id
    kith.set_wipe_pending(key, True)
    kith.acknowledged_wipe(key)
    revoked_at = kith.member(key).device.revoked_at
    assert revoked_at is not None

    kith.set_wipe_pending(key, False)

    assert kith.member(key).device.revoked_at == revoked_at


def test_a_readmission_during_an_erase_is_not_undone_by_the_call_off(kith):
    """Readmission is the administrator's later word on standing, so the
    revocation set aside by the erase no longer applies."""
    kith.issued(a_device(), a_certificate("AAAA"))
    key = a_device().key_id
    kith.set_revoked(key, True)
    kith.set_wipe_pending(key, True)
    kith.set_revoked(key, False)

    kith.set_wipe_pending(key, False)

    assert kith.member(key).device.revoked_at is None


def test_the_store_writes_set_a_revocation_aside_and_restore_it():
    """Statement text for the reason given above: no Postgres runs here. Both
    columns move in one statement, so no reader or racing write can see the
    revocation lost."""
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    key = a_device().key_id

    records.record_wipe_pending(key, START)
    arm_sql, arm_params = connection.log[-1]
    records.record_wipe_pending(key, None)
    cancel_sql, cancel_params = connection.log[-1]

    assert "revoked_before_wipe_at = COALESCE(revoked_at, revoked_before_wipe_at)" in arm_sql
    assert "revoked_at = NULL" in arm_sql
    assert arm_params == (START, key)
    assert "revoked_at = COALESCE(revoked_before_wipe_at, revoked_at)" in cancel_sql
    assert "revoked_before_wipe_at = NULL" in cancel_sql
    assert "wipe_pending_at = NULL" in cancel_sql
    assert cancel_params == (key,)


def test_every_exit_from_an_erase_drops_the_set_aside_revocation():
    """Left behind, it would resurface at the next call off and overrule a
    decision made since."""
    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    key = a_device().key_id

    records.record_revocation(key, None)
    assert "revoked_before_wipe_at = NULL" in connection.log[-1][0]
    records.record_wipe_acknowledged(key, START)
    assert "revoked_before_wipe_at = NULL" in connection.log[-1][0]


# ---- roles (muster#70) ---------------------------------------------------


def _roled(role: str, at=START) -> Device:
    d = a_device(at=at)
    return Device(
        key_id=d.key_id, fingerprint=d.fingerprint, name=d.name,
        first_seen=d.first_seen, last_seen=at, role=role,
    )


def test_a_role_survives_a_renewal(kith, clock):
    """A device does not stop being a zippie android in ninety days.

    The role is on the DEVICE and renewal issues a new CERTIFICATE, so this is
    really a test that the device row is updated rather than replaced.
    """
    kith.issued(_roled("zippie"), a_certificate("AAAA"))
    later = START + dt.timedelta(days=80)
    kith.issued(_roled("zippie", at=later), a_certificate("BBBB", at=later))
    assert kith.member(a_device().key_id).device.role == "zippie"


def test_a_re_enrolment_with_no_role_does_not_strip_one(kith):
    """THE FAILURE THIS GUARDS. An operator mints a plain QR for a device that
    already carries a role; without this the device silently stops being a
    zippie android and nothing anywhere says so."""
    kith.issued(_roled("zippie"), a_certificate("AAAA"))
    later = START + dt.timedelta(days=1)
    kith.issued(_roled("", at=later), a_certificate("BBBB", at=later))
    assert kith.member(a_device().key_id).device.role == "zippie"


def test_a_role_can_be_changed_by_re_enrolling_with_another(kith):
    """The reverse of the guard above: a NON-empty role does replace, which is
    how an operator re-roles a handset without wiping it."""
    kith.issued(_roled("zippie"), a_certificate("AAAA"))
    later = START + dt.timedelta(days=1)
    kith.issued(_roled("kiosk", at=later), a_certificate("BBBB", at=later))
    assert kith.member(a_device().key_id).device.role == "kiosk"


def test_no_role_is_the_ordinary_case(kith):
    kith.issued(a_device(), a_certificate("AAAA"))
    assert kith.member(a_device().key_id).device.role == ""


def test_being_seen_does_not_cost_a_device_its_role(kith, clock):
    """THE BUG THIS EXISTS FOR, and it was invisible in every other test.

    `_proven_device` calls `seen()` on every proven request, so a device was
    stripped of its role on the way IN to the very config fetch that needed it.
    `MemoryRecords.record_seen` rebuilt the Device field by field and simply did
    not mention `role`; the SQL store does `UPDATE ... SET last_seen` and kept
    it. The two disagreed, and only the in-memory one is exercised here.

    Written against the OBSERVABLE behaviour rather than the implementation, so
    it still holds if that method is rewritten again.
    """
    kith.issued(_roled("zippie"), a_certificate("AAAA"))
    # THE CLOCK HAS TO MOVE. `record_seen` returns early when the stored
    # last_seen is already at or past `at`, so against a frozen clock this
    # method does nothing at all - and a test written without this line passes
    # whatever the method does, which is what the first draft of it did.
    clock.advance(60)
    kith.seen(a_device().key_id)
    assert kith.member(a_device().key_id).device.role == "zippie"


def test_being_seen_does_not_cost_a_device_anything_else_either(kith, clock):
    """The general form. Any field added to `Device` later is covered by this
    without anybody remembering to extend it - it compares every field the
    dataclass has except the one this method is supposed to change."""
    from dataclasses import fields

    before = _roled("zippie")
    kith.issued(before, a_certificate("AAAA"))
    clock.advance(60)  # see the test above: without this, seen() is a no-op
    kith.seen(before.key_id)
    after = kith.member(before.key_id).device

    changed = {"last_seen"}
    for field in fields(before):
        if field.name in changed:
            continue
        assert getattr(after, field.name) == getattr(before, field.name), field.name
    assert after.last_seen > before.last_seen, "seen() did not record anything"


def test_a_device_can_be_re_roled_without_re_enrolling(kith):
    """muster#73. A role was fixed at issuance, so changing one meant wiping a
    handset and provisioning it again - for a text field. That is a limitation
    of how the role got there, not of what a role is."""
    kith.issued(a_device(), a_certificate("AAAA"))
    kith.set_role(a_device().key_id, "zippie")
    assert kith.member(a_device().key_id).device.role == "zippie"


def test_a_role_can_be_taken_OFF_a_device_deliberately(kith):
    """DIFFERENT FROM `record_issuance`, ON PURPOSE. There, an empty role never
    overwrites a set one - a re-enrolment against a plain QR must not silently
    strip a handset. Here an operator is saying "this is no longer a zippie
    android" in as many words, and refusing to do it would leave no way back."""
    kith.issued(a_device(), a_certificate("AAAA"))
    kith.set_role(a_device().key_id, "zippie")
    kith.set_role(a_device().key_id, "")
    assert kith.member(a_device().key_id).device.role == ""


def test_re_roling_costs_a_device_nothing_else(kith):
    """The general form, the same shape as the `seen()` guard: any field added
    to `Device` later is covered without anybody remembering to extend this."""
    from dataclasses import fields

    kith.issued(_roled("kiosk"), a_certificate("AAAA"))
    before = kith.member(a_device().key_id).device
    kith.set_role(before.key_id, "zippie")
    after = kith.member(before.key_id).device
    for field in fields(before):
        if field.name == "role":
            continue
        assert getattr(after, field.name) == getattr(before, field.name), field.name


def test_re_roling_a_device_the_kith_never_heard_of_says_so(kith):
    """Not an error and not a silent success: a caller has to be able to tell
    "that device is not in the kith" from "done"."""
    assert kith.set_role("z" * 64, "zippie") is False
    assert kith.set_role(a_device().key_id, "zippie") is False


def test_re_roling_a_known_device_reports_that_it_happened(kith):
    kith.issued(a_device(), a_certificate("AAAA"))
    assert kith.set_role(a_device().key_id, "zippie") is True


def test_an_administrator_can_rename_a_device_without_re_enrolling(kith):
    """muster#29. Three devices named 'Pixel 6a' by the vouch made a wipe
    confirmation dialog show the same words for three different handsets."""
    kith.issued(a_device(), a_certificate("AAAA"))
    kith.set_admin_name(a_device().key_id, "The operator's Pixel")
    assert kith.member(a_device().key_id).device.admin_name == "The operator's Pixel"


def test_a_rename_does_not_touch_the_device_reported_name(kith):
    """DIFFERENT FROM `name`, ON PURPOSE. `record_issuance` makes `name`
    follow the device's own report on every renewal, so a rename written into
    that column would be silently reverted at the device's next check-in."""
    kith.issued(a_device(name="Pixel 6a"), a_certificate("AAAA"))
    kith.set_admin_name(a_device().key_id, "The operator's Pixel")
    assert kith.member(a_device().key_id).device.name == "Pixel 6a"


def test_a_rename_survives_a_renewal(kith, clock):
    """THE WHOLE POINT OF THE SEPARATE COLUMN. `test_a_stale_replay_does_not_
    revert_the_device_name` shows `name` is EXPECTED to follow the newer
    record; this shows `admin_name` must not, because renewal happens with
    nobody watching (#13, #22) and a rename that reverted itself weeks later
    would look like it never happened."""
    kith.issued(a_device(), a_certificate("AAAA"))
    kith.set_admin_name(a_device().key_id, "The operator's Pixel")
    later = START + dt.timedelta(days=80)
    kith.issued(a_device(at=later), a_certificate("BBBB", at=later))
    assert kith.member(a_device().key_id).device.admin_name == "The operator's Pixel"


def test_a_rename_can_be_cleared_back_to_the_device_reported_name(kith):
    """The same shape as clearing a role: a deliberate action, with `None`
    rather than an empty string, because an empty string and 'no override'
    must not be the same value read two ways."""
    kith.issued(a_device(name="Pixel 6a"), a_certificate("AAAA"))
    kith.set_admin_name(a_device().key_id, "The operator's Pixel")
    kith.set_admin_name(a_device().key_id, None)
    device = kith.member(a_device().key_id).device
    assert device.admin_name is None
    assert device.name == "Pixel 6a"


def test_renaming_costs_a_device_nothing_else(kith):
    """The general form, the same shape as `test_re_roling_costs_a_device_
    nothing_else`: any field added to `Device` later is covered without
    anybody remembering to extend this."""
    from dataclasses import fields

    kith.issued(a_device(), a_certificate("AAAA"))
    before = kith.member(a_device().key_id).device
    kith.set_admin_name(before.key_id, "The operator's Pixel")
    after = kith.member(before.key_id).device
    for field in fields(before):
        if field.name == "admin_name":
            continue
        assert getattr(after, field.name) == getattr(before, field.name), field.name


def test_renaming_a_device_the_kith_never_heard_of_says_so(kith):
    assert kith.set_admin_name("z" * 64, "The operator's Pixel") is False


def test_being_seen_does_not_cost_a_device_its_rename(kith, clock):
    """THE SAME BUG CLASS `test_being_seen_does_not_cost_a_device_its_role`
    GUARDS, for the field this ticket added. `_proven_device` calls `seen()`
    on every proven request, so a hand-rolled field-by-field rebuild in
    `record_seen` is exactly the kind of place a new column goes missing."""
    kith.issued(a_device(), a_certificate("AAAA"))
    kith.set_admin_name(a_device().key_id, "The operator's Pixel")
    clock.advance(60)
    kith.seen(a_device().key_id)
    assert kith.member(a_device().key_id).device.admin_name == "The operator's Pixel"


# ---- what a device says it did (muster#146) ------------------------------


def a_report(*, concern: str | None = None, version: int | None = 78):
    from muster.kith import PackageReport, StepReport

    steps = (
        StepReport(
            name="install-apps",
            outcome="installed=[] current=0",
            concerns=(concern,) if concern else (),
        ),
    )
    packages = (PackageReport(package="app.example.companion", version_code=version),)
    return steps, packages


def test_a_device_report_is_kept_and_read_back(kith):
    """The question an operator could not answer before: did it work?"""
    kith.issued(a_device(), a_certificate("AAAA"))
    steps, packages = a_report(concern="WELDED app.example.companion: INSTALL_FAILED")

    kith.reported(a_device().key_id, steps, packages)

    report = kith.report(a_device().key_id)
    assert report is not None
    assert report.received_at == START
    assert report.steps == steps
    assert report.packages == packages


def test_a_report_carries_security_patch_build_id_and_pending_update(kith):
    """The report includes system update and patch level attributes (muster#191)."""
    kith.issued(a_device(), a_certificate("AAAA"))
    steps, packages = a_report()
    kith.reported(
        a_device().key_id,
        steps,
        packages,
        security_patch="2026-10-05",
        build_id="TQ3A.230901.001",
        pending_update=True,
    )

    report = kith.report(a_device().key_id)
    assert report.security_patch == "2026-10-05"
    assert report.build_id == "TQ3A.230901.001"
    assert report.pending_update is True


def test_the_newest_report_replaces_the_one_before(kith, clock):
    """One row per device: the latest truth, not a history somebody has to sort."""
    kith.issued(a_device(), a_certificate("AAAA"))
    kith.reported(a_device().key_id, *a_report(version=78))
    clock.advance(900)
    kith.reported(a_device().key_id, *a_report(version=152))

    report = kith.report(a_device().key_id)
    assert report.packages[0].version_code == 152
    assert report.received_at == START + dt.timedelta(seconds=900)


def test_a_device_with_no_report_answers_none_rather_than_an_empty_one(kith):
    """An empty report would read as "every step fine, nothing installed"."""
    kith.issued(a_device(), a_certificate("AAAA"))
    assert kith.report(a_device().key_id) is None


def test_a_report_from_a_device_the_store_never_heard_of_is_not_an_error(kith):
    """Same shape as an unknown proof: there is no row to attach it to."""
    kith.reported(key_id(b"never-recorded"), *a_report())
    assert kith.report(key_id(b"never-recorded")) is None


def test_a_report_during_an_outage_is_refused_and_never_joins_the_backlog(
    kith, records
):
    """The backlog drops its oldest entry when full, so a fleet's reports queued
    through an outage would evict the issuances it exists to keep. A refused
    report costs nothing: the device sends a fresher one next check-in."""
    kith.issued(a_device(), a_certificate("AAAA"))
    records.up = False

    with pytest.raises(Unreachable):
        kith.reported(a_device().key_id, *a_report())
    assert kith.status()["deferred"] == 0


def test_a_stale_report_replayed_late_does_not_replace_a_newer_one():
    """A backlog replays out of order by definition; the older report loses."""
    from muster.kith import Report

    records = MemoryRecords()
    records.record_issuance(a_device(), a_certificate("AAAA"))
    steps, _ = a_report()
    newer = Report(received_at=START + dt.timedelta(seconds=60), steps=steps,
                   packages=a_report(version=152)[1])
    older = Report(received_at=START, steps=steps, packages=a_report(version=78)[1])

    records.record_report(a_device().key_id, newer)
    records.record_report(a_device().key_id, older)

    assert records.report(a_device().key_id) == newer


def test_a_report_upsert_keeps_the_newer_row_and_needs_a_known_device():
    """The SQL half of the two rules above, asserted on the statement text."""
    import json

    from muster.kith import Report

    connection = FakeConnection()
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    steps, packages = a_report(concern="WELDED x")
    records.record_report("abc", Report(received_at=START, steps=steps, packages=packages))

    sql, params = next(
        (sql, params) for sql, params in connection.log
        if "INSERT INTO kith_report" in sql
    )
    assert "FROM kith_device WHERE key_id = %s" in sql
    assert "WHERE kith_report.received_at < EXCLUDED.received_at" in sql
    assert params[0] == "abc"
    assert json.loads(params[2]) == [
        {"name": "install-apps", "outcome": "installed=[] current=0",
         "concerns": ["WELDED x"]}
    ]
    assert json.loads(params[3]) == [
        {"package": "app.example.companion", "version_code": 78}
    ]


def test_a_stored_report_is_read_back_from_its_row():
    from muster.kith import PackageReport, StepReport

    rows = [(
        START,
        [{"name": "install-apps", "outcome": "o", "concerns": ["c"]}],
        [{"package": "app.example.companion", "version_code": None}],
    )]
    connection = FakeConnection(rows=rows)
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )

    report = records.report("abc")

    assert report.received_at == START
    assert report.steps == (StepReport(name="install-apps", outcome="o", concerns=("c",)),)
    assert report.packages == (
        PackageReport(package="app.example.companion", version_code=None),
    )


def test_postgres_report_summaries_omits_steps_and_packages(monkeypatch):
    """GET /v1/kith reads only summary columns and never decodes full JSONB reports."""
    from muster.kith import ReportSummary

    def _forbid_full_decode(_row):
        raise AssertionError("report_summaries() must not call _report_from_row()")

    monkeypatch.setattr(kith_store, "_report_from_row", _forbid_full_decode)

    rows = [
        ("dev-1", START, "2026-10-05", "TQ3A.230901.001", False),
        ("dev-2", START + dt.timedelta(seconds=30), None, None, None),
    ]
    connection = FakeConnection(rows=rows)
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )

    summaries = records.report_summaries()

    sql, params = next(
        (sql, params)
        for sql, params in connection.log
        if "FROM kith_report" in sql
    )
    assert params is None
    assert "steps" not in sql.lower()
    assert "packages" not in sql.lower()
    assert (
        sql
        == "SELECT key_id, received_at, security_patch, build_id, pending_update FROM kith_report"
    )
    assert summaries == {
        "dev-1": ReportSummary(
            received_at=START,
            security_patch="2026-10-05",
            build_id="TQ3A.230901.001",
            pending_update=False,
        ),
        "dev-2": ReportSummary(
            received_at=START + dt.timedelta(seconds=30),
            security_patch=None,
            build_id=None,
            pending_update=None,
        ),
    }


def test_memory_and_postgres_report_summaries_match():
    """Both stores project identical ReportSummary mappings across report shapes."""
    from muster.kith import Report, ReportSummary

    dev_full = a_device(key=b"device-full")
    dev_nulls = a_device(key=b"device-nulls")
    dev_none = a_device(key=b"device-none")
    steps, packages = a_report()
    later = START + dt.timedelta(seconds=45)

    memory = MemoryRecords()
    for index, dev in enumerate((dev_full, dev_nulls, dev_none), start=1):
        memory.record_issuance(dev, a_certificate(f"SER{index}"))
    memory.record_report(
        dev_full.key_id,
        Report(
            received_at=START,
            steps=steps,
            packages=packages,
            security_patch="2026-10-05",
            build_id="TQ3A.230901.001",
            pending_update=True,
        ),
    )
    memory.record_report(
        dev_nulls.key_id,
        Report(
            received_at=later,
            steps=steps,
            packages=packages,
            security_patch=None,
            build_id=None,
            pending_update=None,
        ),
    )

    connection = FakeConnection(
        rows=[
            (dev_full.key_id, START, "2026-10-05", "TQ3A.230901.001", True),
            (dev_nulls.key_id, later, None, None, None),
        ]
    )
    postgres = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )

    expected = {
        dev_full.key_id: ReportSummary(
            received_at=START,
            security_patch="2026-10-05",
            build_id="TQ3A.230901.001",
            pending_update=True,
        ),
        dev_nulls.key_id: ReportSummary(
            received_at=later,
            security_patch=None,
            build_id=None,
            pending_update=None,
        ),
    }
    assert memory.report_summaries() == expected
    assert postgres.report_summaries() == expected
    assert dev_none.key_id not in memory.report_summaries()


def test_report_summaries_honors_breaker_cooldown_during_outage(kith, records):
    """report_summaries() routes through Kith._read() and respects cooldown."""
    records.up = False
    with pytest.raises(Unreachable):
        kith.report_summaries()
    attempts_after_first = records.attempts

    with pytest.raises(Unreachable):
        kith.report_summaries()
    assert records.attempts == attempts_after_first


def test_the_schema_creates_the_report_table():
    schema = kith_store.SCHEMA.read_text()
    assert "CREATE TABLE IF NOT EXISTS kith_report" in schema
    assert "REFERENCES kith_device (key_id) ON DELETE CASCADE" in schema.split(
        "kith_report"
    )[1]


# ---- issued but unrecorded, per device (muster#166) -----------------------
#
# A count of deferred writes says how much the record is behind. It cannot say
# whether THIS phone is on the roll, which is the question an operator asks, so
# every issuance the store has not taken is listed by device.


def test_an_issuance_the_store_has_not_taken_is_listed_by_device(kith, records):
    records.up = False
    kith.issued(a_device(key=b"device-one"), a_certificate("AAAA", request_id="r1"))
    kith.issued(a_device(key=b"device-two"), a_certificate("BBBB", request_id="r2"))

    owed = kith.unrecorded()

    assert [(u.device.key_id, u.certificate.serial, u.state) for u in owed] == [
        (key_id(b"device-one"), "AAAA", "deferred"),
        (key_id(b"device-two"), "BBBB", "deferred"),
    ]


def test_only_issuances_are_listed_not_every_deferred_write(kith, records):
    """A late `seen` is a timestamp, not a device missing from the roll."""
    records.up = False
    kith.seen(key_id(b"device-one"))
    kith.collected("r1")

    assert kith.unrecorded() == []


def test_the_unrecorded_list_answers_without_asking_the_store(kith, records):
    """It is the one view of the kith that has to work while the store is down."""
    records.up = False
    kith.issued(a_device(), a_certificate("AAAA"))
    before = records.attempts

    assert len(kith.unrecorded()) == 1
    assert records.attempts == before


def test_an_issuance_leaves_the_list_once_the_store_takes_it(kith, records, clock):
    records.up = False
    kith.issued(a_device(), a_certificate("AAAA"))
    records.up = True
    clock.advance(kith_store.COOLDOWN_S + 1)

    assert kith.flush() == 0
    assert kith.unrecorded() == []


def test_an_issuance_that_fell_off_a_full_backlog_is_still_listed(records, clock):
    """THE DROP IS WHERE A DEVICE BECOMES INVISIBLE, so it must not vanish here too.

    Before this, an overflowing backlog said how many it dropped and never
    which: the device kept working, on no roll, with nothing anywhere naming it.
    """
    kith = Kith(records, clock=clock, backlog_max=1)
    records.up = False
    kith.issued(a_device(key=b"device-one"), a_certificate("AAAA", request_id="r1"))
    kith.issued(a_device(key=b"device-two"), a_certificate("BBBB", request_id="r2"))

    owed = {u.certificate.serial: u.state for u in kith.unrecorded()}

    assert owed == {"AAAA": "dropped", "BBBB": "deferred"}


def test_an_issuance_the_store_refused_is_still_listed(clock):
    kith = Kith(Rejecting("BAD"), clock=clock)

    kith.issued(a_device(key=b"device-one"), a_certificate("BAD", request_id="r1"))
    kith.issued(a_device(key=b"device-two"), a_certificate("GOOD", request_id="r2"))

    assert [(u.certificate.serial, u.state) for u in kith.unrecorded()] == [
        ("BAD", "dropped")
    ]


def test_a_dropped_issuance_leaves_the_list_once_it_is_recorded(records, clock):
    """Recorded later - by the device presenting the certificate - is recorded."""
    kith = Kith(records, clock=clock, backlog_max=1)
    records.up = False
    kith.issued(a_device(key=b"device-one"), a_certificate("AAAA", request_id="r1"))
    kith.issued(a_device(key=b"device-two"), a_certificate("BBBB", request_id="r2"))
    records.up = True
    clock.advance(kith_store.COOLDOWN_S + 1)
    assert kith.flush() == 0

    kith.issued(a_device(key=b"device-one"), a_certificate("AAAA", request_id="r1"))

    assert kith.unrecorded() == []
    assert {m.device.key_id for m in kith.roll()} == {
        key_id(b"device-one"), key_id(b"device-two")
    }


def test_the_dropped_list_is_bounded_like_the_backlog(records, clock):
    """It lives in the same pod as the CA, for the same reason the backlog is bounded."""
    kith = Kith(records, clock=clock, backlog_max=2)
    records.up = False
    for n in range(10):
        kith.issued(
            a_device(key=f"device-{n}".encode()),
            a_certificate(f"CERT{n}", request_id=f"r{n}"),
        )

    states = [u.state for u in kith.unrecorded()]

    assert states.count("deferred") == 2
    assert states.count("dropped") == 2


# ---- against a real PostgreSQL ----------------------------------------------
#
# Everything above runs on dicts or a fake cursor, which proves the policy and
# the shape of the SQL but not what a server does with it. This one does: set
# MUSTER_TEST_DATABASE_URL to a database you can write to and it runs. It only
# ever touches the rows it creates, keyed on a fresh random key, and deletes them
# afterwards, so it is safe against a database that holds other devices.

_LIVE_DSN = os.environ.get("MUSTER_TEST_DATABASE_URL", "").strip()


@pytest.mark.skipif(not _LIVE_DSN, reason="MUSTER_TEST_DATABASE_URL is not set")
def test_recording_one_certificate_twice_is_one_row_in_a_real_store():
    import psycopg

    key = os.urandom(32)
    device = a_device(key=key)
    serial = os.urandom(16).hex().upper()
    records = kith_store.PostgresRecords(_LIVE_DSN)
    try:
        records.record_issuance(device, a_certificate(serial))
        records.record_issuance(device, a_certificate(serial))

        member = records.member(device.key_id)
        assert member.certificates == 1
        assert member.current_serial == serial
        with psycopg.connect(_LIVE_DSN) as connection:
            rows = connection.execute(
                "SELECT count(*) FROM kith_device WHERE key_id = %s", (device.key_id,)
            ).fetchone()
        assert rows == (1,)
    finally:
        with psycopg.connect(_LIVE_DSN) as connection:
            connection.execute("DELETE FROM kith_device WHERE key_id = %s", (device.key_id,))


def _plan_nodes(node):
    yield node
    for child in node.get("Plans", ()):
        yield from _plan_nodes(child)


def _is_certificate_sort(node):
    if node.get("Node Type") != "Sort":
        return False
    return any(
        child.get("Relation Name") == "kith_certificate"
        for child in _plan_nodes(node)
    )


def _assert_covering_index_plan(conn, query, params):
    import json
    from psycopg import sql as pg_sql

    explain_stmt = pg_sql.SQL("EXPLAIN (ANALYZE, FORMAT JSON) ") + pg_sql.SQL(query)
    raw = conn.execute(explain_stmt, params).fetchone()[0]
    plan = (json.loads(raw) if isinstance(raw, str) else raw)[0]["Plan"]
    nodes = list(_plan_nodes(plan))
    cert_sorts = [n for n in nodes if _is_certificate_sort(n)]
    assert cert_sorts == [], plan
    index_only = [
        n for n in nodes
        if n.get("Node Type") == "Index Only Scan"
        and n.get("Index Name") == "kith_certificate_key_id_issued_at_serial_idx"
    ]
    assert index_only, plan


def _assert_covering_index_plans(dsn, tied_key_id, at):
    import psycopg

    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("VACUUM ANALYZE kith_device, kith_certificate")

    with psycopg.connect(dsn) as conn:
        conn.execute("SET LOCAL enable_seqscan = off")
        for query, params in (
            (kith_store.PostgresRecords._ROLL + " ORDER BY d.first_seen", None),
            (
                kith_store.PostgresRecords._ROLL + " WHERE d.key_id = %s",
                (tied_key_id,),
            ),
            (
                "SELECT max(issued_at) FROM kith_certificate"
                " WHERE key_id = %s AND issued_at <= %s",
                (tied_key_id, at),
            ),
        ):
            _assert_covering_index_plan(conn, query, params)


def _assert_live_parity(records, memory, device_keys, t1, t2):
    for key in device_keys:
        assert records.member(key) == memory.member(key)
        assert records.history(key) == memory.history(key)
        assert records.latest_issued(key, t2) == memory.latest_issued(key, t2)
        assert records.latest_issued(key, t1) == memory.latest_issued(key, t1)

    expected_keys = set(device_keys)
    pg_roll = [m for m in records.roll() if m.device.key_id in expected_keys]
    assert pg_roll == memory.roll()


@pytest.mark.skipif(not _LIVE_DSN, reason="MUSTER_TEST_DATABASE_URL is not set")
def test_roll_member_and_latest_issued_match_memory_and_use_covering_index():
    import psycopg

    t0 = START
    t1 = START + dt.timedelta(hours=1)
    t2 = START + dt.timedelta(hours=2)

    dev_zero = a_device(key=os.urandom(32), name="zero-certs", at=t0)
    dev_multi = a_device(key=os.urandom(32), name="multi-certs", at=t1)
    dev_tied = a_device(key=os.urandom(32), name="tied-certs", at=t2)
    keys = [dev_zero.key_id, dev_multi.key_id, dev_tied.key_id]

    cert_old = a_certificate(
        os.urandom(16).hex().upper(), request_id="r-old", at=t1
    )
    cert_new = a_certificate(
        os.urandom(16).hex().upper(), request_id="r-new", at=t2
    )
    serial_low = "00" + os.urandom(15).hex().upper()
    serial_high = "FF" + os.urandom(15).hex().upper()
    cert_tie_low = Certificate(
        serial=serial_low,
        request_id="r-tie-low",
        not_before=t2,
        not_after=t2 + dt.timedelta(days=30),
        issued_at=t2,
        certificate_pem="pem-low",
    )
    cert_tie_high = Certificate(
        serial=serial_high,
        request_id="r-tie-high",
        not_before=t2,
        not_after=t2 + dt.timedelta(days=90),
        issued_at=t2,
        certificate_pem="pem-high",
    )

    records = kith_store.PostgresRecords(_LIVE_DSN)
    memory = MemoryRecords()
    try:
        records.record_issuance(dev_multi, cert_old)
        records.record_issuance(dev_multi, cert_new)
        records.record_issuance(dev_tied, cert_tie_low)
        records.record_issuance(dev_tied, cert_tie_high)

        memory.record_issuance(dev_multi, cert_old)
        memory.record_issuance(dev_multi, cert_new)
        memory.record_issuance(dev_tied, cert_tie_low)
        memory.record_issuance(dev_tied, cert_tie_high)

        with psycopg.connect(_LIVE_DSN) as conn:
            conn.execute(
                "INSERT INTO kith_device (key_id, fingerprint, name, first_seen, last_seen)"
                " VALUES (%s, %s, %s, %s, %s)",
                (
                    dev_zero.key_id,
                    dev_zero.fingerprint,
                    dev_zero.name,
                    dev_zero.first_seen,
                    dev_zero.last_seen,
                ),
            )

        zero_member = records.member(dev_zero.key_id)
        assert zero_member is not None
        assert zero_member.certificates == 0
        assert zero_member.current_serial is None
        assert zero_member.not_after is None

        _assert_live_parity(
            records, memory, (dev_multi.key_id, dev_tied.key_id), t1, t2
        )
        _assert_covering_index_plans(_LIVE_DSN, dev_tied.key_id, t2)
    finally:
        with psycopg.connect(_LIVE_DSN) as conn:
            for key in keys:
                conn.execute("DELETE FROM kith_device WHERE key_id = %s", (key,))


# ---- renewal spacing (muster#228) ---------------------------------------


def test_latest_issued_is_the_newest_certificate_for_the_key(kith):
    later = START + dt.timedelta(hours=3)
    kith.issued(a_device(), a_certificate("AAAA"))
    kith.issued(a_device(at=later), a_certificate("BBBB", at=later))
    kith.issued(a_device(b"device-two"), a_certificate("CCCC", at=later + dt.timedelta(hours=1)))

    assert kith.latest_issued(a_device().key_id, later) == later
    assert kith.latest_issued(key_id(b"nobody"), later) is None


def test_latest_issued_ignores_a_record_dated_after_the_question(kith):
    """A row dated ahead of muster's clock is a clock fault, not a storm, and
    must not hold a device off renewal until the clock catches up."""
    later = START + dt.timedelta(days=30)
    kith.issued(a_device(), a_certificate("AAAA"))
    kith.issued(a_device(at=later), a_certificate("BBBB", at=later))

    assert kith.latest_issued(a_device().key_id, START + dt.timedelta(hours=1)) == START


def test_latest_issued_raises_when_the_store_cannot_answer(kith, records):
    kith.issued(a_device(), a_certificate("AAAA"))
    records.up = False

    with pytest.raises(Unreachable):
        kith.latest_issued(a_device().key_id, START)


def test_the_store_reads_latest_issued_as_one_max_per_key():
    """Statement text only, for the reason FakeConnection gives."""
    connection = FakeConnection(rows=[(START,)])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )
    key = a_device().key_id

    answer = records.latest_issued(key, START)

    sql, params = connection.log[-1]
    assert "max(issued_at)" in sql.lower()
    assert "key_id = %s" in sql
    assert "issued_at <= %s" in sql
    assert params == (key, START)
    assert answer == START


def test_awaiting_collection_answers_the_newest_match_like_postgres():
    """muster#230 item 12. Postgres orders by `issued_at DESC LIMIT 1`; the
    in-memory store returned whichever match was inserted first. Request ids
    are unique per enrollment so it does not matter today, and the two stores
    must not disagree the day it does."""
    records = MemoryRecords()
    records.record_issuance(
        a_device(b"device-one"), a_certificate("AAAA", request_id="req-1")
    )
    records.record_issuance(
        a_device(b"device-two"),
        a_certificate(
            "BBBB", request_id="req-1", at=START + dt.timedelta(hours=1)
        ),
    )

    held = records.awaiting_collection("req-1")

    assert held is not None
    assert held.serial == "BBBB"


# ---- shared administrator renewal coordination (muster#250) -----------------


def test_memory_records_coordinates_renewal_claim_wait_complete_and_expiry():
    records = MemoryRecords()

    assert records.claim_renewal("hash-1", "owner-a", 100.0, 15.0, 30.0) == (
        "claimed",
        None,
    )
    assert records.claim_renewal("hash-1", "owner-b", 101.0, 15.0, 30.0) == (
        "wait",
        None,
    )

    records.complete_renewal("hash-1", "owner-a", "sealed-payload", 102.0)
    assert records.claim_renewal("hash-1", "owner-b", 110.0, 15.0, 30.0) == (
        "cached",
        "sealed-payload",
    )

    # Past memory_s: a new owner can claim again.
    assert records.claim_renewal("hash-1", "owner-c", 133.0, 15.0, 30.0) == (
        "claimed",
        None,
    )
    # Releasing lets another owner claim immediately.
    records.release_renewal("hash-1", "owner-c")
    assert records.claim_renewal("hash-1", "owner-d", 133.5, 15.0, 30.0) == (
        "claimed",
        None,
    )
    # Expired lease can be taken over even without explicit release.
    assert records.claim_renewal("hash-1", "owner-e", 150.0, 15.0, 30.0) == (
        "claimed",
        None,
    )


def test_schema_declares_admin_renewal_table():
    statements = "\n".join(
        line
        for line in kith_store.SCHEMA.read_text().splitlines()
        if not line.lstrip().startswith("--")
    )
    assert "CREATE TABLE IF NOT EXISTS admin_renewal" in statements


def test_postgres_records_renewal_sql_uses_admin_renewal_table():
    connection = FakeConnection(rows=[("hash-1",)])
    records = kith_store.PostgresRecords(
        "postgresql://x", connect=lambda dsn, timeout: connection
    )

    status, sealed = records.claim_renewal("hash-1", "owner-a", 100.0, 15.0, 30.0)
    assert (status, sealed) == ("claimed", None)
    assert any("admin_renewal" in sql for sql, _ in connection.log)

    records.complete_renewal("hash-1", "owner-a", "sealed-bytes", 101.0)
    sql, params = connection.log[-1]
    assert "UPDATE admin_renewal" in sql
    assert params == (101.0, "sealed-bytes", "hash-1", "owner-a")

    records.release_renewal("hash-1", "owner-a")
    sql, params = connection.log[-1]
    assert "DELETE FROM admin_renewal" in sql
    assert params == ("hash-1", "owner-a")


class _TrackingCursor:
    rowcount = 1

    def __init__(self, connection: _TrackingConnection) -> None:
        self._connection = connection
        self._last_sql = ""

    def __enter__(self) -> _TrackingCursor:
        return self

    def __exit__(self, *exc) -> bool:
        return False

    def execute(self, sql: str, params=None) -> None:
        self._last_sql = sql
        self._connection.run_guarded()

    def fetchone(self):
        if "SELECT COUNT(*)" in self._last_sql:
            return (0,)
        return None

    def fetchall(self):
        return []


class _TrackingConnection:
    """Fake psycopg connection that raises OperationalError on concurrent use."""

    def __init__(self, stats: dict[str, int], *, delay_s: float = 0.001) -> None:
        self._guard = threading.Lock()
        self._active = 0
        self._stats = stats
        self._delay_s = delay_s

    def _enter_use(self) -> None:
        import psycopg

        with self._guard:
            self._active += 1
            if self._active > 1:
                self._stats["collisions"] += 1
                raise psycopg.OperationalError(
                    "concurrent use of unsynchronized single psycopg connection"
                )

    def _exit_use(self) -> None:
        with self._guard:
            self._active -= 1

    def run_guarded(self) -> None:
        self._enter_use()
        try:
            time.sleep(self._delay_s)
        finally:
            self._exit_use()

    def cursor(self) -> _TrackingCursor:
        return _TrackingCursor(self)

    def commit(self) -> None:
        self.run_guarded()

    def close(self) -> None:
        with self._guard:
            self._stats["closes"] += 1


def test_postgres_records_serializes_concurrent_challenge_and_crl_requests():
    """Concurrent POST /v1/auth/challenge and CRL fetches share one PostgresRecords
    connection without collisions, 503 responses, extra sockets, or tripping Kith."""
    from concurrent.futures import ThreadPoolExecutor

    from fastapi.testclient import TestClient

    from muster.api import State, create_app
    from muster.ca import Authority
    from muster.enroll import Enrollment
    from muster.proof import Proofs

    stats = {"opens": 0, "closes": 0, "collisions": 0}
    open_guard = threading.Lock()

    def connect(_dsn: str, _timeout: int) -> _TrackingConnection:
        with open_guard:
            stats["opens"] += 1
        return _TrackingConnection(stats)

    records = kith_store.PostgresRecords("postgresql://x", connect=connect)
    authority = Authority.create(
        "muster test CA",
        clock=lambda: START - dt.timedelta(days=1),
        crl_url="http://crl.example.test/",
        ocsp_url="http://ocsp.example.test/",
    )
    kith = Kith(records, clock=lambda: START)
    app = create_app(
        State(
            enrollment=Enrollment(clock=lambda: START.timestamp(), store=records),
            authority=authority,
            proofs=Proofs(
                clock=lambda: START.timestamp(),
                ca_certificate=authority.certificate_chain[0],
                ca_chain=authority.certificate_chain,
                store=records,
            ),
            kith=kith,
        )
    )

    barrier = threading.Barrier(12)

    def call_challenge(client: TestClient) -> int:
        barrier.wait(timeout=5.0)
        return client.post("/v1/auth/challenge").status_code

    def call_crl(client: TestClient) -> int:
        barrier.wait(timeout=5.0)
        return client.get("/", headers={"Host": "crl.example.test"}).status_code

    with TestClient(app) as client, ThreadPoolExecutor(max_workers=12) as pool:
        challenge_futures = [pool.submit(call_challenge, client) for _ in range(6)]
        crl_futures = [pool.submit(call_crl, client) for _ in range(6)]
        challenge_statuses = [f.result() for f in challenge_futures]
        crl_statuses = [f.result() for f in crl_futures]
        ready = client.get("/readyz")

    assert stats["collisions"] == 0
    assert stats["opens"] == 1
    assert challenge_statuses == [201] * 6
    assert crl_statuses == [200] * 6
    assert ready.status_code == 200
    assert ready.json()["kith"]["state"] == "ok"

