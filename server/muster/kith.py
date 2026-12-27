"""The kith, written down: which devices muster has issued to, and what it issued.

CONTEXT.md calls the kith "the set of devices muster recognizes ... the answer
to a question (is this yours?), not a table". This module is deliberately NOT
that answer. It is the RECORD of it, and the difference is the entire
availability design, so it is worth being exact:

    the certificate    decides whether a device is in the kith
    this module        remembers what muster did about it

A device's membership IS its certificate - there is no enable flag, because a
flag can disagree with what a device can actually do and a certificate cannot
(CONTEXT.md, ca.py). Nothing here is ever consulted to decide whether to sign.

**WHY THE STORE IS ALLOWED TO FAIL, AND ISSUANCE IS NOT.** If signing asked the
database for permission, then a database outage would stop renewal, and every
device whose certificate expired during the outage would LAPSE. Lapse is the
revocation mechanism (CONTEXT.md) and it is close to irreversible: a lapsed
device cannot renew its way back, it has to enroll again from a fresh pairing
code with a human holding the handset - and for a Device Owner phone that means
a factory reset. So the two failures are not comparable:

    store down, issuance continues   ->  a device list missing some rows,
                                         filled in when the store returns
    store down, issuance stops       ->  a fleet that lapses, one wipe each

Trading the second for the first is not a close call, and it is the reason this
module has the shape it has.

**SO EVERY WRITE IS DEFERRED, NEVER REFUSED.** `Kith` appends what happened to a
bounded in-memory backlog and then tries to drain it. In the healthy case the
drain succeeds on the same call and the backlog is empty again; in an outage it
accumulates and is replayed when the store answers. One code path, not a happy
one and a fallback one - a fallback path that only runs during an outage is a
path that is broken during every outage.

**READS ARE NOT DEFERRED. THEY RAISE.** `roll()` and the rest raise
`Unreachable` rather than returning an empty list, because an empty list is a
lie that reads as "you have no devices" on a console. The API turns it into a
503, which says the same thing honestly.

**AND "DEFERRED" MUST NOT MEAN "FOREVER".** The backlog is ordered and replayed
from the head, so an entry the store will NEVER accept - a device name carrying
a NUL byte, which a Postgres `text` column cannot hold - is not a delay but a
wedge: every write behind it waits, and because a failed drain opens the
breaker, reads start reporting an outage while the database is perfectly
healthy. So the store is asked to classify its own failures (`Records.permanent`)
and a row that was REFUSED, as opposed to never delivered, is dropped loudly
rather than retried. The distinction is narrow and the two mistakes are not
symmetric, so it is drawn conservatively: anything that did not reach a server
at all is wrapped in `NoConnection` and always retried.

Not blocking is also literal. Nothing here may HANG: a query has a timeout, the
connection has keepalives, a failed store is left alone for a cooldown, and
`status()` - which `/readyz` publishes - takes no lock and does no I/O, so a
slow database can never make Kubernetes take the pod out of the Service and stop
issuance through the health check.

WHAT IS STILL LOST. A deferred write lives in one pod's memory. If the store is
unreachable AND that pod restarts before it recovers, those rows are gone for
good - the device keeps working, because its certificate is its membership, but
muster will not list it until it next proves possession: `_proven_device` writes
a certificate this CA signed and the store does not hold (muster#166). Until
then `unrecorded()` names each issuance still owed, by device. The backlog
is bounded for the same reason: an unbounded one turns a store outage into an
out-of-memory kill, which would take issuance down by the back door.
"""
from __future__ import annotations

import datetime as dt
import heapq
import hmac
import json
import os
import pathlib
import threading
from collections import deque
from dataclasses import asdict, dataclass, replace
from typing import Callable, Protocol

from muster import standing, telemetry
from muster.enroll import MAX_ATTEMPTS, PairingCode, Pending, Shape
from muster.proof import (
    Challenge,
    ChallengesFull,
    MAX_ACTIVE_CHALLENGES,
    max_active_challenges_from_env,
)
from muster.short_renewal import Armed

# How long to stop touching a store that just failed. Without this, every
# request during an outage pays a full connect timeout - so "issuance does not
# fail" would still mean "issuance takes three seconds per certificate", and a
# control plane that is merely very slow is one an operator debugs as if it were
# down. Short enough that recovery is noticed within a poll or two.
COOLDOWN_S = 30.0

# How long OPENING a connection may take before it is treated as a failure. This
# bounds the one request that discovers an outage; every request after it is
# answered by the cooldown above without touching the network.
CONNECT_TIMEOUT_S = 3

# How long a statement may take on a connection that is ALREADY OPEN.
#
# CONNECT_TIMEOUT DOES NOT COVER THIS, and believing it did was a real bug here.
# `connect_timeout` is a libpq connect-phase parameter; nothing in it bounds a
# query on an established socket. The failure that matters is not a refused
# connection - that returns instantly - it is a socket that goes SILENT: a CNPG
# primary that moves without sending a RST, a node going NotReady, a security
# rule changing underneath. libpq then sits in recv() until the kernel gives up
# retransmitting, which on Linux defaults to roughly fifteen minutes.
#
# Fifteen minutes inside a lock that `/readyz` also wants is how a database
# problem becomes an ISSUANCE problem: the probe times out, three failures take
# the pod out of the Service, and enrollment and renewal stop for the whole
# fleet - through the health check rather than through any code path a test of
# issuance would cover. Hence this, plus the TCP keepalives below, plus
# `status()` never taking the lock at all. Any one of the three alone leaves the
# hole open.
STATEMENT_TIMEOUT_MS = 3000

# How many deferred writes to hold. This estate has a handful of devices, so
# reaching this bound means an outage of days rather than minutes. Bounded
# anyway: the pod holding the CA must not be OOM-killed by its own bookkeeping.
BACKLOG_MAX = 512

# How often the background flusher retries a backlog when nothing else is
# happening. Without it, a deferred write waits for the next enrollment, proof
# or console load - which on a fleet that renews every 90 days can be weeks, and
# a mechanism that only runs when something else happens to run is decoration.
FLUSH_INTERVAL_S = 60.0

SCHEMA = pathlib.Path(__file__).with_name("sql") / "0001_kith.sql"


class Unreachable(Exception):
    """The record could not be read. NOT "there is nothing there"."""


class NoConnection(Exception):
    """There was no usable connection, so NOTHING ever saw the statement.

    Wraps whatever the driver raised while connecting or preparing a connection,
    and exists to keep that failure away from `Records.permanent`, which asks
    whether the SERVER refused a row.

    THE CASE THAT MAKES IT NECESSARY: a DSN with a typo in it. psycopg raises
    `ProgrammingError` for a connection string it cannot parse, and that is
    exactly the class that otherwise means "this row will never insert". Without
    this wrapper a single mistyped secret would make muster drop every device it
    issued to as undeliverable, one at a time, while reporting a healthy store -
    which is the quietest possible version of the failure this module is built
    to make loud.
    """


# ONE sentence, whether this is the first failure or the thousandth. The first
# read of an outage fails inside the driver and every later one is short-circuited
# by the cooldown, and it would be easy to let those two produce different
# messages - so an operator would see a raw libpq string once and a useful
# sentence afterwards, and would reasonably think they were different faults.
UNREACHABLE = (
    "the kith store is unreachable; muster is still issuing and renewing, and "
    "what it recorded meanwhile is waiting to be written"
)

# A read the store REFUSED, as opposed to one it could not be reached for. The
# store is up and nothing is deferred; this one question was one it will never
# answer, so the caller still gets no answer but the breaker is left alone.
REFUSED_READ = (
    "the kith store refused this read and will refuse it again; the store "
    "itself is reachable and nothing has been deferred"
)


@dataclass(frozen=True)
class Device:
    """A device as it is written down. The KEY is the identity.

    `key_id` is the full SHA-256 of the public key; `fingerprint` is the same
    digest in the truncated, grouped form a human compares by eye. Both are
    kept: one is what the table is keyed on, the other is what an operator has
    written on a sticky note.
    """

    key_id: str
    fingerprint: str
    name: str
    first_seen: dt.datetime
    last_seen: dt.datetime
    # What this device is FOR, from the pairing code it enrolled with
    # (muster#70). Empty is the ordinary case: the kith's policy and nothing
    # else. It is on the DEVICE rather than the certificate because it survives
    # renewal - a device does not stop being a zippie android in ninety days.
    role: str = ""
    # When an administrator said this device is no longer ours. None means it
    # still is. On the DEVICE for the same reason `role` is: revocation is a
    # statement about the KEY, and the key is what was vouched for. Revoking a
    # certificate would leave the device free to renew into a new one.
    revoked_at: dt.datetime | None = None
    # When an administrator asked for the device to be erased first, BEFORE the
    # refusal above. The two must be different states rather than one action:
    # `_proven_device` refuses `revoked_at`, so a wipe that also revokes in the
    # same step would remove the only channel the wipe instruction could travel
    # down. This state still serves configuration and specifically serves the
    # wipe file; it becomes `revoked_at` only after the device acknowledges the
    # instruction (muster#15), or returns to a revocation it lifted if called off.
    wipe_pending_at: dt.datetime | None = None
    # What an ADMINISTRATOR calls this device, when `name` alone does not tell
    # two of them apart (muster#29). None means no override: display `name`.
    #
    # NOT THE SAME FIELD AS `name`, deliberately. `name` follows the device's
    # own report on every renewal (see `record_issuance`), so writing a rename
    # into it would be silently reverted the next time the device checks in.
    # This one is never touched by issuance and only ever set by an
    # administrator, so it survives exactly the event that would erase it.
    admin_name: str | None = None
    # When an administrator asked for this device to reboot (muster#58). None
    # means no reboot is waiting. DELIBERATELY INDEPENDENT of `revoked_at` and
    # `wipe_pending_at` - unlike wipe, setting this must NOT clear a
    # revocation. Wipe superseding revocation is correct (muster#15: an erase
    # is the stronger action); a reboot silently readmitting a device an
    # administrator revoked on purpose would be a dangerous surprise instead.
    reboot_requested_at: dt.datetime | None = None
    # HOW OFTEN THIS DEVICE SAYS IT CHECKS IN, in seconds (muster#77). Reported
    # by the device on its configuration fetch, never set by an operator, so
    # it cannot drift from the schedule the device actually keeps. None until
    # a device reports one.
    check_in_interval_s: int | None = None
    # When an administrator forgot this device (muster#370). A TOMBSTONE, not a
    # deletion: the row keeps its revocation, so proof refuses the key and the
    # CRL keeps its serials until they expire. None means it is on the roster.
    forgotten_at: dt.datetime | None = None


@dataclass(frozen=True)
class Certificate:
    """One certificate muster signed. A renewal is another of these, same device."""

    serial: str
    request_id: str
    not_before: dt.datetime
    not_after: dt.datetime
    issued_at: dt.datetime
    certificate_pem: str
    collected_at: dt.datetime | None = None


@dataclass(frozen=True)
class CertificateStatus:
    """One issued certificate and the device-level revocation that governs it.

    PKI status is asked by serial, but muster revokes the stable device key. The
    join between those two identities belongs in the store rather than in a
    caller walking the roll: doing it here gives Postgres one authoritative
    query and keeps renewal visible as every certificate issued to that key.
    """

    certificate: Certificate
    revoked_at: dt.datetime | None


@dataclass(frozen=True)
class Member:
    """A device on the roll, with the shape of its certificate history.

    Separate from `Device` on purpose. `Device` is what gets written; this is
    what gets read, and it carries counts that only exist once the store has
    been asked. One type with a `certificates: int = 0` field would let a caller
    write a device claiming zero certificates and never notice.
    """

    device: Device
    certificates: int
    current_serial: str | None
    not_after: dt.datetime | None


@dataclass(frozen=True)
class Unrecorded:
    """A certificate muster signed and the store does not hold (muster#166).

    `state` is "deferred" while the write is still in the backlog and will be
    retried, and "dropped" once it fell off a full backlog or the store refused
    it - the case where nothing will write it until the device presents the
    certificate in a proof.
    """

    device: Device
    certificate: Certificate
    state: str


@dataclass(frozen=True)
class StepReport:
    """One BootPlan step as the device reported it (muster#146).

    `concerns` empty means the step did what it was told - the same claim the
    agent's own SyncReport makes, carried here unchanged rather than re-derived
    from `outcome`, which is prose.
    """

    name: str
    outcome: str
    concerns: tuple[str, ...] = ()


@dataclass(frozen=True)
class PackageReport:
    """A managed application's installed versionCode. None: not installed."""

    package: str
    version_code: int | None


@dataclass(frozen=True)
class Report:
    """What a device said it did at its most recent check-in (muster#146).

    `received_at` is muster's clock, not the device's: it orders replays, and a
    handset with a wrong clock must not be able to pin a stale report in place.
    """

    received_at: dt.datetime
    steps: tuple[StepReport, ...]
    packages: tuple[PackageReport, ...]
    security_patch: str | None = None
    build_id: str | None = None
    pending_update: bool | None = None


@dataclass(frozen=True)
class ReportSummary:
    """Summary fields of a device's latest report, for the roll.

    Carries only the columns `GET /v1/kith` renders, omitting `steps` and
    `packages` so console polling does not fetch or deserialize full report
    bodies for every device.
    """

    received_at: dt.datetime
    security_patch: str | None = None
    build_id: str | None = None
    pending_update: bool | None = None


class Records(Protocol):
    """Somewhere to put the kith. Two implementations: memory, and Postgres.

    Every method may raise anything at all; `Kith` is what turns that into the
    deferral policy. Keeping the policy out of here means the Postgres
    implementation is just SQL, and the memory one is just dicts.
    """

    def record_issuance(self, device: Device, certificate: Certificate) -> None: ...

    def record_seen(
        self, key_id: str, at: dt.datetime, interval_s: int | None = None
    ) -> None: ...

    def record_role(self, key_id: str, role: str) -> bool: ...

    def record_admin_name(self, key_id: str, name: str | None) -> bool: ...

    def record_revocation(self, key_id: str, at: dt.datetime | None) -> bool: ...

    def record_forgotten(self, key_id: str, at: dt.datetime) -> bool: ...

    def record_wipe_pending(self, key_id: str, at: dt.datetime | None) -> bool: ...

    def record_wipe_acknowledged(self, key_id: str, at: dt.datetime) -> bool: ...

    def record_reboot_requested(self, key_id: str, at: dt.datetime | None) -> bool: ...

    def record_reboot_acknowledged(self, key_id: str) -> bool: ...

    def record_collected(self, request_id: str, at: dt.datetime) -> None: ...

    def record_report(self, key_id: str, report: Report) -> None: ...

    def report(self, key_id: str) -> Report | None: ...

    def reports(self) -> dict[str, Report]: ...

    def report_summaries(self) -> dict[str, ReportSummary]: ...

    def roll(self) -> list[Member]: ...

    def member(self, key_id: str) -> Member | None: ...

    def history(self, key_id: str) -> list[Certificate]: ...

    def latest_issued(self, key_id: str, at: dt.datetime) -> dt.datetime | None: ...

    def certificate_status(self, serial: str) -> CertificateStatus | None: ...

    def unexpired_revocations(self, at: dt.datetime) -> list[CertificateStatus]: ...

    def awaiting_collection(self, request_id: str) -> Certificate | None: ...

    def describe(self) -> str: ...

    def permanent(self, exc: BaseException) -> bool:
        """Will this exact write NEVER succeed, however long we wait?

        The distinction the deferral policy cannot make for itself, and getting
        it wrong is a wedged control plane: a row the store will always refuse,
        retried at the head of an ordered backlog, blocks every write behind it
        forever AND makes a perfectly healthy database report as unreachable.

        It lives on the store rather than in `Kith` because only the store knows
        its driver's exception hierarchy, and `Kith` must not import a database
        driver to find out.
        """
        ...


class MemoryRecords:
    """The kith in this process, for tests and for running without a database.

    A REAL implementation, not a stub: it answers reads truthfully and enforces
    the same identity rule as the SQL. What it does not do is survive a restart,
    which is the whole reason the Postgres one exists - so anything that runs on
    this must say so out loud rather than looking durable. `/readyz` and
    `/v1/kith` both report which one is in use.
    """

    def __init__(self, *, max_challenges: int = MAX_ACTIVE_CHALLENGES) -> None:
        if max_challenges < 1:
            raise ValueError("max_challenges must be at least 1")
        self._devices: dict[str, Device] = {}
        # What `revoked_before_wipe_at` is to the Postgres row. Not on `Device`:
        # no read returns it, so a field there would only ever be true here.
        self._revoked_before_wipe: dict[str, dt.datetime] = {}
        self._certificates: dict[str, list[Certificate]] = {}
        self._reports: dict[str, Report] = {}
        # The ceremony state (muster#243): pairing codes and pending requests,
        # in the same store the kith records live in, so two replicas sharing
        # this object can serve one ceremony between them. Guarded by one lock
        # because claiming a code is check-and-spend and must be atomic.
        self._codes: dict[str, PairingCode] = {}
        self._pending: dict[str, Pending] = {}
        # Cross-replica administrator refresh coordination (muster#250):
        # token_hash -> (owner, leased_until, completed_at, sealed_result).
        self._renewals: dict[str, tuple[str, float, float | None, str | None]] = {}
        # RLock, not Lock: `claim_code` holds it across a `find_code` lookup.
        self._ceremony_lock = threading.RLock()
        # Outstanding proof challenges, by nonce, behind their own lock so
        # unauthenticated challenge bursts do not contend with enrollment or
        # renewal operations. Expiries are tracked in a min-heap so sweeps pop
        # only expired entries instead of scanning all active challenges.
        self._max_challenges = max_challenges
        self._challenge_lock = threading.Lock()
        self._challenges: dict[str, Challenge] = {}
        self._challenge_expiries: list[tuple[float, str]] = []
        # Armed short renewals (muster#292), by key_id: the request and whether
        # a renewal has taken it. Under the ceremony lock, so take is one step.
        self._short_renewals: dict[str, tuple[Armed, bool]] = {}

    def describe(self) -> str:
        return "memory"

    def permanent(self, exc: BaseException) -> bool:
        """Nothing here is permanently unwritable: it is a dict."""
        return False

    def record_issuance(self, device: Device, certificate: Certificate) -> None:
        existing = self._devices.get(device.key_id)
        if existing is None:
            self._devices[device.key_id] = device
        else:
            # first_seen is NOT overwritten. It is the answer to "when did this
            # device join the kith", and a renewal moving it forward would make
            # every device look like it enrolled at its last renewal.
            #
            # The name follows the NEWER record rather than the last writer, and
            # so does the SQL. A backlog replays in order, but a replay that
            # lands after a live write is out of order by definition, and an
            # unconditional overwrite would quietly revert a device's name to a
            # stale one during recovery from an outage.
            newer = device.last_seen >= existing.last_seen
            # `replace` ON THE EXISTING ROW, so a field nobody thought about
            # here keeps whatever the store already had rather than silently
            # reverting to a default. `record_seen` below lost `role` exactly
            # that way. Every field this method has an OPINION about is named;
            # anything else is carried.
            self._devices[device.key_id] = replace(
                existing,
                name=device.name if newer else existing.name,
                last_seen=max(existing.last_seen, device.last_seen),
                # The role follows the newer record like the name, WITH ONE
                # ADDITION that the SQL makes too: an empty incoming role never
                # overwrites a set one. A device re-enrolling against a plain
                # code would otherwise be silently stripped of its role, and the
                # symptom is a zippie android that quietly stops being one.
                #
                # This line was missing when roles landed, and rebuilding the
                # Device without it dropped the role on every path but the
                # first - which is exactly the divergence the paragraph above
                # says these two implementations must not have.
                role=device.role if (newer and device.role) else existing.role,
            )
        held = self._certificates.setdefault(device.key_id, [])
        # Replaying a deferred write must not duplicate a certificate. Serials
        # are unique by construction, so this is the same guard the SQL primary
        # key gives, stated here so both implementations behave identically.
        if any(c.serial == certificate.serial for c in held):
            return
        held.append(certificate)

    def record_seen(
        self, key_id: str, at: dt.datetime, interval_s: int | None = None
    ) -> None:
        device = self._devices.get(key_id)
        # Unknown key: nothing to touch. Not an error - a device can hold a
        # valid certificate this store has never heard of, which is exactly what
        # happens after an outage swallowed its issuance.
        if device is None or device.last_seen >= at:
            return
        # `replace`, NOT A FIELD-BY-FIELD REBUILD. This method touches exactly
        # one field, and listing the others meant every field added to `Device`
        # afterwards was silently dropped here - which is what happened to
        # `role` (muster#70): `_proven_device` calls `seen()` on every proven
        # request, so a device lost its role on the way IN to the very fetch
        # that needed it, and the SQL store - a plain `UPDATE ... SET last_seen`
        # - kept it. The two disagreed, and only the in-memory one is exercised
        # by the tests.
        # An interval is kept until the device reports a different one: a
        # proof on a route that does not carry it says nothing about cadence.
        self._devices[key_id] = replace(
            device,
            last_seen=at,
            check_in_interval_s=(
                interval_s if interval_s is not None else device.check_in_interval_s
            ),
        )

    def record_role(self, key_id: str, role: str) -> bool:
        device = self._devices.get(key_id)
        if device is None or device.forgotten_at is not None:
            return False
        # `replace`, for the reason `record_seen` above gives at length. NO
        # GUARD ON AN EMPTY ROLE, unlike `record_issuance`: there an empty one
        # never overwrites, so a re-enrolment cannot silently strip a handset;
        # here an operator is saying so deliberately and needs a way back.
        self._devices[key_id] = replace(device, role=role)
        return True

    def record_admin_name(self, key_id: str, name: str | None) -> bool:
        device = self._devices.get(key_id)
        if device is None or device.forgotten_at is not None:
            return False
        # UNLIKE `name`, this field is never touched by `record_issuance`, so
        # there is no ordering hazard here to guard against - only a plain
        # write, `None` included, since clearing an override is a deliberate
        # decision this method exists to allow.
        self._devices[key_id] = replace(device, admin_name=name)
        return True

    def _transition(self, key_id: str, verb: str, at: dt.datetime | None) -> bool:
        """Apply one `standing` transition to this device's row (muster#217).

        THE RULES ARE `standing.written`, not repeated here. Every standing
        write below is one verb through this method, so the in-memory store
        and the table cannot drift; `PostgresRecords` writes the same rows,
        each verb in one conditional UPDATE.
        """
        device = self._devices.get(key_id)
        if device is None:
            return False
        after = standing.written(
            verb,
            standing.Stamps(
                revoked_at=device.revoked_at,
                wipe_pending_at=device.wipe_pending_at,
                reboot_requested_at=device.reboot_requested_at,
                revoked_before_wipe_at=self._revoked_before_wipe.get(key_id),
                forgotten_at=device.forgotten_at,
            ),
            at,
        )
        if after is None:
            return False
        if after.revoked_before_wipe_at is None:
            self._revoked_before_wipe.pop(key_id, None)
        else:
            self._revoked_before_wipe[key_id] = after.revoked_before_wipe_at
        self._devices[key_id] = replace(
            device,
            revoked_at=after.revoked_at,
            wipe_pending_at=after.wipe_pending_at,
            reboot_requested_at=after.reboot_requested_at,
            forgotten_at=after.forgotten_at,
        )
        return True

    def record_forgotten(self, key_id: str, at: dt.datetime) -> bool:
        # THE ROW STAYS (muster#370). See `Device.forgotten_at`.
        return self._transition(key_id, standing.FORGET, at)

    def record_revocation(self, key_id: str, at: dt.datetime | None) -> bool:
        # BOTH DIRECTIONS THROUGH ONE METHOD, `at=None` being readmission. Either
        # also clears wipe-pending and any revocation set aside for an erase:
        # this is the later decision on standing (`standing.written`).
        verb = standing.READMIT if at is None else standing.REVOKE
        return self._transition(key_id, verb, at)

    def record_wipe_pending(self, key_id: str, at: dt.datetime | None) -> bool:
        # SETTING WIPE-PENDING CLEARS REVOCATION and sets it aside; calling the
        # erase off (`at=None`) puts it back (D29, #214, `standing.written`).
        verb = standing.CALL_OFF_WIPE if at is None else standing.WIPE
        return self._transition(key_id, verb, at)

    def record_wipe_acknowledged(self, key_id: str, at: dt.datetime) -> bool:
        # Only from wipe-pending: the serving state becomes the refusal now.
        return self._transition(key_id, standing.ACK_WIPE, at)

    def record_reboot_requested(self, key_id: str, at: dt.datetime | None) -> bool:
        # NO REVOCATION SIDE EFFECT, unlike wipe (D30).
        verb = standing.CALL_OFF_REBOOT if at is None else standing.REBOOT
        return self._transition(key_id, verb, at)

    def record_reboot_acknowledged(self, key_id: str) -> bool:
        # Only from reboot-requested; a rebooted device is expected back.
        return self._transition(key_id, standing.ACK_REBOOT, None)

    def record_collected(self, request_id: str, at: dt.datetime) -> None:
        for held in self._certificates.values():
            for index, certificate in enumerate(held):
                if certificate.request_id == request_id and certificate.collected_at is None:
                    held[index] = Certificate(
                        serial=certificate.serial,
                        request_id=certificate.request_id,
                        not_before=certificate.not_before,
                        not_after=certificate.not_after,
                        issued_at=certificate.issued_at,
                        certificate_pem=certificate.certificate_pem,
                        collected_at=at,
                    )
                    return

    def record_report(self, key_id: str, report: Report) -> None:
        # Unknown key: nothing to attach it to, the same rule `record_seen`
        # applies and the SQL's `WHERE EXISTS` enforces.
        if key_id not in self._devices:
            return
        # The newer report wins, not the last writer: a replayed backlog lands
        # out of order by definition.
        held = self._reports.get(key_id)
        if held is not None and held.received_at >= report.received_at:
            return
        self._reports[key_id] = report

    def report(self, key_id: str) -> Report | None:
        return self._reports.get(key_id)

    def reports(self) -> dict[str, Report]:
        return dict(self._reports)

    def report_summaries(self) -> dict[str, ReportSummary]:
        return {
            key_id: ReportSummary(
                received_at=report.received_at,
                security_patch=report.security_patch,
                build_id=report.build_id,
                pending_update=report.pending_update,
            )
            for key_id, report in self._reports.items()
        }

    def roll(self) -> list[Member]:
        # THE ROSTER LEAVES OUT FORGOTTEN DEVICES (muster#370). member() and the
        # revocation reads keep them: proof and the CRL still need the row.
        members = [
            self._member(device)
            for device in self._devices.values()
            if device.forgotten_at is None
        ]
        members.sort(key=lambda m: m.device.first_seen)
        return members

    def member(self, key_id: str) -> Member | None:
        device = self._devices.get(key_id)
        return self._member(device) if device is not None else None

    def _member(self, device: Device) -> Member:
        held = self.history(device.key_id)
        newest = held[-1] if held else None
        return Member(
            device=device,
            certificates=len(held),
            current_serial=newest.serial if newest else None,
            not_after=newest.not_after if newest else None,
        )

    def history(self, key_id: str) -> list[Certificate]:
        # By (issued_at, serial), matching the SQL's ORDER BY. Sorting on the
        # timestamp alone leaves two certificates drained from the same backlog
        # in whatever order they happened to arrive, and `_member` takes the
        # last of these as the current one - so the two implementations would
        # disagree about which certificate a device is holding.
        return sorted(
            self._certificates.get(key_id, []), key=lambda c: (c.issued_at, c.serial)
        )

    def latest_issued(self, key_id: str, at: dt.datetime) -> dt.datetime | None:
        # Not after `at`, matching the SQL: see `Kith.latest_issued`.
        issued = [
            c.issued_at for c in self._certificates.get(key_id, []) if c.issued_at <= at
        ]
        return max(issued, default=None)

    def _effective_revoked_at(self, key_id: str) -> dt.datetime | None:
        device = self._devices[key_id]
        return (
            device.revoked_at
            or self._revoked_before_wipe.get(key_id)
            or device.wipe_pending_at
            # Last, and only ever reached when a racing write cleared the
            # revocation of a forgotten device: its serials stay on the CRL.
            or device.forgotten_at
        )

    def certificate_status(self, serial: str) -> CertificateStatus | None:
        for key_id, held in self._certificates.items():
            for certificate in held:
                if certificate.serial == serial:
                    return CertificateStatus(
                        certificate=certificate,
                        revoked_at=self._effective_revoked_at(key_id),
                    )
        return None

    def unexpired_revocations(self, at: dt.datetime) -> list[CertificateStatus]:
        statuses = []
        for key_id in self._devices:
            revoked_at = self._effective_revoked_at(key_id)
            if revoked_at is None:
                continue
            for certificate in self._certificates.get(key_id, []):
                if certificate.not_after > at:
                    statuses.append(
                        CertificateStatus(certificate=certificate, revoked_at=revoked_at)
                    )
        return sorted(statuses, key=lambda status: status.certificate.serial)

    def awaiting_collection(self, request_id: str) -> Certificate | None:
        # The NEWEST match, as Postgres answers with `ORDER BY issued_at DESC
        # LIMIT 1` (muster#230). First-inserted was a second answer to the
        # same question; the two stores must not disagree about it.
        matches = [
            certificate
            for held in self._certificates.values()
            for certificate in held
            if certificate.request_id == request_id and certificate.collected_at is None
        ]
        return max(matches, key=lambda c: c.issued_at, default=None)

    # ---- proof challenges, in the same store (muster#274) -----------------
    #
    # Like the ceremony below, nothing here is deferred: a challenge only one
    # replica knows is a nonce every other replica refuses.

    def _sweep_challenges_locked(self, now: float) -> int:
        removed = 0
        while self._challenge_expiries and self._challenge_expiries[0][0] <= now:
            expires_at, nonce = heapq.heappop(self._challenge_expiries)
            held = self._challenges.get(nonce)
            if held is not None and held.issued_at + held.ttl_s == expires_at:
                del self._challenges[nonce]
                removed += 1
        return removed

    def _compact_challenge_expiries_locked(self) -> None:
        if len(self._challenge_expiries) > self._max_challenges * 2:
            self._challenge_expiries = [
                (expires_at, nonce)
                for expires_at, nonce in self._challenge_expiries
                if (held := self._challenges.get(nonce)) is not None
                and held.issued_at + held.ttl_s == expires_at
            ]
            heapq.heapify(self._challenge_expiries)

    def put_challenge(self, challenge: Challenge) -> None:
        with self._challenge_lock:
            if (
                challenge.nonce not in self._challenges
                and len(self._challenges) >= self._max_challenges
            ):
                self._sweep_challenges_locked(challenge.issued_at)
                if len(self._challenges) >= self._max_challenges:
                    raise ChallengesFull("too many active proof challenges; retry")
            self._challenges[challenge.nonce] = challenge
            heapq.heappush(
                self._challenge_expiries,
                (challenge.issued_at + challenge.ttl_s, challenge.nonce),
            )
            self._compact_challenge_expiries_locked()

    def take_challenge(self, nonce: str) -> Challenge | None:
        """Get and remove in one step, so one nonce answered on two replicas
        at once is handed to exactly one of them."""
        with self._challenge_lock:
            return self._challenges.pop(nonce, None)

    def sweep_challenges(self, now: float) -> int:
        with self._challenge_lock:
            return self._sweep_challenges_locked(now)

    def list_challenges(self) -> list[Challenge]:
        with self._challenge_lock:
            return list(self._challenges.values())

    # ---- armed short renewals, in the same store (muster#292) -------------
    #
    # The same transitions as the `short_renewal` table below: armed or taken,
    # and a put-back or a spend acts only on the request its token names.

    def arm_short_renewal(self, key_id: str, armed: Armed) -> None:
        with self._ceremony_lock:
            self._short_renewals[key_id] = (armed, False)

    def disarm_short_renewal(self, key_id: str) -> Armed | None:
        with self._ceremony_lock:
            held = self._short_renewals.pop(key_id, None)
            return held[0] if held is not None else None

    def peek_short_renewal(self, key_id: str) -> Armed | None:
        with self._ceremony_lock:
            held = self._short_renewals.get(key_id)
            return held[0] if held is not None and not held[1] else None

    def take_short_renewal(self, key_id: str) -> Armed | None:
        with self._ceremony_lock:
            held = self._short_renewals.get(key_id)
            if held is None or held[1]:
                return None
            self._short_renewals[key_id] = (held[0], True)
            return held[0]

    def spend_short_renewal(self, key_id: str, token: str) -> None:
        with self._ceremony_lock:
            held = self._short_renewals.get(key_id)
            if held is not None and held[1] and held[0].token == token:
                del self._short_renewals[key_id]

    def put_back_short_renewal(self, key_id: str, token: str) -> bool:
        with self._ceremony_lock:
            held = self._short_renewals.get(key_id)
            if held is None or not held[1] or held[0].token != token:
                return False
            self._short_renewals[key_id] = (held[0], False)
            return True

    # ---- the ceremony, in the same store ---------------------------------
    #
    # NOTHING HERE IS DEFERRED, unlike the kith writes above. A pairing code
    # only one replica knows is a code that cannot be presented elsewhere, so
    # minting, presenting and vouching go to the store first and fail if it
    # cannot answer - the caller (muster/enroll.py) turns that into a refusal.
    # Each method takes the lock: claim is check-and-spend, and two
    # presentations overlapping in one replica already raced before two
    # replicas shared the table.

    def put_code(self, record: PairingCode) -> bool:
        """Store a freshly minted code. False if one already exists under
        that value, so the mint retries rather than overwriting a live code."""
        with self._ceremony_lock:
            if record.code in self._codes:
                return False
            self._codes[record.code] = record
            return True

    def find_code(self, code: str) -> PairingCode | None:
        """The record for a code, or None. Compared with `compare_digest`
        rather than `==`, as it always has been: equality used to leak how
        much of a guessed code was right one character at a time."""
        with self._ceremony_lock:
            encoded = code.encode("utf-8", "surrogatepass")
            for candidate, held in self._codes.items():
                if hmac.compare_digest(
                    candidate.encode("utf-8", "surrogatepass"), encoded
                ):
                    return held
            return None

    def claim_code(
        self, code: str, now: float
    ) -> tuple[PairingCode | None, bool]:
        """Spend the code if it is claimable, atomically. Returns the record
        and whether THIS call spent it; (None, False) if there is no such
        code. A record that exists but is not claimable is returned unspent,
        so the caller can say which refusal it is."""
        with self._ceremony_lock:
            held = self.find_code(code)
            if held is None:
                return None, False
            if held.used or held.attempts >= MAX_ATTEMPTS or held.expired_at(now):
                return held, False
            held.used = True
            return held, True

    def charge_attempts(self) -> None:
        """Charge every live unused typed code one wrong guess. Scanned codes
        are exempt: 192 bits is not guessed, and charging one hands anyone
        who can POST five wrong codes a way to kill a live provisioning run."""
        with self._ceremony_lock:
            for held in self._codes.values():
                if not held.used and held.shape is Shape.TYPED:
                    held.attempts += 1

    def sweep_codes(self, now: float, retention_s: float) -> int:
        """Delete codes past their window plus retention. Returns how many
        went; with one store shared by several replicas only the first pass
        finds them, so each dead code is counted once."""
        with self._ceremony_lock:
            dead = [
                code
                for code, held in self._codes.items()
                if now - held.created_at >= held.ttl_s + retention_s
            ]
            for code in dead:
                del self._codes[code]
            return len(dead)

    def list_codes(self) -> list[PairingCode]:
        with self._ceremony_lock:
            return list(self._codes.values())

    def put_pending(self, entry: Pending) -> None:
        with self._ceremony_lock:
            self._pending[entry.request_id] = entry

    def get_pending(self, request_id: str) -> Pending | None:
        with self._ceremony_lock:
            return self._pending.get(request_id)

    def claim_pending(
        self, request_id: str, now: float, lease_s: float
    ) -> Pending | None:
        """Atomically lease an unleased or lease-expired pending request."""
        with self._ceremony_lock:
            entry = self._pending.get(request_id)
            if entry is None:
                return None
            if entry.issuing_until is not None and entry.issuing_until > now:
                return None
            claimed = replace(entry, issuing_until=now + lease_s)
            self._pending[request_id] = claimed
            return claimed

    def complete_pending(self, request_id: str) -> None:
        """Delete a pending request once signing completes or is refused."""
        with self._ceremony_lock:
            self._pending.pop(request_id, None)

    def take_pending(
        self, request_id: str, now: float | None = None
    ) -> Pending | None:
        """Get and remove an unleased pending request in one step."""
        with self._ceremony_lock:
            entry = self._pending.get(request_id)
            if entry is None:
                return None
            if entry.issuing_until is not None and (
                now is None or entry.issuing_until > now
            ):
                return None
            return self._pending.pop(request_id, None)

    def list_pending(self) -> list[Pending]:
        with self._ceremony_lock:
            return list(self._pending.values())

    def sweep_pending(self, now: float, ttl_s: float) -> int:
        """Delete pending requests past their TTL. Returns how many went."""
        with self._ceremony_lock:
            dead = [
                request_id
                for request_id, entry in self._pending.items()
                if entry.expired_at(now, ttl_s)
            ]
            for request_id in dead:
                del self._pending[request_id]
            return len(dead)

    def claim_renewal(
        self,
        token_hash: str,
        owner: str,
        now: float,
        lease_s: float,
        memory_s: float,
    ) -> tuple[str, str | None]:
        """Coordinate one administrator refresh across replicas (muster#250).

        Returns ("cached", sealed) when a recent completed renewal exists,
        ("wait", None) when another owner holds an active lease, or
        ("claimed", None) when this caller now owns the exchange lease.
        """
        with self._ceremony_lock:
            existing = self._renewals.get(token_hash)
            if existing is not None:
                _, leased_until, completed_at, sealed_result = existing
                if completed_at is not None and now - completed_at <= memory_s:
                    return ("cached", sealed_result)
                if completed_at is None and leased_until > now:
                    return ("wait", None)
            expired = [
                key
                for key, (_, leased_until, completed_at, _) in self._renewals.items()
                if key != token_hash
                and (
                    (completed_at is not None and now - completed_at > memory_s)
                    or (completed_at is None and leased_until <= now)
                )
            ]
            for key in expired:
                del self._renewals[key]
            self._renewals[token_hash] = (owner, now + lease_s, None, None)
            return ("claimed", None)

    def complete_renewal(
        self, token_hash: str, owner: str, sealed_result: str, now: float
    ) -> None:
        with self._ceremony_lock:
            existing = self._renewals.get(token_hash)
            if existing is not None and existing[0] == owner:
                self._renewals[token_hash] = (owner, existing[1], now, sealed_result)

    def release_renewal(self, token_hash: str, owner: str) -> None:
        with self._ceremony_lock:
            existing = self._renewals.get(token_hash)
            if (
                existing is not None
                and existing[0] == owner
                and existing[2] is None
            ):
                del self._renewals[token_hash]


def _close_quietly(connection) -> None:
    """Close a connection that is already on its way out.

    Logged at debug rather than swallowed outright: failing to close a socket
    that has just failed is genuinely uninteresting, but "uninteresting" and
    "invisible" are not the same thing, and a bare `except: pass` is how a
    surprising one goes unseen forever.
    """
    try:
        connection.close()
    except Exception as exc:  # noqa: BLE001 - already failing; closing is courtesy
        telemetry.log.debug("closing a failed kith connection raised: %s", exc)


def _connect_psycopg(dsn: str, timeout_s: int):
    """Open a connection that cannot hang, importing the driver when first needed.

    LAZY AND INJECTED. Lazy so that importing muster.api does not drag a
    database driver into the process that signs certificates until something
    actually needs one; injected so the tests can exercise every branch below
    without a Postgres, which neither the workstation nor the CI runner has.

    EVERY TIMEOUT HERE EXISTS BECAUSE THE DEFAULT IS "FOREVER":

      connect_timeout    the connect phase only
      statement_timeout  a query on an already-open socket, which
                         connect_timeout does not cover at all
      keepalives         notices a peer that went away silently, rather than
                         waiting for the next write to fail
      tcp_user_timeout   caps the kernel's retransmit budget, which otherwise
                         runs to about fifteen minutes on Linux

    A hang is worse here than an error, because an error is deferred and
    survived while a hang is held inside a lock (see STATEMENT_TIMEOUT_MS).
    """
    import psycopg

    return psycopg.connect(
        dsn,
        connect_timeout=timeout_s,
        # libpq takes server settings this way; -c options are applied to the
        # session as it opens, so the very first statement is already covered.
        options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}",
        keepalives=1,
        keepalives_idle=30,
        keepalives_interval=5,
        keepalives_count=3,
        # Linux only; libpq accepts and ignores it elsewhere, and production is
        # Linux. This is the one that bounds a silent peer.
        tcp_user_timeout=timeout_s * 1000,
        autocommit=False,
    )


class PostgresRecords:
    """The kith in the estate's CloudNativePG cluster.

    ONE CONNECTION, REOPENED ON FAILURE, rather than a pool. muster is
    replicas: 1 serving a handful of devices that renew every 90 days; a pool
    would add a dependency and a set of failure modes to a workload whose peak
    is a person clicking vouch. An idle connection does eventually get closed by
    the server or the network, so every failure closes it and the next attempt
    opens a fresh one - which is the same code path as recovering from the
    database having been down, and therefore the path that actually gets
    exercised.

    THE SCHEMA IS APPLIED ON EVERY (RE)CONNECT. It is create-only and
    idempotent, so this costs nothing, and it means a store that came back empty
    - a restored volume, a recreated cluster, a database nobody remembered to
    run the SQL against - starts working again without anybody diagnosing it.
    """

    def __init__(
        self,
        dsn: str,
        *,
        connect: Callable[[str, int], object] = _connect_psycopg,
        timeout_s: int = CONNECT_TIMEOUT_S,
        max_challenges: int = MAX_ACTIVE_CHALLENGES,
    ) -> None:
        if max_challenges < 1:
            raise ValueError("max_challenges must be at least 1")
        # .strip(), for the same reason api.py strips the admin token: a secret
        # created with `--from-file` fed by `print()` carries a trailing newline,
        # and a DSN with a newline in it fails to parse in a way that names
        # neither the newline nor the secret.
        self._dsn = dsn.strip()
        self._connect = connect
        self._timeout_s = timeout_s
        self._max_challenges = max_challenges
        self._connection = None
        # Serialize all access to the single shared connection across callers
        # (Kith, Enrollment, Proofs, ShortRenewals, SignIn). Lock ordering is
        # always Kith._lock -> PostgresRecords._lock, never the reverse.
        self._lock = threading.RLock()

    def describe(self) -> str:
        return "postgres"

    def permanent(self, exc: BaseException) -> bool:
        """Did the SERVER reject this row, as opposed to being out of reach?

        The split is psycopg's own: `OperationalError` and `InterfaceError` mean
        the connection - retry those forever, that is what the backlog is for.
        `DataError`, `IntegrityError` and `ProgrammingError` mean the server read
        the statement and refused it, and it will refuse it identically in an
        hour. A device named with a NUL byte is the concrete case: PostgreSQL
        `text` cannot hold one, so that row is undeliverable, and retrying it at
        the head of an ordered queue blocks every later write and reports a
        healthy database as unreachable.

        Imported here rather than at module scope for the same reason the
        connection is: nothing should pull in a database driver until a database
        is involved. By the time this is called one is - the exception came from
        it - so the import is already paid for.
        """
        if isinstance(exc, NoConnection):
            # Nothing ever saw the statement, so nothing has judged it.
            #
            # DELIBERATELY REDUNDANT with the isinstance list below, which
            # already cannot match NoConnection because it is not a psycopg
            # class. Kept because the thing it protects - a mistyped DSN raising
            # ProgrammingError out of psycopg's own parser, and being read as
            # "this row will never insert" - is silent, expensive, and one edit
            # to that tuple away. Stating it here puts the rule where a future
            # edit is, rather than leaving it to be inferred from a class
            # hierarchy in another library.
            return False
        if isinstance(exc, UnicodeEncodeError):
            # A string UTF-8 cannot encode (such as a lone UTF-16 surrogate) can
            # never be transmitted to PostgreSQL regardless of connection health.
            return True
        try:
            import psycopg
        except ImportError:
            # No driver means this exception did not come from one, so it is not
            # ours to call permanent. Retry it; the backlog is bounded anyway.
            return False
        return isinstance(
            exc, (psycopg.DataError, psycopg.IntegrityError, psycopg.ProgrammingError)
        )

    # ---- connection ------------------------------------------------------

    def _open(self):
        with self._lock:
            if self._connection is not None:
                return self._connection
            try:
                connection = self._connect(self._dsn, self._timeout_s)
            except Exception as exc:  # noqa: BLE001 - anything here means no server
                # A bad host, a refused port, a DSN that will not parse: none of
                # them reached a server, so none of them can be a judgment on the
                # row. See NoConnection.
                raise NoConnection(f"{type(exc).__name__}: {exc}") from exc
            try:
                # No parameters, deliberately: psycopg only permits several
                # statements in one execute() when none are passed, and the schema
                # is several. There is nothing to parameterize in it anyway.
                with connection.cursor() as cursor:
                    cursor.execute(SCHEMA.read_text())
                connection.commit()
            except Exception as exc:  # noqa: BLE001 - re-raised below, wrapped
                # Closed HERE, because this connection has not been stored yet and
                # so _run's cleanup cannot see it. A schema statement that fails -
                # a role without CREATE, say - would otherwise leak one socket per
                # attempt, forever, on a process that retries every sixty seconds.
                _close_quietly(connection)
                # NoConnection, not the driver's own class. A role that cannot
                # CREATE fails the schema with ProgrammingError, and that is not a
                # verdict on any row - every row is fine and the store is not ready.
                raise NoConnection(f"{type(exc).__name__}: {exc}") from exc
            self._connection = connection
            return connection

    def _run(self, work):
        """One unit of work, retried ONCE if the connection we had was stale.

        muster is quiet by design - a handful of devices renewing every ninety
        days - so its one connection is almost always idle, and an idle
        connection is the one a server, a CNPG switchover or a conntrack table
        eventually drops without telling anybody. The first request after a lull
        would then fail, open the breaker, and make muster answer 503 for the
        next thirty seconds every single time the database had quietly closed a
        socket nobody was using.

        So: if the connection was one we had been HOLDING, try once on a fresh
        one before calling the store unreachable. If it was fresh already, the
        failure is real and is reported as one - retrying that would just double
        the time an outage takes to be noticed.
        """
        with self._lock:
            reused = self._connection is not None
            try:
                return self._attempt(work)
            except Exception as exc:
                if not reused or self.permanent(exc):
                    raise
                return self._attempt(work)

    def _attempt(self, work):
        """Run the work in one transaction, rolling back permanent errors and
        dropping the connection on transient failures.

        The connection is discarded rather than reused after a transient failure
        because those failures leave it unusable: a server that closed an idle
        socket, a primary that moved during failover. When the server itself
        rejected a statement (DataError, IntegrityError, ProgrammingError), the
        connection is healthy and only the aborted transaction needs a rollback.
        """
        with self._lock:
            connection = self._open()
            try:
                with connection.cursor() as cursor:
                    result = work(cursor)
                connection.commit()
                return result
            except Exception as exc:
                if self.permanent(exc):
                    try:
                        connection.rollback()
                    except Exception as rollback_exc:
                        telemetry.log.debug(
                            "rolling back a failed kith transaction raised: %s",
                            rollback_exc,
                        )
                        self._connection = None
                        _close_quietly(connection)
                    raise
                self._connection = None
                _close_quietly(connection)
                raise

    # ---- writes ----------------------------------------------------------

    def record_issuance(self, device: Device, certificate: Certificate) -> None:
        def work(cursor):
            # ON CONFLICT ON THE KEY, and first_seen is deliberately absent from
            # the update list. This one clause is what makes a renewal update
            # the same device instead of inserting a second one, and leaving
            # first_seen out is what stops every device looking like it enrolled
            # at its most recent renewal.
            cursor.execute(
                "INSERT INTO kith_device"
                " (key_id, fingerprint, name, first_seen, last_seen, role)"
                " VALUES (%s, %s, %s, %s, %s, %s)"
                " ON CONFLICT (key_id) DO UPDATE SET"
                # The name follows the NEWER record, not the last writer. A
                # plain `name = EXCLUDED.name` is order-dependent, and the
                # backlog replays precisely when order has been lost: a deferred
                # issuance draining after a live one would revert the device's
                # name to the stale value, during recovery, silently.
                "   name = CASE WHEN EXCLUDED.last_seen >= kith_device.last_seen"
                "               THEN EXCLUDED.name ELSE kith_device.name END,"
                # The role follows the newer record for the same reason the name
                # does, and with one addition: an EMPTY incoming role never
                # overwrites a set one. A re-enrolment against a plain code
                # would otherwise silently strip a device of its role, and the
                # symptom is a zippie android that quietly stops being one.
                "   role = CASE WHEN EXCLUDED.role <> ''"
                "                AND EXCLUDED.last_seen >= kith_device.last_seen"
                "               THEN EXCLUDED.role ELSE kith_device.role END,"
                "   last_seen = GREATEST(kith_device.last_seen, EXCLUDED.last_seen)",
                (
                    device.key_id,
                    device.fingerprint,
                    device.name,
                    device.first_seen,
                    device.last_seen,
                    device.role,
                ),
            )
            # DO NOTHING, so replaying a deferred write is free. A backlog that
            # could not be replayed twice would have to be exactly-once, and
            # exactly-once across a network partition is not a thing this
            # process should be trying to implement.
            cursor.execute(
                "INSERT INTO kith_certificate"
                " (serial, key_id, request_id, not_before, not_after, issued_at,"
                "  certificate_pem, collected_at)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
                " ON CONFLICT (serial) DO NOTHING",
                (
                    certificate.serial,
                    device.key_id,
                    certificate.request_id,
                    certificate.not_before,
                    certificate.not_after,
                    certificate.issued_at,
                    certificate.certificate_pem,
                    # A renewal arrives already collected - its bytes went out
                    # in the same response. Leaving this out stored every
                    # renewal as never picked up (muster#65). Enrollment passes
                    # None and `record_collected` fills it in later.
                    certificate.collected_at,
                ),
            )

        self._run(work)

    def record_seen(
        self, key_id: str, at: dt.datetime, interval_s: int | None = None
    ) -> None:
        def work(cursor):
            # `last_seen < %s` makes replay order-independent: a deferred touch
            # that drains after a newer one cannot drag last_seen backwards.
            # COALESCE keeps the reported interval when this proof carried none
            # (muster#77), the same rule MemoryRecords applies.
            cursor.execute(
                "UPDATE kith_device SET last_seen = %s,"
                " check_in_interval_s = COALESCE(%s, check_in_interval_s)"
                " WHERE key_id = %s AND last_seen < %s",
                (at, interval_s, key_id, at),
            )

        self._run(work)

    def record_role(self, key_id: str, role: str) -> bool:
        def work(cursor):
            # NO GUARD ON THE INCOMING VALUE, unlike the issuance upsert, which
            # refuses to let an empty role overwrite a set one. That rule exists
            # so a re-enrolment against a plain QR cannot silently strip a
            # handset; here an operator is saying "this is no longer a zippie
            # android" in as many words, and refusing would leave no way back.
            cursor.execute(
                "UPDATE kith_device SET role = %s"
                " WHERE key_id = %s AND forgotten_at IS NULL",
                (role, key_id),
            )
            return cursor.rowcount

        return bool(self._run(work))

    def record_admin_name(self, key_id: str, name: str | None) -> bool:
        def work(cursor):
            # NOT PART OF `record_issuance`'s upsert, and that is what makes
            # this column different from `name`: nothing else ever writes it,
            # so there is no ordering hazard to guard against here.
            cursor.execute(
                "UPDATE kith_device SET admin_name = %s"
                " WHERE key_id = %s AND forgotten_at IS NULL",
                (name, key_id),
            )
            return cursor.rowcount

        return bool(self._run(work))

    def record_revocation(self, key_id: str, at: dt.datetime | None) -> bool:
        def work(cursor):
            # ONE STATEMENT BOTH WAYS. `at=None` writes NULL, which is
            # readmission. A separate un-revoke would be a second write path to
            # one column, and the one used less often is the one that rots.
            #
            # NOT TOUCHED BY THE ISSUANCE UPSERT, and that omission is
            # load-bearing rather than an oversight: `record_issuance`'s
            # DO UPDATE SET list has no `revoked_at`, so a renewal or a replayed
            # deferred write cannot readmit a device an administrator revoked.
            # Adding it there would also reintroduce the ordering hazard the
            # `name` and `role` clauses guard against, with a worse consequence.
            #
            # A REVOCATION OR A READMISSION ALSO CLEARS WIPE-PENDING, for the
            # reason `MemoryRecords` states: the two states are alternatives,
            # and a readmitted wipe-pending device must not walk back into a
            # wipe it did not ask for. It also drops a revocation set aside for
            # an erase: this write is the later decision on standing.
            cursor.execute(
                "UPDATE kith_device"
                "   SET revoked_at = %s, wipe_pending_at = NULL,"
                "       revoked_before_wipe_at = NULL"
                " WHERE key_id = %s AND forgotten_at IS NULL",
                (at, key_id),
            )
            return cursor.rowcount

        return bool(self._run(work))

    def record_forgotten(self, key_id: str, at: dt.datetime) -> bool:
        def work(cursor):
            # A REVOKED ROW, AND ONLY ONCE (muster#370). The conditional UPDATE is
            # the store's own guard, the same one `standing.written` states.
            cursor.execute(
                "UPDATE kith_device"
                "   SET forgotten_at = %s"
                " WHERE key_id = %s AND revoked_at IS NOT NULL"
                "   AND forgotten_at IS NULL",
                (at, key_id),
            )
            return cursor.rowcount

        return bool(self._run(work))

    def record_wipe_pending(self, key_id: str, at: dt.datetime | None) -> bool:
        def work(cursor):
            # SETTING WIPE-PENDING CLEARS REVOCATION. This is the ordering that
            # must not be got backwards: `_proven_device` refuses `revoked_at`
            # before any route serves anything, so a wipe-pending device that
            # stayed revoked would never receive the wipe file.
            #
            # THE LIFT BELONGS TO THE ERASE, so the revocation is set aside in
            # the same statement. Calling the erase off (`at=None`) puts it
            # back; with nothing set aside the COALESCE keeps `revoked_at`, so
            # a late or stray call off cannot readmit anyone.
            if at is None:
                cursor.execute(
                    "UPDATE kith_device"
                    "   SET revoked_at = COALESCE(revoked_before_wipe_at, revoked_at),"
                    "       revoked_before_wipe_at = NULL,"
                    "       wipe_pending_at = NULL"
                    " WHERE key_id = %s AND forgotten_at IS NULL",
                    (key_id,),
                )
                return cursor.rowcount
            cursor.execute(
                "UPDATE kith_device"
                "   SET revoked_before_wipe_at = COALESCE(revoked_at, revoked_before_wipe_at),"
                "       revoked_at = NULL,"
                "       wipe_pending_at = %s"
                " WHERE key_id = %s AND forgotten_at IS NULL",
                (at, key_id),
            )
            return cursor.rowcount

        return bool(self._run(work))

    def record_wipe_acknowledged(self, key_id: str, at: dt.datetime) -> bool:
        def work(cursor):
            # ONLY FROM WIPE-PENDING, and only once. The device has received the
            # instruction and is about to erase itself, so the serving state
            # becomes the refusing state at the moment the channel has done its
            # one job. Repeating the acknowledgement is refused rather than
            # making a second revocation row.
            cursor.execute(
                "UPDATE kith_device"
                "   SET revoked_at = %s, wipe_pending_at = NULL,"
                "       revoked_before_wipe_at = NULL"
                " WHERE key_id = %s AND wipe_pending_at IS NOT NULL"
                "   AND forgotten_at IS NULL",
                (at, key_id),
            )
            return cursor.rowcount

        return bool(self._run(work))

    def record_reboot_requested(self, key_id: str, at: dt.datetime | None) -> bool:
        def work(cursor):
            # NO REVOCATION CLAUSE, unlike record_wipe_pending above - the one
            # place this write path departs from it. See the field's comment
            # on Device for why: wipe superseding revocation is correct, a
            # reboot silently readmitting a revoked device is not.
            cursor.execute(
                "UPDATE kith_device SET reboot_requested_at = %s"
                " WHERE key_id = %s AND forgotten_at IS NULL",
                (at, key_id),
            )
            return cursor.rowcount

        return bool(self._run(work))

    def record_reboot_acknowledged(self, key_id: str) -> bool:
        def work(cursor):
            # ONLY FROM REBOOT-REQUESTED while active (neither revoked nor
            # wipe-pending), and only once. A concurrent REVOKE or WIPE beats
            # the acknowledgement and leaves reboot_requested_at untouched.
            cursor.execute(
                "UPDATE kith_device SET reboot_requested_at = NULL"
                " WHERE key_id = %s"
                "   AND reboot_requested_at IS NOT NULL"
                "   AND revoked_at IS NULL"
                "   AND wipe_pending_at IS NULL"
                "   AND forgotten_at IS NULL",
                (key_id,),
            )
            return cursor.rowcount

        return bool(self._run(work))

    def record_collected(self, request_id: str, at: dt.datetime) -> None:
        def work(cursor):
            cursor.execute(
                "UPDATE kith_certificate SET collected_at = %s"
                " WHERE request_id = %s AND collected_at IS NULL",
                (at, request_id),
            )

        self._run(work)

    def record_report(self, key_id: str, report: Report) -> None:
        def work(cursor):
            # INSERT ... SELECT WHERE the device exists, rather than a plain
            # VALUES that the foreign key would refuse: an unknown key is not a
            # row this store will ever accept, and `MemoryRecords` treats it as
            # nothing to attach to. The conflict clause keeps the NEWER report,
            # so a replay that drains late cannot put an old one back.
            cursor.execute(
                "INSERT INTO kith_report (key_id, received_at, steps, packages, security_patch, build_id, pending_update)"
                " SELECT %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s::jsonb"
                "  WHERE EXISTS (SELECT 1 FROM kith_device WHERE key_id = %s)"
                " ON CONFLICT (key_id) DO UPDATE SET"
                "   received_at = EXCLUDED.received_at,"
                "   steps = EXCLUDED.steps,"
                "   packages = EXCLUDED.packages,"
                "   security_patch = EXCLUDED.security_patch,"
                "   build_id = EXCLUDED.build_id,"
                "   pending_update = EXCLUDED.pending_update"
                " WHERE kith_report.received_at < EXCLUDED.received_at",
                (
                    key_id,
                    report.received_at,
                    json.dumps([asdict(step) for step in report.steps]),
                    json.dumps([asdict(package) for package in report.packages]),
                    report.security_patch,
                    report.build_id,
                    json.dumps(report.pending_update) if report.pending_update is not None else None,
                    key_id,
                ),
            )

        self._run(work)

    def report(self, key_id: str) -> Report | None:
        def work(cursor):
            cursor.execute(
                "SELECT received_at, steps, packages, security_patch, build_id, pending_update FROM kith_report WHERE key_id = %s",
                (key_id,),
            )
            return cursor.fetchone()

        row = self._run(work)
        return _report_from_row(row) if row is not None else None

    def reports(self) -> dict[str, Report]:
        def work(cursor):
            cursor.execute(
                "SELECT key_id, received_at, steps, packages, security_patch, build_id, pending_update FROM kith_report"
            )
            return cursor.fetchall()

        rows = self._run(work)
        return {row[0]: _report_from_row(row[1:]) for row in rows}

    def report_summaries(self) -> dict[str, ReportSummary]:
        def work(cursor):
            cursor.execute(
                "SELECT key_id, received_at, security_patch, build_id, pending_update"
                " FROM kith_report"
            )
            return cursor.fetchall()

        rows = self._run(work)
        return {
            row[0]: ReportSummary(
                received_at=row[1],
                security_patch=row[2],
                build_id=row[3],
                pending_update=row[4],
            )
            for row in rows
        }

    # ---- reads -----------------------------------------------------------

    # The roll and one member differ only by a WHERE, so they share the text.
    # Two near-identical queries is two places for the "newest certificate"
    # definition to drift, and a device list that disagreed with the device page
    # about which certificate is current would be a bad thing to debug.
    # `issued_at DESC, serial DESC`, AND THE SECOND KEY IS NOT DECORATION. On an
    # issued_at tie - two certificates written from the same drained backlog,
    # sharing a timestamp - serial is unique and makes the order total, matching
    # `MemoryRecords`. Fetching both `serial` and `not_after` in one lateral
    # join guarantees they come from the same winning row and lets PostgreSQL
    # satisfy both lookups from `kith_certificate_key_id_issued_at_serial_idx`
    # via an index-only scan with no sort or GROUP BY.
    _ROLL = (
        "SELECT d.key_id, d.fingerprint, d.name, d.first_seen, d.last_seen,"
        "       cert_count.n,"
        "       latest.serial,"
        "       latest.not_after,"
        # LAST in the list, deliberately: `_member_from_row` reads by position,
        # so appending leaves every existing index meaning what it meant.
        "       d.role,"
        "       d.revoked_at,"
        # LAST, after revoked_at: `_member_from_row` reads by position, so
        # appending leaves every existing index meaning what it meant.
        "       d.wipe_pending_at,"
        # LAST OF ALL, same reason again.
        "       d.admin_name,"
        "       d.reboot_requested_at,"
        # muster#77, appended for the same positional reason.
        "       d.check_in_interval_s,"
        # LAST OF ALL, muster#370: the roster filters on it, and member() and
        # the revocation reads keep the row it marks.
        "       d.forgotten_at"
        "  FROM kith_device d"
        "  LEFT JOIN LATERAL ("
        "    SELECT n.serial, n.not_after"
        "      FROM kith_certificate n"
        "     WHERE n.key_id = d.key_id"
        "     ORDER BY n.issued_at DESC, n.serial DESC LIMIT 1"
        "  ) latest ON TRUE"
        "  LEFT JOIN LATERAL ("
        "    SELECT count(*) AS n"
        "      FROM kith_certificate c"
        "     WHERE c.key_id = d.key_id"
        "  ) cert_count ON TRUE"
    )

    def roll(self) -> list[Member]:
        def work(cursor):
            cursor.execute(
                self._ROLL + " WHERE d.forgotten_at IS NULL ORDER BY d.first_seen"
            )
            return cursor.fetchall()

        return [_member_from_row(row) for row in self._run(work)]

    def member(self, key_id: str) -> Member | None:
        def work(cursor):
            cursor.execute(self._ROLL + " WHERE d.key_id = %s", (key_id,))
            return cursor.fetchone()

        row = self._run(work)
        return _member_from_row(row) if row is not None else None

    def history(self, key_id: str) -> list[Certificate]:
        def work(cursor):
            cursor.execute(
                "SELECT serial, request_id, not_before, not_after, issued_at,"
                "       certificate_pem, collected_at"
                "  FROM kith_certificate WHERE key_id = %s"
                " ORDER BY issued_at, serial",
                (key_id,),
            )
            return cursor.fetchall()

        return [_certificate_from_row(row) for row in self._run(work)]

    def latest_issued(self, key_id: str, at: dt.datetime) -> dt.datetime | None:
        def work(cursor):
            cursor.execute(
                "SELECT max(issued_at) FROM kith_certificate"
                " WHERE key_id = %s AND issued_at <= %s",
                (key_id, at),
            )
            return cursor.fetchone()

        row = self._run(work)
        return row[0] if row is not None else None

    def certificate_status(self, serial: str) -> CertificateStatus | None:
        def work(cursor):
            cursor.execute(
                "SELECT c.serial, c.request_id, c.not_before, c.not_after,"
                "       c.issued_at, c.certificate_pem, c.collected_at,"
                "       COALESCE(d.revoked_at, d.revoked_before_wipe_at, d.wipe_pending_at, d.forgotten_at)"
                "  FROM kith_certificate c"
                "  JOIN kith_device d ON d.key_id = c.key_id"
                " WHERE c.serial = %s",
                (serial,),
            )
            return cursor.fetchone()

        row = self._run(work)
        return _certificate_status_from_row(row) if row is not None else None

    def unexpired_revocations(self, at: dt.datetime) -> list[CertificateStatus]:
        def work(cursor):
            cursor.execute(
                "SELECT c.serial, c.request_id, c.not_before, c.not_after,"
                "       c.issued_at, c.certificate_pem, c.collected_at,"
                "       COALESCE(d.revoked_at, d.revoked_before_wipe_at, d.wipe_pending_at, d.forgotten_at)"
                "  FROM kith_certificate c"
                "  JOIN kith_device d ON d.key_id = c.key_id"
                " WHERE COALESCE(d.revoked_at, d.revoked_before_wipe_at, d.wipe_pending_at, d.forgotten_at) IS NOT NULL"
                "   AND c.not_after > %s"
                " ORDER BY c.serial",
                (at,),
            )
            return cursor.fetchall()

        return [_certificate_status_from_row(row) for row in self._run(work)]

    def awaiting_collection(self, request_id: str) -> Certificate | None:
        def work(cursor):
            cursor.execute(
                "SELECT serial, request_id, not_before, not_after, issued_at,"
                "       certificate_pem, collected_at"
                "  FROM kith_certificate"
                " WHERE request_id = %s AND collected_at IS NULL"
                " ORDER BY issued_at DESC LIMIT 1",
                (request_id,),
            )
            return cursor.fetchone()

        row = self._run(work)
        return _certificate_from_row(row) if row is not None else None

    # ---- proof challenges (muster#274) ------------------------------------
    #
    # Same contract as `MemoryRecords`. Each call is one statement, so the
    # take is atomic without a lock: two replicas running the same DELETE
    # RETURNING for one nonce get one row between them.

    def put_challenge(self, challenge: Challenge) -> None:
        def work(cursor):
            # Serialize concurrent put_challenge transactions across replicas
            # under READ COMMITTED without taking a table lock or blocking
            # take_challenge, then sweep expired rows and enforce the cap with
            # a bounded count scan.
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtext('muster.proof_challenge'))"
            )
            cursor.execute(
                "DELETE FROM proof_challenge WHERE issued_at + ttl_s <= %s",
                (challenge.issued_at,),
            )
            cursor.execute(
                "SELECT COUNT(*) FROM ("
                "  SELECT 1 FROM proof_challenge"
                "  WHERE issued_at + ttl_s > %s"
                "  LIMIT %s"
                ") AS active",
                (challenge.issued_at, self._max_challenges),
            )
            row = cursor.fetchone()
            if row is not None and row[0] >= self._max_challenges:
                return False
            cursor.execute(
                "INSERT INTO proof_challenge (nonce, issued_at, ttl_s)"
                " VALUES (%s, %s, %s)",
                (challenge.nonce, challenge.issued_at, challenge.ttl_s),
            )
            return True

        if not self._run(work):
            raise ChallengesFull("too many active proof challenges; retry")

    def take_challenge(self, nonce: str) -> Challenge | None:
        def work(cursor):
            cursor.execute(
                "DELETE FROM proof_challenge WHERE nonce = %s"
                " RETURNING nonce, issued_at, ttl_s",
                (nonce,),
            )
            return cursor.fetchone()

        row = self._run(work)
        return _challenge_from_row(row) if row is not None else None

    def sweep_challenges(self, now: float) -> int:
        def work(cursor):
            # The same comparison as `Challenge.expired_at`, written as the
            # indexed expression so the sweep does not read the whole table on
            # a route anyone can call.
            cursor.execute(
                "DELETE FROM proof_challenge WHERE issued_at + ttl_s <= %s",
                (now,),
            )
            return cursor.rowcount

        return self._run(work)

    def list_challenges(self) -> list[Challenge]:
        def work(cursor):
            cursor.execute("SELECT nonce, issued_at, ttl_s FROM proof_challenge")
            return cursor.fetchall()

        return [_challenge_from_row(row) for row in self._run(work)]

    # ---- armed short renewals, in the same store (muster#292) -------------
    #
    # Each transition is ONE statement, so two replicas racing on one row are
    # ordered by its row lock: one renewal takes it, the other finds it taken.

    def arm_short_renewal(self, key_id: str, armed: Armed) -> None:
        def work(cursor):
            cursor.execute(
                "INSERT INTO short_renewal"
                " (key_id, lifetime_s, armed_at, token, taken)"
                " VALUES (%s, %s, %s, %s, false)"
                " ON CONFLICT (key_id) DO UPDATE SET"
                "   lifetime_s = EXCLUDED.lifetime_s,"
                "   armed_at = EXCLUDED.armed_at,"
                "   token = EXCLUDED.token,"
                "   taken = false",
                (key_id, armed.lifetime.total_seconds(), armed.armed_at, armed.token),
            )

        self._run(work)

    def disarm_short_renewal(self, key_id: str) -> Armed | None:
        def work(cursor):
            cursor.execute(
                "DELETE FROM short_renewal WHERE key_id = %s"
                " RETURNING lifetime_s, armed_at, token",
                (key_id,),
            )
            return cursor.fetchone()

        row = self._run(work)
        return _armed_from_row(row) if row is not None else None

    def peek_short_renewal(self, key_id: str) -> Armed | None:
        def work(cursor):
            cursor.execute(
                "SELECT lifetime_s, armed_at, token FROM short_renewal"
                " WHERE key_id = %s AND NOT taken",
                (key_id,),
            )
            return cursor.fetchone()

        row = self._run(work)
        return _armed_from_row(row) if row is not None else None

    def take_short_renewal(self, key_id: str) -> Armed | None:
        def work(cursor):
            cursor.execute(
                "UPDATE short_renewal SET taken = true"
                " WHERE key_id = %s AND NOT taken"
                " RETURNING lifetime_s, armed_at, token",
                (key_id,),
            )
            return cursor.fetchone()

        row = self._run(work)
        return _armed_from_row(row) if row is not None else None

    def spend_short_renewal(self, key_id: str, token: str) -> None:
        def work(cursor):
            cursor.execute(
                "DELETE FROM short_renewal"
                " WHERE key_id = %s AND token = %s AND taken",
                (key_id, token),
            )

        self._run(work)

    def put_back_short_renewal(self, key_id: str, token: str) -> bool:
        def work(cursor):
            cursor.execute(
                "UPDATE short_renewal SET taken = false"
                " WHERE key_id = %s AND token = %s AND taken"
                " RETURNING key_id",
                (key_id, token),
            )
            return cursor.fetchone()

        return self._run(work) is not None

    # ---- the ceremony, in the same store ---------------------------------
    #
    # Same contract as `MemoryRecords` above, so the two cannot disagree: the
    # memory store never fails and this one does, but never both ways at once.

    def put_code(self, record: PairingCode) -> bool:
        def work(cursor):
            cursor.execute(
                "INSERT INTO ceremony_code"
                " (code, created_at, ttl_s, used, attempts, shape, role)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s)"
                " ON CONFLICT (code) DO NOTHING",
                (
                    record.code,
                    record.created_at,
                    record.ttl_s,
                    record.used,
                    record.attempts,
                    record.shape.value,
                    record.role,
                ),
            )
            return cursor.rowcount

        return bool(self._run(work))

    def find_code(self, code: str) -> PairingCode | None:
        def work(cursor):
            cursor.execute(
                "SELECT code, created_at, ttl_s, used, attempts, shape, role"
                "  FROM ceremony_code WHERE code = %s",
                (code,),
            )
            return cursor.fetchone()

        row = self._run(work)
        return _code_from_row(row) if row is not None else None

    def claim_code(
        self, code: str, now: float
    ) -> tuple[PairingCode | None, bool]:
        def work(cursor):
            # FOR UPDATE, so two replicas presenting the same code at once
            # serialize on the row: the second waits, then sees `used` and is
            # refused CODE_USED rather than issued a second certificate.
            cursor.execute(
                "SELECT code, created_at, ttl_s, used, attempts, shape, role"
                "  FROM ceremony_code WHERE code = %s FOR UPDATE",
                (code,),
            )
            row = cursor.fetchone()
            if row is None:
                return None, False
            held = _code_from_row(row)
            if held.used or held.attempts >= MAX_ATTEMPTS or held.expired_at(now):
                return held, False
            cursor.execute(
                "UPDATE ceremony_code SET used = true WHERE code = %s AND NOT used",
                (code,),
            )
            if cursor.rowcount == 0:
                return replace(held, used=True), False
            return replace(held, used=True), True

        return self._run(work)

    def charge_attempts(self) -> None:
        def work(cursor):
            cursor.execute(
                "UPDATE ceremony_code SET attempts = attempts + 1"
                " WHERE NOT used AND shape = 'typed'"
            )

        self._run(work)

    def sweep_codes(self, now: float, retention_s: float) -> int:
        def work(cursor):
            # One DELETE over the whole table, so concurrent sweepers on
            # several replicas cannot both count the same dead code: the
            # second deletes nothing.
            cursor.execute(
                "DELETE FROM ceremony_code"
                " WHERE created_at + ttl_s + %s <= %s",
                (retention_s, now),
            )
            return cursor.rowcount

        return self._run(work)

    def list_codes(self) -> list[PairingCode]:
        def work(cursor):
            cursor.execute(
                "SELECT code, created_at, ttl_s, used, attempts, shape, role"
                "  FROM ceremony_code"
            )
            return cursor.fetchall()

        return [_code_from_row(row) for row in self._run(work)]

    def put_pending(self, entry: Pending) -> None:
        def work(cursor):
            cursor.execute(
                "INSERT INTO ceremony_pending"
                " (request_id, csr_der, public_key_der, device_name,"
                "  presented_at, shape, role)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (
                    entry.request_id,
                    entry.csr_der,
                    entry.public_key_der,
                    entry.device_name,
                    entry.presented_at,
                    entry.shape.value,
                    entry.role,
                ),
            )

        self._run(work)

    def get_pending(self, request_id: str) -> Pending | None:
        def work(cursor):
            cursor.execute(
                "SELECT request_id, csr_der, public_key_der, device_name,"
                "       presented_at, shape, role, issuing_until"
                "  FROM ceremony_pending WHERE request_id = %s",
                (request_id,),
            )
            return cursor.fetchone()

        row = self._run(work)
        return _pending_from_row(row) if row is not None else None

    def claim_pending(
        self, request_id: str, now: float, lease_s: float
    ) -> Pending | None:
        def work(cursor):
            cursor.execute(
                "UPDATE ceremony_pending"
                "   SET issuing_until = %s"
                " WHERE request_id = %s"
                "   AND (issuing_until IS NULL OR issuing_until <= %s)"
                " RETURNING request_id, csr_der, public_key_der, device_name,"
                "           presented_at, shape, role, issuing_until",
                (now + lease_s, request_id, now),
            )
            return cursor.fetchone()

        row = self._run(work)
        return _pending_from_row(row) if row is not None else None

    def complete_pending(self, request_id: str) -> None:
        def work(cursor):
            cursor.execute(
                "DELETE FROM ceremony_pending WHERE request_id = %s",
                (request_id,),
            )

        self._run(work)

    def take_pending(
        self, request_id: str, now: float | None = None
    ) -> Pending | None:
        def work(cursor):
            if now is None:
                cursor.execute(
                    "DELETE FROM ceremony_pending"
                    " WHERE request_id = %s AND issuing_until IS NULL"
                    " RETURNING request_id, csr_der, public_key_der, device_name,"
                    "           presented_at, shape, role, issuing_until",
                    (request_id,),
                )
            else:
                cursor.execute(
                    "DELETE FROM ceremony_pending"
                    " WHERE request_id = %s"
                    "   AND (issuing_until IS NULL OR issuing_until <= %s)"
                    " RETURNING request_id, csr_der, public_key_der, device_name,"
                    "           presented_at, shape, role, issuing_until",
                    (request_id, now),
                )
            return cursor.fetchone()

        row = self._run(work)
        return _pending_from_row(row) if row is not None else None

    def sweep_pending(self, now: float, ttl_s: float) -> int:
        def work(cursor):
            cursor.execute(
                "DELETE FROM ceremony_pending WHERE presented_at + %s <= %s",
                (ttl_s, now),
            )
            return cursor.rowcount

        return self._run(work)

    def list_pending(self) -> list[Pending]:
        def work(cursor):
            cursor.execute(
                "SELECT request_id, csr_der, public_key_der, device_name,"
                "       presented_at, shape, role, issuing_until"
                "  FROM ceremony_pending ORDER BY presented_at"
            )
            return cursor.fetchall()

        return [_pending_from_row(row) for row in self._run(work)]

    def claim_renewal(
        self,
        token_hash: str,
        owner: str,
        now: float,
        lease_s: float,
        memory_s: float,
    ) -> tuple[str, str | None]:
        """Atomically claim, reuse, or wait on an administrator refresh lease."""

        def work(cursor):
            lease_end = now + lease_s
            for _ in range(2):
                cursor.execute(
                    "INSERT INTO admin_renewal"
                    " (token_hash, owner, leased_until, completed_at, sealed_result)"
                    " VALUES (%s, %s, %s, NULL, NULL)"
                    " ON CONFLICT (token_hash) DO NOTHING"
                    " RETURNING token_hash",
                    (token_hash, owner, lease_end),
                )
                if cursor.fetchone() is not None:
                    cursor.execute(
                        "DELETE FROM admin_renewal"
                        " WHERE token_hash <> %s"
                        "   AND ((completed_at IS NOT NULL AND completed_at + %s < %s)"
                        "        OR (completed_at IS NULL AND leased_until <= %s))",
                        (token_hash, memory_s, now, now),
                    )
                    return ("claimed", None)

                cursor.execute(
                    "SELECT owner, leased_until, completed_at, sealed_result"
                    "  FROM admin_renewal WHERE token_hash = %s FOR UPDATE",
                    (token_hash,),
                )
                row = cursor.fetchone()
                if row is None:
                    continue
                _, leased_until, completed_at, sealed_result = row
                if completed_at is not None and now - completed_at <= memory_s:
                    return ("cached", sealed_result)
                if completed_at is None and leased_until > now:
                    return ("wait", None)
                cursor.execute(
                    "UPDATE admin_renewal"
                    "   SET owner = %s, leased_until = %s,"
                    "       completed_at = NULL, sealed_result = NULL"
                    " WHERE token_hash = %s",
                    (owner, lease_end, token_hash),
                )
                return ("claimed", None)
            return ("wait", None)

        return self._run(work)

    def complete_renewal(
        self, token_hash: str, owner: str, sealed_result: str, now: float
    ) -> None:
        def work(cursor):
            cursor.execute(
                "UPDATE admin_renewal"
                "   SET completed_at = %s, sealed_result = %s"
                " WHERE token_hash = %s AND owner = %s",
                (now, sealed_result, token_hash, owner),
            )

        self._run(work)

    def release_renewal(self, token_hash: str, owner: str) -> None:
        def work(cursor):
            cursor.execute(
                "DELETE FROM admin_renewal"
                " WHERE token_hash = %s AND owner = %s AND completed_at IS NULL",
                (token_hash, owner),
            )

        self._run(work)


def _member_from_row(row) -> Member:
    return Member(
        device=Device(
            key_id=row[0],
            fingerprint=row[1],
            name=row[2],
            first_seen=row[3],
            last_seen=row[4],
            role=row[8] if len(row) > 8 else "",
            # SAME LENGTH GUARD AS `role`, and for the same reason: a row can
            # arrive from an older query shape during a rolling read, and
            # `None` here means "not revoked", which is the safe reading of a
            # column that is not there. Defaulting the other way would strand a
            # fleet on a column-ordering mistake.
            revoked_at=row[9] if len(row) > 9 else None,
            wipe_pending_at=row[10] if len(row) > 10 else None,
            admin_name=row[11] if len(row) > 11 else None,
            reboot_requested_at=row[12] if len(row) > 12 else None,
            check_in_interval_s=row[13] if len(row) > 13 else None,
            forgotten_at=row[14] if len(row) > 14 else None,
        ),
        certificates=row[5],
        current_serial=row[6],
        not_after=row[7],
    )


def _certificate_from_row(row) -> Certificate:
    return Certificate(
        serial=row[0],
        request_id=row[1],
        not_before=row[2],
        not_after=row[3],
        issued_at=row[4],
        certificate_pem=row[5],
        collected_at=row[6],
    )


def _certificate_status_from_row(row) -> CertificateStatus:
    return CertificateStatus(
        certificate=_certificate_from_row(row),
        revoked_at=row[7],
    )


def _challenge_from_row(row) -> Challenge:
    return Challenge(nonce=row[0], issued_at=row[1], ttl_s=row[2])


def _armed_from_row(row) -> Armed:
    return Armed(
        lifetime=dt.timedelta(seconds=row[0]), armed_at=row[1], token=row[2]
    )


def _code_from_row(row) -> PairingCode:
    return PairingCode(
        code=row[0],
        created_at=row[1],
        ttl_s=row[2],
        used=row[3],
        attempts=row[4],
        shape=Shape(row[5]),
        role=row[6],
    )


def _pending_from_row(row) -> Pending:
    # The fingerprint is derived in `Pending.__post_init__` from the public
    # key, so it is never stored beside it and cannot drift from it.
    return Pending(
        request_id=row[0],
        csr_der=row[1],
        public_key_der=row[2],
        device_name=row[3],
        presented_at=row[4],
        shape=Shape(row[5]),
        role=row[6],
        issuing_until=row[7] if len(row) > 7 else None,
    )


def _report_from_row(row) -> Report:
    # psycopg decodes jsonb to Python lists already, so nothing is parsed here.
    return Report(
        received_at=row[0],
        steps=tuple(
            StepReport(
                name=step["name"],
                outcome=step["outcome"],
                concerns=tuple(step["concerns"]),
            )
            for step in row[1]
        ),
        packages=tuple(
            PackageReport(package=package["package"], version_code=package["version_code"])
            for package in row[2]
        ),
        security_patch=row[3] if len(row) > 3 else None,
        build_id=row[4] if len(row) > 4 else None,
        pending_update=row[5] if len(row) > 5 else None,
    )


# ---- the deferred writes, as data ---------------------------------------
#
# Modeled rather than closed over, so the backlog can be counted, inspected in
# a test, and replayed in the order it happened. A backlog of lambdas is a
# backlog nobody can look at when it is the thing that went wrong.


@dataclass(frozen=True)
class _Issuance:
    device: Device
    certificate: Certificate

    def apply(self, records: Records) -> None:
        records.record_issuance(self.device, self.certificate)


@dataclass(frozen=True)
class _Seen:
    key_id: str
    at: dt.datetime
    interval_s: int | None = None

    def apply(self, records: Records) -> None:
        records.record_seen(self.key_id, self.at, self.interval_s)


@dataclass(frozen=True)
class _Collected:
    request_id: str
    at: dt.datetime

    def apply(self, records: Records) -> None:
        records.record_collected(self.request_id, self.at)



class Kith:
    """The record of the kith, and the policy that stops it taking muster down.

    Writes never raise. Reads raise `Unreachable`. See the module docstring for
    why those are different answers to the same outage.
    """

    def __init__(
        self,
        records: Records | None = None,
        *,
        clock: Callable[[], dt.datetime] | None = None,
        emitter: telemetry.Telemetry | None = None,
        backlog_max: int = BACKLOG_MAX,
        cooldown_s: float = COOLDOWN_S,
    ) -> None:
        self._records: Records = records if records is not None else MemoryRecords()
        self._clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        # A disabled emitter rather than None, so no call site needs a guard -
        # the guard that gets forgotten is always on the failure path.
        self._telemetry = emitter or telemetry.Telemetry()
        self._backlog: deque = deque()
        # Issuances that left the backlog WITHOUT being written, by serial, so
        # `unrecorded` can still name them. Bounded like the backlog, and in
        # this pod's memory like it, for the same reasons.
        self._dropped: dict[str, _Issuance] = {}
        self._backlog_max = backlog_max
        self._cooldown_s = cooldown_s
        self._quiet_until: dt.datetime | None = None
        # ONE lock over the backlog and the records together. FastAPI runs these
        # sync endpoints in a threadpool, so two vouches can land at once, and a
        # single reused connection is not safe to share between them.
        self._lock = threading.RLock()
        self._flusher: threading.Thread | None = None
        self._stop = threading.Event()

    # ---- state, without touching the network -----------------------------

    def now(self) -> dt.datetime:
        """The kith's own clock, so a caller building a record uses this one.

        Exposed rather than letting call sites reach for datetime.now(): the
        clock is injected so tests can move it, and a call site with its own
        clock is a call site the tests cannot move.
        """
        return self._clock()

    @property
    def records(self):
        """The store under this kith, for state kept beside it that is not a
        kith row (muster#292: armed short renewals). Read-only on purpose."""
        return self._records

    def status(self) -> dict:
        """What to say on a health endpoint. No I/O, AND NO LOCK.

        A readiness probe that opens a database connection is a readiness probe
        that takes the pod out of service when the database goes away - which is
        precisely the outage this module exists to survive. It would stop
        issuance by a route no test of the issuance path would ever catch.

        NOT TAKING THE LOCK IS HALF OF THAT, and doing so was a bug here. Doing
        no I/O is not enough if the answer has to queue behind somebody else's:
        a read holding the lock through a slow query would block this call for
        as long as the query took, `/readyz` would time out (the probe allows
        one second by default), and three of those in a row would remove the pod
        from the Service. The database would then have stopped issuance without
        anything ever having consulted it.

        Safe without the lock because it only reads: one attribute and one deque
        length, neither of which can be observed half-updated. A slightly stale
        answer is exactly right for a health endpoint - a fresh answer that
        arrived too late is worth nothing.
        """
        return {
            "records": self._records.describe(),
            "state": "deferring" if self._quiet_until is not None else "ok",
            "deferred": len(self._backlog),
        }

    def unrecorded(self) -> list[Unrecorded]:
        """Every certificate signed here that the store does not hold, by device.

        `status()` COUNTS the backlog, and a count cannot answer the question an
        operator actually asks, which is whether THIS phone is on the roll.
        This names each one. Deferred entries come first, oldest first, then
        the dropped ones.

        No I/O, so it answers while the store is down, which is when it matters.
        It takes the lock, unlike `status()`, because it walks the backlog
        rather than reading its length; nothing calls it from a health probe.

        It knows only what THIS process signed and still remembers. A pod that
        restarted has forgotten its backlog, and a device whose row was lost
        that way is recorded the next time it proves possession (muster#166).
        """
        with self._lock:
            deferred = [
                Unrecorded(entry.device, entry.certificate, "deferred")
                for entry in self._backlog
                if isinstance(entry, _Issuance)
            ]
            dropped = [
                Unrecorded(entry.device, entry.certificate, "dropped")
                for entry in self._dropped.values()
            ]
        return deferred + dropped

    # ---- writes: deferred, never refused ---------------------------------

    def issued(self, device: Device, certificate: Certificate) -> None:
        self._defer(_Issuance(device=device, certificate=certificate), "issued")

    def seen(self, key_id: str, interval_s: int | None = None) -> None:
        self._defer(
            _Seen(key_id=key_id, at=self._clock(), interval_s=interval_s), "seen"
        )

    def set_role(self, key_id: str, role: str) -> bool:
        """Change what a device is for, without re-enrolling it.

        SYNCHRONOUS, AND DELIBERATELY NOT DEFERRED like `seen` and `collected`
        beside it. Those are best-effort: losing one costs a timestamp, and an
        outage must never fail the request a device is making. This is an
        OPERATOR ACTION with a person waiting on the answer - they are about to
        go and look at a handset expecting different policy - so a write that
        quietly joined a backlog would report success for something that had not
        happened yet.

        Returns whether a device was actually changed. False means the kith has
        never heard of that key, which a caller has to be able to tell apart
        from "done".
        """
        return bool(self._write_now(lambda records: records.record_role(key_id, role)))

    def set_admin_name(self, key_id: str, name: str | None) -> bool:
        """Give a device the label an administrator uses for it (muster#29).

        SYNCHRONOUS FOR THE SAME REASON `set_role` IS: an operator is about to
        go and act on a wipe or revoke confirmation carrying this name, so a
        write that quietly joined a backlog would report success before it was
        true.

        `None` clears the override and falls back to the device-reported
        `name`. Returns whether a device was actually changed, so a caller can
        tell "no such key" from "done".
        """
        return bool(
            self._write_now(lambda records: records.record_admin_name(key_id, name))
        )

    def set_revoked(self, key_id: str, revoked: bool) -> bool:
        """Say this device is no longer ours, or that it is again.

        SYNCHRONOUS, for the reason `set_role` above gives at length and one
        more that is specific to this: a revocation that quietly joined a
        backlog would tell an administrator a stolen device was cut off while it
        was still being answered. Of every write in this class, this is the one
        where "reported done, actually queued" is worst.

        Returns whether a device was actually changed. False means the kith has
        never heard of that key - which an administrator typing a key_id by hand
        needs to be able to tell apart from success.
        """
        return bool(
            self._write_now(
                lambda records: records.record_revocation(
                    key_id, self._clock() if revoked else None
                )
            )
        )

    def set_forgotten(self, key_id: str) -> bool:
        """Take a REVOKED device off the roster for good (muster#370).

        False when the kith has no such key, or the device is not revoked, or it
        was already forgotten: the store's guard refused. The route checks the
        standing first and answers the reason; this is the same answer again.
        Synchronous for the reason `set_revoked` gives: a forget reported done
        while still queued would leave the device on the roster it was meant
        to leave.
        """
        return bool(
            self._write_now(
                lambda records: records.record_forgotten(key_id, self._clock())
            )
        )

    def set_wipe_pending(self, key_id: str, wipe: bool) -> bool:
        """Ask for the device to be erased, without refusing it first.

        SYNCHRONOUS FOR THE SAME REASON AS `set_revoked`. An operator standing
        at the console needs to know whether the wipe-pending state was written,
        because the next thing they expect is the handset erasing itself - and a
        queued write would report that expectation as fact.

        `wipe: false` restores the standing the device held before the erase
        was queued. It never readmits a revoked device; that is `set_revoked`.

        Returns whether a device was actually changed. False means the kith has
        never heard of that key.
        """
        return bool(
            self._write_now(
                lambda records: records.record_wipe_pending(
                    key_id, self._clock() if wipe else None
                )
            )
        )

    def acknowledged_wipe(self, key_id: str) -> bool:
        """The wipe-pending device has received the instruction and is acting on it.

        SYNCHRONOUS, not deferred: this is the transition that turns the serving
        state into the refusing state, and losing it in a backlog would leave a
        device that has just wiped itself able to renew back into the kith.

        Returns whether a wipe-pending device was found and moved to revoked.
        False means there was no such device, or it was not wipe-pending - which
        a caller must be able to tell apart from success.
        """
        return bool(
            self._write_now(
                lambda records: records.record_wipe_acknowledged(key_id, self._clock())
            )
        )

    def set_reboot_requested(self, key_id: str, requested: bool) -> bool:
        """Ask a device to reboot itself at its next check-in (muster#58).

        SYNCHRONOUS FOR THE SAME REASON `set_wipe_pending` IS: an operator is
        about to go and expect the device back on the network shortly, and a
        write that quietly joined a backlog would report success for
        something that had not happened yet.

        `requested: false` cancels an instruction that has not yet reached the
        device. It cannot cancel one already acted on - a device that already
        saw `true` may already be rebooting by the time this call lands, and
        there is no way to un-ring that.

        Returns whether a device was actually changed. Whether the target is
        currently revoked is the caller's business: `standing.permits` refuses
        that case and api.py reads it, rather than this method silently
        readmitting it the way `set_wipe_pending` deliberately does.
        """
        return bool(
            self._write_now(
                lambda records: records.record_reboot_requested(
                    key_id, self._clock() if requested else None
                )
            )
        )

    def acknowledged_reboot(self, key_id: str) -> bool:
        """The reboot-requested device has received the instruction and is acting on it.

        SYNCHRONOUS, not deferred, for the same reason `acknowledged_wipe` is:
        this write must land before the platform call, since `reboot()` is not
        guaranteed to return control to the process that called it.

        Returns whether a reboot-requested device was found and cleared. False
        means there was no such device, or it was not reboot-requested - which
        a caller must be able to tell apart from success.
        """
        return bool(
            self._write_now(lambda records: records.record_reboot_acknowledged(key_id))
        )

    def collected(self, request_id: str) -> None:
        self._defer(_Collected(request_id=request_id, at=self._clock()), "collected")

    def reported(
        self,
        key_id: str,
        steps: tuple[StepReport, ...],
        packages: tuple[PackageReport, ...],
        security_patch: str | None = None,
        build_id: str | None = None,
        pending_update: bool | None = None,
    ) -> None:
        """Keep what a device says it did at its last check-in (muster#146).

        SYNCHRONOUS, AND NOT DEFERRED LIKE `seen`, though a device causes it.
        The backlog is bounded and drops its oldest entry when full, and a
        report is far bigger than a timestamp: a fleet reporting through an
        outage would evict the issuances the backlog exists to keep. A refused
        report costs nothing - the device sends a fresher one next check-in -
        so this raises `Unreachable` and the route answers 503.
        """
        report = Report(
            received_at=self._clock(),
            steps=steps,
            packages=packages,
            security_patch=security_patch,
            build_id=build_id,
            pending_update=pending_update,
        )
        self._write_now(lambda records: records.record_report(key_id, report))

    def _defer(self, entry, kind: str) -> None:
        with self._lock:
            if len(self._backlog) >= self._backlog_max:
                # The oldest goes. Every dropped entry is a device that exists
                # and will not be listed until it next proves, so this is counted
                # rather than merely bounded - a silent bound is a fleet that
                # quietly stops appearing. Kept by name too (`unrecorded`).
                self._lost(self._backlog.popleft())
                self._telemetry.count("kith.write.dropped")
                telemetry.event(
                    "kith backlog full, dropped the oldest deferred write",
                    backlog=self._backlog_max,
                )
            self._backlog.append(entry)
            self._telemetry.count("kith.write", tags=[f"kind:{kind}"])
            self._drain()

    def flush(self) -> int:
        """Try the backlog. Returns how many entries are still deferred."""
        with self._lock:
            self._drain()
            return len(self._backlog)

    def _drain(self) -> None:
        """Replay what is owed, oldest first, stopping at the first UNREACHABLE.

        Stopping matters: the entries are ordered, and applying a later one over
        a failed earlier one would record a renewal for a device whose first
        issuance never landed - which the foreign key would refuse anyway, one
        row at a time, forever.

        THE ENTRY THE STORE WILL NEVER ACCEPT IS THE OTHER CASE, and treating it
        as an outage was a bug here. A row PostgreSQL refuses on its merits - a
        device name carrying a NUL byte, say - fails identically on every retry.
        At the head of an ordered queue that is not a delay, it is a wedge: every
        later write queues behind it forever, and because a failed drain opens
        the breaker, reads start answering "the store is unreachable" while the
        database is perfectly healthy. So a permanent refusal is dropped, loudly,
        and the drain carries on with the rest.
        """
        if self._quiet():
            return
        applied = False
        while self._backlog:
            entry = self._backlog[0]
            try:
                entry.apply(self._records)
            except Exception as exc:  # noqa: BLE001 - the store says which kind
                if not self._is_permanent(exc):
                    self._failed("write", exc)
                    return
                self._lost(self._backlog.popleft())
                self._telemetry.count("kith.write.poison")
                # Named in the log, because this is a device that exists and
                # will never be listed, and the only way anybody learns which
                # one is if this line says so.
                telemetry.event(
                    "dropped a deferred kith write the store will never accept",
                    entry=type(entry).__name__.lstrip("_"),
                    error=f"{type(exc).__name__}: {exc}",
                )
                continue
            self._written(self._backlog.popleft())
            applied = True
        # Recovery is declared on a DEMONSTRATED success, never on an empty
        # backlog and never on the clock alone. Draining nothing proves nothing,
        # and a store that reported itself healthy because a timer expired would
        # be state this process made up.
        if applied:
            self._recovered()

    def _lost(self, entry) -> None:
        """Remember an issuance that left the backlog unwritten, oldest out first."""
        if not isinstance(entry, _Issuance):
            return
        self._dropped[entry.certificate.serial] = entry
        while len(self._dropped) > self._backlog_max:
            del self._dropped[next(iter(self._dropped))]

    def _written(self, entry) -> None:
        """An issuance the store took is no longer unrecorded, however late it came."""
        if isinstance(entry, _Issuance):
            self._dropped.pop(entry.certificate.serial, None)

    def _is_permanent(self, exc: Exception) -> bool:
        """Ask the store to classify a failure, and survive it not being able to.

        THE LAST UNGUARDED CALL ON THE WRITE PATH. Everything else in `_drain`
        is either a catch or arithmetic, but this one hands control back to the
        store while already inside an exception handler - and a classifier that
        raised would come straight out of `_defer`, into the vouch endpoint, and
        turn a certificate that was successfully signed into a 500. That is the
        single promise this module makes, so it should not rest on a method
        nobody expects to fail.

        Treated as NOT permanent, so the entry stays in the backlog: keeping a
        row that might be undeliverable is recoverable, and dropping one that
        was fine is not.
        """
        try:
            return self._records.permanent(exc)
        except Exception as unclassifiable:  # noqa: BLE001 - see the docstring
            telemetry.event(
                "the kith store could not say whether a write failure was permanent; "
                "keeping the entry",
                error=f"{type(unclassifiable).__name__}: {unclassifiable}",
            )
            return False

    # ---- reads: raise, never lie -----------------------------------------

    def roll(self) -> list[Member]:
        return self._read(lambda records: records.roll())

    def member(self, key_id: str) -> Member | None:
        return self._read(lambda records: records.member(key_id))

    def history(self, key_id: str) -> list[Certificate]:
        return self._read(lambda records: records.history(key_id))

    def latest_issued(self, key_id: str, at: dt.datetime) -> dt.datetime | None:
        """When muster last signed a certificate for this key, as of `at`.

        ONE READ OF max(issued_at), for the renewal spacing check (muster#228).
        A row dated after `at` is left out: it means muster's clock went back,
        and counting it would hold the device off renewal for as long as the
        clock is wrong rather than for the spacing bound.
        """
        return self._read(lambda records: records.latest_issued(key_id, at))

    def certificate_status(self, serial: str) -> CertificateStatus | None:
        return self._read(lambda records: records.certificate_status(serial))

    def unexpired_revocations(self, at: dt.datetime) -> list[CertificateStatus]:
        return self._read(lambda records: records.unexpired_revocations(at))

    def awaiting_collection(self, request_id: str) -> Certificate | None:
        return self._read(lambda records: records.awaiting_collection(request_id))

    def report(self, key_id: str) -> Report | None:
        """The device's latest report, or None if it has never sent one."""
        return self._read(lambda records: records.report(key_id))

    def reports(self) -> dict[str, Report]:
        """Latest reports keyed by device key_id."""
        return self._read(lambda records: records.reports())

    def report_summaries(self) -> dict[str, ReportSummary]:
        """Summary fields of latest reports keyed by device key_id, for the roll."""
        return self._read(lambda records: records.report_summaries())

    def _write_now(self, do):
        """A write that must NOT be deferred, with a caller waiting on it.

        THE SAME MACHINERY AS `_read` AND NOT AN ACCIDENT: drain the backlog
        first, refuse while the breaker is open, and report an unreachable store
        as `Unreachable` rather than as a quiet success. What makes it a
        different method is the intent it documents - `_defer` is for writes a
        DEVICE causes, where losing one costs a timestamp and failing the
        request would be worse; this is for writes an OPERATOR causes, where a
        silent queue means the console says done and the handset disagrees.

        ONE DEVICE WRITE COMES HERE TOO: the check-in report (`reported`). It is
        too large to queue beside issuance in a bounded backlog, and refusing it
        costs nothing the device's next check-in does not replace.
        """
        return self._read(do)

    def _read(self, ask):
        with self._lock:
            # Drained first, so a console reloaded after an outage both flushes
            # the backlog and then reads a store that already contains it.
            self._drain()
            if self._quiet():
                self._telemetry.count("kith.read.unreachable")
                raise Unreachable(UNREACHABLE)
            try:
                answer = ask(self._records)
            except Exception as exc:  # noqa: BLE001
                # A REFUSAL IS NOT AN OUTAGE, on the read path as on the write
                # path. `_drain` already asks the store to tell the two apart;
                # this used to open the breaker on either, so a question the
                # server refused on its merits - a request id carrying a NUL
                # byte, which `text` cannot hold and the driver rejects before
                # sending - put every device proof, the CRL and OCSP into the
                # cooldown for 30 seconds. That request id arrives on an open
                # route, so one unauthenticated request every 30 seconds held
                # the whole estate at 503 while the database was healthy.
                if self._is_permanent(exc):
                    self._telemetry.count("kith.read.poison")
                    telemetry.event(
                        "the kith store refused a read it will always refuse",
                        error=f"{type(exc).__name__}: {exc}",
                    )
                    raise Unreachable(REFUSED_READ) from exc
                self._failed("read", exc)
                # The driver's own words go to the log, where they are useful,
                # and not into an HTTP response, where they are a libpq string
                # in a console and possibly a hostname on a screen.
                raise Unreachable(UNREACHABLE) from exc
            self._recovered()  # a read that answered is a store that is back
            return answer

    # ---- the breaker -----------------------------------------------------

    def _quiet(self) -> bool:
        """Are we still inside the cooldown after a failure?

        READ-ONLY. It deliberately does not clear the flag when the cooldown
        expires, which is the obvious way to write it and is wrong twice: the
        recovery log and metric would then never fire, because the flag they key
        off would already be gone by the time anything succeeded; and
        `status()`, which `/readyz` publishes, would flip back to "ok" on the
        clock alone, reporting a healthy store nothing had spoken to. Only
        `_recovered`, on a demonstrated success, clears it.
        """
        return self._quiet_until is not None and self._clock() < self._quiet_until

    def _failed(self, operation: str, exc: Exception) -> None:
        first = self._quiet_until is None
        self._quiet_until = self._clock() + dt.timedelta(seconds=self._cooldown_s)
        self._telemetry.count(
            "kith.store.unreachable", tags=[f"operation:{operation}"]
        )
        self._telemetry.gauge("kith.deferred", len(self._backlog))
        if first:
            # Once per outage, not once per request. A store that is down for an
            # hour would otherwise write the same line a thousand times and bury
            # whatever else was happening.
            telemetry.event(
                "the kith store is unreachable; issuing and renewing continue, "
                "and what happens meanwhile is being held to write later",
                operation=operation,
                error=f"{type(exc).__name__}: {exc}",
                deferred=len(self._backlog),
            )

    def _recovered(self) -> None:
        if self._quiet_until is None:
            return
        self._quiet_until = None
        telemetry.event("the kith store is answering again")
        self._telemetry.count("kith.store.recovered")

    # ---- the background flusher ------------------------------------------

    def start_flushing(self, interval_s: float = FLUSH_INTERVAL_S) -> None:
        """Retry the backlog on a timer, because nothing else may ever run.

        Deferred writes are otherwise replayed by the next enrollment, proof or
        console load, and on a fleet that renews every 90 days that can be
        weeks. A pod restarted in the meantime loses them. Daemon thread, so it
        can never hold a shutdown open.
        """
        if self._flusher is not None:
            return
        self._stop.clear()

        def loop() -> None:
            while not self._stop.wait(interval_s):
                self.flush()

        self._flusher = threading.Thread(
            target=loop, name="kith-flusher", daemon=True
        )
        self._flusher.start()

    def stop_flushing(self) -> None:
        """Stop retrying, then try ONE more time on the way out.

        Everything still deferred lives in this process and dies with it, so
        shutdown is the last chance it will ever get. The cooldown is cleared
        first, deliberately: a deploy that lands inside those thirty seconds
        would otherwise throw the backlog away without asking a store that may
        well be answering again. Bounded by the connect and statement timeouts,
        so it cannot hold the pod's termination grace period open.
        """
        self._stop.set()
        flusher, self._flusher = self._flusher, None
        if flusher is not None:
            flusher.join(timeout=5.0)
        with self._lock:
            if self._backlog:
                self._quiet_until = None
                self._drain()


def records_from_env(*, require_shared: bool = False) -> Records:
    """The store, wired from the environment. Kept apart from `from_env` so a
    caller can hand the SAME store to everything that shares it - the kith
    and the enrollment ceremony (muster#243) - rather than opening two
    connections to one database and calling them shared.
    """
    dsn = os.environ.get("MUSTER_DATABASE_URL", "").strip()
    if require_shared:
        if not dsn:
            raise RuntimeError(
                "MUSTER_MULTI_REPLICA is enabled, but MUSTER_DATABASE_URL is "
                "not set. Multi-replica mode requires a shared database store "
                "for refresh-token coordination and enrollment ceremonies."
            )
        from psycopg import ProgrammingError
        from psycopg.conninfo import conninfo_to_dict

        # Parse locally so a database outage still permits startup.
        try:
            conninfo_to_dict(dsn)
        except ProgrammingError:
            raise RuntimeError(
                "MUSTER_MULTI_REPLICA requires MUSTER_DATABASE_URL to be a "
                "valid PostgreSQL connection string."
            ) from None

    max_challenges = max_active_challenges_from_env()
    records: Records = (
        PostgresRecords(dsn, max_challenges=max_challenges)
        if dsn
        else MemoryRecords(max_challenges=max_challenges)
    )
    if not dsn:
        telemetry.event(
            "MUSTER_DATABASE_URL is not set: the kith is in memory only and will "
            "not survive a restart. Devices already issued to keep working - "
            "their certificate is their membership - but muster will not list "
            "them after a restart until they next prove possession.",
            kith_durable=False,
        )
    return records


def from_env(
    *,
    clock: Callable[[], dt.datetime] | None = None,
    emitter: telemetry.Telemetry | None = None,
) -> Kith:
    """Wire the kith from the environment.

    NO DSN IS NOT A STARTUP FAILURE, unlike administrator sign-in. Refusing to boot
    without a database would make the database a hard dependency of a process
    that must keep signing when the database is gone - the pod would
    CrashLoopBackOff through an outage it was designed to ride out. It falls
    back to memory and says so, at boot, in the logs and on /readyz, because
    "configured but absent" is the failure this estate keeps rediscovering.
    """
    return Kith(records_from_env(), clock=clock, emitter=emitter)
