"""One short-lived renewal for one device, armed by an administrator (muster#22).

WHY THIS EXISTS. A device renews at a third of a 90-day life, so watching a real
handset's scheduled check-in cross `renew_after` unaided means waiting a month.
The operator chose to issue one enrolled handset a certificate measured in
hours instead, so the real clock reaches the threshold within the day, and then
let the device go back to the standard lifetime on its own.

THE SHAPE, and each part is a safety property rather than a convenience:

- ONE DEVICE. Armed per key_id, by an administrator, through the same sign-in
  as every other kith write. No device can arm itself and no setting reaches a
  second key.
- ONE ISSUANCE. `take` marks the entry taken in the same store step that reads
  it, so two renewals racing, on one replica or two, cannot both come back
  short. The renewal after the short one finds nothing armed and issues the
  standard lifetime.
- IN THE SHARED STORE (muster#292), beside the ceremony and the proof
  challenges. It used to be a dict in process memory, on the grounds that muster
  ran one replica; with two, the arm and the device's renewal land on different
  replicas, so the renewal found nothing armed and a cancel on one replica did
  not reach a request armed on the other. Every transition is one store step.
  A renewal that takes the request and then dies holds it as taken, which
  no check-in or renewal reads again: that fails toward the ordinary 90-day
  certificate, as a restart forgetting it used to. The issuance itself is
  durable: the short certificate lands in `kith_certificate` like any other.

THE ARITHMETIC THE OPERATOR NEEDS, because BACKDATE dominates at these sizes.
For a certificate issued at t with lifetime L (measured from t, as `ca.issue`
measures every lifetime), not_before = t - 12h, so

    renew_after = t - 12h + (L + 12h) / 3  =  t + (L - 24h) / 3

L = 36h (the default) puts renew_after 4h after issuance with 32h of runway
before expiry. Any L of 24h or less puts renew_after at or before issuance, so
the device renews again at its very next check-in and the short certificate
lives about fifteen minutes; that still ends on a standard certificate, but it
never shows the clock crossing the threshold.
"""
from __future__ import annotations

import datetime as dt
import secrets
from dataclasses import dataclass, field
from typing import Protocol

# Bounds on the lifetime an administrator may ask for. The floor keeps a real
# runway, because a lapsed owned handset needs a pairing code and a person: at
# 6h the device is due at once and has 6h to renew before it lapses. The
# ceiling keeps "short" honest: 72h puts renew_after 16h out with 56h of
# runway, nowhere near the 14-day floor this waives.
MIN_HOURS = 6
MAX_HOURS = 72
DEFAULT_HOURS = 36


@dataclass(frozen=True)
class Armed:
    """What the administrator asked for, and when.

    `token` names this one request across replicas, so a put-back or a spend
    acts on the request a renewal took and never on a newer one armed since.
    Left out of equality: two requests for the same lifetime at the same moment
    are still two requests.
    """

    lifetime: dt.timedelta
    armed_at: dt.datetime
    token: str = field(default_factory=lambda: secrets.token_urlsafe(12), compare=False)


class ShortRenewalsUnreachable(Exception):
    """The shared store could not be read or written. NOT "nothing is armed".

    Answered with a 503 by the routes, the rule the kith, the ceremony and the
    proof challenges follow: reads raise, never lie. Arming into one replica's
    memory because the store did not answer is the defect this store replaced.
    """


class ShortRenewalStore(Protocol):
    """Where armed short renewals live (muster#292). Implemented in muster/kith.py
    by the memory store (tests, and running without a database) and by Postgres.

    At most one request per key_id. Each one is ARMED or TAKEN: a renewal takes
    it before signing and then spends it, or puts it back if signing failed.
    """

    def arm_short_renewal(self, key_id: str, armed: Armed) -> None:
        """Arm, replacing any request for this key_id, armed or taken."""
        ...

    def disarm_short_renewal(self, key_id: str) -> Armed | None:
        """Remove the request for this key_id, armed or taken; what it was."""
        ...

    def peek_short_renewal(self, key_id: str) -> Armed | None:
        """The ARMED request for this key_id, or None. A taken one is not armed."""
        ...

    def take_short_renewal(self, key_id: str) -> Armed | None:
        """Mark the armed request taken and return it, in one step."""
        ...

    def spend_short_renewal(self, key_id: str, token: str) -> None:
        """Delete the taken request with this token, if it is still there."""
        ...

    def put_back_short_renewal(self, key_id: str, token: str) -> bool:
        """Re-arm the taken request with this token. False when it was cancelled
        or re-armed since, which removed or replaced it."""
        ...


def _default_store() -> ShortRenewalStore:
    """One in-process store, for tests and for running without a database.

    Imported here rather than at module scope, as `proof._default_store` is, so
    muster/kith.py can import this module for `Armed`.
    """
    from muster.kith import MemoryRecords  # noqa: PLC0415

    return MemoryRecords()


class ShortRenewals:
    """Which devices get their next renewal short. At most one each.

    A thin layer over the store: the one-shot and cancel rules are the store's
    transitions, so every replica sharing it applies the same ones. A store
    failure is `ShortRenewalsUnreachable`, never an answer.
    """

    def __init__(self, store: ShortRenewalStore | None = None) -> None:
        self.store = store if store is not None else _default_store()

    def _call(self, fn, *args):
        try:
            return fn(*args)
        except ShortRenewalsUnreachable:
            raise
        except Exception as exc:
            # The driver's own error names hosts; it goes to the log through
            # the cause, never into a response.
            raise ShortRenewalsUnreachable(
                "the short renewal store is unreachable; retry"
            ) from exc

    def arm(self, key_id: str, armed: Armed) -> None:
        self._call(self.store.arm_short_renewal, key_id, armed)

    def disarm(self, key_id: str) -> Armed | None:
        """Cancel the request, including one a renewal holds right now."""
        return self._call(self.store.disarm_short_renewal, key_id)

    def peek(self, key_id: str) -> Armed | None:
        return self._call(self.store.peek_short_renewal, key_id)

    def take(self, key_id: str) -> Armed | None:
        """Read and mark taken in one step. The one-shot property lives here."""
        return self._call(self.store.take_short_renewal, key_id)

    def spent(self, key_id: str, armed: Armed) -> None:
        """The taken request was issued: nothing is left to cancel or restore."""
        self._call(self.store.spend_short_renewal, key_id, armed.token)

    def put_back(self, key_id: str, armed: Armed) -> bool:
        """Undo a `take` whose issuance failed, unless it was cancelled or
        re-armed since.

        A failed issuance leaves the device on the certificate it already holds,
        so the request has not been used up and the next attempt may have it.
        A cancel or a re-arm in the meantime removed or replaced it, and the
        operator's later word stands. True when the request went back.
        """
        return self._call(self.store.put_back_short_renewal, key_id, armed.token)
