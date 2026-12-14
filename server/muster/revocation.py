"""Standard answers for relying parties outside muster.

`_proven_device` remains muster's authoritative revocation check. It knows the
stable key_id and can refuse the device directly, without waiting for a cached
artifact filed by certificate serial. This module answers the different
question a third-party PKI client can ask: whether one issued serial is revoked.

THE STORE MAY NOT DEGRADE TO AN EMPTY OR GOOD ANSWER. A missing CRL entry says
"not revoked" and an OCSP `good` says it explicitly, so either answer during a
kith outage would turn loss of the revocation database into permission. Reads
therefore raise through unchanged; the HTTP layer returns 503 for CRL and an
RFC 6960 `tryLater` response for OCSP.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import ocsp

from muster.ca import Authority, Untrusted
from muster.kith import Kith

# Five minutes is the maximum time a shared cache may continue saying `good`
# after an administrator revokes a device. It is short compared with a 90-day
# certificate, long compared with the store's 30-second breaker cooldown, and
# keeps ordinary CRL refreshes out of the database hot path. DECISIONS.md owns
# the full argument; this constant makes the wire contract and cache header use
# the same number.
FRESHNESS = dt.timedelta(minutes=5)

# How far thisUpdate is backdated, for the same reason issuance backdates
# `not_before` (muster#230): a relying party whose clock runs behind would
# otherwise read a freshly signed artifact as one from its future. nextUpdate
# stays `now + FRESHNESS`, so the revocation window does not grow. Kept short:
# a revocation newer than the backdate carries a revocationDate after
# thisUpdate, which RFC 5280 allows and which a longer backdate makes more
# common. DECISIONS.md records the choice.
CLOCK_SKEW = dt.timedelta(minutes=5)


class InvalidRevocationData(Exception):
    """A stored revocation record cannot be encoded into a valid CRL."""


def _parse_revoked_serial(raw: str) -> int:
    try:
        serial = int(raw, 16)
    except (TypeError, ValueError) as exc:
        raise InvalidRevocationData(
            f"revoked certificate serial {raw!r} is not valid hex"
        ) from exc
    if serial <= 0:
        raise InvalidRevocationData(
            f"revoked certificate serial {raw!r} must be positive"
        )
    return serial


@dataclass(frozen=True)
class Artifact:
    content: bytes
    this_update: dt.datetime | None
    next_update: dt.datetime | None
    # When the artifact was signed, which is NOT thisUpdate once thisUpdate is
    # backdated. HTTP freshness is measured from here (routes_revocation).
    produced_at: dt.datetime | None = None


class Responder:
    """Build signed artifacts from the authoritative kith read path."""

    def __init__(
        self,
        authority: Authority,
        kith: Kith,
        *,
        clock=None,
        freshness: dt.timedelta = FRESHNESS,
    ) -> None:
        self._authority = authority
        self._kith = kith
        self._clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self._freshness = freshness

    def crl(self) -> Artifact:
        now = self._clock()
        this_update = now - CLOCK_SKEW
        next_update = now + self._freshness
        statuses = self._kith.unexpired_revocations(now)
        revoked = [
            (_parse_revoked_serial(status.certificate.serial), status.revoked_at)
            for status in statuses
            if status.revoked_at is not None
        ]
        content = self._authority.crl(
            revoked,
            this_update=this_update,
            next_update=next_update,
        )
        return Artifact(
            content=content,
            this_update=this_update,
            next_update=next_update,
            produced_at=now,
        )

    def ocsp(self, request_der: bytes) -> Artifact:
        try:
            request = self._authority.ocsp_request(request_der)
        except (ValueError, NotImplementedError, UnsupportedAlgorithm):
            # NotImplementedError is a request that is legal DER and asks about
            # more than one certificate, which the parser declines to read.
            # UnsupportedAlgorithm is a CertID hashed with an algorithm the
            # library has no OCSP mapping for, SHA3-256 for one (muster#294).
            # This route is open to the internet, and a 500 here was a
            # traceback in the CA process's log for anyone who cared to send
            # one; RFC 6960 has a signed-protocol answer for it instead.
            return _unsuccessful(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)
        except Untrusted:
            return _unsuccessful(ocsp.OCSPResponseStatus.UNAUTHORIZED)

        # A NEGATIVE SERIAL NAMES NO CERTIFICATE (muster#298). RFC 5280 makes a
        # serial a positive integer, but a CertID holding a negative one is
        # legal DER and parses. Asked about it, the kith has no record, and the
        # response builder then refuses to sign a negative serial with a
        # ValueError outside the handler above: a 500 on an open route. Refused
        # here, before the store is asked a question with no possible answer.
        if request.serial_number < 0:
            return _unsuccessful(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)

        status = self._kith.certificate_status(f"{request.serial_number:X}")
        if status is None:
            verdict = ocsp.OCSPCertStatus.UNKNOWN
            revoked_at = None
        elif status.revoked_at is not None:
            verdict = ocsp.OCSPCertStatus.REVOKED
            revoked_at = status.revoked_at
        else:
            verdict = ocsp.OCSPCertStatus.GOOD
            revoked_at = None

        now = self._clock()
        this_update = now - CLOCK_SKEW
        next_update = now + self._freshness
        content = self._authority.ocsp_response(
            request,
            verdict,
            this_update=this_update,
            next_update=next_update,
            revoked_at=revoked_at,
        )
        return Artifact(
            content=content,
            this_update=this_update,
            next_update=next_update,
            produced_at=now,
        )


def try_later() -> Artifact:
    return _unsuccessful(ocsp.OCSPResponseStatus.TRY_LATER)


def _unsuccessful(status: ocsp.OCSPResponseStatus) -> Artifact:
    response = ocsp.OCSPResponseBuilder.build_unsuccessful(status)
    return Artifact(
        content=response.public_bytes(serialization.Encoding.DER),
        this_update=None,
        next_update=None,
    )
