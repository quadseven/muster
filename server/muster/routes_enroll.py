"""Enrollment: a device's way in, and the administrator's half of it.

Split out of api.py by audience (muster#218). `POST /v1/enroll/requests` and
`GET /v1/enroll/requests/{id}/identity` are open, because a device that has not
enrolled has no credential yet; minting codes, listing the queue and vouching
are administrator-only. Same path, different audience, which is why
authorization is a dependency on each route rather than a prefix rule.

Renewal is NOT here. `POST /v1/enroll/renew` is a proven device asking over the
identity it holds, so it lives in device_channel.py with every other route that
calls `_proven_device`.
"""
from __future__ import annotations

import contextlib
import math
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from cryptography.hazmat.primitives import serialization
from fastapi import Body, FastAPI, HTTPException, Response
from pydantic import StrictFloat, StrictInt

from muster import errors
from muster import kith as kith_store
from muster import telemetry
from muster.ca import Identity, Untrusted, validate_csr
from muster.device_channel import _spki_der
from muster.enroll import (
    DEFAULT_CODE_TTL_S,
    MAX_CODE_TTL_S,
    CeremonyUnreachable,
    Outcome,
    Refused,
    Shape,
    clean_device_name,
    key_id,
)

if TYPE_CHECKING:
    from muster.api import State


# Which refusal maps to which status. Written out rather than defaulted, because
# the difference matters to a device deciding whether to retry: 429 and 410 are
# both "no" and only one of them is worth trying again after.
_STATUS = {
    Outcome.NO_SUCH_CODE: 403,
    Outcome.CODE_EXPIRED: 410,
    Outcome.CODE_USED: 409,
    Outcome.TOO_MANY_ATTEMPTS: 429,
    Outcome.NOT_PENDING: 404,
    Outcome.FINGERPRINT_MISMATCH: 409,
}

# WHICH REFUSALS A DEVICE CAN EVER SEE. 409 is deliberately reused - CODE_USED
# on the device's present endpoint, FINGERPRINT_MISMATCH on the administrator's
# vouch endpoint - and that is fine because they are different endpoints with
# different audiences. It is NOT fine to leave that implicit: the agent maps
# status codes back to behavior, and a reader comparing the two maps sees one
# code claiming two meanings with nothing saying why.
#
# Named here rather than inferred, because the cross-language check
# (tools/check_status_map.py) has to know which half of this map the agent is
# supposed to implement. It found this ambiguity on its first run.
DEVICE_FACING = frozenset(
    {
        Outcome.NO_SUCH_CODE,
        Outcome.CODE_EXPIRED,
        Outcome.CODE_USED,
        Outcome.TOO_MANY_ATTEMPTS,
    }
)

# THE FULL DEVICE-FACING STATUS MAP, including HTTP-layer refusals that do not
# originate as an enroll.Outcome (400 on unreadable input, 422 when the CA
# refuses a self-vouched CSR, and 503 when a backing store is unreachable).
# Compared symmetrically against EnrollmentClient.STATUS_MEANINGS in CI.
DEVICE_STATUS_MEANINGS: dict[int, str] = {
    400: "malformed-request",
    **{
        _STATUS[outcome]: outcome.value
        for outcome in _STATUS
        if outcome in DEVICE_FACING
    },
    422: "untrusted-csr",
    503: "service-unavailable",
}


@dataclass
class Issued:
    """A vouched device's identity, held until it collects.

    A CACHE OF THE KITH STORE, not the only copy (muster#243): the signed
    certificate is written to the shared store beside this, and collection
    falls through to that copy on any instance that does not hold it here. It
    exists so a store outage does not 503 a device whose certificate was
    already signed on this pod (the acceptance criteria of muster#34 have a
    test for exactly that).
    """

    certificate_pem: bytes
    ca_pem: bytes
    not_after: str
    renew_after: str


# THE CEREMONY STORE BEING UNREACHABLE IS A 503, NOT A LOCAL ANSWER. A
# replica that cannot reach the shared store cannot know the codes, the queue
# or the held certificates, and inventing local answers would hand a device a
# refusal that is not true of the estate. 503 is the same answer the kith
# reads already give (kith.Unreachable), and the device reads it as retryable
# where a 404 ends the enrollment.
_STORE_DOWN = (
    "the enrollment store is unreachable; retry - do not start a new enrollment"
)

_NO_SUCH_REQUEST = (
    "enrollment request was not found or was already collected; "
    "start a new enrollment if this device still needs a certificate"
)


def _store_down(state: "State") -> HTTPException:
    state.telemetry.count("enroll.store.unreachable")
    return errors.refusal(503, _STORE_DOWN, code="service-unavailable")


# THERE IS NO PAIRING QR ANY MORE, and its absence is deliberate rather than an
# omission to fix. api.py used to render the pairing code as a QR "so a
# freshly provisioned device needs neither typed at it", and nothing on a device
# could ever read it: the agent declares no CAMERA permission, contains no
# scanner, and EnrollActivity has only a MAIN/LAUNCHER intent-filter. A QR on a
# screen that nothing can scan is worse than no QR, because it teaches an
# operator to hold a phone up to a monitor and wait for something that will
# never happen (muster#47).
#
# The QR that IS real is the PROVISIONING one in routes_agent.py, which
# Android's setup wizard reads on a wiped device - and muster#48 put the pairing
# code into that payload's admin extras, which is where a scan can actually
# reach a device. So a typed code is now the path for a phone somebody is
# holding: one provisioned earlier, or re-enrolling after its identity lapsed.


# THE SHAPE OF A REQUEST ID, checked before one reaches the store. They are
# minted by `secrets.token_urlsafe`, so this alphabet is the whole of what one
# can contain, and anything else names no request and need not be asked after.
# Asking the store anyway is what let a NUL byte in this open route's path
# become a refused statement, which the breaker then counted as an outage.
_REQUEST_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")


def _require_request_id(request_id: str) -> None:
    """Reject a request_id outside the minted alphabet before querying the store."""
    if not _REQUEST_ID.match(request_id):
        raise errors.refusal(
            _STATUS[Outcome.NOT_PENDING],
            str(Refused(Outcome.NOT_PENDING)),
            code=Outcome.NOT_PENDING.value,
        )


@contextlib.contextmanager
def _issuing(state: "State", request_id: str):
    """Mark a vouch on this replica as in flight for its whole length (muster#300).

    HELD FROM BEFORE THE REQUEST IS TAKEN UNTIL AFTER ITS CERTIFICATE IS
    CACHED. A vouch takes the request out of the queue and only then signs, so
    for the length of the signature the request is neither pending nor issued
    as far as collection can see. Collection asks this mark in that gap and
    answers "still waiting" instead of the 404 that ends an enrollment.
    """
    with state.issuing_lock:
        state.issuing[request_id] = state.issuing.get(request_id, 0) + 1
    try:
        yield
    finally:
        with state.issuing_lock:
            left = state.issuing[request_id] - 1
            if left:
                state.issuing[request_id] = left
            else:
                del state.issuing[request_id]


def _being_issued(state: "State", request_id: str) -> bool:
    with state.issuing_lock:
        return request_id in state.issuing


def _complete_pending(state: "State", request_id: str) -> None:
    """Clear a claimed pending row after signing completes or is refused with 422.

    A store outage here must not turn an already-signed certificate into an
    error or mask a 422 refusal; record the outage on telemetry so it is
    observable and let the bounded lease expire naturally.
    """
    try:
        state.enrollment.complete_pending(request_id)
    except CeremonyUnreachable as unreachable:
        state.telemetry.count("enroll.store.unreachable")
        telemetry.event(
            "could not clear pending enrollment lease",
            request_id=request_id,
            error=str(unreachable),
        )


def _issue_vouched(state: "State", request_id: str, pending) -> dict:
    """Sign a claimed pending request and clear its lease on success or HTTP 422."""
    try:
        result = _issue(state, request_id, pending)
    except HTTPException as refused:
        if refused.status_code == 422:
            _complete_pending(state, request_id)
        raise
    _complete_pending(state, request_id)
    return result


def _hand_over(state: "State", request_id: str) -> dict | None:
    """The cached certificate for this request, handed over once, or None.

    POPPED, NOT READ AND THEN DELETED. Two polls for the same id on two worker
    threads could both read the entry, and the second `del` was a KeyError.
    """
    issued = state.issued.pop(request_id, None)
    if issued is None:
        return None
    # The store is marked collected on the same deferred path as every other
    # write, so a store outage plus a restart can leave a certificate
    # collectable a second time. That is deliberately accepted rather than made
    # transactional: a certificate is public and its private key never left the
    # device, so a second collection hands over bytes and no capability. Making
    # it exact would mean blocking the handover on a database write, which is
    # the one thing this whole module refuses to do.
    state.kith.collected(request_id)
    return {
        "certificate_pem": issued.certificate_pem.decode(),
        "ca_pem": issued.ca_pem.decode(),
        "not_after": issued.not_after,
        "renew_after": issued.renew_after,
    }


def _issue(state: "State", request_id: str, pending) -> dict:
    """Sign a vouched-for request and write the device into the kith.

    ONE COPY, CALLED FROM TWO PLACES, and that is the reason it exists. A typed
    request reaches here when an administrator clicks vouch; a scanned one
    reaches here the moment the device presents, because minting its code was
    the authorization (enroll.py's module docstring). Two copies of this would
    be two chances to forget the kith write, and the QR path - the one nobody
    watches - would be the copy that forgot.
    """
    try:
        with state.telemetry.timed("ca.issue.duration"):
            identity = state.authority.issue(pending.csr_der, pending.device_name)
    except Untrusted as bad:
        # The CSR was already in the queue when this failed, so the operator
        # vouched for something unsignable. Say so plainly rather than
        # returning a 500 that reads like the server broke.
        telemetry.event(
            "vouched for an unsignable CSR",
            device_name=pending.device_name, error=str(bad),
        )
        state.telemetry.count("ca.issue.refused", tags=["reason:untrusted-csr"])
        raise errors.refusal(422, str(bad), code="untrusted-csr") from bad
    except ValueError as bad:
        # A pending request already stored before stricter door checks (or
        # carrying a Common Name that certificate signing rejects) refuses
        # cleanly rather than turning into a 500.
        telemetry.event(
            "vouched for an invalid device name",
            device_name=pending.device_name, error=str(bad),
        )
        state.telemetry.count(
            "ca.issue.refused", tags=["reason:invalid-device-name"]
        )
        raise errors.refusal(422, str(bad), code="malformed-request") from bad

    # CACHED HERE AND WRITTEN TO THE SHARED STORE (muster#243). The
    # certificate sits in the kith with collected_at NULL until the device
    # polls, so the pod that signed it need not be the pod that hands it
    # over. The cache is only so a store outage does not 503 a device whose
    # certificate was already signed on this pod: the kith write may be
    # sitting in the backlog at that moment, and refusing would tell a device
    # to come back for a certificate it already has a right to.
    state.issued[request_id] = Issued(
        certificate_pem=identity.certificate_pem,
        ca_pem=state.authority.certificate_pem,
        not_after=identity.not_after.isoformat(),
        renew_after=identity.renew_after().isoformat(),
    )
    # WRITTEN DOWN AFTER THE CERTIFICATE EXISTS, AND IT CANNOT FAIL THIS
    # REQUEST. The device is in the kith because it holds a certificate, not
    # because a row was written (CONTEXT.md); the row is what muster
    # remembers. See kith.py: a store outage defers this and issuance
    # carries on, because the alternative is that devices lapse - and lapse
    # means a human, a pairing code and, on a Device Owner phone, a wipe.
    now = state.kith.now()
    state.kith.issued(
        kith_store.Device(
            key_id=key_id(pending.public_key_der),
            fingerprint=pending.fingerprint,
            name=pending.device_name,
            first_seen=now,
            last_seen=now,
            # From the pairing code this device enrolled with (muster#70). The
            # moment a role stops being an intention and becomes a fact about a
            # device.
            role=pending.role,
        ),
        kith_store.Certificate(
            # Uppercase hex, matching `openssl x509 -serial` and what
            # docs/state-of-play.md quotes off a handset.
            serial=f"{identity.serial:X}",
            request_id=request_id,
            not_before=identity.not_before,
            not_after=identity.not_after,
            issued_at=now,
            certificate_pem=identity.certificate_pem.decode(),
        ),
    )
    telemetry.event(
        "certificate issued",
        device_name=pending.device_name,
        serial=identity.serial,
        not_after=identity.not_after.isoformat(),
    )
    state.telemetry.count("ca.issued")
    return {"device_name": pending.device_name, "serial": identity.serial}


def _parse_and_validate_csr(csr_pem: str) -> tuple[bytes, bytes]:
    """Parse a PEM CSR, extract its SPKI bytes, and verify signature and curve."""
    from cryptography import x509

    # THE KEY INSIDE THE TRY, NOT AFTER IT (muster#294). The parse is lazy:
    # a key type the library does not know loads cleanly and only raises
    # `UnsupportedAlgorithm`, which is not a ValueError, when the key is
    # read. Outside this try that was a 500 on an open route, before any
    # pairing code was checked.
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        public_der = _spki_der(csr.public_key())
    except Exception as exc:  # noqa: BLE001
        raise errors.refusal(
            400,
            "unreadable CSR: send a valid PEM-encoded PKCS 10 CSR "
            "with a P-256 EC public key",
            code="malformed-request",
        ) from exc

    try:
        validate_csr(csr)
    except Untrusted as bad:
        raise errors.refusal(422, str(bad), code="untrusted-csr") from bad

    return csr.public_bytes(serialization.Encoding.DER), public_der


def register(app: FastAPI, state: State, admin) -> None:
    """The administrator's enrollment routes, then the device's."""
    _register_admin_routes(app, state, admin)
    _register_present_route(app, state)
    _register_collect_route(app, state)


def _register_admin_routes(app: FastAPI, state: State, admin) -> None:
    """Administrator-only enrollment endpoints."""

    @app.post("/v1/enroll/codes", status_code=201, dependencies=[admin])
    def mint_code(
        ttl_s: StrictInt | StrictFloat = Body(default=DEFAULT_CODE_TTL_S, embed=True),
    ):
        """A TYPED pairing code, for the path where somebody holds the phone.

        This endpoint mints only that shape and takes no parameter to change it.
        A scanned code has to travel inside a provisioning QR to be worth
        anything - the whole point is that nothing reads it aloud - so handing
        one back as JSON would produce a 192-character string for an operator to
        type, which is the exact opposite of both paths. POST /v1/provision/qr
        is where the other shape is minted, and it never returns it as text
        either; GET /v1/provision/qr.svg is strictly read-only and returns only
        a printable QR without a pairing code.
        """
        # CHECKED BY HAND rather than with constraints on Body: a pydantic
        # refusal quotes the input back, and a NaN or Infinity in a JSON
        # response fails to render, so a constrained field turns the bad value
        # into a 500 anyway. This detail names no value.
        if not (0 < ttl_s <= MAX_CODE_TTL_S and math.isfinite(ttl_s)):
            raise errors.refusal(
                422,
                "ttl_s must be a finite number of seconds, more than 0 "
                f"and at most {MAX_CODE_TTL_S:g}",
                code="validation-error",
            )
        ttl_seconds = float(ttl_s)
        try:
            code = state.enrollment.mint(ttl_s=ttl_seconds, shape=Shape.TYPED)
        except CeremonyUnreachable as unreachable:
            raise _store_down(state) from unreachable
        telemetry.event(
            "pairing code minted", ttl_s=ttl_seconds, shape=Shape.TYPED.value
        )
        state.telemetry.count(
            "enroll.code.minted", tags=[f"shape:{Shape.TYPED.value}"]
        )
        return {"code": code, "ttl_s": ttl_seconds}

    @app.get("/v1/enroll/requests", dependencies=[admin])
    def list_pending():
        """What is waiting to be vouched for, and which kind of vouch each is.

        `shape` is here so a console can stop drawing the two the same way. On a
        TYPED request the fingerprint beside it is also on a screen in the
        operator's hand and the comparison is real. On a SCANNED one there is no
        second copy of it anywhere, and an operator reading the fingerprint off
        the page they are clicking has compared nothing - so a console that does
        not say which is which is teaching a check that is sometimes theatre.
        See enroll.py's module docstring for what holds a scanned request up
        instead.
        """
        try:
            pending = state.enrollment.list_pending()
        except CeremonyUnreachable as unreachable:
            raise _store_down(state) from unreachable
        return {
            "pending": [
                {
                    "request_id": p.request_id,
                    "device_name": p.device_name,
                    "fingerprint": p.fingerprint,
                    "presented_at": p.presented_at,
                    "shape": p.shape.value,
                }
                for p in pending
            ]
        }

    @app.post("/v1/enroll/requests/{request_id}/vouch", dependencies=[admin])
    def vouch(request_id: str, fingerprint: str = Body(..., embed=True)):
        """Approve one request, by the fingerprint on the device's own screen.

        `fingerprint` is required by the schema, so there is no route through
        this endpoint that approves without comparing. That is deliberate: a
        vouch on the id alone confirms only "an enrollment is pending", which is
        exactly what a racer who guessed the pairing code has arranged.
        """
        _require_request_id(request_id)
        # MARKED BEFORE THE REQUEST IS TAKEN AND CLEARED AFTER ITS CERTIFICATE
        # IS CACHED (muster#300), so a poll in between hears "wait", not 404.
        with _issuing(state, request_id):
            try:
                pending = state.enrollment.vouch(request_id, fingerprint)
            except CeremonyUnreachable as unreachable:
                raise _store_down(state) from unreachable
            except Refused as refused:
                # THE tag that matters. A fingerprint mismatch here is somebody
                # enrolling against the operator's code while they watch, and it
                # must never be averaged into a total with "the code expired".
                telemetry.event(
                    "vouch refused", reason=refused.outcome.value, request_id=request_id
                )
                state.telemetry.count(
                    "enroll.vouch.refused", tags=[f"reason:{refused.outcome.value}"]
                )
                raise errors.refusal(
                    _STATUS[refused.outcome],
                    str(refused),
                    code=refused.outcome.value,
                ) from refused

            return _issue_vouched(state, request_id, pending)

    @app.post("/v1/enroll/requests/{request_id}/decline", dependencies=[admin])
    def decline(request_id: str):
        """Decline one pending request, removing it without issuing a certificate."""
        _require_request_id(request_id)
        try:
            pending = state.enrollment.decline(request_id)
        except CeremonyUnreachable as unreachable:
            raise _store_down(state) from unreachable
        except Refused as refused:
            raise errors.refusal(
                _STATUS[refused.outcome],
                str(refused),
                code=refused.outcome.value,
            ) from refused
        telemetry.event(
            "enrollment declined",
            request_id=pending.request_id,
            device_name=pending.device_name,
        )
        state.telemetry.count("enroll.declined")
        return {"request_id": pending.request_id, "device_name": pending.device_name}

    # ---- device ----------------------------------------------------------


def _register_present_route(app: FastAPI, state: State) -> None:
    """Device presentation endpoint."""

    @app.post("/v1/enroll/requests", status_code=202)
    def present(
        code: str = Body(..., embed=True),
        csr_pem: str = Body(..., embed=True),
        device_name: str = Body(..., embed=True),
    ):
        """A device offers its CSR and a pairing code. Grants nothing."""
        # Checked BEFORE anything is parsed or queued. This name becomes a
        # certificate's Common Name and a row in the kith, and both have opinions
        # about what a string may contain - see enroll.clean_device_name.
        try:
            device_name = clean_device_name(device_name)
        except ValueError as unusable:
            raise errors.refusal(
                400, str(unusable), code="malformed-request"
            ) from unusable

        csr_der, public_der = _parse_and_validate_csr(csr_pem)

        try:
            pending = state.enrollment.present(
                code,
                csr_der,
                public_der,
                device_name,
            )
        except CeremonyUnreachable as unreachable:
            raise _store_down(state) from unreachable
        except Refused as refused:
            # No code, not even truncated - see telemetry's module docstring.
            #
            # SHAPE ALONGSIDE REASON, NOT INSTEAD OF IT. "The QR path is
            # failing" and "somebody is guessing six digits" are different
            # incidents with different responses, and before this tag they were
            # one number: a QR whose code expired before a phone finished
            # installing looked exactly like an operator mistyping. `unknown` is
            # the honest answer for NO_SUCH_CODE - there is no minted record to
            # read a shape off, and classifying by the FORM of what was sent
            # would let an attacker choose which bucket they land in.
            shape = refused.shape.value if refused.shape else "unknown"
            telemetry.event(
                "presentation refused",
                reason=refused.outcome.value,
                shape=shape,
                device_name=device_name,
            )
            state.telemetry.count(
                "enroll.present.refused",
                tags=[f"reason:{refused.outcome.value}", f"shape:{shape}"],
            )
            raise errors.refusal(
                _STATUS[refused.outcome],
                str(refused),
                code=refused.outcome.value,
            ) from refused

        # The fingerprint in the HTTP 202 response below is retained only for
        # backward compatibility with older clients and must not be trusted by
        # the device; current agents compute the fingerprint locally from their
        # own keystore public key so an intermediary cannot spoof both screens.
        telemetry.event(
            "device presented",
            request_id=pending.request_id,
            device_name=device_name,
            fingerprint=pending.fingerprint,
            shape=pending.shape.value,
        )
        state.telemetry.count(
            "enroll.present.accepted", tags=[f"shape:{pending.shape.value}"]
        )

        # THE QR WAS THE VOUCH. A scanned code was minted by an authenticated
        # administrator asking for one device to be enrolled, so there is nobody
        # left to ask and nothing to wait for - see enroll.py's module
        # docstring for why the second click compared a value against itself.
        #
        # THE DEVICE NEEDS NO CHANGE FOR THIS. It already presents and then
        # polls /v1/enroll/requests/{id}/identity until a certificate appears;
        # issuing here just means the first poll is the one that succeeds. A
        # handset provisioned by QR now finishes enrolling inside its own setup
        # run, with nobody touching a console.
        if pending.self_vouched:
            try:
                _issue(state, pending.request_id, pending)
            except HTTPException:
                # An unsignable CSR. The code is spent and the request was never
                # queued, so there is nothing to approve later and the honest
                # answer is to say so now rather than leave a phone polling for
                # a certificate that is never coming.
                telemetry.event(
                    "self-vouched request could not be signed",
                    request_id=pending.request_id, device_name=device_name,
                )
                raise
            telemetry.event(
                "certificate issued without a second approval",
                request_id=pending.request_id,
                device_name=device_name,
                shape=pending.shape.value,
            )
            state.telemetry.count("enroll.issued.self_vouched")

        return {
            "request_id": pending.request_id,
            "fingerprint": pending.fingerprint,
        }


def _register_collect_route(app: FastAPI, state: State) -> None:
    """Device identity collection endpoint."""

    @app.get("/v1/enroll/requests/{request_id}/identity")
    def collect(request_id: str, response: Response):
        # CACHE HIT: the certificate was signed on this replica. It was written
        # to the shared store at issuance too (muster#243), so this copy being
        # gone would cost a store read, not the certificate. It survives to
        # serve the same-pod poll during a store outage, when that read would
        # 503.
        handed = _hand_over(state, request_id)
        if handed is not None:
            return handed

        # THE ID IS CHECKED BEFORE THE STORE IS ASKED (muster#230). One minted
        # by the server contains only this alphabet; anything else names no
        # request, and asking the store anyway lets a NUL byte become a
        # refused statement on an open route.
        if not _REQUEST_ID.match(request_id):
            raise errors.refusal(404, _NO_SUCH_REQUEST, code="not-found")

        try:
            waiting = state.enrollment.is_pending(request_id)
        except CeremonyUnreachable as unreachable:
            raise _store_down(state) from unreachable
        if waiting:
            response.status_code = 202
            return {"status": "waiting for an administrator to vouch"}

        # A VOUCH IN FLIGHT ON THIS REPLICA (muster#300). It has taken the
        # request out of the queue and is still signing, so neither the queue
        # nor the cache nor the kith holds it yet. 202, because the next poll
        # collects it; a 404 here ends an enrollment muster is completing.
        if _being_issued(state, request_id):
            response.status_code = 202
            return {"status": "vouched; the certificate is being issued"}
        # And the vouch may have finished while the queue was being asked, in
        # which case its certificate is in the cache now.
        handed = _hand_over(state, request_id)
        if handed is not None:
            return handed

        # CACHE MISS: the held certificate is read from the kith store, where
        # issuance wrote it. It may have been signed by another replica - this
        # pod's cache never saw it - or by this one before a restart. Either
        # way it is collectable here, which is what lets any replica serve any
        # step of one ceremony.
        #
        # Handed over once: collecting marks it collected, so a second poll
        # gets 404. The marking goes down the same deferred path as every
        # other write, so a store outage plus a restart can leave a
        # certificate collectable a second time. That is deliberately accepted
        # rather than made transactional: a certificate is public and its
        # private key never left the device, so a second collection hands over
        # bytes and no capability. Making it exact would mean blocking the
        # handover on a database write, which is the one thing this whole
        # module refuses to do.
        try:
            held = state.kith.awaiting_collection(request_id)
        except kith_store.Unreachable as unreachable:
            # 503 AND NOT 404, AND THE DIFFERENCE IS A RE-ENROLLMENT. The agent
            # reads 404 as Gone and stops polling for good (EnrollmentClient.kt);
            # it reads anything it does not recognize as retryable and backs off.
            # Answering 404 because the DATABASE is unreachable would tell a
            # device to abandon a certificate muster really did sign for it.
            state.telemetry.count("enroll.collect.unreachable")
            raise errors.refusal(
                503,
                "the kith store is unreachable; this request may exist. "
                "Retry - do not start a new enrollment.",
                code="service-unavailable",
            ) from unreachable

        if held is None:
            raise errors.refusal(404, _NO_SUCH_REQUEST, code="not-found")

        state.kith.collected(request_id)
        state.telemetry.count("enroll.collect.from_store")
        telemetry.event("collected a certificate from the kith store", request_id=request_id)
        # renew_after recomputed by ca.Identity rather than stored, so the value
        # a device gets after a restart is produced by the same code as the one
        # it would have got before. A second copy of that arithmetic here is a
        # second definition of when a device starts renewing.
        identity = Identity(
            certificate_pem=held.certificate_pem.encode(),
            not_before=held.not_before,
            not_after=held.not_after,
            serial=int(held.serial, 16),
        )
        return {
            "certificate_pem": held.certificate_pem,
            "ca_pem": state.authority.certificate_pem.decode(),
            "not_after": held.not_after.isoformat(),
            "renew_after": identity.renew_after().isoformat(),
        }
