"""Prove possession of an issued key, over a connection that strips client certs.

WHY THIS EXISTS INSTEAD OF mTLS (muster#1). Two independent walls:

  * Cloudflare only accepts a custom CA for client-certificate validation on
    ENTERPRISE accounts. This deployment is on a Free plan.
  * Even on Enterprise it would not reach us. Cloudflare Tunnel opens a NEW
    connection to the origin, so a certificate presented at the edge never gets
    to the pod. The application would be trusting headers a proxy wrote, which
    is a different trust model wearing mTLS's clothes.

So possession is proven at the APPLICATION layer: muster issues a nonce, the
device signs it with the key in its Android Keystore, and muster verifies the
signature against the certificate it issued to that device. The proof then
survives Cloudflare, tunnels, and anything else in the path, because it never
depended on the transport.

THE THREE THINGS THAT MAKE IT A PROOF RATHER THAN A RITUAL:

  1. The nonce is SERVER-ISSUED. A client-chosen challenge is not a challenge -
     an attacker replays one they already have a signature for.
  2. It is SINGLE USE. Verified once, consumed, whatever the outcome. A nonce
     that survives a failed attempt is one an attacker can grind against.
  3. It EXPIRES. Bounded replay window if a signature is ever observed.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import secrets
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography import x509

from .ca import validate_ca_chain

# Long enough for a phone on a slow link to sign and come back, short enough
# that an observed signature is worthless by the time anyone could use it.
NONCE_TTL_S = 120.0

# 256 bits. The nonce is not a secret - it goes out in the clear - but it must
# be unguessable, or an attacker precomputes signatures for likely values.
NONCE_BYTES = 32

# Upper bound on active unexpired challenges held in the store at once. Because
# POST /v1/auth/challenge is unauthenticated by design, an open cap lets a
# burst grow process memory or the database table without limit within the
# nonce TTL window.
MAX_ACTIVE_CHALLENGES = 1024

# Keys that carry the proof envelope itself rather than the request payload.
# Stripped before computing the canonical payload digest so the client and
# server hash the exact same domain fields.
PROOF_ENV_KEYS = frozenset({"nonce", "signature_b64", "certificate_pem", "proof_version"})


def payload_digest(body: dict[str, object]) -> str:
    """Lowercase hex SHA-256 of the canonical JSON payload minus proof keys."""
    stripped = {k: v for k, v in body.items() if k not in PROOF_ENV_KEYS}
    canonical = json.dumps(
        stripped, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def signing_message(
    nonce: str, method: str, path: str, payload_sha256: str
) -> bytes:
    """The v2 bound proof message signed by a device key."""
    return (
        f"muster-proof-v2\n{method.upper()}\n{path}\n{nonce}\n{payload_sha256}"
    ).encode("utf-8")


def max_active_challenges_from_env(env: dict[str, str] | None = None) -> int:
    """Read the active challenge cap from MUSTER_MAX_ACTIVE_CHALLENGES."""
    source = os.environ if env is None else env
    raw = source.get("MUSTER_MAX_ACTIVE_CHALLENGES", "").strip()
    if not raw:
        return MAX_ACTIVE_CHALLENGES
    try:
        value = int(raw)
    except ValueError:
        raise RuntimeError(
            f"MUSTER_MAX_ACTIVE_CHALLENGES must be a positive integer, got {raw!r}."
        ) from None
    if value < 1:
        raise RuntimeError(
            f"MUSTER_MAX_ACTIVE_CHALLENGES must be a positive integer, got {raw!r}."
        )
    return value

# Every nonce `challenge` issues is `secrets.token_urlsafe`, so this alphabet is
# the whole of what one can contain (muster#290). Anything else was never issued
# and is refused before the store is asked: the nonce arrives on an open route,
# and a NUL byte handed to the store is a statement Postgres refuses, which
# `_call` would report as the store being unreachable. The length bound is
# generous over the 43 characters `NONCE_BYTES` gives.
_ISSUABLE_NONCE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")


class Verdict(str, Enum):
    OK = "ok"
    NO_SUCH_NONCE = "no-such-nonce"
    NONCE_EXPIRED = "nonce-expired"
    # No NONCE_USED (muster#230). `verify` pops the nonce before reading it,
    # so a replay is NO_SUCH_NONCE and a "used" verdict was unreachable.
    BAD_SIGNATURE = "bad-signature"
    CERT_EXPIRED = "cert-expired"
    CERT_UNREADABLE = "cert-unreadable"
    CERT_NOT_OURS = "cert-not-ours"


@dataclass
class Challenge:
    nonce: str
    issued_at: float
    ttl_s: float

    def expired_at(self, now: float) -> bool:
        return now - self.issued_at >= self.ttl_s


class ChallengesUnreachable(Exception):
    """The shared challenge store could not be read or written.

    NOT "there is no such nonce". A challenge issued into one replica's memory
    because the store did not answer is a nonce every other replica refuses,
    so the device's next request fails with a verdict that blames the device.
    The routes answer this with a 503 and an instruction to retry, the same
    rule the kith and the ceremony follow: reads raise, never lie.
    """


class ProofConfigurationError(Exception):
    """The server's CA chain configuration is invalid, so proofs cannot be verified.

    NOT a verdict on the device's certificate. If `ca_chain` is empty, does not
    start with the configured issuer, or fails chain validation, returning
    CERT_NOT_OURS would blame the device for a server configuration fault.
    Routes answer this with HTTP 503 so operators inspect the server CA chain.
    """


class ChallengesFull(Exception):
    """The challenge store has reached its active unexpired challenge cap.

    Distinct from `ChallengesUnreachable`: the store is healthy, but refusing
    new nonces until existing ones expire or are consumed. The challenge route
    maps this to HTTP 429 with a Retry-After header.
    """


class ChallengeStore(Protocol):
    """Where outstanding challenges live (muster#274).

    Two implementations, in muster/kith.py: memory (tests, and running without
    a database) and Postgres (the estate's database, beside the kith and the
    ceremony tables). Every replica talks to the SAME store, so a nonce issued
    by one replica can be answered on any other.

    `take_challenge` is one atomic step, not a read and then a delete: it is
    what keeps a nonce single use when two replicas are handed the same answer
    at the same moment. Exactly one of them gets the challenge back.
    """

    def put_challenge(self, challenge: Challenge) -> None:
        """Store a freshly issued challenge."""
        ...

    def take_challenge(self, nonce: str) -> Challenge | None:
        """Remove and return the challenge under a nonce, in one step. None if
        there is none, including when another replica already took it."""
        ...

    def sweep_challenges(self, now: float) -> int:
        """Delete every expired challenge; how many went. One pass over the
        shared store, so replicas sweeping together count each one once."""
        ...

    def list_challenges(self) -> list[Challenge]:
        """Every challenge currently stored."""
        ...


def _default_store() -> ChallengeStore:
    """One in-process store, for tests and for running without a database.

    Imported here rather than at module scope because muster/kith.py imports
    this module for `Challenge`; the two must not import each other at module
    level.
    """
    from muster.kith import MemoryRecords  # noqa: PLC0415

    return MemoryRecords()


def _has_device_profile(cert: x509.Certificate) -> bool:
    """True when `cert` carries the X.509 device profile and P-256 key issued by Authority."""
    try:
        constraints = cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        eku = cert.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value
    except (x509.ExtensionNotFound, x509.DuplicateExtension):
        return False
    if constraints.ca or not usage.digital_signature:
        return False
    if x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
        return False
    public_key = cert.public_key()
    return isinstance(public_key, ec.EllipticCurvePublicKey) and isinstance(
        public_key.curve, ec.SECP256R1
    )


@dataclass
class Proofs:
    """Issues challenges and checks the answers.

    `clock` injected: every rule here is about time, and a test that cannot move
    time can only ever assert the happy path.

    `store` is where outstanding challenges live (muster#274). They used to be
    a dict on this object, so a nonce belonged to the process that issued it
    and a second replica answered every nonce it had not issued with
    NO_SUCH_NONCE. In production the store is the same database the kith and
    the ceremony use; the default is one in-memory store, for tests and for
    running without a database.
    """

    clock: object
    ca_certificate: x509.Certificate
    ca_chain: tuple[x509.Certificate, ...] = ()
    # Locking lives in the store: both the memory store and PostgresRecords
    # serialize access with their own internal locks so concurrent callers
    # never share an unsynchronized structure or database connection.
    store: ChallengeStore = field(default_factory=_default_store)
    allow_legacy_unbound: bool = False
    _validated_ca_key: tuple[x509.Certificate, tuple[x509.Certificate, ...]] | None = (
        field(default=None, init=False, repr=False, compare=False)
    )

    def __post_init__(self) -> None:
        if not self.ca_chain:
            self.ca_chain = (self.ca_certificate,)
        if self.ca_chain[0] != self.ca_certificate:
            raise ValueError("proof CA chain must start with the device issuer")
        validate_ca_chain(self.ca_chain)
        if isinstance(self.ca_chain, tuple):
            self._validated_ca_key = (self.ca_certificate, self.ca_chain)

    def _now(self) -> float:
        return self.clock()  # type: ignore[operator]

    def _call(self, fn, *args):
        """A store call, with a store failure turned into a refusal.

        The store's own errors name drivers and hosts that must not reach an
        HTTP response; they become `ChallengesUnreachable`, which the routes
        answer with a 503 and the instruction to retry.
        """
        try:
            return fn(*args)
        except (ChallengesUnreachable, ChallengesFull):
            raise
        except Exception as exc:
            raise ChallengesUnreachable(
                "the challenge store is unreachable; retry"
            ) from exc

    @property
    def challenges(self) -> dict[str, Challenge]:
        """The outstanding challenges, by nonce. A snapshot of the store, not
        state: nothing challenge-shaped lives on this object (muster#274)."""
        return {c.nonce: c for c in self._call(self.store.list_challenges)}

    def challenge(self, ttl_s: float = NONCE_TTL_S) -> Challenge:
        nonce = secrets.token_urlsafe(NONCE_BYTES)
        entry = Challenge(nonce=nonce, issued_at=self._now(), ttl_s=ttl_s)
        self._call(self.store.put_challenge, entry)
        return entry

    def _signed_message(
        self,
        nonce: str,
        method: str | None,
        path: str | None,
        payload_sha256: str | None,
        proof_version: int | None,
    ) -> bytes | None:
        """Select the expected signed bytes for the proof version, or None if invalid."""
        if type(proof_version) is int and proof_version == 2:
            if not method or not path or not payload_sha256:
                return None
            return signing_message(nonce, method, path, payload_sha256)
        if proof_version is None and self.allow_legacy_unbound:
            return nonce.encode()
        return None

    def _validate_configured_chain(
        self, now: dt.datetime
    ) -> tuple[x509.Certificate, ...]:
        # Proofs is mutable for compatibility with its in-memory test and
        # service setup. Snapshot and revalidate its configured path whenever
        # ca_certificate or ca_chain changes (or ca_chain is not an immutable
        # tuple), so replacing a parent after construction cannot make an
        # issuer certificate trusted by name alone.
        ca_certificate = self.ca_certificate
        ca_chain = self.ca_chain
        if not ca_chain or ca_chain[0] != ca_certificate:
            raise ProofConfigurationError(
                "proof CA chain is invalid; check the server CA configuration"
            )
        is_tuple = isinstance(ca_chain, tuple)
        if is_tuple and (ca_certificate, ca_chain) == self._validated_ca_key:
            for ca_cert in ca_chain:
                if not (
                    ca_cert.not_valid_before_utc <= now < ca_cert.not_valid_after_utc
                ):
                    raise ProofConfigurationError(
                        "proof CA chain is invalid; check the server CA configuration"
                    )
            return ca_chain
        try:
            validate_ca_chain(ca_chain, now=now)
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise ProofConfigurationError(
                "proof CA chain is invalid; check the server CA configuration"
            ) from exc
        if is_tuple:
            self._validated_ca_key = (ca_certificate, ca_chain)
        return ca_chain

    def _is_issued_device_cert(
        self, cert: x509.Certificate, issuer: x509.Certificate
    ) -> bool:
        # Issued by US, checked with the library's own routine rather than a
        # hand-rolled issuer-plus-signature comparison. Comparing issuer names
        # alone proves nothing - a name is a string an attacker can put in their
        # own self-signed certificate - and hand-verifying the signature means
        # getting the hash algorithm out of the certificate, which is Optional
        # and would be a TypeError on the one input designed to be hostile.
        try:
            cert.verify_directly_issued_by(issuer)
        except (InvalidSignature, ValueError, TypeError):
            return False
        return _has_device_profile(cert)

    def verify(
        self,
        nonce: str,
        signature: bytes,
        certificate_pem: bytes | x509.Certificate,
        method: str | None = None,
        path: str | None = None,
        payload_sha256: str | None = None,
        proof_version: int | None = None,
    ) -> Verdict:
        """Did the holder of this certificate's key sign this nonce?

        The nonce is consumed on EVERY path out of here, including failures.
        Leaving it alive after a bad signature hands an attacker unlimited
        attempts against one challenge, which is the whole value of a nonce.

        Consumed in the SHARED store, in one step (muster#274), so a nonce
        answered on two replicas at once is OK on at most one of them. Raises
        `ChallengesUnreachable` when the store cannot answer: that is not a
        verdict on the device, and must not be reported as one.
        """
        if not _ISSUABLE_NONCE.match(nonce):
            # Never issued, so there is nothing to consume and nothing to ask.
            return Verdict.NO_SUCH_NONCE
        entry = self._call(self.store.take_challenge, nonce)
        if entry is None:
            return Verdict.NO_SUCH_NONCE
        if entry.expired_at(self._now()):
            return Verdict.NONCE_EXPIRED

        if isinstance(certificate_pem, x509.Certificate):
            cert = certificate_pem
        else:
            try:
                cert = x509.load_pem_x509_certificate(certificate_pem)
            except Exception:  # noqa: BLE001 - unparseable PEM is malformed input
                return Verdict.CERT_UNREADABLE

        now = dt.datetime.fromtimestamp(self._now(), dt.timezone.utc)
        ca_chain = self._validate_configured_chain(now)

        if not self._is_issued_device_cert(cert, ca_chain[0]):
            return Verdict.CERT_NOT_OURS

        if now < cert.not_valid_before_utc or now >= cert.not_valid_after_utc:
            # LAPSED is how revocation works here (CONTEXT.md), so this is not
            # an edge case - it is the mechanism, and it has to be enforced at
            # the point of use or it is not enforced at all.
            return Verdict.CERT_EXPIRED

        message = self._signed_message(
            nonce, method, path, payload_sha256, proof_version
        )
        if message is None:
            return Verdict.BAD_SIGNATURE

        try:
            cert.public_key().verify(
                signature, message, ec.ECDSA(hashes.SHA256())
            )
        except InvalidSignature:
            return Verdict.BAD_SIGNATURE

        return Verdict.OK

    def sweep(self) -> int:
        """Drop expired challenges. Returns how many went."""
        return self._call(self.store.sweep_challenges, self._now())
