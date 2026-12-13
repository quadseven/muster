"""Proving possession of an issued key, and every way the proof fails.

The three that carry the security are `a_nonce_cannot_be_replayed`,
`a_self_signed_certificate_is_refused`, and `a_signature_over_a_different_nonce
_is_refused`. Between them they say: you cannot reuse an answer, you cannot
bring your own certificate, and you cannot answer a question nobody asked.
"""
from __future__ import annotations

import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from muster.ca import Authority
from muster.proof import Proofs, Verdict


class Clock:
    def __init__(self, t: float = 1_700_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def ca(clock):
    return Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime.fromtimestamp(clock(), dt.timezone.utc),
    )


@pytest.fixture()
def proofs(clock, ca):
    return Proofs(
        clock=clock,
        ca_certificate=x509.load_pem_x509_certificate(ca.certificate_pem),
    )


def _enrolled(ca, name="pixel-6a-new", valid_days=90):
    """A device with a key and a certificate muster issued to it."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "whatever")]))
        .sign(key, hashes.SHA256())
    )
    identity = ca.issue(
        csr.public_bytes(serialization.Encoding.DER), name, valid_days=valid_days
    )
    return key, identity.certificate_pem


def _sign(key, nonce: str) -> bytes:
    return key.sign(nonce.encode(), ec.ECDSA(hashes.SHA256()))


# ---- the happy path ------------------------------------------------------


def test_an_enrolled_device_proves_possession(proofs, ca):
    key, cert_pem = _enrolled(ca)
    challenge = proofs.challenge()
    assert proofs.verify(challenge.nonce, _sign(key, challenge.nonce), cert_pem) is Verdict.OK


def test_the_nonce_is_unguessable_and_unique(proofs):
    seen = {proofs.challenge().nonce for _ in range(50)}
    assert len(seen) == 50
    assert all(len(n) > 40 for n in seen)


# ---- the three that carry the security -----------------------------------


def test_a_nonce_cannot_be_replayed(proofs, ca):
    """Consumed on every path, success included. A signature observed on the
    wire must be worth nothing the second time."""
    key, cert_pem = _enrolled(ca)
    challenge = proofs.challenge()
    signature = _sign(key, challenge.nonce)

    assert proofs.verify(challenge.nonce, signature, cert_pem) is Verdict.OK
    assert proofs.verify(challenge.nonce, signature, cert_pem) is Verdict.NO_SUCH_NONCE


def test_a_failed_attempt_also_consumes_the_nonce(proofs, ca):
    """Otherwise one challenge can be ground against indefinitely, which is the
    entire value of a nonce gone."""
    _key, cert_pem = _enrolled(ca)
    challenge = proofs.challenge()

    assert proofs.verify(challenge.nonce, b"rubbish", cert_pem) is Verdict.BAD_SIGNATURE
    assert proofs.verify(challenge.nonce, b"rubbish", cert_pem) is Verdict.NO_SUCH_NONCE


def test_a_self_signed_certificate_is_refused(proofs):
    """Holding a key and signing correctly proves possession of A key - not that
    muster ever vouched for it. Without this the whole ceremony is decorative."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pixel-6a-new")])
    now = dt.datetime.now(dt.timezone.utc)
    impostor = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=90))
        .sign(key, hashes.SHA256())
    ).public_bytes(serialization.Encoding.PEM)

    challenge = proofs.challenge()
    assert proofs.verify(
        challenge.nonce, _sign(key, challenge.nonce), impostor
    ) is Verdict.CERT_NOT_OURS


def test_a_certificate_claiming_our_issuer_name_is_still_refused(proofs, ca):
    """An issuer name is a STRING. An attacker puts ours in their own
    self-signed certificate; only the signature says otherwise."""
    key = ec.generate_private_key(ec.SECP256R1())
    ours = x509.load_pem_x509_certificate(ca.certificate_pem).subject
    now = dt.datetime.now(dt.timezone.utc)
    forged = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pixel")]))
        .issuer_name(ours)                      # claims to be issued by muster
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=90))
        .sign(key, hashes.SHA256())             # but signed by itself
    ).public_bytes(serialization.Encoding.PEM)

    challenge = proofs.challenge()
    assert proofs.verify(
        challenge.nonce, _sign(key, challenge.nonce), forged
    ) is Verdict.CERT_NOT_OURS


def test_a_signature_over_a_different_nonce_is_refused(proofs, ca):
    """Answering a question nobody asked. This is what stops a signature
    captured from one exchange being presented in another."""
    key, cert_pem = _enrolled(ca)
    asked = proofs.challenge()
    other = proofs.challenge()
    assert proofs.verify(asked.nonce, _sign(key, other.nonce), cert_pem) is Verdict.BAD_SIGNATURE


def test_a_signature_from_a_different_key_is_refused(proofs, ca):
    _key, cert_pem = _enrolled(ca)
    someone_else = ec.generate_private_key(ec.SECP256R1())
    challenge = proofs.challenge()
    assert proofs.verify(
        challenge.nonce, _sign(someone_else, challenge.nonce), cert_pem
    ) is Verdict.BAD_SIGNATURE


# ---- time ----------------------------------------------------------------


def test_an_expired_nonce_is_refused(proofs, ca):
    key, cert_pem = _enrolled(ca)
    challenge = proofs.challenge(ttl_s=120.0)
    proofs.clock.advance(120.0)
    assert proofs.verify(challenge.nonce, _sign(key, challenge.nonce), cert_pem) is Verdict.NONCE_EXPIRED


def test_a_lapsed_certificate_is_refused(proofs, ca):
    """Not renewing IS the revocation mechanism (CONTEXT.md), so this is not an
    edge case - it is the mechanism, and it has to be enforced where the
    certificate is USED or it is not enforced anywhere."""
    key, cert_pem = _enrolled(ca, valid_days=90)
    proofs.clock.advance(91 * 86_400)
    challenge = proofs.challenge()
    assert proofs.verify(challenge.nonce, _sign(key, challenge.nonce), cert_pem) is Verdict.CERT_EXPIRED


def test_an_unknown_nonce_is_refused(proofs, ca):
    key, cert_pem = _enrolled(ca)
    assert proofs.verify("never-issued", _sign(key, "never-issued"), cert_pem) is Verdict.NO_SUCH_NONCE


def test_garbage_where_a_certificate_should_be(proofs, ca):
    key, _cert = _enrolled(ca)
    challenge = proofs.challenge()
    assert proofs.verify(
        challenge.nonce, _sign(key, challenge.nonce), b"not a certificate"
    ) is Verdict.CERT_UNREADABLE


def test_sweep_drops_expired_challenges_only(proofs):
    old = proofs.challenge(ttl_s=120.0)
    proofs.clock.advance(121.0)
    fresh = proofs.challenge(ttl_s=120.0)

    assert proofs.sweep() == 1
    assert old.nonce not in proofs.challenges
    assert fresh.nonce in proofs.challenges


def test_every_verdict_is_one_verify_can_return():
    """muster#230 item 11. The nonce is popped before anything else is read,
    so a replay answers no-such-nonce and a `nonce-used` verdict could never
    be produced. A verdict nothing returns is a status map entry, a 409, and
    a metric tag describing a path that does not exist."""
    assert {verdict.value for verdict in Verdict} == {
        "ok",
        "no-such-nonce",
        "nonce-expired",
        "bad-signature",
        "cert-expired",
        "cert-unreadable",
        "cert-not-ours",
    }


def test_concurrent_challenges_and_sweeps_do_not_collide(ca):
    """muster#270. FastAPI runs the proof routes on a thread pool, and the
    challenge route sweeps and then issues on every request, so two of them
    overlap whenever two devices check in together. `sweep` walked the dict
    while another thread inserted into it, and the walk raised
    `dictionary changed size during iteration`: a 500 to a device asking for a
    nonce. Many outstanding challenges make each walk long, which is the case
    a stranger calling the open route in a loop creates."""
    import threading
    import time

    proofs = Proofs(
        clock=time.monotonic,
        ca_certificate=x509.load_pem_x509_certificate(ca.certificate_pem),
    )
    for _ in range(20_000):
        proofs.challenge()

    errors: list[BaseException] = []
    stop = threading.Event()

    def keep_going(step):
        while not stop.is_set():
            try:
                step()
            except BaseException as exc:  # noqa: BLE001 - the failure under test
                errors.append(exc)
                stop.set()

    # Four requests issuing while one sweeps, which is `POST
    # /v1/auth/challenge` (sweep, then issue) with the steps of overlapping
    # requests landing on each other.
    threads = [threading.Thread(target=keep_going, args=(proofs.challenge,))
               for _ in range(4)]
    threads.append(threading.Thread(target=keep_going, args=(proofs.sweep,)))
    for thread in threads:
        thread.start()
    stop.wait(0.5)
    stop.set()
    for thread in threads:
        thread.join()

    assert errors == []


# ---- one store, several replicas (muster#274) ------------------------------


def test_a_nonce_is_spent_once_when_two_instances_verify_it_together(ca):
    """Two replicas over one store, handed the same answer at the same moment:
    exactly one says OK and the other NO_SUCH_NONCE. A take that read and then
    deleted in two steps would let both through, which is a replayed proof."""
    import threading

    from muster.kith import MemoryRecords

    records = MemoryRecords()
    issuer = x509.load_pem_x509_certificate(ca.certificate_pem)
    clock = Clock()
    replicas = [
        Proofs(clock=clock, ca_certificate=issuer, store=records) for _ in range(2)
    ]
    key, cert_pem = _enrolled(ca)

    for _ in range(50):
        challenge = replicas[0].challenge()
        signature = _sign(key, challenge.nonce)
        start = threading.Barrier(len(replicas))
        verdicts: list[Verdict] = []

        def answer(
            replica, nonce=challenge.nonce, signed=signature, gate=start, out=verdicts
        ):
            gate.wait()
            out.append(replica.verify(nonce, signed, cert_pem))

        threads = [threading.Thread(target=answer, args=(r,)) for r in replicas]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert sorted(v.value for v in verdicts) == ["no-such-nonce", "ok"]


def test_a_store_that_cannot_answer_is_never_a_verdict(ca):
    """A driver error out of the store is ChallengesUnreachable, which the
    routes answer 503. Returning NO_SUCH_NONCE instead would blame the device
    for the server's outage."""
    from muster.kith import MemoryRecords
    from muster.proof import ChallengesUnreachable

    class Gone(MemoryRecords):
        def take_challenge(self, nonce):
            raise OSError("server closed the connection unexpectedly")

        put_challenge = sweep_challenges = take_challenge

    proofs = Proofs(
        clock=Clock(),
        ca_certificate=x509.load_pem_x509_certificate(ca.certificate_pem),
        store=Gone(),
    )
    for step in (proofs.challenge, proofs.sweep):
        with pytest.raises(ChallengesUnreachable):
            step()
    with pytest.raises(ChallengesUnreachable):
        proofs.verify("nonce", b"signature", ca.certificate_pem)
