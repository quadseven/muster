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
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import NameOID

from muster.ca import Authority
from muster.proof import Proofs, Verdict, payload_digest, signing_message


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


_DEFAULT_METHOD = "POST"
_DEFAULT_PATH = "/v1/auth/verify"
_EMPTY_DIGEST = payload_digest({})


def _sign(
    key,
    nonce: str,
    method: str = _DEFAULT_METHOD,
    path: str = _DEFAULT_PATH,
    digest: str = _EMPTY_DIGEST,
) -> bytes:
    message = signing_message(nonce, method, path, digest)
    return key.sign(message, ec.ECDSA(hashes.SHA256()))


def _verify(
    proofs: Proofs,
    nonce: str,
    signature: bytes,
    cert_pem: bytes,
    method: str = _DEFAULT_METHOD,
    path: str = _DEFAULT_PATH,
    digest: str = _EMPTY_DIGEST,
    proof_version: int | None = 2,
) -> Verdict:
    return proofs.verify(
        nonce,
        signature,
        cert_pem,
        method=method,
        path=path,
        payload_sha256=digest,
        proof_version=proof_version,
    )


# ---- the happy path ------------------------------------------------------


def test_an_enrolled_device_proves_possession(proofs, ca):
    key, cert_pem = _enrolled(ca)
    challenge = proofs.challenge()
    assert _verify(proofs, challenge.nonce, _sign(key, challenge.nonce), cert_pem) is Verdict.OK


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

    assert _verify(proofs, challenge.nonce, signature, cert_pem) is Verdict.OK
    assert _verify(proofs, challenge.nonce, signature, cert_pem) is Verdict.NO_SUCH_NONCE


def test_a_failed_attempt_also_consumes_the_nonce(proofs, ca):
    """Otherwise one challenge can be ground against indefinitely, which is the
    entire value of a nonce gone."""
    _key, cert_pem = _enrolled(ca)
    challenge = proofs.challenge()

    assert _verify(proofs, challenge.nonce, b"rubbish", cert_pem) is Verdict.BAD_SIGNATURE
    assert _verify(proofs, challenge.nonce, b"rubbish", cert_pem) is Verdict.NO_SUCH_NONCE


def test_bound_proof_rejects_wrong_path_method_or_payload_digest(proofs, ca):
    """A v2 proof binds method, path, nonce, and canonical payload digest."""
    key, cert_pem = _enrolled(ca)
    digest = payload_digest({"name": "wallpaper.png"})
    other_digest = payload_digest({"name": "other.apk"})

    cases = [
        ("POST", "/v1/device/config", digest),
        ("GET", "/v1/auth/verify", digest),
        ("POST", "/v1/auth/verify", other_digest),
    ]
    for method, path, checked_digest in cases:
        challenge = proofs.challenge()
        sig = _sign(key, challenge.nonce, "POST", "/v1/auth/verify", digest)
        verdict = _verify(
            proofs, challenge.nonce, sig, cert_pem, method, path, checked_digest
        )
        assert verdict is Verdict.BAD_SIGNATURE
        # Failed verification consumes the nonce.
        replay = _verify(
            proofs, challenge.nonce, sig, cert_pem, "POST", "/v1/auth/verify", digest
        )
        assert replay is Verdict.NO_SUCH_NONCE


def test_bound_proof_rejects_missing_binding_or_unknown_version(proofs, ca):
    """Missing binding fields or unsupported proof_version fail closed."""
    key, cert_pem = _enrolled(ca)
    for kwargs in (
        {"method": None, "path": "/v1/auth/verify", "payload_sha256": _EMPTY_DIGEST, "proof_version": 2},
        {"method": "POST", "path": None, "payload_sha256": _EMPTY_DIGEST, "proof_version": 2},
        {"method": "POST", "path": "/v1/auth/verify", "payload_sha256": None, "proof_version": 2},
        {"method": "POST", "path": "/v1/auth/verify", "payload_sha256": _EMPTY_DIGEST, "proof_version": 3},
        {"method": "POST", "path": "/v1/auth/verify", "payload_sha256": _EMPTY_DIGEST, "proof_version": None},
    ):
        challenge = proofs.challenge()
        sig = _sign(key, challenge.nonce)
        assert proofs.verify(challenge.nonce, sig, cert_pem, **kwargs) is Verdict.BAD_SIGNATURE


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
    """FastAPI runs the proof routes on a thread pool, and the challenge route
    sweeps and then issues on every request, so two of them overlap whenever
    two devices check in together. Concurrent issues, sweeps, and capacity
    refusals must never corrupt the store or raise unexpected errors."""
    import threading
    import time

    from muster.kith import MemoryRecords
    from muster.proof import ChallengesFull

    proofs = Proofs(
        clock=time.monotonic,
        ca_certificate=x509.load_pem_x509_certificate(ca.certificate_pem),
        store=MemoryRecords(max_challenges=200),
    )
    for _ in range(100):
        proofs.challenge(ttl_s=0.01)

    errors: list[BaseException] = []
    stop = threading.Event()

    def keep_issuing():
        while not stop.is_set():
            try:
                proofs.challenge(ttl_s=0.01)
            except ChallengesFull:
                pass
            except BaseException as exc:  # noqa: BLE001 - the failure under test
                errors.append(exc)
                stop.set()

    def keep_sweeping():
        while not stop.is_set():
            try:
                proofs.sweep()
            except BaseException as exc:  # noqa: BLE001 - the failure under test
                errors.append(exc)
                stop.set()

    threads = [threading.Thread(target=keep_issuing) for _ in range(4)]
    threads.append(threading.Thread(target=keep_sweeping))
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
            out.append(_verify(replica, nonce, signed, cert_pem))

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


def test_challenge_cap_enforced_and_recovers_after_consumption_or_expiry(clock, ca):
    """Active challenges are capped, and capacity recovers when a challenge is
    consumed or expires without requiring a separate manual sweep."""
    from muster.kith import MemoryRecords
    from muster.proof import ChallengesFull, NONCE_TTL_S

    proofs = Proofs(
        clock=clock,
        ca_certificate=x509.load_pem_x509_certificate(ca.certificate_pem),
        store=MemoryRecords(max_challenges=3),
    )
    key, cert_pem = _enrolled(ca)

    first = proofs.challenge()
    proofs.challenge()
    proofs.challenge()

    with pytest.raises(ChallengesFull):
        proofs.challenge()

    # Consuming one nonce frees a slot immediately.
    assert _verify(proofs, first.nonce, _sign(key, first.nonce), cert_pem) is Verdict.OK
    proofs.challenge()
    with pytest.raises(ChallengesFull):
        proofs.challenge()

    # Expiring active nonces frees capacity on the next challenge() call.
    clock.advance(NONCE_TTL_S + 1.0)
    fresh = proofs.challenge()
    assert fresh.nonce in proofs.challenges
    assert len(proofs.challenges) == 1


def test_max_active_challenges_from_env():
    from muster.proof import MAX_ACTIVE_CHALLENGES, max_active_challenges_from_env

    assert max_active_challenges_from_env({}) == MAX_ACTIVE_CHALLENGES
    assert max_active_challenges_from_env({"MUSTER_MAX_ACTIVE_CHALLENGES": "  "}) == MAX_ACTIVE_CHALLENGES
    assert max_active_challenges_from_env({"MUSTER_MAX_ACTIVE_CHALLENGES": " 256 "}) == 256

    for bad in ("0", "-10", "abc", "12.5"):
        with pytest.raises(RuntimeError, match="MUSTER_MAX_ACTIVE_CHALLENGES"):
            max_active_challenges_from_env({"MUSTER_MAX_ACTIVE_CHALLENGES": bad})


# ---- certificate profile, key type, and validity window ------------------


def _ca_pair(now: dt.datetime):
    """Build a P-256 CA key and certificate directly for signing custom test certs."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "profile test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return ca_key, ca_cert


def _device_extensions() -> list[tuple[x509.ExtensionType, bool]]:
    return [
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            True,
        ),
        (x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), True),
    ]


def _sign_custom_cert(
    ca_key,
    ca_cert: x509.Certificate,
    public_key,
    *,
    not_before: dt.datetime,
    not_after: dt.datetime,
    extensions: list[tuple[x509.ExtensionType, bool]],
) -> bytes:
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")]))
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    for ext, critical in extensions:
        builder = builder.add_extension(ext, critical=critical)
    return builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def test_ca_certificate_is_refused_as_device_proof(clock):
    now = dt.datetime.fromtimestamp(clock(), dt.timezone.utc)
    ca_key, ca_cert = _ca_pair(now)
    proofs = Proofs(clock=clock, ca_certificate=ca_cert)

    sub_ca_key = ec.generate_private_key(ec.SECP256R1())
    sub_ca_pem = _sign_custom_cert(
        ca_key,
        ca_cert,
        sub_ca_key.public_key(),
        not_before=now - dt.timedelta(hours=1),
        not_after=now + dt.timedelta(days=30),
        extensions=[
            (x509.BasicConstraints(ca=True, path_length=0), True),
            (
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True, crl_sign=True,
                    encipher_only=False, decipher_only=False,
                ),
                True,
            ),
            (x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), True),
        ],
    )
    challenge = proofs.challenge()
    assert _verify(proofs, challenge.nonce, _sign(sub_ca_key, challenge.nonce), sub_ca_pem) is Verdict.CERT_NOT_OURS


def test_server_auth_only_cert_without_digital_signature_is_refused(clock):
    now = dt.datetime.fromtimestamp(clock(), dt.timezone.utc)
    ca_key, ca_cert = _ca_pair(now)
    proofs = Proofs(clock=clock, ca_certificate=ca_cert)

    key = ec.generate_private_key(ec.SECP256R1())
    cert_pem = _sign_custom_cert(
        ca_key,
        ca_cert,
        key.public_key(),
        not_before=now - dt.timedelta(hours=1),
        not_after=now + dt.timedelta(days=30),
        extensions=[
            (x509.BasicConstraints(ca=False, path_length=None), True),
            (
                x509.KeyUsage(
                    digital_signature=False, content_commitment=False,
                    key_encipherment=True, data_encipherment=False,
                    key_agreement=False, key_cert_sign=False, crl_sign=False,
                    encipher_only=False, decipher_only=False,
                ),
                True,
            ),
            (x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), True),
        ],
    )
    challenge = proofs.challenge()
    assert _verify(proofs, challenge.nonce, _sign(key, challenge.nonce), cert_pem) is Verdict.CERT_NOT_OURS


@pytest.mark.parametrize("omitted_index", [0, 1, 2])
def test_cert_missing_required_extension_is_refused(clock, omitted_index):
    now = dt.datetime.fromtimestamp(clock(), dt.timezone.utc)
    ca_key, ca_cert = _ca_pair(now)
    proofs = Proofs(clock=clock, ca_certificate=ca_cert)

    key = ec.generate_private_key(ec.SECP256R1())
    extensions = [ext for i, ext in enumerate(_device_extensions()) if i != omitted_index]
    cert_pem = _sign_custom_cert(
        ca_key,
        ca_cert,
        key.public_key(),
        not_before=now - dt.timedelta(hours=1),
        not_after=now + dt.timedelta(days=30),
        extensions=extensions,
    )
    challenge = proofs.challenge()
    assert _verify(proofs, challenge.nonce, _sign(key, challenge.nonce), cert_pem) is Verdict.CERT_NOT_OURS


def test_non_p256_ec_cert_is_refused(clock):
    now = dt.datetime.fromtimestamp(clock(), dt.timezone.utc)
    ca_key, ca_cert = _ca_pair(now)
    proofs = Proofs(clock=clock, ca_certificate=ca_cert)

    weak_key = ec.generate_private_key(ec.SECP192R1())
    cert_pem = _sign_custom_cert(
        ca_key,
        ca_cert,
        weak_key.public_key(),
        not_before=now - dt.timedelta(hours=1),
        not_after=now + dt.timedelta(days=30),
        extensions=_device_extensions(),
    )
    challenge = proofs.challenge()
    assert _verify(proofs, challenge.nonce, _sign(weak_key, challenge.nonce), cert_pem) is Verdict.CERT_NOT_OURS


def test_rsa_and_ed25519_certs_return_cert_not_ours_without_type_error(clock):
    now = dt.datetime.fromtimestamp(clock(), dt.timezone.utc)
    ca_key, ca_cert = _ca_pair(now)
    proofs = Proofs(clock=clock, ca_certificate=ca_cert)

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = _sign_custom_cert(
        ca_key,
        ca_cert,
        rsa_key.public_key(),
        not_before=now - dt.timedelta(hours=1),
        not_after=now + dt.timedelta(days=30),
        extensions=_device_extensions(),
    )
    rsa_challenge = proofs.challenge()
    rsa_msg = signing_message(rsa_challenge.nonce, _DEFAULT_METHOD, _DEFAULT_PATH, _EMPTY_DIGEST)
    rsa_sig = rsa_key.sign(rsa_msg, padding.PKCS1v15(), hashes.SHA256())
    assert _verify(proofs, rsa_challenge.nonce, rsa_sig, rsa_pem) is Verdict.CERT_NOT_OURS

    ed_key = ed25519.Ed25519PrivateKey.generate()
    ed_pem = _sign_custom_cert(
        ca_key,
        ca_cert,
        ed_key.public_key(),
        not_before=now - dt.timedelta(hours=1),
        not_after=now + dt.timedelta(days=30),
        extensions=_device_extensions(),
    )
    ed_challenge = proofs.challenge()
    ed_msg = signing_message(ed_challenge.nonce, _DEFAULT_METHOD, _DEFAULT_PATH, _EMPTY_DIGEST)
    ed_sig = ed_key.sign(ed_msg)
    assert _verify(proofs, ed_challenge.nonce, ed_sig, ed_pem) is Verdict.CERT_NOT_OURS


def test_future_dated_certificate_is_refused_as_expired(clock):
    now = dt.datetime.fromtimestamp(clock(), dt.timezone.utc)
    ca_key, ca_cert = _ca_pair(now)
    proofs = Proofs(clock=clock, ca_certificate=ca_cert)

    key = ec.generate_private_key(ec.SECP256R1())
    future_pem = _sign_custom_cert(
        ca_key,
        ca_cert,
        key.public_key(),
        not_before=now + dt.timedelta(hours=1),
        not_after=now + dt.timedelta(days=90),
        extensions=_device_extensions(),
    )
    challenge = proofs.challenge()
    assert _verify(proofs, challenge.nonce, _sign(key, challenge.nonce), future_pem) is Verdict.CERT_EXPIRED
