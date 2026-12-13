from __future__ import annotations

import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from muster.ca import Authority, validate_ca_chain
from muster.proof import ProofConfigurationError, Proofs, Verdict, payload_digest, signing_message


NOW = dt.datetime(2026, 10, 28, 12, tzinfo=dt.timezone.utc)


class Clock:
    def __call__(self) -> float:
        return NOW.timestamp()


def _make_ca(
    name: str,
    issuer: x509.Certificate | None = None,
    issuer_key=None,
    path_length: int = 0,
    not_valid_before: dt.datetime | None = None,
    not_valid_after: dt.datetime | None = None,
):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer_name = issuer.subject if issuer else subject
    signer = issuer_key or key
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_valid_before or (NOW - dt.timedelta(days=1)))
        .not_valid_after(not_valid_after or (NOW + dt.timedelta(days=3650)))
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(signer, hashes.SHA256())
    )
    return key, cert


def _hierarchy(root_name: str):
    root_key, root = _make_ca(root_name, path_length=1)
    intermediate_key, intermediate = _make_ca(
        "muster intermediate", root, root_key, path_length=0
    )
    return Authority(
        intermediate_key,
        intermediate,
        clock=lambda: NOW,
        certificate_chain=(intermediate, root),
    ), intermediate, root


def _issue(authority: Authority):
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")]))
        .sign(key, hashes.SHA256())
    )
    identity = authority.issue(csr.public_bytes(serialization.Encoding.DER), "device")
    return key, identity.certificate_pem


def _sign(key, nonce: str) -> bytes:
    message = signing_message(nonce, "POST", "/v1/auth/verify", payload_digest({}))
    return key.sign(message, ec.ECDSA(hashes.SHA256()))


def _verify(proofs: Proofs, nonce: str, signature: bytes, cert_pem: bytes) -> Verdict:
    return proofs.verify(
        nonce,
        signature,
        cert_pem,
        method="POST",
        path="/v1/auth/verify",
        payload_sha256=payload_digest({}),
        proof_version=2,
    )


def test_authority_loads_and_publishes_the_intermediate_chain(tmp_path):
    authority, intermediate, root = _hierarchy("trusted root")
    key_path = tmp_path / "ca.key"
    cert_path = tmp_path / "ca-chain.pem"
    key_path.write_bytes(
        authority._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(
        intermediate.public_bytes(serialization.Encoding.PEM)
        + root.public_bytes(serialization.Encoding.PEM)
    )

    loaded = Authority.load(key_path, cert_path, clock=lambda: NOW)

    assert loaded.certificate_chain == (intermediate, root)
    assert loaded.certificate_pem == cert_path.read_bytes()
    key, leaf_pem = _issue(loaded)
    leaf = x509.load_pem_x509_certificate(leaf_pem)
    leaf.verify_directly_issued_by(intermediate)
    proofs = Proofs(
        clock=Clock(), ca_certificate=loaded.certificate_chain[0],
        ca_chain=loaded.certificate_chain,
    )
    challenge = proofs.challenge()
    assert _verify(
        proofs, challenge.nonce, _sign(key, challenge.nonce), leaf_pem
    ) is Verdict.OK


def test_authority_loads_a_legacy_self_signed_ca(tmp_path):
    legacy = Authority.create("legacy self-signed CA")
    key_path = tmp_path / "legacy.key"
    cert_path = tmp_path / "legacy.pem"
    key_path.write_bytes(
        legacy._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(legacy.certificate_pem)

    loaded = Authority.load(key_path, cert_path)

    assert len(loaded.certificate_chain) == 1
    loaded.certificate_chain[0].verify_directly_issued_by(loaded.certificate_chain[0])


def test_authority_rejects_an_intermediate_with_an_untrusted_parent(tmp_path):
    authority, intermediate, _trusted_root = _hierarchy("trusted root")
    _wrong_key, wrong_root = _make_ca("wrong root", path_length=1)
    key_path = tmp_path / "ca.key"
    cert_path = tmp_path / "ca-chain.pem"
    key_path.write_bytes(
        authority._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(
        intermediate.public_bytes(serialization.Encoding.PEM)
        + wrong_root.public_bytes(serialization.Encoding.PEM)
    )

    with pytest.raises(ValueError, match="certificate chain"):
        Authority.load(key_path, cert_path)


def test_proofs_accept_a_leaf_from_the_trusted_intermediate():
    authority, intermediate, root = _hierarchy("trusted root")
    proofs = Proofs(
        clock=Clock(), ca_certificate=intermediate,
        ca_chain=(intermediate, root),
    )
    key, leaf_pem = _issue(authority)
    challenge = proofs.challenge()

    assert _verify(proofs, challenge.nonce, _sign(key, challenge.nonce), leaf_pem) is Verdict.OK


def test_proofs_refuse_a_leaf_from_a_different_parent_with_the_same_name():
    trusted, intermediate, root = _hierarchy("trusted root")
    rogue, rogue_intermediate, _rogue_root = _hierarchy("different root")
    assert rogue_intermediate.subject == intermediate.subject
    proofs = Proofs(
        clock=Clock(), ca_certificate=intermediate,
        ca_chain=(intermediate, root),
    )
    key, leaf_pem = _issue(rogue)
    challenge = proofs.challenge()

    assert _verify(
        proofs, challenge.nonce, _sign(key, challenge.nonce), leaf_pem
    ) is Verdict.CERT_NOT_OURS


def test_proofs_reject_an_intermediate_with_an_untrusted_parent():
    _authority, intermediate, _trusted_root = _hierarchy("trusted root")
    _wrong_key, wrong_root = _make_ca("wrong root", path_length=1)

    with pytest.raises(ValueError, match="certificate chain"):
        Proofs(
            clock=Clock(),
            ca_certificate=intermediate,
            ca_chain=(intermediate, wrong_root),
        )


def test_proofs_refuse_a_leaf_when_its_intermediate_parent_is_untrusted():
    authority, intermediate, root = _hierarchy("trusted root")
    _wrong_key, wrong_root = _make_ca("wrong root", path_length=1)
    proofs = Proofs(
        clock=Clock(),
        ca_certificate=intermediate,
        ca_chain=(intermediate, root),
    )
    proofs.ca_chain = (intermediate, wrong_root)
    key, leaf_pem = _issue(authority)
    challenge = proofs.challenge()

    with pytest.raises(ProofConfigurationError, match="CA configuration"):
        _verify(proofs, challenge.nonce, _sign(key, challenge.nonce), leaf_pem)


@pytest.mark.parametrize(
    ("root_window", "intermediate_window"),
    [
        ((NOW - dt.timedelta(days=10), NOW - dt.timedelta(seconds=1)), None),
        ((NOW + dt.timedelta(seconds=1), NOW + dt.timedelta(days=10)), None),
        (None, (NOW - dt.timedelta(days=10), NOW - dt.timedelta(seconds=1))),
        (None, (NOW + dt.timedelta(seconds=1), NOW + dt.timedelta(days=10))),
    ],
)
def test_validate_ca_chain_and_proofs_reject_expired_or_not_yet_valid_ca(
    root_window, intermediate_window
):
    root_before, root_after = root_window or (None, None)
    int_before, int_after = intermediate_window or (None, None)
    root_key, root = _make_ca(
        "root CA",
        path_length=1,
        not_valid_before=root_before,
        not_valid_after=root_after,
    )
    intermediate_key, intermediate = _make_ca(
        "muster intermediate",
        root,
        root_key,
        path_length=0,
        not_valid_before=int_before,
        not_valid_after=int_after,
    )
    chain = (intermediate, root)

    # Construction-time structural validation (now=None) still succeeds.
    validate_ca_chain(chain)
    authority = Authority(
        intermediate_key,
        intermediate,
        clock=lambda: NOW,
        certificate_chain=chain,
    )
    proofs = Proofs(clock=Clock(), ca_certificate=intermediate, ca_chain=chain)

    with pytest.raises(ValueError, match="expired or not-yet-valid"):
        validate_ca_chain(chain, now=NOW)

    key, leaf_pem = _issue(authority)
    challenge = proofs.challenge()
    with pytest.raises(ProofConfigurationError, match="CA configuration"):
        _verify(proofs, challenge.nonce, _sign(key, challenge.nonce), leaf_pem)


def _count_validate_ca_chain(monkeypatch) -> list[tuple]:
    import muster.proof as proof_mod

    calls: list[tuple] = []
    real_validate = proof_mod.validate_ca_chain

    def wrapped(certificates, now=None):
        calls.append((certificates, now))
        return real_validate(certificates, now=now)

    monkeypatch.setattr(proof_mod, "validate_ca_chain", wrapped)
    return calls


def test_steady_state_proofs_verify_skips_validate_ca_chain_and_accepts_parsed_cert(
    monkeypatch,
):
    authority, intermediate, root = _hierarchy("trusted root")
    proofs = Proofs(
        clock=Clock(), ca_certificate=intermediate, ca_chain=(intermediate, root)
    )
    key, leaf_pem = _issue(authority)
    leaf_cert = x509.load_pem_x509_certificate(leaf_pem)

    ca_calls = _count_validate_ca_chain(monkeypatch)
    parse_calls = 0
    real_load = x509.load_pem_x509_certificate

    def counting_load(data):
        nonlocal parse_calls
        parse_calls += 1
        return real_load(data)

    monkeypatch.setattr(x509, "load_pem_x509_certificate", counting_load)

    first = proofs.challenge()
    assert _verify(proofs, first.nonce, _sign(key, first.nonce), leaf_pem) is Verdict.OK
    assert len(ca_calls) == 0
    assert parse_calls == 1

    second = proofs.challenge()
    assert (
        _verify(proofs, second.nonce, _sign(key, second.nonce), leaf_cert) is Verdict.OK
    )
    assert len(ca_calls) == 0
    assert parse_calls == 1


def test_mutating_ca_chain_to_list_or_untrusted_cert_triggers_revalidation(monkeypatch):
    authority, intermediate, root = _hierarchy("trusted root")
    _wrong_key, wrong_root = _make_ca("wrong root", path_length=1)
    proofs = Proofs(
        clock=Clock(), ca_certificate=intermediate, ca_chain=(intermediate, root)
    )
    key, leaf_pem = _issue(authority)
    ca_calls = _count_validate_ca_chain(monkeypatch)

    # Replacing ca_chain with a mutable list must revalidate on every verify call.
    proofs.ca_chain = [intermediate, root]  # type: ignore[assignment]
    for _ in range(2):
        challenge = proofs.challenge()
        assert (
            _verify(proofs, challenge.nonce, _sign(key, challenge.nonce), leaf_pem)
            is Verdict.OK
        )
    assert len(ca_calls) == 2

    # In-place list mutation must still be caught.
    proofs.ca_chain[1] = wrong_root  # type: ignore[index]
    challenge = proofs.challenge()
    with pytest.raises(ProofConfigurationError, match="CA configuration"):
        _verify(proofs, challenge.nonce, _sign(key, challenge.nonce), leaf_pem)
    assert len(ca_calls) == 3

    # Replacing ca_chain with an untrusted tuple revalidates and fails without caching.
    proofs.ca_chain = (intermediate, wrong_root)
    challenge = proofs.challenge()
    with pytest.raises(ProofConfigurationError, match="CA configuration"):
        _verify(proofs, challenge.nonce, _sign(key, challenge.nonce), leaf_pem)
    assert len(ca_calls) == 4


def test_mutating_ca_certificate_revalidates_and_caches_new_valid_chain(monkeypatch):
    _authority_a, intermediate_a, root_a = _hierarchy("trusted root A")
    authority_b, intermediate_b, root_b = _hierarchy("trusted root B")
    proofs = Proofs(
        clock=Clock(),
        ca_certificate=intermediate_a,
        ca_chain=(intermediate_a, root_a),
    )
    key_b, leaf_b_pem = _issue(authority_b)
    ca_calls = _count_validate_ca_chain(monkeypatch)

    # Mismatched ca_certificate vs ca_chain[0] is rejected immediately.
    proofs.ca_certificate = intermediate_b
    mismatch = proofs.challenge()
    with pytest.raises(ProofConfigurationError, match="CA configuration"):
        _verify(proofs, mismatch.nonce, _sign(key_b, mismatch.nonce), leaf_b_pem)
    assert len(ca_calls) == 0

    # Updating both ca_certificate and ca_chain revalidates once, then caches.
    proofs.ca_chain = (intermediate_b, root_b)
    first = proofs.challenge()
    assert _verify(proofs, first.nonce, _sign(key_b, first.nonce), leaf_b_pem) is Verdict.OK
    assert len(ca_calls) == 1

    second = proofs.challenge()
    assert _verify(proofs, second.nonce, _sign(key_b, second.nonce), leaf_b_pem) is Verdict.OK
    assert len(ca_calls) == 1
