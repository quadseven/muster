"""What the CA must refuse, and what it must never copy from a request.

The test to read first is `test_the_subject_comes_from_the_vouch_not_the_csr`.
A CSR is written by whoever is enrolling; signing one "as submitted" is how a
device enrolls itself as CN=admin and then authenticates as one. Everything else
here is ordinary certificate hygiene.
"""
from __future__ import annotations

import datetime as dt
import stat

import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from muster.ca import (
    BACKDATE,
    DEFAULT_VALIDITY_DAYS,
    MIN_RENEWAL_RUNWAY,
    Authority,
    Untrusted,
    validate_csr,
)


class Clock:
    def __init__(self) -> None:
        self.t = dt.datetime(2026, 8, 18, 12, 0, tzinfo=dt.timezone.utc)

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t += dt.timedelta(**kw)


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def ca(clock):
    return Authority.create("muster development CA", clock=clock)


def _csr(common_name="whatever-the-device-claims", key=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.DER), key


def _issued(ca, csr_der, name="pixel-6a-old", **kw):
    identity = ca.issue(csr_der, name, **kw)
    return x509.load_pem_x509_certificate(identity.certificate_pem), identity


# ---- the rule that matters ----------------------------------------------


def test_the_subject_comes_from_the_vouch_not_the_csr(ca):
    """THE rule. A CSR's subject is attacker-controlled input."""
    csr_der, _key = _csr(common_name="admin")
    cert, _ = _issued(ca, csr_der, name="pixel-6a-old")

    subject = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert subject == "pixel-6a-old"
    assert subject != "admin"


def test_the_public_key_does_come_from_the_csr(ca):
    """The one thing that IS taken from the request - it is the whole point."""
    csr_der, key = _csr()
    cert, _ = _issued(ca, csr_der)

    assert cert.public_key().public_numbers() == key.public_key().public_numbers()


def test_a_csr_whose_signature_does_not_verify_is_refused(ca):
    """A CSR is self-signed by the key it carries. If that does not verify, the
    sender does not hold the private key for the key they want certified, which
    is the entire claim being made."""
    csr_der, _key = _csr()
    tampered = bytearray(csr_der)
    tampered[-1] ^= 0xFF  # break the signature, keep the structure

    with pytest.raises(Untrusted) as caught:
        ca.issue(bytes(tampered), "pixel-6a-old")
    assert "does not hold the key" in str(caught.value) or "parseable" in str(caught.value)


def test_garbage_is_refused_rather_than_crashing(ca):
    with pytest.raises(Untrusted):
        ca.issue(b"this is not a CSR", "pixel-6a-old")


def test_truncated_der_csr_raises_untrusted_without_raw_parser_details(ca):
    csr_der, _key = _csr()
    truncated = csr_der[:12]

    with pytest.raises(Untrusted) as caught:
        ca.issue(truncated, "pixel-6a-old")

    message = str(caught.value)
    assert message.startswith("not a parseable CSR")
    assert "DER-encoded" in message and "PKCS 10" in message
    assert "ParseError" not in message
    assert "ShortData" not in message


def test_a_non_ec_key_is_refused(ca):
    """Our agent generates P-256. Anything else did not come from it, and a CA
    that signs whatever turns up cannot say what its devices hold."""
    # 3072: RSA below 3072 bits is weak by the post-quantum bar
    # even as a refusal vector.
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(rsa_key, hashes.SHA256())
    )
    with pytest.raises(Untrusted) as caught:
        ca.issue(csr.public_bytes(serialization.Encoding.DER), "pixel-6a-old")
    assert "EC key" in str(caught.value)


# ---- what the certificate is allowed to do -------------------------------


def test_a_device_certificate_is_client_auth_only(ca):
    """Without this, a certificate issued to a phone is equally usable to
    impersonate the SERVER to another device."""
    csr_der, _ = _csr()
    cert, _ = _issued(ca, csr_der)

    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH]


def test_a_device_certificate_cannot_sign_other_certificates(ca):
    csr_der, _ = _csr()
    cert, _ = _issued(ca, csr_der)

    basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert basic.ca is False
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.key_cert_sign is False
    assert usage.digital_signature is True


def test_the_ca_itself_cannot_issue_intermediates(ca):
    root = x509.load_pem_x509_certificate(ca.certificate_pem)
    basic = root.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert basic.ca is True and basic.path_length == 0


# ---- time ----------------------------------------------------------------


def test_the_certificate_is_backdated_for_devices_with_no_clock(ca, clock):
    """The GL-MT3000 has no RTC and often no NTP: it can boot believing it is
    hours off. A not-yet-valid certificate is indistinguishable from a broken
    one, and the device cannot fix its clock without the network the certificate
    is for."""
    csr_der, _ = _csr()
    _cert, identity = _issued(ca, csr_der)
    assert identity.not_before == clock() - BACKDATE


def test_the_default_lifetime_is_ninety_days(ca, clock):
    csr_der, _ = _csr()
    _cert, identity = _issued(ca, csr_der)
    assert identity.not_after == clock() + dt.timedelta(days=DEFAULT_VALIDITY_DAYS)


def test_renewal_starts_at_a_third_of_life(ca, clock):
    """Wide enough that a router switched off for a fortnight still wakes inside
    the window. At 90 days that is a 60-day runway."""
    csr_der, _ = _csr()
    _cert, identity = _issued(ca, csr_der)

    runway = identity.not_after - identity.renew_after()
    assert dt.timedelta(days=59) < runway < dt.timedelta(days=62)


def test_a_lifetime_under_the_fortnight_runway_is_refused(ca):
    """The fortnight tolerance is enforced, not only described (muster#22).

    20 days leaves a runway of 13 days 8 hours, under the 14-day floor."""
    csr_der, _ = _csr()
    with pytest.raises(ValueError, match="floor"):
        ca.issue(csr_der, "pixel", valid_days=20)
    with pytest.raises(ValueError, match="floor"):
        ca.issue(csr_der, "pixel", lifetime=dt.timedelta(hours=36))


def test_the_floor_is_waived_only_when_the_caller_says_so(ca, clock):
    """The one-shot short renewal names the waiver at its call site."""
    csr_der, _ = _csr()
    _cert, identity = _issued(
        ca, csr_der, lifetime=dt.timedelta(hours=36), waive_runway_floor=True
    )

    assert identity.not_after == clock() + dt.timedelta(hours=36)
    assert identity.renew_after() == clock() + dt.timedelta(hours=4)
    assert identity.not_after - identity.renew_after() < MIN_RENEWAL_RUNWAY


def test_two_devices_do_not_share_a_serial(ca):
    a, _ = _csr()
    b, _ = _csr()
    assert _issued(ca, a)[1].serial != _issued(ca, b)[1].serial


# ---- the CA's own key ----------------------------------------------------


def test_the_ca_is_never_created_as_a_side_effect_of_loading(tmp_path):
    """A CA that mints itself a new key when it cannot find one silently
    invalidates every device it has ever issued to, at the moment somebody
    mounts the wrong volume. `load` must fail instead."""
    with pytest.raises(Exception):
        Authority.load(tmp_path / "absent.key", tmp_path / "absent.crt")


def test_the_published_ca_certificate_carries_no_private_key(ca):
    """This is the blob devices pin, and it goes everywhere."""
    pem = ca.certificate_pem
    assert b"BEGIN CERTIFICATE" in pem
    assert b"PRIVATE KEY" not in pem


@pytest.mark.parametrize("curve", [ec.SECP192R1(), ec.SECP224R1()])
def test_a_sub_p256_curve_is_refused(ca, curve):
    """The refusal message has always said "Devices generate P-256". Until this
    test the check only asked whether the key was EC AT ALL, so a CSR on
    secp192r1 was certified clean and a ~96-bit key carried a full device
    identity signed by this CA.

    NOT a style point: EVERY EC curve passes an isinstance test, so the
    sentence in that error message was load-bearing and unenforced. This fails
    without the SECP256R1 check in ca.py."""
    csr_der, _key = _csr(key=ec.generate_private_key(curve))

    with pytest.raises(Untrusted, match="P-256"):
        _issued(ca, csr_der)


def test_write_pem_files_creates_loadable_ca_with_expected_permissions(ca, tmp_path):
    """`write_pem_files` writes owner-only key.pem and readable cert.pem that
    `Authority.load` accepts and can issue device certificates from."""
    out_dir = tmp_path / "nested" / "ca"
    key_path, cert_path = ca.write_pem_files(out_dir)

    assert key_path == out_dir / "key.pem"
    assert cert_path == out_dir / "cert.pem"
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(cert_path.stat().st_mode) == 0o644

    loaded = Authority.load(key_path, cert_path)
    csr_der, _ = _csr()
    identity = loaded.issue(csr_der, "pixel-9")
    device_cert = x509.load_pem_x509_certificate(identity.certificate_pem)
    device_cert.verify_directly_issued_by(loaded.certificate_chain[0])


@pytest.mark.parametrize(
    "existing_names",
    [("key.pem",), ("cert.pem",), ("key.pem", "cert.pem")],
)
def test_write_pem_files_refuses_to_clobber_existing_files(ca, tmp_path, existing_names):
    """Refusing before writing either file keeps existing CA files intact and
    avoids creating a partial sibling file."""
    out_dir = tmp_path / "ca"
    out_dir.mkdir()
    sentinels = {}
    for name in existing_names:
        path = out_dir / name
        content = f"sentinel-{name}".encode()
        path.write_bytes(content)
        sentinels[name] = content

    with pytest.raises(FileExistsError):
        ca.write_pem_files(out_dir)

    for name in ("key.pem", "cert.pem"):
        path = out_dir / name
        if name in sentinels:
            assert path.read_bytes() == sentinels[name]
        else:
            assert not path.exists()


class _FailingSignatureCSR:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    @property
    def is_signature_valid(self) -> bool:
        raise self._exc


@pytest.mark.parametrize(
    "exc",
    [UnsupportedAlgorithm("exotic oid"), ValueError("malformed signature")],
    ids=["unsupported-algorithm", "value-error"],
)
def test_validate_csr_converts_signature_verification_errors_to_untrusted(exc):
    """Exotic or malformed signature OIDs map to Untrusted rather than 500."""
    with pytest.raises(Untrusted, match="unsupported or malformed"):
        validate_csr(_FailingSignatureCSR(exc))
