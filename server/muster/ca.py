"""The certificate authority: turn a vouched CSR into a device identity.

A device's certificate IS its membership of the kith (CONTEXT.md). There is no
separate enabled flag, because a flag can disagree with what the device can
actually do and a certificate cannot.

THE RULE THAT MATTERS MOST HERE: **nothing in the CSR is trusted except the
public key.** A CSR is a self-signed blob written by whoever is enrolling, so
its subject, its SANs and its extensions are attacker-controlled input. Signing
a CSR "as submitted" is how a device enrolls itself as `CN=admin` and then
authenticates as one. `issue()` therefore reads the public key out of the CSR
and builds the subject itself, from the name the administrator vouched for.
Everything else in the request is discarded, deliberately and by construction
rather than by validation - there is no list of fields to remember to strip.

WHY SHORT-LIVED STILL MATTERS AFTER REVOCATION GREW STANDARD ANSWERS. A CRL and
OCSP now let a connected relying party learn that an administrator revoked a
device. They cannot reach a router in a hotel or a phone in a drawer, where
offline for days is ordinary. Expiry remains the answer that needs no delivery,
so certificate lifetimes stay deliberately shorter than a year.
"""
from __future__ import annotations

import datetime as dt
import os
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

# 90 days, as specified. Long enough that renewal is not constant chatter, short
# enough that "stop renewing" is a revocation an operator can live with - a
# stolen device stays trusted for at most this long.
DEFAULT_VALIDITY_DAYS = 90

# Renew at a third of life. Not half, and not at the last minute: these devices
# travel, and the window has to be wide enough that a router which is off for a
# fortnight still wakes up inside it. At 90 days this gives a 60-day runway.
RENEW_AFTER_FRACTION = 1 / 3

# Clock skew allowance on not_valid_before. The GL-MT3000 has no RTC and often
# no NTP, so it can boot believing it is 1970 or several hours off. A
# certificate that is not yet valid according to the device is indistinguishable
# from a broken one, and the device cannot fix its own clock without the network
# the certificate is for.
BACKDATE = dt.timedelta(hours=12)

# The fortnight tolerance above, as a rule `issue` enforces rather than a
# sentence it hopes stays true: a router off for two weeks must still wake up
# inside its renewal window, so `not_after - renew_after` may not be shorter
# than this. At 90 days the runway is about 60 days, far clear of it.
#
# WAIVED IN EXACTLY ONE PLACE, and by name: the operator's one-shot short
# renewal (muster#22, `short_renewal.py`), which exists to watch a real handset
# cross renew_after within a day. Every other issuance meets this floor or
# raises, so no code path can quietly shorten a certificate.
MIN_RENEWAL_RUNWAY = dt.timedelta(days=14)

# Plain http on purpose: see the scheme check in api._register_revocation_routes.
# A CRL fetched over TLS would need the CRL host's certificate verified first,
# so verifiers only follow http distribution points, and the artifact is safe
# on http because the issuer signs it.
DEFAULT_CRL_URL = "http://crl.muster.example/"
DEFAULT_OCSP_URL = "http://ocsp.muster.example/"


def _write_exclusive(path: Path, data: bytes, mode: int) -> None:
    """Create `path` exclusively with exact `mode`, refusing symlinks and overwrites."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, mode)
    try:
        os.fchmod(fd, mode)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


class Untrusted(Exception):
    """The request cannot be turned into an identity."""


def validate_csr(csr: x509.CertificateSigningRequest) -> ec.EllipticCurvePublicKey:
    """Verify a parsed CSR's self-signature and P-256 EC public key."""
    # A CSR is self-signed by the key it carries. If that signature does not
    # verify, the sender does not hold the private key for the public key
    # they are asking us to certify - which is the entire claim being made.
    try:
        signature_valid = csr.is_signature_valid
    except (UnsupportedAlgorithm, ValueError) as exc:
        raise Untrusted(
            "the CSR's self-signature uses an unsupported or malformed algorithm"
        ) from exc
    if not signature_valid:
        raise Untrusted(
            "the CSR's self-signature does not verify: the sender does not "
            "hold the key they are asking to have certified"
        )

    public_key = csr.public_key()
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise Untrusted(
            f"expected an EC key, got {type(public_key).__name__}. Devices "
            "generate P-256; anything else did not come from our agent."
        )
    # THE CURVE, NOT JUST THE TYPE. The message above has always said
    # "Devices generate P-256", but the check above only asked whether the
    # key was EC at all - so a CSR on secp192r1 was certified clean, and a
    # ~96-bit key carried a full device identity signed by this CA. Every
    # EC curve passes an isinstance test; only this line makes the sentence
    # above true.
    if not isinstance(public_key.curve, ec.SECP256R1):
        raise Untrusted(
            f"expected a P-256 key, got {public_key.curve.name} "
            f"({public_key.key_size}-bit). Devices generate P-256; anything "
            "else did not come from our agent."
        )
    return public_key


@dataclass
class Identity:
    certificate_pem: bytes
    not_before: dt.datetime
    not_after: dt.datetime
    serial: int

    def renew_after(self) -> dt.datetime:
        """When the holder should start trying to replace this."""
        life = self.not_after - self.not_before
        return self.not_before + life * RENEW_AFTER_FRACTION


def _validate_ca_certificate(
    certificate: x509.Certificate,
    index: int,
    now: dt.datetime | None,
) -> None:
    try:
        constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("certificate chain CA is missing required constraints") from exc
    if not constraints.ca or not usage.key_cert_sign:
        raise ValueError("certificate chain contains a certificate that cannot issue CAs")
    if constraints.path_length is not None and constraints.path_length < index:
        raise ValueError("certificate chain exceeds a CA path length constraint")
    if now is not None and not (
        certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc
    ):
        raise ValueError("certificate chain contains an expired or not-yet-valid CA")


def validate_ca_chain(
    certificates: tuple[x509.Certificate, ...],
    now: dt.datetime | None = None,
) -> None:
    """Refuse an incomplete, unordered, or invalid CA path.

    The bundle is ordered from the device issuer to its trust root. A single
    self-signed CA remains valid for existing installations. When `now` is
    provided, every CA certificate in the path must also be valid at `now`.
    """
    if not certificates:
        raise ValueError("certificate chain must contain at least one CA certificate")

    for index, certificate in enumerate(certificates):
        _validate_ca_certificate(certificate, index, now)

    try:
        for child, parent in pairwise(certificates):
            child.verify_directly_issued_by(parent)
        certificates[-1].verify_directly_issued_by(certificates[-1])
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ValueError("certificate chain signature or issuer is invalid") from exc


class Authority:
    """A CA that signs device certificates.

    The key is passed in, never generated as a side effect of construction. A CA
    that quietly mints itself a new key when it cannot find one is a CA that
    silently invalidates every device it has ever issued to, at the exact moment
    somebody mounts the wrong volume.
    """

    def __init__(
        self,
        key,
        certificate,
        clock=None,
        *,
        crl_url: str = DEFAULT_CRL_URL,
        ocsp_url: str = DEFAULT_OCSP_URL,
        certificate_chain: tuple[x509.Certificate, ...] | None = None,
    ) -> None:
        self._key = key
        self._cert = certificate
        self._certificate_chain = certificate_chain or (certificate,)
        if self._certificate_chain[0] != certificate:
            raise ValueError("certificate chain must start with the signing certificate")
        validate_ca_chain(self._certificate_chain)
        key_spki = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        cert_spki = certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if key_spki != cert_spki:
            raise ValueError("CA private key does not match the first certificate")
        self._clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self.crl_url = crl_url
        self.ocsp_url = ocsp_url

    # ---- construction ----------------------------------------------------

    @classmethod
    def create(
        cls,
        common_name: str,
        *,
        clock=None,
        valid_days: int = 3650,
        crl_url: str = DEFAULT_CRL_URL,
        ocsp_url: str = DEFAULT_OCSP_URL,
    ):
        """A fresh CA. For a first run and for tests; not for reload."""
        now = (clock or (lambda: dt.datetime.now(dt.timezone.utc)))()
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - BACKDATE)
            .not_valid_after(now + dt.timedelta(days=valid_days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True, crl_sign=True,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        return cls(key, cert, clock=clock, crl_url=crl_url, ocsp_url=ocsp_url)

    @classmethod
    def load(
        cls,
        key_path: Path,
        cert_path: Path,
        *,
        password: bytes | None = None,
        clock=None,
        crl_url: str = DEFAULT_CRL_URL,
        ocsp_url: str = DEFAULT_OCSP_URL,
    ):
        key = serialization.load_pem_private_key(
            Path(key_path).read_bytes(), password=password
        )
        certificates = tuple(
            x509.load_pem_x509_certificates(Path(cert_path).read_bytes())
        )
        if not certificates:
            raise ValueError("CA certificate file contains no certificates")
        return cls(
            key, certificates[0], clock=clock, crl_url=crl_url, ocsp_url=ocsp_url,
            certificate_chain=certificates,
        )

    @property
    def certificate_chain(self) -> tuple[x509.Certificate, ...]:
        """The device issuer followed by each certificate up to its root."""
        return self._certificate_chain

    @property
    def certificate_pem(self) -> bytes:
        """The public CA path devices need to build trust to the root."""
        return b"".join(
            certificate.public_bytes(serialization.Encoding.PEM)
            for certificate in self._certificate_chain
        )

    def write_pem_files(self, out_dir: Path) -> tuple[Path, Path]:
        """Write `key.pem` (0600) and `cert.pem` (0644) exclusively to `out_dir`.

        Refuses to overwrite if either file already exists, because replacing a
        live CA orphans every enrolled device.
        """
        target_dir = Path(out_dir)
        if target_dir.exists() and not target_dir.is_dir():
            raise NotADirectoryError(f"{target_dir} exists and is not a directory")

        key_path = target_dir / "key.pem"
        cert_path = target_dir / "cert.pem"
        existing = [path for path in (key_path, cert_path) if os.path.lexists(path)]
        if existing:
            names = ", ".join(str(path) for path in existing)
            raise FileExistsError(
                f"refusing to overwrite existing CA file(s): {names}"
            )

        target_dir.mkdir(parents=True, exist_ok=True)
        key_pem = self._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        _write_exclusive(key_path, key_pem, 0o600)
        try:
            _write_exclusive(cert_path, self.certificate_pem, 0o644)
        except BaseException:
            key_path.unlink(missing_ok=True)
            raise
        return key_path, cert_path

    def crl(
        self,
        revoked: list[tuple[int, dt.datetime]],
        *,
        this_update: dt.datetime,
        next_update: dt.datetime,
    ) -> bytes:
        """Sign the current serial-based view of device revocations.

        DIRECTLY WITH THE CA KEY, DELIBERATELY. A delegated responder protects
        the CA only when it runs outside the CA's trust boundary. This process
        already mounts the CA key for issuance, so adding a delegated key here
        would add another certificate to renew without isolating the root key
        from a compromised responder.
        """
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self._cert.subject)
            .last_update(this_update)
            .next_update(next_update)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self._cert.public_key()
                ),
                critical=False,
            )
        )
        for serial, revoked_at in revoked:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(revoked_at)
                .build()
            )
        return builder.sign(self._key, hashes.SHA256()).public_bytes(
            serialization.Encoding.DER
        )

    def ocsp_request(self, request_der: bytes) -> ocsp.OCSPRequest:
        """Parse one request and prove it names certificates issued by this CA."""
        request = ocsp.load_der_ocsp_request(request_der)
        expected = (
            ocsp.OCSPRequestBuilder()
            .add_certificate(self._cert, self._cert, request.hash_algorithm)
            .build()
        )
        if (
            request.issuer_name_hash != expected.issuer_name_hash
            or request.issuer_key_hash != expected.issuer_key_hash
        ):
            raise Untrusted("the OCSP request names a different issuer")
        return request

    def ocsp_response(
        self,
        request: ocsp.OCSPRequest,
        status: ocsp.OCSPCertStatus,
        *,
        this_update: dt.datetime,
        next_update: dt.datetime,
        revoked_at: dt.datetime | None = None,
    ) -> bytes:
        """Sign one RFC 6960 status answer with the CA certificate itself."""
        response = (
            ocsp.OCSPResponseBuilder()
            .add_response_by_hash(
                request.issuer_name_hash,
                request.issuer_key_hash,
                request.serial_number,
                request.hash_algorithm,
                status,
                this_update,
                next_update,
                revoked_at,
                None,
            )
            .responder_id(ocsp.OCSPResponderEncoding.HASH, self._cert)
            .sign(self._key, hashes.SHA256())
        )
        return response.public_bytes(serialization.Encoding.DER)

    # ---- issuance --------------------------------------------------------

    def issue(self, csr_der: bytes, device_name: str,
              valid_days: int = DEFAULT_VALIDITY_DAYS, *,
              lifetime: dt.timedelta | None = None,
              waive_runway_floor: bool = False) -> Identity:
        """Sign a vouched CSR, using ONLY its public key.

        `device_name` comes from the vouch, not from the request. See the module
        docstring: everything else in a CSR is written by the enrolling party.

        `lifetime`, when given, replaces `valid_days` and is measured from now,
        exactly as `valid_days` is. A lifetime whose renewal runway is shorter
        than MIN_RENEWAL_RUNWAY raises ValueError unless `waive_runway_floor`
        says, at the call site, that this one issuance is the exception.
        """
        life_from_now = (
            lifetime if lifetime is not None else dt.timedelta(days=valid_days)
        )
        if life_from_now <= dt.timedelta(0):
            raise ValueError(f"a certificate lifetime must be positive, not {life_from_now}")
        try:
            csr = x509.load_der_x509_csr(csr_der)
        except Exception as exc:  # noqa: BLE001 - any parse failure is the same answer
            raise Untrusted(
                "not a parseable CSR: submit a valid DER-encoded PKCS 10 "
                "certificate signing request"
            ) from exc

        public_key = validate_csr(csr)

        now = self._clock()
        not_before = now - BACKDATE
        not_after = now + life_from_now
        # CHECKED BEFORE SIGNING, through the same arithmetic devices are
        # handed, so the floor and `renew_after` can never disagree.
        runway = not_after - Identity(b"", not_before, not_after, 0).renew_after()
        if runway < MIN_RENEWAL_RUNWAY and not waive_runway_floor:
            raise ValueError(
                f"a {life_from_now} lifetime leaves a renewal runway of {runway}, "
                f"under the {MIN_RENEWAL_RUNWAY} floor"
            )
        serial = x509.random_serial_number()

        cert = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_name)])
            )
            .issuer_name(self._cert.subject)
            .public_key(public_key)
            .serial_number(serial)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                           critical=True)
            .add_extension(
                # A device certificate is for authenticating a client, and only
                # that. Without this a certificate issued to a phone is equally
                # usable to impersonate the SERVER to another device.
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=False, crl_sign=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.CRLDistributionPoints(
                    [
                        x509.DistributionPoint(
                            full_name=[x509.UniformResourceIdentifier(self.crl_url)],
                            relative_name=None,
                            reasons=None,
                            crl_issuer=None,
                        )
                    ]
                ),
                critical=False,
            )
            .add_extension(
                x509.AuthorityInformationAccess(
                    [
                        x509.AccessDescription(
                            AuthorityInformationAccessOID.OCSP,
                            x509.UniformResourceIdentifier(self.ocsp_url),
                        )
                    ]
                ),
                critical=False,
            )
            .sign(self._key, hashes.SHA256())
        )

        return Identity(
            certificate_pem=cert.public_bytes(serialization.Encoding.PEM),
            not_before=not_before,
            not_after=not_after,
            serial=serial,
        )
