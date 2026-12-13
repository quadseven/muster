package app.muster.agent

import java.io.StringWriter
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Date
import java.util.concurrent.atomic.AtomicLong
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/**
 * Pure-JVM X.509 certificate fixtures for enrollment, renewal, and validator tests.
 */
object TestCertificates {

    private val provider = BouncyCastleProvider()
    private val serial = AtomicLong(100)

    const val DEFAULT_NOT_AFTER = "2026-11-16T00:00:00+00:00"
    const val DEFAULT_RENEW_AFTER = "2026-09-17T00:00:00+00:00"

    private val defaultNotBefore = Instant.parse("2026-08-18T00:00:00Z")
    private val defaultNotAfter = Instant.parse("2026-11-16T00:00:00Z")

    data class Ca(
        val keyPair: KeyPair,
        val subject: X500Name,
        val certificate: X509Certificate,
        val pem: String,
    )

    data class IssuedBundle(
        val certificatePem: String,
        val caPem: String,
        val notAfter: String = DEFAULT_NOT_AFTER,
        val renewAfter: String = DEFAULT_RENEW_AFTER,
    )

    fun generateKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    fun createRootCa(
        commonName: String = "Muster Test Root CA",
        notBefore: Instant = defaultNotBefore,
        notAfter: Instant = defaultNotAfter,
    ): Ca {
        val keyPair = generateKeyPair()
        val subject = X500Name("CN=$commonName")
        val cert = buildCertificate(
            issuer = subject,
            subject = subject,
            subjectPublicKey = keyPair.public,
            signerKey = keyPair,
            notBefore = notBefore,
            notAfter = notAfter,
            isCa = true,
        )
        return Ca(keyPair, subject, cert, toPem(cert))
    }

    fun createIntermediateCa(
        parent: Ca,
        commonName: String = "Muster Test Intermediate CA",
        notBefore: Instant = defaultNotBefore,
        notAfter: Instant = defaultNotAfter,
    ): Ca {
        val keyPair = generateKeyPair()
        val subject = X500Name("CN=$commonName")
        val cert = buildCertificate(
            issuer = parent.subject,
            subject = subject,
            subjectPublicKey = keyPair.public,
            signerKey = parent.keyPair,
            notBefore = notBefore,
            notAfter = notAfter,
            isCa = true,
        )
        return Ca(keyPair, subject, cert, toPem(cert))
    }

    fun issueDeviceCertificatePem(
        publicKey: PublicKey,
        issuer: Ca,
        commonName: String = "test-device",
        notBefore: Instant = defaultNotBefore,
        notAfter: Instant = defaultNotAfter,
    ): String {
        val cert = buildCertificate(
            issuer = issuer.subject,
            subject = X500Name("CN=$commonName"),
            subjectPublicKey = publicKey,
            signerKey = issuer.keyPair,
            notBefore = notBefore,
            notAfter = notAfter,
            isCa = false,
        )
        return toPem(cert)
    }

    fun issueBundle(
        publicKey: PublicKey,
        notAfter: String = DEFAULT_NOT_AFTER,
        renewAfter: String = DEFAULT_RENEW_AFTER,
        certNotBefore: Instant = defaultNotBefore,
        certNotAfter: Instant = defaultNotAfter,
    ): IssuedBundle {
        val root = createRootCa()
        val devicePem = issueDeviceCertificatePem(
            publicKey = publicKey,
            issuer = root,
            notBefore = certNotBefore,
            notAfter = certNotAfter,
        )
        return IssuedBundle(
            certificatePem = devicePem,
            caPem = root.pem,
            notAfter = notAfter,
            renewAfter = renewAfter,
        )
    }

    fun issueChainedBundle(
        publicKey: PublicKey,
        notAfter: String = DEFAULT_NOT_AFTER,
        renewAfter: String = DEFAULT_RENEW_AFTER,
    ): IssuedBundle {
        val root = createRootCa()
        val intermediate = createIntermediateCa(root)
        val devicePem = issueDeviceCertificatePem(publicKey = publicKey, issuer = intermediate)
        return IssuedBundle(
            certificatePem = devicePem,
            caPem = intermediate.pem + root.pem,
            notAfter = notAfter,
            renewAfter = renewAfter,
        )
    }

    private fun buildCertificate(
        issuer: X500Name,
        subject: X500Name,
        subjectPublicKey: PublicKey,
        signerKey: KeyPair,
        notBefore: Instant,
        notAfter: Instant,
        isCa: Boolean,
    ): X509Certificate {
        val builder = JcaX509v3CertificateBuilder(
            issuer,
            BigInteger.valueOf(serial.incrementAndGet()),
            Date.from(notBefore),
            Date.from(notAfter),
            subject,
            subjectPublicKey,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(isCa))
        val signer = JcaContentSignerBuilder(CertificateRequest.SIGNATURE_ALGORITHM)
            .setProvider(provider)
            .build(signerKey.private)
        val holder = builder.build(signer)
        return JcaX509CertificateConverter().setProvider(provider).getCertificate(holder)
    }

    private fun toPem(certificate: X509Certificate): String =
        StringWriter().use { writer ->
            JcaPEMWriter(writer).use { it.writeObject(certificate) }
            writer.toString()
        }
}
