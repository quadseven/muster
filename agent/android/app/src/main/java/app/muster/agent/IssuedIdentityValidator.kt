package app.muster.agent

import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException

/**
 * Validates an issued device identity bundle before it is persisted.
 *
 * Pure JVM (no `android.*` imports) so enrollment and renewal validation runs
 * identically on devices and in the standalone JVM test suite.
 *
 * CLOCK SKEW IS ALLOWED. This validator checks that `notBefore` precedes
 * `notAfter` on each certificate, and intentionally does NOT call
 * `X509Certificate.checkValidity()` against the device wall clock: devices
 * without a battery-backed clock can boot far behind or ahead of real time and
 * must still be able to store a valid server-issued identity.
 *
 * FAILURE REASONS ARE SHORT AND FIXED. Raw certificate bytes, response text,
 * and exception messages are never included so diagnostics stay secret-safe.
 */
object IssuedIdentityValidator {

    sealed interface Result {
        object Valid : Result
        data class Invalid(val reason: String) : Result
    }

    const val INVALID_DEVICE_CERT = "invalid device certificate"
    const val MULTIPLE_DEVICE_CERTS = "device certificate bundle must contain one certificate"
    const val INVALID_CERT_WINDOW = "certificate validity window is invalid"
    const val PUBLIC_KEY_MISMATCH = "certificate public key does not match this device's key"
    const val INVALID_CA_BUNDLE = "invalid CA certificate bundle"
    const val INVALID_CA_SIGNATURE = "certificate signature does not match the CA chain"
    const val INVALID_TIMESTAMPS = "invalid certificate timestamps"

    fun validate(
        certificatePem: String,
        caPem: String,
        notAfter: String,
        renewAfter: String,
        expectedPublicKey: PublicKey,
    ): Result {
        val deviceCert = parseSingleCertificate(certificatePem)
            ?: return Result.Invalid(deviceCertReason(certificatePem))
        if (!hasValidWindow(deviceCert)) return Result.Invalid(INVALID_CERT_WINDOW)
        if (!matchesPublicKey(deviceCert, expectedPublicKey)) {
            return Result.Invalid(PUBLIC_KEY_MISMATCH)
        }

        val caCerts = parseCertificates(caPem)
            ?: return Result.Invalid(INVALID_CA_BUNDLE)
        if (caCerts.isEmpty()) return Result.Invalid(INVALID_CA_BUNDLE)
        if (caCerts.any { !hasValidWindow(it) }) return Result.Invalid(INVALID_CERT_WINDOW)
        if (!verifyChain(deviceCert, caCerts)) return Result.Invalid(INVALID_CA_SIGNATURE)

        if (!hasValidTimestamps(notAfter, renewAfter)) {
            return Result.Invalid(INVALID_TIMESTAMPS)
        }
        return Result.Valid
    }

    private fun deviceCertReason(certificatePem: String): String {
        val parsed = parseCertificates(certificatePem)
        return if (parsed != null && parsed.size > 1) MULTIPLE_DEVICE_CERTS else INVALID_DEVICE_CERT
    }

    private fun parseSingleCertificate(pem: String): X509Certificate? {
        val certs = parseCertificates(pem) ?: return null
        return if (certs.size == 1) certs.first() else null
    }

    private fun parseCertificates(pem: String): List<X509Certificate>? {
        if (pem.isBlank()) return null
        return try {
            val factory = CertificateFactory.getInstance("X.509")
            val parsed = factory.generateCertificates(pem.toByteArray(Charsets.UTF_8).inputStream())
            if (parsed.isEmpty()) return null
            parsed.map { cert -> cert as? X509Certificate ?: return null }
        } catch (_: Exception) {
            null
        }
    }

    private fun hasValidWindow(certificate: X509Certificate): Boolean {
        val start = certificate.notBefore ?: return false
        val end = certificate.notAfter ?: return false
        return start.before(end)
    }

    private fun matchesPublicKey(
        certificate: X509Certificate,
        expectedPublicKey: PublicKey,
    ): Boolean {
        val certEncoded = certificate.publicKey?.encoded ?: return false
        val expectedEncoded = expectedPublicKey.encoded ?: return false
        return certEncoded.isNotEmpty() && certEncoded.contentEquals(expectedEncoded)
    }

    private fun verifyChain(
        deviceCert: X509Certificate,
        caCerts: List<X509Certificate>,
    ): Boolean {
        if (!verifyIssuedBy(deviceCert, caCerts.first())) return false
        for (i in 0 until caCerts.lastIndex) {
            if (!verifyIssuedBy(caCerts[i], caCerts[i + 1])) return false
        }
        return true
    }

    private fun verifyIssuedBy(child: X509Certificate, parent: X509Certificate): Boolean {
        if (child.issuerX500Principal != parent.subjectX500Principal) return false
        return try {
            child.verify(parent.publicKey)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun hasValidTimestamps(notAfter: String, renewAfter: String): Boolean = try {
        OffsetDateTime.parse(notAfter)
        OffsetDateTime.parse(renewAfter)
        true
    } catch (_: DateTimeParseException) {
        false
    }
}
