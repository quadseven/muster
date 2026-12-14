package app.muster.agent

import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.OffsetDateTime

/**
 * Shared pure-JVM enrollment eligibility policy and X.509 certificate date reader.
 *
 * Keeps `DeviceStatus`, `EnrollmentFlow`, `HandsFreeEnrollment`, `FileIdentityStore`,
 * `StatusActivity`, and `RenewalSteward` in agreement on when a device's stored
 * certificate still blocks enrollment and when on-device re-enrollment is allowed.
 */
object EnrollmentEligibility {

    data class CertificateDates(
        val notBefore: Long,
        val notAfter: Long,
    )

    /**
     * Whether this device is eligible to enroll or re-enroll.
     *
     * Revoked devices remain blocked until an administrator readmits them.
     * Otherwise enrollment is allowed when no certificate exists, when the
     * certificate on disk cannot be parsed (`Unenrolled`), when it has `Lapsed`,
     * or when a terminal renewal refusal marked the identity unusable.
     */
    fun canEnroll(
        hasIdentity: Boolean,
        stance: IdentityLifecycle.Stance,
        revoked: Boolean = false,
        renewalRefused: Boolean = false,
    ): Boolean {
        if (revoked) return false
        if (!hasIdentity) return true
        if (renewalRefused) return true
        return when (stance) {
            IdentityLifecycle.Stance.Unenrolled,
            is IdentityLifecycle.Stance.Lapsed -> true
            IdentityLifecycle.Stance.Current,
            is IdentityLifecycle.Stance.ShouldRenew,
            is IdentityLifecycle.Stance.ClockBehind -> false
        }
    }

    /** Whether the current identity state blocks enrollment. */
    fun blocksEnrollment(
        hasIdentity: Boolean,
        stance: IdentityLifecycle.Stance,
        revoked: Boolean = false,
        renewalRefused: Boolean = false,
    ): Boolean = !canEnroll(
        hasIdentity = hasIdentity,
        stance = stance,
        revoked = revoked,
        renewalRefused = renewalRefused,
    )

    /**
     * Whether a renewal response is a terminal refusal that requires re-enrollment
     * with a pairing code rather than retrying renewal.
     */
    fun isTerminalRenewalRefusal(renewed: RenewalClient.Renewed): Boolean = when (renewed) {
        is RenewalClient.Renewed.Unrecognized -> true
        is RenewalClient.Renewed.Refused -> isTerminalHttpRefusal(renewed.status, renewed.detail)
        is RenewalClient.Renewed.Identity,
        is RenewalClient.Renewed.NotEnrolled,
        is RenewalClient.Renewed.Revoked,
        is RenewalClient.Renewed.Unavailable,
        is RenewalClient.Renewed.Unreachable,
        is RenewalClient.Renewed.DeviceCannotAsk -> false
    }

    private fun isTerminalHttpRefusal(status: Int, detail: String): Boolean = when (status) {
        403 -> detail.contains("not in the kith", ignoreCase = true) ||
            detail.contains("different public key", ignoreCase = true)
        409 -> detail.contains("expired", ignoreCase = true)
        422 -> true
        else -> false
    }

    /**
     * Read `notBefore` and `notAfter` epoch seconds directly from an X.509 PEM file,
     * returning `null` if the file is absent or cannot be parsed.
     */
    fun readCertificateDates(file: File): CertificateDates? {
        if (!file.isFile) return null
        return try {
            readCertificateDates(file.readBytes())
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Read `notBefore` and `notAfter` epoch seconds from X.509 PEM or DER bytes,
     * returning `null` if the bytes cannot be parsed as an X.509 certificate.
     */
    fun readCertificateDates(bytes: ByteArray): CertificateDates? {
        if (bytes.isEmpty()) return null
        return try {
            val certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(bytes.inputStream()) as? X509Certificate ?: return null
            val start = certificate.notBefore ?: return null
            val end = certificate.notAfter ?: return null
            CertificateDates(
                notBefore = start.time / 1000,
                notAfter = end.time / 1000,
            )
        } catch (_: Exception) {
            null
        }
    }

    /** Parse an ISO-8601 timestamp into epoch seconds, or `null` when blank or malformed. */
    fun parseIsoEpoch(iso: String?): Long? = try {
        iso?.takeIf { it.isNotBlank() }?.let { OffsetDateTime.parse(it).toEpochSecond() }
    } catch (_: Exception) {
        null
    }

    /** Compute the lifecycle stance from parsed certificate dates and optional `renewAfter`. */
    fun stanceOf(
        dates: CertificateDates?,
        renewAfter: Long?,
        now: Long,
    ): IdentityLifecycle.Stance = IdentityLifecycle.stance(
        notBefore = dates?.notBefore,
        notAfter = dates?.notAfter,
        renewAfter = renewAfter,
        now = now,
    )

    /** Compute the lifecycle stance directly from `device.crt` and optional `renew-after` ISO text. */
    fun stanceOf(
        certificateFile: File,
        renewAfterIso: String?,
        now: Long,
    ): IdentityLifecycle.Stance = stanceOf(
        dates = readCertificateDates(certificateFile),
        renewAfter = parseIsoEpoch(renewAfterIso),
        now = now,
    )
}
