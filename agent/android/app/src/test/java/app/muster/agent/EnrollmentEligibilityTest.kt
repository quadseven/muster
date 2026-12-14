package app.muster.agent

import app.muster.agent.IdentityLifecycle.Stance
import java.io.File
import java.nio.file.Files
import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-JVM tests for the shared enrollment eligibility policy, X.509 date reader,
 * and terminal renewal refusal classifier.
 */
class EnrollmentEligibilityTest {

    @Test
    fun blocksEnrollmentForUsableAndClockBehindIdentities() {
        assertFalse(EnrollmentEligibility.canEnroll(hasIdentity = true, stance = Stance.Current))
        assertTrue(EnrollmentEligibility.blocksEnrollment(hasIdentity = true, stance = Stance.Current))
        assertFalse(EnrollmentEligibility.canEnroll(hasIdentity = true, stance = Stance.ShouldRenew(3_600)))
        assertTrue(EnrollmentEligibility.blocksEnrollment(hasIdentity = true, stance = Stance.ShouldRenew(3_600)))
        assertFalse(EnrollmentEligibility.canEnroll(hasIdentity = true, stance = Stance.ClockBehind(7_200)))
        assertTrue(EnrollmentEligibility.blocksEnrollment(hasIdentity = true, stance = Stance.ClockBehind(7_200)))
    }

    @Test
    fun allowsEnrollmentForAbsentUnreadableLapsedAndTerminallyRefusedIdentities() {
        assertTrue(EnrollmentEligibility.canEnroll(hasIdentity = false, stance = Stance.Unenrolled))
        assertFalse(EnrollmentEligibility.blocksEnrollment(hasIdentity = false, stance = Stance.Unenrolled))
        assertTrue(EnrollmentEligibility.canEnroll(hasIdentity = true, stance = Stance.Unenrolled))
        assertTrue(EnrollmentEligibility.canEnroll(hasIdentity = true, stance = Stance.Lapsed(60)))
        assertTrue(
            EnrollmentEligibility.canEnroll(
                hasIdentity = true,
                stance = Stance.Current,
                renewalRefused = true,
            ),
        )
        assertTrue(
            EnrollmentEligibility.canEnroll(
                hasIdentity = true,
                stance = Stance.ShouldRenew(60),
                renewalRefused = true,
            ),
        )
    }

    @Test
    fun revokedDevicesRemainBlockedEvenWhenLapsedUnreadableOrRenewalRefused() {
        assertFalse(EnrollmentEligibility.canEnroll(hasIdentity = true, stance = Stance.Current, revoked = true))
        assertFalse(EnrollmentEligibility.canEnroll(hasIdentity = true, stance = Stance.Lapsed(60), revoked = true))
        assertFalse(EnrollmentEligibility.canEnroll(hasIdentity = true, stance = Stance.Unenrolled, revoked = true))
        assertFalse(
            EnrollmentEligibility.canEnroll(
                hasIdentity = true,
                stance = Stance.Current,
                revoked = true,
                renewalRefused = true,
            ),
        )
        assertFalse(EnrollmentEligibility.canEnroll(hasIdentity = false, stance = Stance.Unenrolled, revoked = true))
    }

    @Test
    fun readsCertificateDatesAndComputesStanceFromPemFile() {
        val dir = Files.createTempDirectory("muster-eligibility-test").toFile()
        try {
            val certFile = File(dir, "device.crt")
            val notBefore = Instant.parse("2026-08-18T00:00:00Z")
            val notAfter = Instant.parse("2026-11-16T00:00:00Z")
            val bundle = TestCertificates.issueBundle(
                publicKey = TestCertificates.generateKeyPair().public,
                certNotBefore = notBefore,
                certNotAfter = notAfter,
            )
            certFile.writeText(bundle.certificatePem)

            val dates = EnrollmentEligibility.readCertificateDates(certFile)
            assertEquals(
                EnrollmentEligibility.CertificateDates(notBefore.epochSecond, notAfter.epochSecond),
                dates,
            )
            assertEquals(
                Stance.Current,
                EnrollmentEligibility.stanceOf(certFile, "2026-09-17T00:00:00+00:00", Instant.parse("2026-08-20T00:00:00Z").epochSecond),
            )
            assertEquals(
                Stance.Lapsed(3_600),
                EnrollmentEligibility.stanceOf(certFile, "2026-09-17T00:00:00+00:00", notAfter.epochSecond + 3_600),
            )
            assertEquals(
                Stance.ClockBehind(3_600),
                EnrollmentEligibility.stanceOf(certFile, "2026-09-17T00:00:00+00:00", notBefore.epochSecond - 3_600),
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun missingOrCorruptCertificateProducesNullDatesAndUnenrolledStance() {
        val dir = Files.createTempDirectory("muster-eligibility-corrupt").toFile()
        try {
            val missing = File(dir, "missing.crt")
            assertNull(EnrollmentEligibility.readCertificateDates(missing))
            assertEquals(Stance.Unenrolled, EnrollmentEligibility.stanceOf(missing, null, 1_790_000_000L))

            val corrupt = File(dir, "device.crt").apply { writeText("not-a-certificate") }
            assertNull(EnrollmentEligibility.readCertificateDates(corrupt))
            assertEquals(Stance.Unenrolled, EnrollmentEligibility.stanceOf(corrupt, null, 1_790_000_000L))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun parsesValidIsoEpochAndRejectsBlankOrMalformedText() {
        assertEquals(1_794_787_200L, EnrollmentEligibility.parseIsoEpoch("2026-11-16T00:00:00+00:00"))
        assertNull(EnrollmentEligibility.parseIsoEpoch(null))
        assertNull(EnrollmentEligibility.parseIsoEpoch("   "))
        assertNull(EnrollmentEligibility.parseIsoEpoch("not-an-iso-timestamp"))
    }

    @Test
    fun classifiesTerminalRenewalRefusals() {
        assertTrue(EnrollmentEligibility.isTerminalRenewalRefusal(RenewalClient.Renewed.Unrecognized))
        assertTrue(
            EnrollmentEligibility.isTerminalRenewalRefusal(
                RenewalClient.Renewed.Refused(403, "this device is not in the kith and must enroll first"),
            ),
        )
        assertTrue(
            EnrollmentEligibility.isTerminalRenewalRefusal(
                RenewalClient.Renewed.Refused(403, "the CSR carries a different public key"),
            ),
        )
        assertTrue(
            EnrollmentEligibility.isTerminalRenewalRefusal(
                RenewalClient.Renewed.Refused(409, "certificate expired; enroll again with a pairing code"),
            ),
        )
        assertTrue(
            EnrollmentEligibility.isTerminalRenewalRefusal(
                RenewalClient.Renewed.Refused(422, "the presented certificate has no common name"),
            ),
        )
    }

    @Test
    fun doesNotClassifyTransientOrRevokedRenewalOutcomesAsTerminalRefusals() {
        assertFalse(EnrollmentEligibility.isTerminalRenewalRefusal(RenewalClient.Renewed.Revoked("revoked")))
        assertFalse(EnrollmentEligibility.isTerminalRenewalRefusal(RenewalClient.Renewed.Unavailable("503")))
        assertFalse(EnrollmentEligibility.isTerminalRenewalRefusal(RenewalClient.Renewed.Unreachable("timeout")))
        assertFalse(EnrollmentEligibility.isTerminalRenewalRefusal(RenewalClient.Renewed.DeviceCannotAsk("locked")))
        assertFalse(EnrollmentEligibility.isTerminalRenewalRefusal(RenewalClient.Renewed.NotEnrolled))
        assertFalse(
            EnrollmentEligibility.isTerminalRenewalRefusal(
                RenewalClient.Renewed.Refused(409, "too early; this certificate may be renewed later"),
            ),
        )
        assertFalse(
            EnrollmentEligibility.isTerminalRenewalRefusal(
                RenewalClient.Renewed.Refused(408, "challenge nonce has expired"),
            ),
        )
    }
}
