package app.muster.agent

import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class IssuedIdentityValidatorTest {

    @Test
    fun acceptsValidSingleCaBundle() {
        val deviceKeys = TestCertificates.generateKeyPair()
        val bundle = TestCertificates.issueBundle(deviceKeys.public)

        val result = IssuedIdentityValidator.validate(
            certificatePem = bundle.certificatePem,
            caPem = bundle.caPem,
            notAfter = bundle.notAfter,
            renewAfter = bundle.renewAfter,
            expectedPublicKey = deviceKeys.public,
        )

        assertSame(IssuedIdentityValidator.Result.Valid, result)
    }

    @Test
    fun acceptsValidMultiCaChainOrderedIssuerToRoot() {
        val deviceKeys = TestCertificates.generateKeyPair()
        val bundle = TestCertificates.issueChainedBundle(deviceKeys.public)

        val result = IssuedIdentityValidator.validate(
            certificatePem = bundle.certificatePem,
            caPem = bundle.caPem,
            notAfter = bundle.notAfter,
            renewAfter = bundle.renewAfter,
            expectedPublicKey = deviceKeys.public,
        )

        assertSame(IssuedIdentityValidator.Result.Valid, result)
    }

    @Test
    fun acceptsCertificatesWithPastOrFutureValidityWindowsForSkewedClocks() {
        val deviceKeys = TestCertificates.generateKeyPair()
        val pastBundle = TestCertificates.issueBundle(
            publicKey = deviceKeys.public,
            certNotBefore = Instant.parse("2010-01-01T00:00:00Z"),
            certNotAfter = Instant.parse("2010-04-01T00:00:00Z"),
        )
        val futureBundle = TestCertificates.issueBundle(
            publicKey = deviceKeys.public,
            certNotBefore = Instant.parse("2099-01-01T00:00:00Z"),
            certNotAfter = Instant.parse("2099-04-01T00:00:00Z"),
        )

        assertSame(
            IssuedIdentityValidator.Result.Valid,
            IssuedIdentityValidator.validate(
                pastBundle.certificatePem,
                pastBundle.caPem,
                pastBundle.notAfter,
                pastBundle.renewAfter,
                deviceKeys.public,
            ),
        )
        assertSame(
            IssuedIdentityValidator.Result.Valid,
            IssuedIdentityValidator.validate(
                futureBundle.certificatePem,
                futureBundle.caPem,
                futureBundle.notAfter,
                futureBundle.renewAfter,
                deviceKeys.public,
            ),
        )
    }

    @Test
    fun rejectsMalformedDeviceCertificateWithoutEchoingRawInput() {
        val deviceKeys = TestCertificates.generateKeyPair()
        val bundle = TestCertificates.issueBundle(deviceKeys.public)
        val rawInput = "<html>secret-captive-portal-body</html>"

        val result = IssuedIdentityValidator.validate(
            certificatePem = rawInput,
            caPem = bundle.caPem,
            notAfter = bundle.notAfter,
            renewAfter = bundle.renewAfter,
            expectedPublicKey = deviceKeys.public,
        ) as IssuedIdentityValidator.Result.Invalid

        assertEquals(IssuedIdentityValidator.INVALID_DEVICE_CERT, result.reason)
        assertFalse(result.reason.contains("secret-captive-portal"))
    }

    @Test
    fun rejectsMultipleCertificatesInDeviceCertificatePem() {
        val deviceKeys = TestCertificates.generateKeyPair()
        val bundle = TestCertificates.issueBundle(deviceKeys.public)

        val result = IssuedIdentityValidator.validate(
            certificatePem = bundle.certificatePem + bundle.caPem,
            caPem = bundle.caPem,
            notAfter = bundle.notAfter,
            renewAfter = bundle.renewAfter,
            expectedPublicKey = deviceKeys.public,
        ) as IssuedIdentityValidator.Result.Invalid

        assertEquals(IssuedIdentityValidator.MULTIPLE_DEVICE_CERTS, result.reason)
    }

    @Test
    fun rejectsDeviceCertificateWhenNotBeforeDoesNotPrecedeNotAfter() {
        val deviceKeys = TestCertificates.generateKeyPair()
        val timestamp = Instant.parse("2026-09-01T00:00:00Z")
        val equalWindow = TestCertificates.issueBundle(
            publicKey = deviceKeys.public,
            certNotBefore = timestamp,
            certNotAfter = timestamp,
        )
        val invertedWindow = TestCertificates.issueBundle(
            publicKey = deviceKeys.public,
            certNotBefore = Instant.parse("2026-10-01T00:00:00Z"),
            certNotAfter = Instant.parse("2026-09-01T00:00:00Z"),
        )

        val equalResult = IssuedIdentityValidator.validate(
            equalWindow.certificatePem,
            equalWindow.caPem,
            equalWindow.notAfter,
            equalWindow.renewAfter,
            deviceKeys.public,
        ) as IssuedIdentityValidator.Result.Invalid
        assertEquals(IssuedIdentityValidator.INVALID_CERT_WINDOW, equalResult.reason)

        val invertedResult = IssuedIdentityValidator.validate(
            invertedWindow.certificatePem,
            invertedWindow.caPem,
            invertedWindow.notAfter,
            invertedWindow.renewAfter,
            deviceKeys.public,
        ) as IssuedIdentityValidator.Result.Invalid
        assertEquals(IssuedIdentityValidator.INVALID_CERT_WINDOW, invertedResult.reason)
    }

    @Test
    fun rejectsCertificateIssuedForADifferentPublicKey() {
        val deviceKeys = TestCertificates.generateKeyPair()
        val otherKeys = TestCertificates.generateKeyPair()
        val bundle = TestCertificates.issueBundle(otherKeys.public)

        val result = IssuedIdentityValidator.validate(
            certificatePem = bundle.certificatePem,
            caPem = bundle.caPem,
            notAfter = bundle.notAfter,
            renewAfter = bundle.renewAfter,
            expectedPublicKey = deviceKeys.public,
        ) as IssuedIdentityValidator.Result.Invalid

        assertEquals(IssuedIdentityValidator.PUBLIC_KEY_MISMATCH, result.reason)
    }

    @Test
    fun rejectsMalformedOrBlankCaPem() {
        val deviceKeys = TestCertificates.generateKeyPair()
        val bundle = TestCertificates.issueBundle(deviceKeys.public)

        val blankResult = IssuedIdentityValidator.validate(
            certificatePem = bundle.certificatePem,
            caPem = "   ",
            notAfter = bundle.notAfter,
            renewAfter = bundle.renewAfter,
            expectedPublicKey = deviceKeys.public,
        ) as IssuedIdentityValidator.Result.Invalid
        assertEquals(IssuedIdentityValidator.INVALID_CA_BUNDLE, blankResult.reason)

        val garbageResult = IssuedIdentityValidator.validate(
            certificatePem = bundle.certificatePem,
            caPem = "not-a-ca-certificate",
            notAfter = bundle.notAfter,
            renewAfter = bundle.renewAfter,
            expectedPublicKey = deviceKeys.public,
        ) as IssuedIdentityValidator.Result.Invalid
        assertEquals(IssuedIdentityValidator.INVALID_CA_BUNDLE, garbageResult.reason)
    }

    @Test
    fun rejectsDeviceCertificateSignedByADifferentCa() {
        val deviceKeys = TestCertificates.generateKeyPair()
        val signingCa = TestCertificates.createRootCa("Signing CA")
        val unrelatedCa = TestCertificates.createRootCa("Unrelated CA")
        val devicePem = TestCertificates.issueDeviceCertificatePem(deviceKeys.public, signingCa)

        val result = IssuedIdentityValidator.validate(
            certificatePem = devicePem,
            caPem = unrelatedCa.pem,
            notAfter = TestCertificates.DEFAULT_NOT_AFTER,
            renewAfter = TestCertificates.DEFAULT_RENEW_AFTER,
            expectedPublicKey = deviceKeys.public,
        ) as IssuedIdentityValidator.Result.Invalid

        assertEquals(IssuedIdentityValidator.INVALID_CA_SIGNATURE, result.reason)
    }

    @Test
    fun rejectsMultiCaBundleWithBrokenParentLinkOrWrongOrder() {
        val deviceKeys = TestCertificates.generateKeyPair()
        val root = TestCertificates.createRootCa("Root CA")
        val unrelatedRoot = TestCertificates.createRootCa("Other Root CA")
        val intermediate = TestCertificates.createIntermediateCa(root, "Intermediate CA")
        val devicePem = TestCertificates.issueDeviceCertificatePem(deviceKeys.public, intermediate)

        val brokenChain = IssuedIdentityValidator.validate(
            certificatePem = devicePem,
            caPem = intermediate.pem + unrelatedRoot.pem,
            notAfter = TestCertificates.DEFAULT_NOT_AFTER,
            renewAfter = TestCertificates.DEFAULT_RENEW_AFTER,
            expectedPublicKey = deviceKeys.public,
        ) as IssuedIdentityValidator.Result.Invalid
        assertEquals(IssuedIdentityValidator.INVALID_CA_SIGNATURE, brokenChain.reason)

        val reversedChain = IssuedIdentityValidator.validate(
            certificatePem = devicePem,
            caPem = root.pem + intermediate.pem,
            notAfter = TestCertificates.DEFAULT_NOT_AFTER,
            renewAfter = TestCertificates.DEFAULT_RENEW_AFTER,
            expectedPublicKey = deviceKeys.public,
        ) as IssuedIdentityValidator.Result.Invalid
        assertEquals(IssuedIdentityValidator.INVALID_CA_SIGNATURE, reversedChain.reason)
    }

    @Test
    fun rejectsUnparseableNotAfterOrRenewAfterTimestamps() {
        val deviceKeys = TestCertificates.generateKeyPair()
        val bundle = TestCertificates.issueBundle(deviceKeys.public)

        val badNotAfter = IssuedIdentityValidator.validate(
            certificatePem = bundle.certificatePem,
            caPem = bundle.caPem,
            notAfter = "not-a-timestamp",
            renewAfter = bundle.renewAfter,
            expectedPublicKey = deviceKeys.public,
        )
        assertTrue(badNotAfter is IssuedIdentityValidator.Result.Invalid)
        assertEquals(
            IssuedIdentityValidator.INVALID_TIMESTAMPS,
            (badNotAfter as IssuedIdentityValidator.Result.Invalid).reason,
        )

        val badRenewAfter = IssuedIdentityValidator.validate(
            certificatePem = bundle.certificatePem,
            caPem = bundle.caPem,
            notAfter = bundle.notAfter,
            renewAfter = "2026-09-17",
            expectedPublicKey = deviceKeys.public,
        )
        assertTrue(badRenewAfter is IssuedIdentityValidator.Result.Invalid)
        assertEquals(
            IssuedIdentityValidator.INVALID_TIMESTAMPS,
            (badRenewAfter as IssuedIdentityValidator.Result.Invalid).reason,
        )
    }
}
