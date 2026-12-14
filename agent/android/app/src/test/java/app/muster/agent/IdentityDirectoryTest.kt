package app.muster.agent

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Pure-JVM tests for atomic identity bundle persistence, legacy four-file
 * upgrade fallback, certificate validation, and IOException resilience.
 */
class IdentityDirectoryTest {

    private fun tempDir(): File = Files.createTempDirectory("identity-dir").toFile()

    @Test
    fun savesAndReadsAtomicIdentityBundleInSingleJsonFile() {
        val dir = tempDir()
        try {
            val notBefore = Instant.parse("2026-08-18T00:00:00Z")
            val notAfter = Instant.parse("2026-11-16T00:00:00Z")
            val bundle = TestCertificates.issueBundle(
                publicKey = TestCertificates.generateKeyPair().public,
                notAfter = "2026-11-16T00:00:00+00:00",
                renewAfter = "2026-09-17T00:00:00+00:00",
                certNotBefore = notBefore,
                certNotAfter = notAfter,
            )
            val store = IdentityDirectory(dir)

            store.save(
                certificatePem = bundle.certificatePem,
                caPem = bundle.caPem,
                notAfter = bundle.notAfter,
                renewAfter = bundle.renewAfter,
            )

            assertEquals(listOf(IdentityDirectory.BUNDLE_FILE), dir.listFiles()?.map { it.name })
            assertTrue(store.hasIdentity())
            assertEquals(bundle.certificatePem, store.certificatePem())
            assertEquals(bundle.caPem, store.caPem())
            assertEquals(bundle.notAfter, store.notAfter())
            assertEquals(bundle.renewAfter, store.renewAfter())
            assertEquals(
                EnrollmentEligibility.CertificateDates(
                    notBefore = notBefore.epochSecond,
                    notAfter = notAfter.epochSecond,
                ),
                store.certificateDates(),
            )
            assertEquals(
                IdentityLifecycle.Stance.Current,
                store.stance(Instant.parse("2026-08-20T00:00:00Z").epochSecond),
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun failedSavePreservesPreviousBundleAndLeavesNoTempFiles() {
        val dir = tempDir()
        try {
            val first = TestCertificates.issueBundle(
                publicKey = TestCertificates.generateKeyPair().public,
                notAfter = "2026-11-16T00:00:00+00:00",
                renewAfter = "2026-09-17T00:00:00+00:00",
            )
            val second = TestCertificates.issueBundle(
                publicKey = TestCertificates.generateKeyPair().public,
                notAfter = "2027-02-14T00:00:00+00:00",
                renewAfter = "2026-12-16T00:00:00+00:00",
            )
            val store = IdentityDirectory(dir)
            store.save(first.certificatePem, first.caPem, first.notAfter, first.renewAfter)

            assertTrue("test requires non-root read-only directory support", dir.setWritable(false))
            try {
                store.save(second.certificatePem, second.caPem, second.notAfter, second.renewAfter)
                fail("saving into a read-only directory must throw IOException")
            } catch (_: IOException) {
            } finally {
                dir.setWritable(true)
            }

            assertTrue(store.hasIdentity())
            assertEquals(first.certificatePem, store.certificatePem())
            assertEquals(first.caPem, store.caPem())
            assertEquals(first.notAfter, store.notAfter())
            assertEquals(first.renewAfter, store.renewAfter())
            assertEquals(listOf(IdentityDirectory.BUNDLE_FILE), dir.listFiles()?.map { it.name })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun readsLegacyFourFileLayoutAndMigratesOnUpdateRenewAfter() {
        val dir = tempDir()
        try {
            val notBefore = Instant.parse("2026-08-18T00:00:00Z")
            val notAfter = Instant.parse("2026-11-16T00:00:00Z")
            val bundle = TestCertificates.issueBundle(
                publicKey = TestCertificates.generateKeyPair().public,
                notAfter = "2026-11-16T00:00:00+00:00",
                renewAfter = "2026-09-17T00:00:00+00:00",
                certNotBefore = notBefore,
                certNotAfter = notAfter,
            )
            File(dir, IdentityDirectory.LEGACY_CERTIFICATE_FILE).writeText(bundle.certificatePem)
            File(dir, IdentityDirectory.LEGACY_CA_FILE).writeText(bundle.caPem)
            File(dir, IdentityDirectory.LEGACY_NOT_AFTER_FILE).writeText("${bundle.notAfter}\n")
            File(dir, IdentityDirectory.LEGACY_RENEW_AFTER_FILE).writeText("${bundle.renewAfter}\n")

            val store = IdentityDirectory(dir)
            assertFalse(File(dir, IdentityDirectory.BUNDLE_FILE).exists())
            assertTrue(store.hasIdentity())
            assertEquals(bundle.certificatePem, store.certificatePem())
            assertEquals(bundle.caPem, store.caPem())
            assertEquals(bundle.notAfter, store.notAfter())
            assertEquals(bundle.renewAfter, store.renewAfter())
            assertEquals(
                EnrollmentEligibility.CertificateDates(notBefore.epochSecond, notAfter.epochSecond),
                store.certificateDates(),
            )

            val updatedRenewAfter = "2026-10-01T00:00:00+00:00"
            assertTrue(store.updateRenewAfter(updatedRenewAfter))
            assertTrue(File(dir, IdentityDirectory.BUNDLE_FILE).isFile)
            assertEquals(bundle.certificatePem, store.certificatePem())
            assertEquals(bundle.caPem, store.caPem())
            assertEquals(bundle.notAfter, store.notAfter())
            assertEquals(updatedRenewAfter, store.renewAfter())

            // Unchanged renewAfter on an existing identity.json is a no-op.
            assertFalse(store.updateRenewAfter(updatedRenewAfter))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun rejectsMissingZeroByteBlankAndUnparseableCertificates() {
        val dir = tempDir()
        try {
            val store = IdentityDirectory(dir)
            assertFalse(store.hasIdentity())
            assertNull(store.certificatePem())
            assertNull(store.certificateDates())
            assertFalse(store.updateRenewAfter("2026-10-01T00:00:00+00:00"))

            // Zero-byte legacy device.crt must not count as an identity.
            val legacyCert = File(dir, IdentityDirectory.LEGACY_CERTIFICATE_FILE)
            legacyCert.writeText("")
            assertFalse(store.hasIdentity())
            assertNull(store.certificatePem())
            assertNull(store.certificateDates())

            // Whitespace-only legacy device.crt.
            legacyCert.writeText("   \n\t  ")
            assertFalse(store.hasIdentity())
            assertNull(store.certificatePem())

            // Unparseable legacy device.crt.
            legacyCert.writeText("not-a-valid-x509-certificate")
            assertFalse(store.hasIdentity())
            assertNull(store.certificatePem())
            assertNull(store.certificateDates())

            // Zero-byte identity.json.
            val bundleFile = File(dir, IdentityDirectory.BUNDLE_FILE)
            bundleFile.writeText("")
            assertFalse(store.hasIdentity())
            assertNull(store.certificatePem())

            // Malformed JSON in identity.json.
            bundleFile.writeText("{not-json")
            assertFalse(store.hasIdentity())
            assertNull(store.certificatePem())

            // Valid JSON with unparseable certificatePem.
            bundleFile.writeText("""{"certificatePem":"garbage","caPem":"","notAfter":"","renewAfter":""}""")
            assertFalse(store.hasIdentity())
            assertNull(store.certificatePem())
            assertNull(store.certificateDates())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun snapshotReturnsAllNullWhenDatesAreAbsentOrCorruptedEvenWithStaleMetadata() {
        val dir = tempDir()
        try {
            val expectedEmpty = IdentityDirectory.Snapshot(null, null, null, null, null)
            val store = IdentityDirectory(dir)

            // Legacy metadata files without device.crt must not leak stale fields.
            File(dir, IdentityDirectory.LEGACY_CA_FILE).writeText("-----BEGIN CERTIFICATE-----\nstale\n-----END CERTIFICATE-----\n")
            File(dir, IdentityDirectory.LEGACY_NOT_AFTER_FILE).writeText("2026-11-16T00:00:00+00:00\n")
            File(dir, IdentityDirectory.LEGACY_RENEW_AFTER_FILE).writeText("2026-09-17T00:00:00+00:00\n")
            assertEquals(expectedEmpty, store.snapshot())
            assertFalse(store.snapshot().hasIdentity)

            // Legacy metadata files with a corrupted device.crt must also return all-null.
            File(dir, IdentityDirectory.LEGACY_CERTIFICATE_FILE).writeText("corrupted-cert-data")
            assertEquals(expectedEmpty, store.snapshot())
            assertFalse(store.snapshot().hasIdentity)

            // JSON bundle with corrupted certificatePem and populated metadata must return all-null.
            File(dir, IdentityDirectory.BUNDLE_FILE).writeText(
                """{"certificatePem":"corrupted","caPem":"stale-ca","notAfter":"2026-11-16T00:00:00+00:00","renewAfter":"2026-09-17T00:00:00+00:00"}"""
            )
            assertEquals(expectedEmpty, store.snapshot())
            assertFalse(store.snapshot().hasIdentity)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun unreadableIdentityFilesReturnNullInsteadOfThrowingIOException() {
        val dir = tempDir()
        try {
            val bundle = TestCertificates.issueBundle(
                publicKey = TestCertificates.generateKeyPair().public,
            )
            val store = IdentityDirectory(dir)
            store.save(bundle.certificatePem, bundle.caPem, bundle.notAfter, bundle.renewAfter)

            val bundleFile = File(dir, IdentityDirectory.BUNDLE_FILE)
            assertTrue("test requires non-root unreadable file support", bundleFile.setReadable(false))
            try {
                assertFalse(store.hasIdentity())
                assertNull(store.certificatePem())
                assertNull(store.caPem())
                assertNull(store.notAfter())
                assertNull(store.renewAfter())
                assertNull(store.certificateDates())
                assertEquals(IdentityLifecycle.Stance.Unenrolled, store.stance(1_790_000_000L))
            } finally {
                bundleFile.setReadable(true)
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun concurrentSaveAndUpdateRenewAfterStayConsistent() {
        val dir = tempDir()
        val bundleA = TestCertificates.issueBundle(
            publicKey = TestCertificates.generateKeyPair().public,
            notAfter = "2026-11-16T00:00:00+00:00",
            renewAfter = "2026-09-17T00:00:00+00:00",
        )
        val bundleB = TestCertificates.issueBundle(
            publicKey = TestCertificates.generateKeyPair().public,
            notAfter = "2027-02-14T00:00:00+00:00",
            renewAfter = "2026-12-16T00:00:00+00:00",
        )
        val start = CountDownLatch(1)
        val failure = AtomicReference<Throwable?>(null)
        val pool = Executors.newFixedThreadPool(4)
        try {
            val initial = IdentityDirectory(dir)
            initial.save(bundleA.certificatePem, bundleA.caPem, bundleA.notAfter, bundleA.renewAfter)

            val tasks = listOf(
                pool.submit {
                    start.await()
                    val writer = IdentityDirectory(dir)
                    try {
                        repeat(15) { i ->
                            val b = if (i % 2 == 0) bundleA else bundleB
                            writer.save(b.certificatePem, b.caPem, b.notAfter, b.renewAfter)
                        }
                    } catch (e: Throwable) {
                        failure.compareAndSet(null, e)
                    }
                },
                pool.submit {
                    start.await()
                    val updater = IdentityDirectory(dir)
                    try {
                        repeat(15) { i ->
                            updater.updateRenewAfter("2026-10-${String.format("%02d", (i % 20) + 1)}T00:00:00+00:00")
                        }
                    } catch (e: Throwable) {
                        failure.compareAndSet(null, e)
                    }
                },
                pool.submit {
                    start.await()
                    val reader = IdentityDirectory(dir)
                    try {
                        repeat(30) {
                            val snap = reader.snapshot()
                            assertTrue(snap.hasIdentity)
                            assertNotNull(snap.certificatePem)
                            assertNotNull(snap.dates)
                        }
                    } catch (e: Throwable) {
                        failure.compareAndSet(null, e)
                    }
                },
            )
            start.countDown()
            tasks.forEach { it.get() }
            failure.get()?.let { throw AssertionError("concurrent identity access failed", it) }

            val finalStore = IdentityDirectory(dir)
            assertTrue(finalStore.hasIdentity())
            assertNotNull(finalStore.certificatePem())
            assertNotNull(finalStore.renewAfter())
            assertEquals(listOf(IdentityDirectory.BUNDLE_FILE), dir.listFiles()?.map { it.name })
        } finally {
            pool.shutdownNow()
            dir.deleteRecursively()
        }
    }
}
