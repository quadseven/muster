package app.muster.agent

import java.io.File
import java.security.GeneralSecurityException
import java.security.InvalidAlgorithmParameterException
import java.security.KeyPair
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.cert.Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Pure-JVM tests for [KeystoreKeyLifecycle]: read-only lookup, null-certificate
 * validation, StrongBox-to-TEE fallback, exception preservation, and
 * cross-instance concurrency serialization.
 */
class KeystoreKeyLifecycleTest {

    private class InMemoryBackend(
        initialEntry: KeystoreKeyLifecycle.Entry = KeystoreKeyLifecycle.Entry.Absent,
        private val strongBoxError: Exception? = null,
        private val teeError: Exception? = null,
        private val readError: Exception? = null,
        private val generationDelayMillis: Long = 0L,
    ) : KeystoreKeyLifecycle.Backend {
        @Volatile
        var entry: KeystoreKeyLifecycle.Entry = initialEntry
        val generateCalls = AtomicInteger(0)
        val strongBoxAttempts = AtomicInteger(0)
        val teeAttempts = AtomicInteger(0)
        val fallbackNotifications = AtomicInteger(0)
        val failureNotifications = AtomicInteger(0)

        override fun readEntry(): KeystoreKeyLifecycle.Entry {
            readError?.let { throw it }
            return entry
        }

        override fun generateKeyPair(strongBox: Boolean): KeyPair {
            if (strongBox) {
                strongBoxAttempts.incrementAndGet()
                strongBoxError?.let { throw it }
            } else {
                teeAttempts.incrementAndGet()
                teeError?.let { throw it }
            }
            if (generationDelayMillis > 0L) {
                Thread.sleep(generationDelayMillis)
            }
            generateCalls.incrementAndGet()
            val ca = TestCertificates.createRootCa("Device Key")
            entry = KeystoreKeyLifecycle.Entry.PrivateKeyRecord(ca.keyPair.private, ca.certificate)
            return ca.keyPair
        }

        override fun onStrongBoxFallback(error: Exception) {
            fallbackNotifications.incrementAndGet()
        }

        override fun onGenerationFailure(error: Exception) {
            failureNotifications.incrementAndGet()
        }
    }

    private fun existingRecord(): Pair<KeyPair, Certificate> {
        val ca = TestCertificates.createRootCa("Existing Device")
        return ca.keyPair to ca.certificate
    }

    private fun assertKeystoreError(block: () -> Unit): GeneralSecurityException {
        try {
            block()
            fail("expected GeneralSecurityException")
        } catch (e: GeneralSecurityException) {
            assertEquals("keystore error", ProvenExchange.describeFailure(e))
            return e
        }
        throw AssertionError("unreachable")
    }

    @Test
    fun loadExistingReturnsExistingKeyWithoutGenerating() {
        val (pair, cert) = existingRecord()
        val backend = InMemoryBackend(
            initialEntry = KeystoreKeyLifecycle.Entry.PrivateKeyRecord(pair.private, cert),
        )
        val lifecycle = KeystoreKeyLifecycle(lock = Any(), backend = backend)

        val material = lifecycle.loadExisting()

        assertArrayEquals(pair.public.encoded, material.publicKey.encoded)
        assertEquals(0, backend.generateCalls.get())
    }

    @Test
    fun loadExistingThrowsKeyStoreExceptionWhenAliasIsAbsentWithoutGenerating() {
        val backend = InMemoryBackend(initialEntry = KeystoreKeyLifecycle.Entry.Absent)
        val lifecycle = KeystoreKeyLifecycle(lock = Any(), backend = backend)

        val thrown = assertKeystoreError { lifecycle.loadExisting() }

        assertTrue(thrown is KeyStoreException)
        assertEquals(0, backend.generateCalls.get())
    }

    @Test
    fun loadExistingThrowsKeyStoreExceptionWhenEntryIsWrongTypeWithoutGenerating() {
        val backend = InMemoryBackend(initialEntry = KeystoreKeyLifecycle.Entry.WrongType)
        val lifecycle = KeystoreKeyLifecycle(lock = Any(), backend = backend)

        val thrown = assertKeystoreError { lifecycle.loadExisting() }

        assertTrue(thrown is KeyStoreException)
        assertEquals(0, backend.generateCalls.get())
    }

    @Test
    fun loadExistingThrowsKeyStoreExceptionWhenCertificateIsNull() {
        val pair = TestCertificates.generateKeyPair()
        val backend = InMemoryBackend(
            initialEntry = KeystoreKeyLifecycle.Entry.PrivateKeyRecord(pair.private, certificate = null),
        )
        val lifecycle = KeystoreKeyLifecycle(lock = Any(), backend = backend)

        val thrown = assertKeystoreError { lifecycle.loadExisting() }

        assertTrue(thrown is KeyStoreException)
        assertEquals(0, backend.generateCalls.get())
    }

    @Test
    fun ensureThrowsKeyStoreExceptionWhenExistingCertificateIsNullWithoutOverwriting() {
        val pair = TestCertificates.generateKeyPair()
        val backend = InMemoryBackend(
            initialEntry = KeystoreKeyLifecycle.Entry.PrivateKeyRecord(pair.private, certificate = null),
        )
        val lifecycle = KeystoreKeyLifecycle(lock = Any(), backend = backend)

        val thrown = assertKeystoreError { lifecycle.ensure() }

        assertTrue(thrown is KeyStoreException)
        assertEquals(0, backend.generateCalls.get())
    }

    @Test
    fun ensureThrowsKeyStoreExceptionWhenExistingEntryIsWrongTypeWithoutOverwriting() {
        val backend = InMemoryBackend(initialEntry = KeystoreKeyLifecycle.Entry.WrongType)
        val lifecycle = KeystoreKeyLifecycle(lock = Any(), backend = backend)

        val thrown = assertKeystoreError { lifecycle.ensure() }

        assertTrue(thrown is KeyStoreException)
        assertEquals(0, backend.generateCalls.get())
    }

    @Test
    fun ensureFallsBackFromStrongBoxToTee() {
        val backend = InMemoryBackend(
            strongBoxError = ProviderException("strongbox unavailable"),
        )
        val lifecycle = KeystoreKeyLifecycle(lock = Any(), backend = backend)

        val material = lifecycle.ensure()

        assertEquals(1, backend.strongBoxAttempts.get())
        assertEquals(1, backend.fallbackNotifications.get())
        assertEquals(1, backend.teeAttempts.get())
        assertEquals(1, backend.generateCalls.get())
        assertArrayEquals(
            (backend.entry as KeystoreKeyLifecycle.Entry.PrivateKeyRecord).certificate!!.publicKey.encoded,
            material.publicKey.encoded,
        )
    }

    @Test
    fun ensurePreservesGeneralSecurityExceptionOnTeeFailure() {
        val rootCause = InvalidAlgorithmParameterException("tee unavailable")
        val backend = InMemoryBackend(
            strongBoxError = ProviderException("strongbox unavailable"),
            teeError = rootCause,
        )
        val lifecycle = KeystoreKeyLifecycle(lock = Any(), backend = backend)

        val thrown = assertKeystoreError { lifecycle.ensure() }

        assertTrue(thrown === rootCause)
        assertEquals(1, backend.failureNotifications.get())
    }

    @Test
    fun ensureWrapsNonSecurityFailureInKeyStoreExceptionOnTeeFailure() {
        val backend = InMemoryBackend(
            strongBoxError = ProviderException("strongbox unavailable"),
            teeError = ProviderException("tee provider fault"),
        )
        val lifecycle = KeystoreKeyLifecycle(lock = Any(), backend = backend)

        val thrown = assertKeystoreError { lifecycle.ensure() }

        assertTrue(thrown is KeyStoreException)
        assertEquals(1, backend.failureNotifications.get())
    }

    @Test
    fun lookupWrapsNonSecurityExceptionsInKeyStoreException() {
        val backend = InMemoryBackend(readError = ProviderException("keystore locked"))
        val lifecycle = KeystoreKeyLifecycle(lock = Any(), backend = backend)

        val thrown = assertKeystoreError { lifecycle.loadExisting() }

        assertTrue(thrown is KeyStoreException)
    }

    @Test
    fun concurrentEnsureAcrossInstancesGeneratesOnlyOneKeypair() {
        val sharedLock = Any()
        val backend = InMemoryBackend(generationDelayMillis = 25L)
        val workerCount = 6
        val ready = CountDownLatch(workerCount)
        val go = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(workerCount)
        try {
            val futures = (0 until workerCount).map {
                pool.submit<ByteArray> {
                    val instance = KeystoreKeyLifecycle(lock = sharedLock, backend = backend)
                    ready.countDown()
                    assertTrue(go.await(5, TimeUnit.SECONDS))
                    instance.ensure().publicKey.encoded
                }
            }
            assertTrue(ready.await(5, TimeUnit.SECONDS))
            go.countDown()
            val keys = futures.map { it.get(5, TimeUnit.SECONDS) }

            assertEquals("concurrent ensure must generate at most once", 1, backend.generateCalls.get())
            keys.forEach { encoded ->
                assertArrayEquals(keys.first(), encoded)
            }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun fromKeyStoreEntryMapsNullSecretAndPrivateKeyEntries() {
        val (pair, cert) = existingRecord()
        val privateEntry = KeyStore.PrivateKeyEntry(pair.private, arrayOf(cert))
        val secretEntry = KeyStore.SecretKeyEntry(SecretKeySpec(ByteArray(16), "AES"))

        assertEquals(KeystoreKeyLifecycle.Entry.Absent, KeystoreKeyLifecycle.fromKeyStoreEntry(null))
        assertEquals(KeystoreKeyLifecycle.Entry.WrongType, KeystoreKeyLifecycle.fromKeyStoreEntry(secretEntry))
        val mapped = KeystoreKeyLifecycle.fromKeyStoreEntry(privateEntry)
        assertTrue(mapped is KeystoreKeyLifecycle.Entry.PrivateKeyRecord)
        assertArrayEquals(
            pair.public.encoded,
            (mapped as KeystoreKeyLifecycle.Entry.PrivateKeyRecord).certificate?.publicKey?.encoded,
        )
    }

    @Test
    fun androidAdaptersUseReadOnlyLookupAndSharedLock() {
        val identityCode = readCode("DeviceIdentity.kt")
        assertTrue(
            "KeystoreIdentity.signBase64 must call loadExisting()",
            identityCode.contains("AndroidKeystoreKeys(context).loadExisting()"),
        )
        assertFalse(
            "KeystoreIdentity must not call ensure()",
            identityCode.contains(".ensure()"),
        )

        val keystoreCode = readCode("AndroidKeystoreKeys.kt")
        assertTrue(
            "AndroidKeystoreKeys must delegate to KeystoreKeyLifecycle",
            keystoreCode.contains("KeystoreKeyLifecycle("),
        )
        assertTrue(
            "AndroidKeystoreKeys must synchronize on a shared Companion lock",
            keystoreCode.contains("private val KEY_LOCK = Any()"),
        )
        assertTrue(
            "AndroidKeystoreKeys must keep DEFAULT_ALIAS unchanged",
            keystoreCode.contains("const val DEFAULT_ALIAS = \"muster-device-identity\""),
        )
    }

    private fun readCode(name: String): String = readSource(name).lines()
        .map { it.trim() }
        .filterNot { it.startsWith("//") || it.startsWith("*") || it.startsWith("/*") }
        .joinToString("\n")

    private fun readSource(name: String): String {
        val relative = "src/main/java/app/muster/agent/$name"
        var here: File? = File(".").absoluteFile
        repeat(8) {
            val directory = here ?: return@repeat
            for (candidate in listOf(
                File(directory, relative),
                File(directory, "agent/android/app/$relative"),
            )) {
                if (candidate.isFile) return candidate.readText()
            }
            here = directory.parentFile
        }
        throw AssertionError("could not find $name from ${File(".").absolutePath}")
    }
}
