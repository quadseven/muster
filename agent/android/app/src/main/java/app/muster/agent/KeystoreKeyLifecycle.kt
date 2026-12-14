package app.muster.agent

import java.security.GeneralSecurityException
import java.security.KeyPair
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.Certificate

/**
 * Pure-JVM coordinator for the device identity key lifecycle.
 *
 * Keeps key lookup, synchronized check-then-generate, StrongBox-to-TEE
 * fallback, and exception preservation off `android.*` so every failure mode
 * and concurrency invariant is verified in the pure-JVM test suite.
 */
class KeystoreKeyLifecycle(
    private val lock: Any,
    private val backend: Backend,
) : EnrollmentFlow.DeviceKeys {

    /** Normalized result of reading the device key alias from a keystore. */
    sealed interface Entry {
        object Absent : Entry
        object WrongType : Entry
        data class PrivateKeyRecord(
            val privateKey: PrivateKey,
            val certificate: Certificate?,
        ) : Entry
    }

    /** Platform adapter supplying keystore reads, key generation, and logging hooks. */
    interface Backend {
        fun readEntry(): Entry
        fun generateKeyPair(strongBox: Boolean): KeyPair
        fun onGenerating() {}
        fun onStrongBoxFallback(error: Exception) {}
        fun onGenerationFailure(error: Exception) {}
    }

    override fun ensure(): EnrollmentFlow.DeviceKeys.Material = synchronized(lock) {
        when (val entry = readEntrySafe()) {
            is Entry.PrivateKeyRecord -> materialFromRecord(entry)
            is Entry.WrongType ->
                throw KeyStoreException("keystore entry is not a private key entry")
            is Entry.Absent -> {
                backend.onGenerating()
                val pair = generateWithFallback()
                material(pair.private, pair.public)
            }
        }
    }

    override fun loadExisting(): EnrollmentFlow.DeviceKeys.Material = synchronized(lock) {
        when (val entry = readEntrySafe()) {
            is Entry.PrivateKeyRecord -> materialFromRecord(entry)
            is Entry.WrongType ->
                throw KeyStoreException("keystore entry is not a private key entry")
            is Entry.Absent ->
                throw KeyStoreException("device key alias is absent")
        }
    }

    private fun readEntrySafe(): Entry = try {
        backend.readEntry()
    } catch (e: GeneralSecurityException) {
        throw e
    } catch (e: Exception) {
        throw KeyStoreException("could not read device key from keystore", e)
    }

    private fun materialFromRecord(
        record: Entry.PrivateKeyRecord,
    ): EnrollmentFlow.DeviceKeys.Material {
        val publicKey = record.certificate?.publicKey
            ?: throw KeyStoreException("keystore entry has no certificate")
        return material(record.privateKey, publicKey)
    }

    private fun generateWithFallback(): KeyPair {
        try {
            return backend.generateKeyPair(strongBox = true)
        } catch (e: Exception) {
            backend.onStrongBoxFallback(e)
        }
        return try {
            backend.generateKeyPair(strongBox = false)
        } catch (e: GeneralSecurityException) {
            backend.onGenerationFailure(e)
            throw e
        } catch (e: Exception) {
            backend.onGenerationFailure(e)
            throw KeyStoreException("could not generate device key in keystore", e)
        }
    }

    private fun material(
        privateKey: PrivateKey,
        publicKey: PublicKey,
    ): EnrollmentFlow.DeviceKeys.Material = try {
        val signer = Signature.getInstance(CertificateRequest.SIGNATURE_ALGORITHM)
        signer.initSign(privateKey)
        EnrollmentFlow.DeviceKeys.Material(publicKey, signer)
    } catch (e: GeneralSecurityException) {
        throw e
    } catch (e: Exception) {
        throw KeyStoreException("could not initialize device key signer", e)
    }

    companion object {
        fun fromKeyStoreEntry(entry: KeyStore.Entry?): Entry = when (entry) {
            null -> Entry.Absent
            is KeyStore.PrivateKeyEntry -> Entry.PrivateKeyRecord(entry.privateKey, entry.certificate)
            else -> Entry.WrongType
        }
    }
}
