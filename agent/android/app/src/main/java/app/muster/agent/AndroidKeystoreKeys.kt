package app.muster.agent

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec

/**
 * The device's key, generated inside the Android Keystore and never extractable.
 *
 * THIS IS THE POINT OF THE WHOLE DESIGN. muster's rule is that a private key
 * never moves, and here that is not a promise the code makes - it is enforced
 * by the platform. `KeyStore.getEntry` hands back a `PrivateKey` object that is
 * a HANDLE; the bytes live in hardware and there is no API that returns them.
 * A control plane holding every device's private key is one breach away from
 * being every device, and this is what makes that impossible rather than
 * merely against policy.
 *
 * STRONGBOX WHERE THERE IS ONE, and a fallback where there is not. A Pixel 6a
 * has a Titan M2, so the key lives in a separate security chip. Devices without
 * one still get a TEE-backed key, which is weaker but still unextractable.
 * Asking for StrongBox unconditionally throws `StrongBoxUnavailableException`
 * on hardware that lacks it, which would mean an agent that runs on Pixels and
 * mysteriously fails everywhere else.
 *
 * WHAT IS DELIBERATELY NOT SET: no `setUserAuthenticationRequired`. These are
 * appliances that boot unattended in a cupboard, and a key that cannot be used
 * until somebody unlocks the screen is a device that never renews its own
 * certificate. That is a real security trade and it is made on purpose: the key
 * is protected by being unextractable, not by being gated on a human.
 */
class AndroidKeystoreKeys(
    private val context: Context,
    private val alias: String = DEFAULT_ALIAS,
) : EnrollmentFlow.DeviceKeys {

    private val lifecycle = KeystoreKeyLifecycle(
        lock = KEY_LOCK,
        backend = object : KeystoreKeyLifecycle.Backend {
            override fun readEntry(): KeystoreKeyLifecycle.Entry {
                val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                return KeystoreKeyLifecycle.fromKeyStoreEntry(store.getEntry(alias, null))
            }

            override fun generateKeyPair(strongBox: Boolean): KeyPair {
                val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                if (strongBox) builder.setIsStrongBoxBacked(true)

                return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
                    .apply { initialize(builder.build()) }
                    .generateKeyPair()
            }

            override fun onGenerating() {
                Log.i(TAG, "generating a device key in the keystore (alias=$alias)")
            }

            override fun onStrongBoxFallback(error: Exception) {
                Log.i(TAG, "no StrongBox on this device; using the TEE-backed keystore")
            }

            override fun onGenerationFailure(error: Exception) {
                Log.e(TAG, "keystore key generation failed", error)
            }
        },
    )

    /**
     * The device's key, generating it only if there is not one already.
     *
     * Idempotent and serialized across instances via [KEY_LOCK]: `EnrollmentFlow`
     * calls this on every retry, and concurrent enrollment callers must not race
     * to overwrite a newly generated keypair.
     */
    override fun ensure(): EnrollmentFlow.DeviceKeys.Material = lifecycle.ensure()

    /**
     * Read-only lookup of the existing device key. Never generates a new key.
     */
    override fun loadExisting(): EnrollmentFlow.DeviceKeys.Material = lifecycle.loadExisting()

    /** Is there already a key? Asked of the keystore, never cached. */
    fun exists(): Boolean =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }.containsAlias(alias)

    companion object {
        private const val TAG = "muster"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private val KEY_LOCK = Any()

        /**
         * The alias is an interface with the device, not a local name.
         *
         * Change it and every already-enrolled device generates a second key,
         * enrolls again as a stranger, and leaves the first one orphaned in
         * hardware where nothing will ever clean it up.
         */
        const val DEFAULT_ALIAS = "muster-device-identity"
    }
}
