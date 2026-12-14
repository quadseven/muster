package app.muster.agent

import android.content.Context
import java.io.File

/**
 * Where the issued certificate lives.
 *
 * Device-protected storage, for the same reason the wallpaper state is: the
 * agent runs before first unlock on an appliance that may sit in a cupboard for
 * days, and credential-protected storage is unreadable then. An identity the
 * device cannot read at boot is an identity it does not have.
 *
 * The PRIVATE key is not here and never will be - it is in the keystore, which
 * is the whole point (AndroidKeystoreKeys). These are public certificates.
 */
class FileIdentityStore(context: Context) : EnrollmentFlow.IdentityStore {

    private val deviceProtectedContext = context.createDeviceProtectedStorageContext()
    private val dir = File(
        deviceProtectedContext.filesDir, "identity"
    ).apply { mkdirs() }
    private val directory = IdentityDirectory(dir)

    override fun save(
        certificatePem: String,
        caPem: String,
        notAfter: String,
        renewAfter: String,
    ) {
        directory.save(
            certificatePem = certificatePem,
            caPem = caPem,
            notAfter = notAfter,
            renewAfter = renewAfter,
        )
        // Clear terminal renewal refusal only after the atomic identity bundle
        // replaced cleanly (and after IssuedIdentityValidator already passed).
        RenewalRefusalStore.clear(deviceProtectedContext)
    }

    override fun hasIdentity(): Boolean = directory.hasIdentity()

    override fun blocksEnrollment(): Boolean {
        val snapshot = directory.snapshot()
        val stance = EnrollmentEligibility.stanceOf(
            dates = snapshot.dates,
            renewAfter = EnrollmentEligibility.parseIsoEpoch(snapshot.renewAfter),
            now = System.currentTimeMillis() / 1000,
        )
        return EnrollmentEligibility.blocksEnrollment(
            hasIdentity = snapshot.hasIdentity,
            stance = stance,
            revoked = RevocationStore.current(deviceProtectedContext),
            renewalRefused = RenewalRefusalStore.current(deviceProtectedContext),
        )
    }

    fun snapshot(): IdentityDirectory.Snapshot = directory.snapshot()

    fun certificatePem(): String? = directory.certificatePem()

    fun certificateDates(): EnrollmentEligibility.CertificateDates? = directory.certificateDates()

    fun stance(now: Long = System.currentTimeMillis() / 1000): IdentityLifecycle.Stance =
        directory.stance(now)

    fun notAfter(): String? = directory.notAfter()

    fun renewAfter(): String? = directory.renewAfter()

    /**
     * Atomically update `renewAfter` inside `identity/identity.json`,
     * serialized with enrollment and renewal writes.
     */
    fun updateRenewAfter(renewAfter: String): Boolean = directory.updateRenewAfter(renewAfter)
}
