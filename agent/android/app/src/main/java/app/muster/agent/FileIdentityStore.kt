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
    private val certificateFile = File(dir, "device.crt")

    override fun save(
        certificatePem: String,
        caPem: String,
        notAfter: String,
        renewAfter: String,
    ) {
        // Staged and renamed, each one. Renewal runs inside a
        // boot broadcast that may run out of time, and a device.crt cut off
        // part way is an identity the server refuses with no way back on the
        // device. A failed write throws and leaves the previous file whole.
        StagedWrite.replace(certificateFile, certificatePem)
        StagedWrite.replace(File(dir, "ca.crt"), caPem)
        // One line each, so a human reading it over adb gets an answer rather
        // than a parsing exercise.
        StagedWrite.replace(File(dir, "not-after"), notAfter)
        StagedWrite.replace(File(dir, "renew-after"), renewAfter)
        // Clear terminal renewal refusal only after all four staged files
        // replaced cleanly (and after IssuedIdentityValidator already passed).
        RenewalRefusalStore.clear(deviceProtectedContext)
    }

    override fun hasIdentity(): Boolean = certificateFile.isFile

    override fun blocksEnrollment(): Boolean = EnrollmentEligibility.blocksEnrollment(
        hasIdentity = hasIdentity(),
        stance = stance(),
        revoked = RevocationStore.current(deviceProtectedContext),
        renewalRefused = RenewalRefusalStore.current(deviceProtectedContext),
    )

    fun certificateDates(): EnrollmentEligibility.CertificateDates? =
        EnrollmentEligibility.readCertificateDates(certificateFile)

    fun stance(now: Long = System.currentTimeMillis() / 1000): IdentityLifecycle.Stance =
        EnrollmentEligibility.stanceOf(
            certificateFile = certificateFile,
            renewAfterIso = renewAfter(),
            now = now,
        )

    fun notAfter(): String? = File(dir, "not-after").takeIf { it.isFile }?.readText()?.trim()

    fun renewAfter(): String? = File(dir, "renew-after").takeIf { it.isFile }?.readText()?.trim()

    /**
     * The file a check-in's renew-after replaces, or null when
     * there is nothing to replace: no identity yet, or the value is unchanged.
     * The write itself is ConfigurationSteward's, the one staged-and-renamed
     * write the fetch already has, so a reader never sees half a timestamp.
     */
    fun staleRenewAfter(renewAfter: String): File? =
        File(dir, "renew-after").takeIf { hasIdentity() && renewAfter != renewAfter() }
}
