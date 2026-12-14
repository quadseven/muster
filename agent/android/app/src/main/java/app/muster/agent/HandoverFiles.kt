package app.muster.agent

import java.io.File

/**
 * Pure-JVM file operations for the hands-free enrollment handover.
 *
 * Kept free of `android.*` imports so the JVM test lane can prove atomic
 * `enroll-request` persistence and cleanup without an Android runtime.
 * `FileHandover` delegates to this class over device-protected storage.
 */
class HandoverFiles(
    private val dir: File,
    private val onError: (String, Exception?) -> Unit = { _, _ -> },
    private val onWarn: (String) -> Unit = {},
) : HandsFreeEnrollment.Handover {

    override fun pairingCode(): String? =
        ProvisioningPolicy.pairingCode(read(PAIRING_CODE))

    override fun requestId(): String? =
        read(REQUEST_ID)?.trim()?.takeIf { it.isNotEmpty() }

    /**
     * Stage and rename `enroll-request` atomically, then read it back.
     *
     * The pairing code is spent the instant the server accepts it, so losing or
     * truncating this id strands the vouched certificate. Never throws, because
     * callers run inside provisioning and boot receivers.
     */
    override fun rememberRequest(requestId: String) {
        val target = File(dir, REQUEST_ID)
        try {
            StagedWrite.replace(target, requestId)
        } catch (e: Exception) {
            onError("could not write $REQUEST_ID: a vouch for this device may go uncollected", e)
            return
        }
        if (target.takeIf { it.isFile }?.readText()?.trim() != requestId) {
            onError(
                "$REQUEST_ID did not land: this device will re-present a spent " +
                    "code after a reboot and be refused, and the certificate " +
                    "already vouched for will never be collected",
                null,
            )
        }
    }

    override fun forget() {
        for (name in listOf(PAIRING_CODE, REQUEST_ID)) {
            val file = File(dir, name)
            if (file.exists() && !file.delete()) {
                onWarn("could not delete $name; it will be re-presented and refused")
            }
        }
    }

    private fun read(name: String): String? =
        File(dir, name).takeIf { it.isFile }?.readText()

    companion object {
        /**
         * The names are an interface with an operator holding adb, not locals.
         *
         * `docs/provisioning-a-pixel.md` and runbooks name these when a device
         * will not enroll and somebody has to inspect why.
         */
        const val PAIRING_CODE = "pairing-code"
        const val REQUEST_ID = "enroll-request"
    }
}
