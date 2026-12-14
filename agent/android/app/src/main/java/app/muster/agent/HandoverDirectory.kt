package app.muster.agent

import java.io.File
import java.io.IOException

/**
 * Pure-JVM file operations for provisioning handover files.
 *
 * Kept free of `android.*` imports so the standalone JVM test harness can
 * prove atomic `enroll-request` persistence, `IOException` resilience, and
 * cleanup without an Android runtime. `FileHandover` wraps this over
 * device-protected storage.
 */
class HandoverDirectory(
    private val dir: File,
    private val onError: (String, Exception?) -> Unit = { _, _ -> },
    private val onWarn: (String) -> Unit = {},
) : HandsFreeEnrollment.Handover {

    override fun pairingCode(): String? =
        ProvisioningPolicy.pairingCode(read(PAIRING_CODE))

    override fun requestId(): String? =
        read(REQUEST_ID)?.trim()?.takeIf { it.isNotEmpty() }

    fun serverUrl(): String? =
        read(SERVER_URL)?.trim()?.takeIf { it.isNotEmpty() }

    /**
     * Stage, sync, and rename `enroll-request` atomically, then read it back.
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
        val landed = read(REQUEST_ID)?.trim()
        if (landed != requestId) {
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

    private fun read(name: String): String? {
        val file = File(dir, name)
        if (!file.isFile) return null
        return try {
            file.readText()
        } catch (e: IOException) {
            onWarn("could not read $name: ${e.message ?: e.javaClass.simpleName}")
            null
        }
    }

    companion object {
        /**
         * The names are an interface with an operator holding adb, not locals.
         *
         * `docs/provisioning-a-pixel.md` and runbooks name these when a device
         * will not enroll and somebody has to inspect why.
         */
        const val PAIRING_CODE = "pairing-code"
        const val REQUEST_ID = "enroll-request"
        const val SERVER_URL = "server-url"
    }
}
