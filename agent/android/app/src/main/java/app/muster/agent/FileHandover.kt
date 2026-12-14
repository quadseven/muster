package app.muster.agent

import android.content.Context
import android.util.Log

/**
 * What provisioning left behind, on disk.
 *
 * DEVICE-PROTECTED STORAGE, for the same reason `server-url` and the identity
 * are there: this is read by a device that has just been wiped and may never be
 * unlocked by anybody. Credential-protected storage is unreadable before first
 * unlock, so a code written there would be invisible at exactly the moment it
 * is for.
 *
 * Beside `server-url` and deliberately in the same directory. The two arrive in
 * the same admin extras bundle, are written by the same activity, and are
 * useless apart - a code with nowhere to send it enrolls nothing, and an
 * address with no code is the device that waits to be typed at.
 */
class FileHandover(context: Context) : HandsFreeEnrollment.Handover {

    private val directory = HandoverDirectory(
        dir = context.createDeviceProtectedStorageContext().filesDir,
        onError = { message, error ->
            if (error != null) Log.e(TAG, message, error) else Log.e(TAG, message)
        },
        onWarn = { message -> Log.w(TAG, message) },
    )

    override fun pairingCode(): String? = directory.pairingCode()

    override fun requestId(): String? = directory.requestId()

    override fun rememberRequest(requestId: String) = directory.rememberRequest(requestId)

    override fun forget() = directory.forget()

    fun serverUrl(): String? = directory.serverUrl()

    companion object {
        private const val TAG = "muster"

        /**
         * The names are an interface with an operator holding adb, not locals.
         *
         * `docs/provisioning-a-pixel.md` and any future runbook name these when
         * a device will not enroll and somebody has to look at why. Renaming one
         * costs nothing at build time and makes every written instruction wrong.
         */
        const val PAIRING_CODE = HandoverDirectory.PAIRING_CODE
        const val REQUEST_ID = HandoverDirectory.REQUEST_ID
        const val SERVER_URL = HandoverDirectory.SERVER_URL
    }
}
