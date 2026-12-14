package app.muster.agent

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.UserManager
import android.util.Log
import java.io.File
import java.io.IOException

/**
 * Put the device's Private DNS where the private-dns file says (muster#262).
 *
 * AN ABSENT FILE IS NOT AN EMPTY ONE, and neither changes anything: no file, or
 * a file with no instruction, leaves the setting and its lock exactly as they
 * are. `off` hands the setting back to automatic and lifts the lock muster set.
 *
 * THE SET CALL CHECKS THE HOST. `setGlobalPrivateDnsModeSpecifiedHost` asks the
 * host for DNS over TLS before it switches, which is why it must not run on the
 * main thread (BootReceiver runs every step off it) and why its result is
 * reported: PRIVATE_DNS_SET_ERROR_HOST_NOT_SERVING means the setting did not
 * change, not that it changed to something broken.
 *
 * READ BACK, like every steward: the mode and host in force after the call are
 * what the report says, not what was asked for.
 */
class PrivateDnsSteward(private val context: Context) {

    fun configFile(): File = File(
        // Device-protected: this runs at LOCKED_BOOT_COMPLETED, before first unlock.
        context.createDeviceProtectedStorageContext().filesDir, PrivateDnsPolicy.FILE_NAME
    )

    data class Outcome(
        val mode: Int = PrivateDnsPolicy.MODE_UNKNOWN,
        val host: String? = null,
        val changed: Boolean = false,
        val setError: String? = null,
        val locked: Boolean = false,
        val refused: String? = null,
        val inert: String? = null,
        val withdrawn: Boolean = false,
    ) : StepOutcome {

        override fun concerns(): List<String> = buildList {
            if (!withdrawn) inert?.let { add("nothing enforced - $it") }
            refused?.let { add("REFUSED private-dns file - $it") }
            setError?.let { add("private DNS was not set - $it") }
        }

        override fun toString(): String = when {
            withdrawn -> "withdrawn"
            inert != null -> "nothing done: $inert"
            else -> buildString {
                append("mode=${modeName(mode)}")
                if (host != null) append(" host=$host")
                append(" changed=$changed locked=$locked")
                if (setError != null) append(" SET_ERROR=$setError")
                if (refused != null) append(" REFUSED=$refused")
            }
        }
    }

    fun reconcile(): Outcome {
        val file = configFile()
        if (!file.isFile) return reconcileAbsent(file)
        if (!MusterDeviceAdminReceiver.isDeviceOwner(context)) {
            return Outcome(inert = "not device owner; private DNS cannot be set")
        }
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
            ?: return Outcome(inert = "no DevicePolicyManager")
        val admin = MusterDeviceAdminReceiver.component(context)

        val desired = try {
            PrivateDnsPolicy.read(file.readText())
        } catch (e: IOException) {
            return Outcome(inert = "private-dns file at ${file.absolutePath} could not be read")
        }
        if (desired is PrivateDnsPolicy.Desired.Refused) {
            Log.w(TAG, "private-dns refused: ${desired.why}")
        }
        return applyDesired(dpm, admin, desired)
    }

    private fun reconcileAbsent(file: File): Outcome {
        val dir = context.createDeviceProtectedStorageContext().filesDir
        val state = try {
            PolicyWithdrawalPolicy.readState(dir, PrivateDnsPolicy.FILE_NAME)
        } catch (e: IOException) {
            Log.w(TAG, "could not read private DNS withdrawal marker: ${e.javaClass.simpleName}")
            return Outcome(inert = "could not read private DNS withdrawal state")
        }
        if (state == PolicyWithdrawalPolicy.State.NONE) {
            return Outcome(inert = "no private-dns file at ${file.absolutePath}")
        }
        if (PolicyWithdrawalPolicy.isQuietHealthy(state)) {
            return Outcome(withdrawn = true)
        }
        return rollbackWithdrawal(dir)
    }

    private fun rollbackWithdrawal(dir: File): Outcome {
        if (!MusterDeviceAdminReceiver.isDeviceOwner(context)) {
            return Outcome(inert = "not device owner; private DNS cannot be cleared")
        }
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
            ?: return Outcome(inert = "no DevicePolicyManager")
        val admin = MusterDeviceAdminReceiver.component(context)

        val outcome = applyDesired(dpm, admin, PrivateDnsPolicy.Desired.Off)
        val stillLockedByUs = dpm.getUserRestrictions(admin).getBoolean(PrivateDnsPolicy.LOCK_RESTRICTION, false)
        val verified = outcome.setError == null &&
            outcome.mode != PrivateDnsPolicy.MODE_PROVIDER_HOSTNAME &&
            !stillLockedByUs
        if (!verified) {
            val failure = outcome.setError ?: "private DNS rollback did not take effect"
            Log.e(TAG, "private-dns: withdrawal rollback failed ($failure; mode=${modeName(outcome.mode)} lockedByUs=$stillLockedByUs)")
            return if (outcome.setError != null) {
                outcome
            } else {
                outcome.copy(setError = failure)
            }
        }
        return if (markWithdrawalSettled(dir)) {
            outcome
        } else {
            outcome.copy(inert = "could not record settled private DNS withdrawal")
        }
    }

    private fun applyDesired(
        dpm: DevicePolicyManager,
        admin: android.content.ComponentName,
        desired: PrivateDnsPolicy.Desired,
    ): Outcome {
        var setError: String? = null
        var changed = false
        when (val action = PrivateDnsPolicy.plan(desired, dpm.getGlobalPrivateDnsMode(admin), dpm.getGlobalPrivateDnsHost(admin))) {
            is PrivateDnsPolicy.Action.SetHost -> {
                val result = dpm.setGlobalPrivateDnsModeSpecifiedHost(admin, action.hostname)
                if (result == 0) changed = true else setError = PrivateDnsPolicy.describeResult(result)
            }
            PrivateDnsPolicy.Action.SetOpportunistic -> {
                val result = dpm.setGlobalPrivateDnsModeOpportunistic(admin)
                if (result == 0) changed = true else setError = PrivateDnsPolicy.describeResult(result)
            }
            null -> {}
        }

        // The lock follows a host muster manages, and comes off only on `off`:
        // an unset or refused file changes nothing, the lock included.
        val lockedByUs = dpm.getUserRestrictions(admin).getBoolean(PrivateDnsPolicy.LOCK_RESTRICTION, false)
        when {
            PrivateDnsPolicy.wantsLock(desired) && setError == null && !lockedByUs ->
                dpm.addUserRestriction(admin, PrivateDnsPolicy.LOCK_RESTRICTION)
            desired == PrivateDnsPolicy.Desired.Off && lockedByUs ->
                dpm.clearUserRestriction(admin, PrivateDnsPolicy.LOCK_RESTRICTION)
        }

        val users = context.getSystemService(UserManager::class.java)
        val outcome = Outcome(
            mode = dpm.getGlobalPrivateDnsMode(admin),
            host = dpm.getGlobalPrivateDnsHost(admin),
            changed = changed,
            setError = setError,
            locked = users?.userRestrictions?.getBoolean(PrivateDnsPolicy.LOCK_RESTRICTION, false) ?: false,
            refused = (desired as? PrivateDnsPolicy.Desired.Refused)?.why,
        )
        Log.i(TAG, "private-dns $outcome")
        return outcome
    }

    private fun markWithdrawalSettled(dir: File): Boolean = try {
        PolicyWithdrawalPolicy.markSettled(dir, PrivateDnsPolicy.FILE_NAME)
        true
    } catch (e: IOException) {
        Log.e(TAG, "could not write settled private DNS withdrawal marker: ${e.javaClass.simpleName}")
        false
    }

    companion object {
        private const val TAG = "muster"

        fun modeName(mode: Int): String = when (mode) {
            PrivateDnsPolicy.MODE_OFF -> "off"
            PrivateDnsPolicy.MODE_OPPORTUNISTIC -> "automatic"
            PrivateDnsPolicy.MODE_PROVIDER_HOSTNAME -> "hostname"
            else -> "unknown"
        }
    }
}
