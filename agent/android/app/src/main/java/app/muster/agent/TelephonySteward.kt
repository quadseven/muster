package app.muster.agent

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Bundle
import android.os.UserManager
import android.util.Log
import java.io.File
import java.io.IOException

/**
 * Put the device's telephony restrictions where the config file says they
 * should be.
 *
 * WHERE THE CONFIG COMES FROM, and why it is a file. Same reasoning as the
 * restrictions beside it: this app is Device Owner, so anything baked into
 * the APK can only be changed by a release, and a release eventually costs a
 * factory reset when the signing key moves. A file pushed over adb is the
 * difference between changing policy and shipping one.
 *
 * AN ABSENT FILE IS NOT AN EMPTY ONE. No file at all means nothing has been
 * configured, and the device is left exactly as it is. A file that exists and
 * is empty means "no telephony restrictions", and anything muster previously
 * set comes off.
 *
 * WHAT THE DEVICE CAN AND CANNOT ENFORCE. `block-outgoing` becomes
 * `no_outgoing_calls` through `DevicePolicyManager.addUserRestriction`, and
 * the platform enforces it (emergency calls always bypass). `block-incoming`
 * has no restriction key - no user restriction refuses an incoming call - so
 * IncomingCallScreen enforces it, and only while Muster holds the
 * call-screening role. This steward reads that role back and reports when it
 * is not held. Voicemail stays an operator step at the carrier.
 *
 * THE READ-BACK IS THE REASON THIS RETURNS A SHAPE RATHER THAN A BOOLEAN,
 * for the same reason as RestrictionSteward: `addUserRestriction` does not
 * reject a key the platform does not know, and asking what is actually in
 * force is the only question whose answer is about the device.
 */
class TelephonySteward(private val context: Context) {

    /** Where `muster telephony` pushes the file, and where ConfigurationSteward writes it. */
    fun configFile(): File = File(
        // Device-protected, like everything else the boot path reads: this runs
        // at LOCKED_BOOT_COMPLETED, before first unlock, and a credential-
        // protected read there fails in a way that looks like an empty config.
        context.createDeviceProtectedStorageContext().filesDir, TelephonyPolicy.FILE_NAME
    )

    /**
     * What happened, for the caller to log.
     *
     * [blockIncomingRequested] with [incomingScreened] false is the line that
     * matters: the file asked for incoming calls to be blocked, and the
     * platform says Muster is not the call screener, so the handset still
     * rings. The role is granted by a person on the device, so the concern
     * says where.
     */
    data class Outcome(
        val added: List<String> = emptyList(),
        val cleared: List<String> = emptyList(),
        val refused: List<TelephonyPolicy.Refusal> = emptyList(),
        val didNotTake: List<String> = emptyList(),
        val blockIncomingRequested: Boolean = false,
        val incomingScreened: Boolean = false,
        val inert: String? = null,
        val withdrawn: Boolean = false,
    ) : StepOutcome {

        override fun concerns(): List<String> = buildList {
            if (!withdrawn) inert?.let { add("nothing enforced - $it") }
            refused.forEach { add("REFUSED '${it.line}' - ${it.why}") }
            if (didNotTake.isNotEmpty()) add("DID_NOT_TAKE $didNotTake")
            if (blockIncomingRequested && !incomingScreened) {
                add("BLOCK_INCOMING requested but Muster is not the call-screening app - open Muster on the device and allow it")
            }
        }
        override fun toString(): String = when {
            withdrawn -> "withdrawn"
            inert != null -> "nothing done: $inert"
            else -> buildString {
                append("added=$added cleared=$cleared")
                if (refused.isNotEmpty()) append(" REFUSED=${refused.map { it.line }}")
                if (didNotTake.isNotEmpty()) append(" DID_NOT_TAKE=$didNotTake")
                if (blockIncomingRequested) {
                    append(" BLOCK_INCOMING=${if (incomingScreened) "screened" else "requested-not-screened"}")
                }
            }
        }
    }

    fun reconcile(): Outcome {
        val file = configFile()
        if (!file.isFile) return reconcileAbsent(file)

        // Checked, not assumed. addUserRestriction without ownership throws
        // SecurityException, and at BOOT_COMPLETED that takes the receiver
        // down with it.
        if (!MusterDeviceAdminReceiver.isDeviceOwner(context)) {
            return Outcome(inert = "not device owner; telephony restrictions cannot be set")
        }
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
            ?: return Outcome(inert = "no DevicePolicyManager")
        val admin = MusterDeviceAdminReceiver.component(context)
        val users = context.getSystemService(UserManager::class.java)

        val desired = try {
            TelephonyPolicy.read(file.readText())
        } catch (e: IOException) {
            // Device-protected storage can be unreadable at LOCKED_BOOT_COMPLETED
            // before first unlock. Refuse rather than treat an unreadable file as
            // "nothing configured" and silently drop a policy the operator set.
            return Outcome(inert = "telemetry file at ${file.absolutePath} could not be read")
        }
        // What is ACTUALLY in force, which is what decides whether to add.
        val inForce = users?.userRestrictions.asKeys()
        // What THIS admin recorded setting, which is what may be withdrawn.
        val setByUs = dpm.getUserRestrictions(admin).asKeys()

        val protectedKeys = siblingProtectedKeys()
        val plan = TelephonyPolicy.plan(
            desired,
            inForce = inForce,
            setByUs = setByUs,
            protectedKeys = protectedKeys,
        )
        for (refusal in plan.refused) {
            Log.w(TAG, "telephony refused: ${refusal.line} - ${refusal.why}")
        }
        if (plan.changesNothing && !plan.blockIncoming) {
            return Outcome(
                refused = plan.refused,
                blockIncomingRequested = plan.blockIncoming,
                incomingScreened = IncomingCallScreen.roleHeld(context),
            )
        }

        for (key in plan.add) dpm.addUserRestriction(admin, key)
        for (key in plan.clear) dpm.clearUserRestriction(admin, key)

        // READ BACK. Asking what is actually in force is the only question
        // whose answer distinguishes a restriction from a string - and it is
        // what catches a wrong literal in the table on the first device
        // rather than the tenth.
        val after = users?.userRestrictions.asKeys()
        val didNotTake = if (users == null) emptyList() else plan.add.filterNot { it in after }

        for (key in didNotTake) {
            Log.e(TAG, "telephony restriction '$key' was set but is not in force - the platform ignored it")
        }
        Log.i(TAG, "telephony added=${plan.add} cleared=${plan.clear} blockIncoming=${plan.blockIncoming}")

        return Outcome(
            added = plan.add,
            cleared = plan.clear,
            refused = plan.refused,
            didNotTake = didNotTake,
            blockIncomingRequested = plan.blockIncoming,
            incomingScreened = IncomingCallScreen.roleHeld(context),
        )
    }

    private fun reconcileAbsent(file: File): Outcome {
        val dir = context.createDeviceProtectedStorageContext().filesDir
        val state = try {
            PolicyWithdrawalPolicy.readState(dir, TelephonyPolicy.FILE_NAME)
        } catch (e: IOException) {
            Log.w(TAG, "could not read telephony withdrawal marker: ${e.javaClass.simpleName}")
            return Outcome(inert = "could not read telephony withdrawal state")
        }
        if (state == PolicyWithdrawalPolicy.State.NONE) {
            return Outcome(inert = "no telephony file at ${file.absolutePath}")
        }
        if (PolicyWithdrawalPolicy.isQuietHealthy(state)) {
            return Outcome(withdrawn = true)
        }
        return rollbackWithdrawal(dir)
    }

    private fun rollbackWithdrawal(dir: File): Outcome {
        if (!MusterDeviceAdminReceiver.isDeviceOwner(context)) {
            return Outcome(inert = "not device owner; telephony restrictions cannot be cleared")
        }
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
            ?: return Outcome(inert = "no DevicePolicyManager")
        val admin = MusterDeviceAdminReceiver.component(context)
        val users = context.getSystemService(UserManager::class.java)
        val plan = TelephonyPolicy.plan(
            TelephonyPolicy.read(null),
            inForce = users?.userRestrictions.asKeys(),
            setByUs = dpm.getUserRestrictions(admin).asKeys(),
            protectedKeys = siblingProtectedKeys(),
        )
        if (plan.changesNothing) {
            return if (markWithdrawalSettled(dir)) {
                Outcome(withdrawn = true)
            } else {
                Outcome(inert = "could not record settled telephony withdrawal")
            }
        }

        for (key in plan.clear) dpm.clearUserRestriction(admin, key)
        val stillSetByUs = dpm.getUserRestrictions(admin).asKeys()
        val didNotClear = plan.clear.filter { it in stillSetByUs }
        for (key in didNotClear) {
            Log.e(TAG, "telephony restriction '$key' was cleared during withdrawal but is still held by this admin")
        }
        Log.i(TAG, "telephony withdrawn cleared=${plan.clear}")
        if (didNotClear.isNotEmpty()) {
            return Outcome(cleared = plan.clear, didNotTake = didNotClear)
        }
        return if (markWithdrawalSettled(dir)) {
            Outcome(cleared = plan.clear)
        } else {
            Outcome(cleared = plan.clear, inert = "could not record settled telephony withdrawal")
        }
    }

    private fun markWithdrawalSettled(dir: File): Boolean = try {
        PolicyWithdrawalPolicy.markSettled(dir, TelephonyPolicy.FILE_NAME)
        true
    } catch (e: IOException) {
        Log.e(TAG, "could not write settled telephony withdrawal marker: ${e.javaClass.simpleName}")
        false
    }

    private fun siblingProtectedKeys(): Set<String> {
        val sibling = File(
            context.createDeviceProtectedStorageContext().filesDir,
            RestrictionPolicy.FILE_NAME,
        )
        if (!sibling.isFile) return emptySet()
        return try {
            RestrictionPolicy.read(sibling.readText()).keys
        } catch (e: IOException) {
            // Fail closed: if the sibling file exists on disk but cannot be
            // read (e.g. at LOCKED_BOOT_COMPLETED before first unlock), keep
            // every key the sibling policy manages rather than clearing one it
            // may still ask for.
            Log.w(TAG, "could not read sibling restrictions file at ${sibling.absolutePath}; keeping its managed keys", e)
            RestrictionPolicy.MANAGED.values.toSet()
        }
    }

    companion object {
        private const val TAG = "muster"

        /**
         * The restriction keys a Bundle actually asserts.
         *
         * A key present with a value of `false` is not a restriction, it is a
         * key - both bundles here can carry those, and treating a key set as a
         * restriction set would have muster believe policy was in force that
         * was not.
         */
        private fun Bundle?.asKeys(): Set<String> {
            val bundle = this ?: return emptySet()
            return bundle.keySet().filter { bundle.getBoolean(it, false) }.toSet()
        }
    }
}
