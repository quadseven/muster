package app.muster.agent

import java.io.File

/**
 * Withdrawal state for policies whose removal from the control plane should
 * reverse previously enforced device settings.
 *
 * WHY THIS EXISTS. When an operator deletes a policy file on the control plane,
 * ConfigurationSteward removes the local file from device-protected storage.
 * Without a local withdrawal marker, the steward cannot distinguish a freshly
 * provisioned device that never received the file (leave device state alone)
 * from a device whose policy was deliberately withdrawn (roll back enforced
 * settings once, retry on failure, then report quiet health).
 *
 * MARKER FILES ARE LOCAL ONLY. `ConfigurationPolicy.MANAGED` stays closed and
 * never includes marker names, so the control plane cannot write withdrawal
 * markers directly over the wire.
 *
 * NOTHING HERE TOUCHES ANDROID. Every transition and file-store helper runs on
 * the plain JVM so unit tests can exercise the full lifecycle without a device.
 */
object PolicyWithdrawalPolicy {

    /**
     * Managed policy files whose server-driven deletion triggers one-time
     * rollback of previously enforced device state.
     *
     * `app-config`, `wifi`, `wallpaper`, `install-apps`, `wipe`, and `reboot`
     * are deliberately excluded and retain their existing leave-alone behavior.
     */
    val ROLLBACK_CAPABLE: Set<String> = linkedSetOf(
        RestrictionPolicy.FILE_NAME,
        TelephonyPolicy.FILE_NAME,
        PrivateDnsPolicy.FILE_NAME,
        AppVisibilityPolicy.FILE_NAME,
    )

    private const val MARKER_PREFIX = ".withdrawal-"
    const val PENDING_CONTENT = "pending\n"
    const val SETTLED_CONTENT = "settled\n"

    enum class State(val isQuietHealthy: Boolean) {
        /** No withdrawal recorded; an absent policy file means unconfigured. */
        NONE(isQuietHealthy = false),

        /** Policy file was removed by the control plane; rollback must run. */
        PENDING(isQuietHealthy = false),

        /** Rollback completed and verified by read-back; future check-ins are quiet. */
        SETTLED(isQuietHealthy = true),
    }

    fun isRollbackCapable(policyName: String): Boolean = policyName in ROLLBACK_CAPABLE

    fun markerFileName(policyName: String): String {
        require(isRollbackCapable(policyName)) {
            "policy '$policyName' does not support withdrawal rollback"
        }
        return "$MARKER_PREFIX$policyName"
    }

    /**
     * Parse marker file content into a withdrawal [State].
     *
     * A missing file (`null`) is [State.NONE]. An existing marker with
     * unrecognized or corrupt content is treated as [State.PENDING] so rollback
     * retries and rewrites a clean marker once verified.
     */
    fun parse(text: String?): State = when (text?.trim()) {
        null -> State.NONE
        "pending" -> State.PENDING
        "settled" -> State.SETTLED
        else -> State.PENDING
    }

    /** Marker state to record when ConfigurationSteward removes [policyName], or null. */
    fun onConfigRemoved(policyName: String): State? =
        if (isRollbackCapable(policyName)) State.PENDING else null

    /** Next state after a rollback attempt finishes with [succeeded]. */
    fun afterRollback(current: State, succeeded: Boolean): State = when (current) {
        State.PENDING -> if (succeeded) State.SETTLED else State.PENDING
        State.SETTLED -> State.SETTLED
        State.NONE -> State.NONE
    }

    fun isQuietHealthy(state: State): Boolean = state.isQuietHealthy

    /** Concern line for an absent policy file given its withdrawal [state], or null when settled. */
    fun absentConcern(state: State, reason: String): String? =
        if (isQuietHealthy(state)) null else "nothing enforced - $reason"

    fun markerFile(dir: File, policyName: String): File =
        File(dir, markerFileName(policyName))

    /** Read the current withdrawal state from [dir], throwing IOException if unreadable. */
    fun readState(dir: File, policyName: String): State {
        if (!isRollbackCapable(policyName)) return State.NONE
        val file = markerFile(dir, policyName)
        if (!file.isFile) return State.NONE
        return parse(file.readText())
    }

    /** Atomically record a pending withdrawal marker in [dir]. */
    fun markPending(dir: File, policyName: String) {
        if (!isRollbackCapable(policyName)) return
        StagedWrite.replace(markerFile(dir, policyName), PENDING_CONTENT)
    }

    /** Atomically record a settled withdrawal marker in [dir]. */
    fun markSettled(dir: File, policyName: String) {
        if (!isRollbackCapable(policyName)) return
        StagedWrite.replace(markerFile(dir, policyName), SETTLED_CONTENT)
    }

    /** Remove any withdrawal marker for [policyName] from [dir]. */
    fun clearMarker(dir: File, policyName: String): Boolean {
        if (!isRollbackCapable(policyName)) return true
        val file = markerFile(dir, policyName)
        return file.delete() || !file.isFile
    }
}
