package app.muster.agent

/**
 * Classification of platform PackageInstaller verdicts and polling decisions.
 *
 * Pure JVM (zero `android.*` imports) so every status classification and
 * early-exit poll rule is tested directly under `agent/tools/jvm-tests.sh`.
 * `InstallReport` feeds raw broadcast extras into [classify], and
 * `AppInstallSteward` consults [pollInstall] and [pollUninstall] on each
 * 250ms poll iteration so terminal failures stop waiting immediately instead
 * of burning the broadcast deadline.
 */
object InstallVerdict {

    // Raw Android PackageInstaller.STATUS_* integer codes.
    const val STATUS_PENDING_USER_ACTION = -1
    const val STATUS_SUCCESS = 0
    const val STATUS_FAILURE = 1
    const val STATUS_FAILURE_BLOCKED = 2
    const val STATUS_FAILURE_ABORTED = 3
    const val STATUS_FAILURE_INVALID = 4
    const val STATUS_FAILURE_CONFLICT = 5
    const val STATUS_FAILURE_STORAGE = 6
    const val STATUS_FAILURE_INCOMPATIBLE = 7
    const val STATUS_FAILURE_TIMEOUT = 8

    sealed interface Verdict {
        /** No platform verdict has arrived yet for this operation. */
        object Pending : Verdict

        /** The platform reported [STATUS_SUCCESS]. */
        object Success : Verdict

        /**
         * The platform reported a terminal failure, including
         * [STATUS_PENDING_USER_ACTION] which no human will tap on an
         * unattended appliance.
         */
        data class Failure(val signatureConflict: Boolean) : Verdict
    }

    enum class WaitAction {
        /** Keep polling until PackageManager settles or the budget expires. */
        CONTINUE,

        /** PackageManager confirmed the desired end state. */
        SUCCEEDED,

        /** The platform reported a terminal failure; stop polling now. */
        FAILED,
    }

    /**
     * Classify a raw PackageInstaller status code and message.
     *
     * Null means no broadcast has arrived yet. [STATUS_SUCCESS] maps to
     * [Verdict.Success]. Every other status — including
     * [STATUS_PENDING_USER_ACTION] and any unknown non-zero failure code —
     * maps to [Verdict.Failure].
     */
    fun classify(status: Int?, message: String = ""): Verdict {
        if (status == null) return Verdict.Pending
        if (status == STATUS_SUCCESS) return Verdict.Success
        val signatureConflict = status == STATUS_FAILURE_CONFLICT ||
            message.contains("UPDATE_INCOMPATIBLE") ||
            message.contains("SIGNATURE")
        return Verdict.Failure(signatureConflict = signatureConflict)
    }

    fun isTerminalFailure(verdict: Verdict): Boolean = verdict is Verdict.Failure

    /**
     * Did the platform refuse because the installed copy is signed by a
     * different key? Null means no verdict has arrived yet.
     */
    fun refusedForSignature(verdict: Verdict): Boolean? = when (verdict) {
        Verdict.Pending -> null
        Verdict.Success -> false
        is Verdict.Failure -> verdict.signatureConflict
    }

    /**
     * Decide one poll iteration while waiting for an install to reach
     * [wantedVersion].
     *
     * [installedVersion] from PackageManager is the sole confirmation of
     * success so a stale broadcast can never mark an unlanded install as
     * succeeded. A terminal failure verdict exits immediately.
     */
    fun pollInstall(
        installedVersion: Long?,
        wantedVersion: Long,
        verdict: Verdict,
    ): WaitAction = when {
        installedVersion != null && installedVersion >= wantedVersion -> WaitAction.SUCCEEDED
        verdict is Verdict.Failure -> WaitAction.FAILED
        else -> WaitAction.CONTINUE
    }

    /**
     * Decide one poll iteration while waiting for an uninstall to remove a
     * package.
     *
     * Absence from PackageManager ([packagePresent] == false) is the sole
     * confirmation of uninstall success. A terminal failure verdict exits
     * early instead of waiting out the full 30-second loop.
     */
    fun pollUninstall(
        packagePresent: Boolean,
        verdict: Verdict,
    ): WaitAction = when {
        !packagePresent -> WaitAction.SUCCEEDED
        verdict is Verdict.Failure -> WaitAction.FAILED
        else -> WaitAction.CONTINUE
    }
}
