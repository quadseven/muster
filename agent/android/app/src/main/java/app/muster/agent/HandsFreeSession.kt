package app.muster.agent

import java.util.concurrent.Executor
import java.util.concurrent.Executors

/**
 * Process-scoped single-flight coordinator for hands-free enrollment.
 *
 * Keeps one enrollment run alive across `PolicyComplianceActivity` recreations
 * so a configuration change never re-runs `adopt()`, never posts a single-use
 * pairing code twice, and never resets the 90-second Setup Wizard deadline.
 *
 * Kept free of `android.*` imports so the JVM test lane can prove single-flight
 * reattachment, cooperative cancellation, and listener detachment directly.
 */
class HandsFreeSession(
    private val executor: Executor = defaultExecutor(),
    private val now: () -> Long = { System.currentTimeMillis() },
    private val deadlineBudgetMs: Long = DEADLINE_MS,
    private val worstCaseCallMs: Long = WORST_CASE_CALL_MS,
) {
    /** Detaches only the listener registration that created this handle. */
    class Handle internal constructor(
        private val detachAction: () -> Unit,
    ) {
        fun detach() = detachAction()
    }

    /** Result of attaching an activity instance to the process-scoped session. */
    sealed interface Attachment {
        /** A new single-flight enrollment run started with the full budget. */
        data class Started(val handle: Handle, val remainingMillis: Long) : Attachment

        /** Reattached to an already-active run without re-running `adopt()`. */
        data class Reattached(val handle: Handle, val remainingMillis: Long) : Attachment

        /** The run already settled (e.g. while the previous activity was recreating). */
        data class Completed(val outcome: String) : Attachment

        /** `adopt()` found nothing usable in the provisioning extras. */
        object NotAdopted : Attachment
    }

    private class Listener(val onComplete: (String) -> Unit)

    private val lock = Any()
    private var active = false
    private var cancelled = false
    private var deadlineMillis = 0L
    private var activeListener: Listener? = null
    private var undeliveredOutcome: String? = null

    /**
     * Attach [onComplete] to the active enrollment run, or start one if idle.
     *
     * When a run is already active, [adopt] and [run] are not called again; the
     * latest listener replaces any earlier one and receives the remaining time
     * from the original [deadlineBudgetMs] window.
     *
     * Once [cancel] has been called, the draining run is not reattachable: any
     * [attachOrStart] call while the in-flight request drains returns
     * [Attachment.Completed] with [TIMEOUT_OUTCOME] rather than starting a
     * concurrent second run.
     */
    fun attachOrStart(
        adopt: () -> Boolean,
        run: (loopDeadlineMillis: Long, isCancelled: () -> Boolean) -> String,
        onComplete: (String) -> Unit,
        onError: (Throwable) -> Unit = {},
    ): Attachment = synchronized(lock) {
        undeliveredOutcome?.let { settled ->
            undeliveredOutcome = null
            return@synchronized Attachment.Completed(settled)
        }
        if (active) {
            if (cancelled) return@synchronized Attachment.Completed(TIMEOUT_OUTCOME)
            val listener = Listener(onComplete)
            activeListener = listener
            val remaining = (deadlineMillis - now()).coerceAtLeast(0L)
            return@synchronized Attachment.Reattached(Handle { detach(listener) }, remaining)
        }
        if (!adopt()) return@synchronized Attachment.NotAdopted

        val listener = Listener(onComplete)
        val deadline = now() + deadlineBudgetMs
        val loopDeadline = deadline - worstCaseCallMs
        active = true
        cancelled = false
        deadlineMillis = deadline
        activeListener = listener

        try {
            executor.execute { executeRun(loopDeadline, run, onError) }
        } catch (t: Throwable) {
            resetLocked()
            throw t
        }
        Attachment.Started(Handle { detach(listener) }, deadlineBudgetMs)
    }

    /**
     * Signal cooperative cancellation without interrupting an in-flight HTTP call.
     *
     * The worker finishes its current request so an accepted CSR still records
     * `enroll-request` on disk, then exits before the next poll or sleep. The
     * session remains active while draining so no second run can start; any
     * [attachOrStart] call during drain returns [Attachment.Completed] with
     * [TIMEOUT_OUTCOME] instead of reattaching.
     */
    fun cancel() {
        synchronized(lock) {
            if (!active) return
            cancelled = true
            activeListener = null
        }
    }

    /** Whether a cooperative cancellation has been requested for the active run. */
    fun isCancelled(): Boolean = synchronized(lock) { cancelled }

    private fun detach(listener: Listener) {
        synchronized(lock) {
            if (activeListener === listener) {
                activeListener = null
            }
        }
    }

    private fun executeRun(
        loopDeadline: Long,
        run: (loopDeadlineMillis: Long, isCancelled: () -> Boolean) -> String,
        onError: (Throwable) -> Unit,
    ) {
        val outcome = try {
            run(loopDeadline) { isCancelled() }
        } catch (t: Throwable) {
            onError(t)
            val kind = t.javaClass.simpleName.ifEmpty { "Throwable" }
            "failed: $kind"
        }
        val deliverTo = synchronized(lock) {
            val target = if (cancelled) null else activeListener
            if (!cancelled && target == null) {
                undeliveredOutcome = outcome
            }
            resetLocked()
            target
        }
        deliverTo?.onComplete?.invoke(outcome)
    }

    private fun resetLocked() {
        active = false
        cancelled = false
        deadlineMillis = 0L
        activeListener = null
    }

    companion object {
        /** Single 90-second Setup Wizard wait budget shared across recreations. */
        const val DEADLINE_MS = 90_000L

        /** Worst-case single HTTP call (10s connect + 20s read + 5s headroom). */
        const val WORST_CASE_CALL_MS = 35_000L

        const val TIMEOUT_OUTCOME = "enrollment did not finish in time"

        /** Process-scoped instance used by `PolicyComplianceActivity`. */
        val process = HandsFreeSession()

        private fun defaultExecutor(): Executor = Executors.newSingleThreadExecutor { task ->
            Thread(task, "muster-hands-free").apply { isDaemon = true }
        }
    }
}
