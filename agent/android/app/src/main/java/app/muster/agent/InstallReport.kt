package app.muster.agent

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.content.pm.PackageInstaller
import android.util.Log

/**
 * Where the platform reports the outcome of an install muster committed.
 *
 * WHY THIS EXISTS AT ALL. `PackageInstaller.Session.commit` REQUIRES an
 * `IntentSender`; there is no form of it that says "I do not care". For a
 * Device Owner there is nothing to approve, so the result is only ever news -
 * but the news has to go somewhere, and a sender pointing at nothing means the
 * outcome of every install is lost.
 *
 * WHAT IT IS NOT is the thing that confirms an install succeeded. PackageManager
 * is the sole confirmation of success — the answer that cannot go stale and
 * cannot be missed because a process died (and for muster's own package this
 * receiver is running inside the app being replaced, so it may never be
 * delivered at all). What this receiver records is the platform's classified
 * verdict so `AppInstallSteward` can detect signature conflicts and stop
 * polling immediately on a terminal refusal.
 */
class InstallReport : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(
            PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE
        )
        val packageName = intent.getStringExtra(PackageInstaller.EXTRA_PACKAGE_NAME).orEmpty()
        val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty()
        when (status) {
            PackageInstaller.STATUS_SUCCESS ->
                Log.i(TAG, "install-apps: platform installed '$packageName'")
            // A Device Owner should never see this: it is what a session gets
            // when it needs a human to tap approve. If it appears, the device is
            // NOT owned the way muster believes it is, and that is worth an
            // error rather than a shrug.
            PackageInstaller.STATUS_PENDING_USER_ACTION ->
                Log.e(
                    TAG,
                    "install-apps: '$packageName' is waiting for somebody to tap " +
                        "approve, which means this device is not owned - nobody " +
                        "is holding it",
                )
            else ->
                Log.e(TAG, "install-apps: '$packageName' failed, status=$status $message")
        }
        // RECORDED, because the reason a platform refused is not recoverable
        // any other way and `AppInstallSteward` needs it both to exit polling
        // early on terminal failures and to decide whether removing an
        // application on a signature conflict is justified.
        if (packageName.isNotEmpty()) {
            lastVerdict[packageName] = InstallVerdict.classify(status, message)
        }
    }

    companion object {
        private const val TAG = "muster"

        /**
         * The most recent classified platform verdict per package, in this
         * process.
         *
         * IN MEMORY DELIBERATELY. It is read seconds after it is written, by
         * the pass that committed the session, and a value that outlived the
         * process would describe an install nobody is waiting on. Muster's own
         * update ends this process, and that is the one case where no caller
         * survives to read this anyway.
         */
        private val lastVerdict =
            java.util.concurrent.ConcurrentHashMap<String, InstallVerdict.Verdict>()

        /** Forget any previous verdict, so a stale one cannot be read as this one. */
        fun forget(packageName: String) {
            lastVerdict.remove(packageName)
        }

        /** The latest classified verdict for [packageName], or Pending if none arrived. */
        fun verdict(packageName: String): InstallVerdict.Verdict =
            lastVerdict[packageName] ?: InstallVerdict.Verdict.Pending

        /** True once the platform has reported a terminal failure for [packageName]. */
        fun isTerminalFailure(packageName: String): Boolean =
            InstallVerdict.isTerminalFailure(verdict(packageName))

        /**
         * Did the platform refuse this because the installed copy is signed by
         * a different key?
         *
         * `STATUS_FAILURE_CONFLICT` is what a signature mismatch surfaces as,
         * and the message carries INSTALL_FAILED_UPDATE_INCOMPATIBLE. Null means
         * no verdict has arrived yet - which is NOT a refusal, and must not be
         * read as one.
         */
        fun refusedForSignature(packageName: String): Boolean? =
            InstallVerdict.refusedForSignature(verdict(packageName))
        const val ACTION = "app.muster.agent.INSTALL_REPORT"

        /**
         * A sender for one install.
         *
         * `FLAG_MUTABLE` because the PLATFORM fills the result extras in; an
         * immutable sender would arrive with none of them and report every
         * install as a failure with no message. `FLAG_UPDATE_CURRENT` plus a
         * per-package request code so two installs in one run do not overwrite
         * each other's sender and both report the same package.
         */
        fun intentSender(context: Context, packageName: String): IntentSender {
            val intent = Intent(ACTION).setPackage(context.packageName)
            return PendingIntent.getBroadcast(
                context,
                packageName.hashCode(),
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
            ).intentSender
        }
    }
}
