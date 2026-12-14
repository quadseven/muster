package app.muster.agent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-JVM tests for [InstallVerdict] status classification, signature conflict
 * detection, and early-exit polling decisions.
 */
class InstallVerdictTest {

    @Test
    fun missingStatusClassifiesAsPending() {
        val verdict = InstallVerdict.classify(null)
        assertEquals(InstallVerdict.Verdict.Pending, verdict)
        assertFalse(InstallVerdict.isTerminalFailure(verdict))
        assertNull(InstallVerdict.refusedForSignature(verdict))
    }

    @Test
    fun statusSuccessClassifiesAsSuccessEvenWithSignatureTextInMessage() {
        val verdict = InstallVerdict.classify(
            InstallVerdict.STATUS_SUCCESS,
            "INSTALL_FAILED_UPDATE_INCOMPATIBLE SIGNATURE",
        )
        assertEquals(InstallVerdict.Verdict.Success, verdict)
        assertFalse(InstallVerdict.isTerminalFailure(verdict))
        assertEquals(false, InstallVerdict.refusedForSignature(verdict))
    }

    @Test
    fun pendingUserActionIsATerminalFailureForUnattendedAppliances() {
        val verdict = InstallVerdict.classify(InstallVerdict.STATUS_PENDING_USER_ACTION)
        assertEquals(InstallVerdict.Verdict.Failure(signatureConflict = false), verdict)
        assertTrue(InstallVerdict.isTerminalFailure(verdict))
        assertEquals(false, InstallVerdict.refusedForSignature(verdict))
    }

    @Test
    fun failureConflictClassifiesAsSignatureConflict() {
        val verdict = InstallVerdict.classify(InstallVerdict.STATUS_FAILURE_CONFLICT)
        assertEquals(InstallVerdict.Verdict.Failure(signatureConflict = true), verdict)
        assertTrue(InstallVerdict.isTerminalFailure(verdict))
        assertEquals(true, InstallVerdict.refusedForSignature(verdict))
    }

    @Test
    fun failureMessageCarryingUpdateIncompatibleOrSignatureFlagsSignatureConflict() {
        val incompatible = InstallVerdict.classify(
            InstallVerdict.STATUS_FAILURE,
            "INSTALL_FAILED_UPDATE_INCOMPATIBLE: signatures do not match",
        )
        val signature = InstallVerdict.classify(
            InstallVerdict.STATUS_FAILURE_INVALID,
            "INSTALL_PARSE_FAILED_NO_CERTIFICATES: SIGNATURE missing",
        )
        assertEquals(InstallVerdict.Verdict.Failure(signatureConflict = true), incompatible)
        assertEquals(InstallVerdict.Verdict.Failure(signatureConflict = true), signature)
    }

    @Test
    fun nonSignatureFailuresAreTerminalWithoutFlaggingSignatureConflict() {
        val statuses = listOf(
            InstallVerdict.STATUS_FAILURE,
            InstallVerdict.STATUS_FAILURE_BLOCKED,
            InstallVerdict.STATUS_FAILURE_ABORTED,
            InstallVerdict.STATUS_FAILURE_INVALID,
            InstallVerdict.STATUS_FAILURE_STORAGE,
            InstallVerdict.STATUS_FAILURE_INCOMPATIBLE,
            InstallVerdict.STATUS_FAILURE_TIMEOUT,
        )
        for (status in statuses) {
            val verdict = InstallVerdict.classify(status, "disk full")
            assertEquals(InstallVerdict.Verdict.Failure(signatureConflict = false), verdict)
            assertTrue(InstallVerdict.isTerminalFailure(verdict))
            assertEquals(false, InstallVerdict.refusedForSignature(verdict))
        }
    }

    @Test
    fun pollInstallConfirmsSuccessOnlyFromPackageManagerVersion() {
        assertEquals(
            InstallVerdict.WaitAction.SUCCEEDED,
            InstallVerdict.pollInstall(12L, 12L, InstallVerdict.Verdict.Pending),
        )
        assertEquals(
            InstallVerdict.WaitAction.SUCCEEDED,
            InstallVerdict.pollInstall(15L, 12L, InstallVerdict.Verdict.Success),
        )
        // Stale or early STATUS_SUCCESS broadcast must never mark an unlanded
        // install as succeeded before PackageManager reports the wanted version.
        assertEquals(
            InstallVerdict.WaitAction.CONTINUE,
            InstallVerdict.pollInstall(11L, 12L, InstallVerdict.Verdict.Success),
        )
        assertEquals(
            InstallVerdict.WaitAction.CONTINUE,
            InstallVerdict.pollInstall(null, 12L, InstallVerdict.Verdict.Success),
        )
    }

    @Test
    fun pollInstallExitsImmediatelyOnTerminalFailureForNewAndExistingPackages() {
        val pendingUser = InstallVerdict.classify(InstallVerdict.STATUS_PENDING_USER_ACTION)
        val conflict = InstallVerdict.classify(InstallVerdict.STATUS_FAILURE_CONFLICT)

        assertEquals(
            InstallVerdict.WaitAction.FAILED,
            InstallVerdict.pollInstall(null, 12L, pendingUser),
        )
        assertEquals(
            InstallVerdict.WaitAction.FAILED,
            InstallVerdict.pollInstall(11L, 12L, conflict),
        )
        assertEquals(
            InstallVerdict.WaitAction.CONTINUE,
            InstallVerdict.pollInstall(null, 12L, InstallVerdict.Verdict.Pending),
        )
    }

    @Test
    fun pollUninstallExitsEarlyOnFailureAndConfirmsOnlyOnPackageAbsence() {
        val failure = InstallVerdict.classify(InstallVerdict.STATUS_FAILURE_BLOCKED, "blocked")

        assertEquals(
            InstallVerdict.WaitAction.SUCCEEDED,
            InstallVerdict.pollUninstall(packagePresent = false, verdict = InstallVerdict.Verdict.Pending),
        )
        assertEquals(
            InstallVerdict.WaitAction.CONTINUE,
            InstallVerdict.pollUninstall(packagePresent = true, verdict = InstallVerdict.Verdict.Pending),
        )
        assertEquals(
            InstallVerdict.WaitAction.CONTINUE,
            InstallVerdict.pollUninstall(packagePresent = true, verdict = InstallVerdict.Verdict.Success),
        )
        assertEquals(
            InstallVerdict.WaitAction.FAILED,
            InstallVerdict.pollUninstall(packagePresent = true, verdict = failure),
        )
    }
}
