package app.muster.agent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * That the things which reconcile a device are actually run when it boots.
 *
 * WHY A TEST THIS SMALL EARNS ITS PLACE. The bug it guards against already
 * happened here: `WallpaperSteward.lock()` was written, documented and covered
 * by three passing unit tests, and no code path could reach it, so the agent
 * enforced nothing while the suite stayed green. Testing a decision function
 * proves the decision is right; it says nothing about whether anything asks.
 *
 * WHAT THIS DOES NOT COVER, stated so it is not mistaken for more than it is:
 * it asserts the boot plan enumerates each steward, not that BootReceiver
 * iterates the plan correctly, and not that the receiver is registered for the
 * right intents. Those need an instrumented device or Robolectric, neither of
 * which is on this project. It catches a steward being added and never wired,
 * or wired and later dropped - which is the failure that actually occurred.
 */
class BootPlanTest {

    private val names = BootPlan.STEPS.map { it.first }

    @Test
    fun configurationIsFetchedAtBootAndBeforeAnythingReconcilesAgainstIt() {
        // Every steward after it is a reconciler over files this one writes, so
        // fetching late would mean every policy change took two boots - on
        // appliances that may not boot for months. It is also the whole answer
        // to muster#46: without this step in this list, a QR-provisioned device
        // enrolls and then sits empty until somebody puts a cable in it.
        assertTrue(
            "configuration must be fetched at boot, not merely implemented",
            names.contains("configuration"),
        )
        assertTrue(
            "the fetch must run before the stewards that read what it writes",
            names.indexOf("configuration") < names.indexOf("wallpaper"),
        )
    }

    @Test
    fun enrollmentIsAdvancedAtBoot() {
        // The RECOVERY half of hands-free enrollment. PolicyComplianceActivity
        // presents while the operator is standing at the console, and gives up
        // after ninety seconds so setup cannot hang - so a vouch that arrives a
        // minute later has nothing to collect it unless something at boot does.
        // Without this step that device comes up provisioned, with a request
        // muster has already signed a certificate for, and waits for a human to
        // open the app: the exact hands-on step the QR exists to remove.
        assertTrue(
            "enrollment must be advanced at boot, not merely implemented",
            names.contains("enroll"),
        )
    }

    @Test
    fun enrollmentIsAdvancedBeforeConfigurationIsFetched() {
        // ORDER, AND THIS ONE IS LOAD-BEARING RATHER THAN TIDY. Configuration is
        // fetched over the identity a device holds (muster#46), so a device that
        // is not in the kith yet has nothing to fetch it with. Enrolling second
        // means the first boot of a QR-provisioned phone fetches nothing, and
        // the operator waits for a second boot to see any policy at all - on an
        // appliance that may not boot again for months.
        assertEquals(0, names.indexOf("enroll"))
        assertTrue(names.indexOf("enroll") < names.indexOf("configuration"))
    }

    @Test
    fun renewalIsAttemptedFromTheExistingCheckInBeforeConfiguration() {
        // THE GAP IN muster#13 was a correct ShouldRenew decision whose only
        // production consumer rendered text. This assertion is the difference
        // between a renewal client that exists and a device that calls it.
        assertTrue("renewal must be part of the shared reconcile", names.contains("renew"))
        assertTrue(
            "configuration should prove with the certificate renewal just stored",
            names.indexOf("renew") < names.indexOf("configuration"),
        )
    }

    @Test
    fun restrictionsAreReconciledAtBoot() {
        assertTrue(
            "restrictions must be run at boot, not merely implemented",
            names.contains("restrictions"),
        )
    }

    @Test
    fun systemUpdatePolicyIsReconciledAtBoot() {
        assertTrue(
            "system update policy must be run at boot, not merely implemented",
            names.contains("system-update"),
        )
    }

    @Test
    fun telephonyIsReconciledAtBoot() {
        assertTrue(
            "telephony must be run at boot, not merely implemented",
            names.contains("telephony"),
        )
    }

    @Test
    fun theWipeStewardRunsAfterConfigurationAndBeforeTheOtherStewards() {
        // THE ORDER IS THE WHOLE OF muster#15. The wipe instruction arrives
        // as a managed file in the configuration step, so WipeSteward must run
        // after it. It must run before restrictions and app policy because a
        // wipe is terminal: queuing less destructive work in front of it would
        // spend the device's remaining time reconciling things that are about
        // to be erased.
        assertTrue("wipe must be part of the shared reconcile", names.contains("wipe"))
        assertTrue(names.indexOf("configuration") < names.indexOf("wipe"))
        assertTrue(names.indexOf("wipe") < names.indexOf("restrictions"))
    }

    @Test
    fun theRebootStewardRunsRightAfterWipeAndBeforeTheOtherStewards() {
        // SAME ORDERING ARGUMENT AS WIPE, ONE SEVERITY DOWN (muster#58). A
        // reboot instruction arrives as a managed file in the configuration
        // step, so this must run after it and before restrictions, wallpaper
        // and the rest - a reboot ends this process too, so reconciling less
        // important policy immediately before it would be pointless.
        assertTrue("reboot must be part of the shared reconcile", names.contains("reboot"))
        assertTrue(names.indexOf("configuration") < names.indexOf("reboot"))
        assertTrue(
            "wipe must be checked before reboot, so a device told to do both " +
                "in the same fetch erases itself rather than merely restarting",
            names.indexOf("wipe") < names.indexOf("reboot"),
        )
        assertTrue(names.indexOf("reboot") < names.indexOf("restrictions"))
    }

    @Test
    fun theWifiNetworkIsReconciledAfterConfigurationAndBeforeRestrictions() {
        // muster#195. The wifi file arrives in the configuration step, so the
        // steward runs after it. Before the restrictions, because a relay phone
        // that has lost its network is the one most in need of getting it back,
        // and after wipe and reboot, which end the process anyway.
        assertTrue("wifi must be run at boot, not merely implemented", names.contains("wifi"))
        assertTrue(names.indexOf("configuration") < names.indexOf("wifi"))
        assertTrue(names.indexOf("reboot") < names.indexOf("wifi"))
        assertTrue(names.indexOf("wifi") < names.indexOf("restrictions"))
    }

    @Test
    fun privateDnsIsReconciledRightAfterWifiAndBeforeRestrictions() {
        // muster#262. The file arrives in the configuration step; the resolver
        // is part of reaching the network, so it follows wifi.
        assertTrue("private-dns must be run at boot, not merely implemented", names.contains("private-dns"))
        assertTrue(names.indexOf("wifi") < names.indexOf("private-dns"))
        assertTrue(names.indexOf("private-dns") < names.indexOf("restrictions"))
    }

    @Test
    fun appConfigurationIsReconciledAtBoot() {
        // The whole point of managed app configuration is that nobody has to
        // touch the phone. A steward that is written and never run leaves the
        // configured app exactly where it was before the feature existed:
        // installed, launched, and contributing nothing.
        assertTrue(
            "app configuration must be run at boot, not merely implemented",
            names.contains("app-config"),
        )
    }

    @Test
    fun theWallpaperIsStillReconciledAtBoot() {
        assertTrue(names.contains("wallpaper"))
        // muster#67: installing muster's own package ends the process, so
        // every step that decides whether a device is managed must already
        // have run. Last in the plan, and last within its own step.
        // muster#81: the install step SPLIT. Installing muster ends the process,
        // so that half stays last - but everything else must land BEFORE the
        // steps that configure and reveal it, or a freshly installed app sits
        // unconfigured and hidden for a whole interval. Proved on a handset.
        assertEquals(
            "installing MUSTER must be the last thing a boot does",
            names.size - 1,
            names.indexOf("install-self"),
        )
        assertTrue(
            "other applications must be installed before they are configured",
            names.indexOf("install-apps") < names.indexOf("app-config"),
        )
        assertTrue(
            "other applications must be installed before the launcher is filtered",
            names.indexOf("install-apps") < names.indexOf("apps"),
        )
        // COSMETIC, AND IT MAKES A NETWORK CALL NOW (muster#45), so it must not
        // sit in front of the steps that decide whether a device is managed.
        // Ahead of them, a slow network meant a phone came up unrestricted for
        // as long as an image took to arrive.
        assertTrue(
            "a picture must not delay the restrictions",
            names.indexOf("restrictions") < names.indexOf("wallpaper"),
        )
        assertTrue(
            "a picture must not delay the app configuration",
            names.indexOf("app-config") < names.indexOf("wallpaper"),
        )
    }

    @Test
    fun whichApplicationsAreVisibleIsReconciledAtBoot() {
        // AppVisibilityPolicy has more tests than anything else in the agent
        // and every one of them is over a pure function. Not one of them says
        // that anything ever asks - which is the failure this file exists for,
        // and the failure that already happened once here.
        assertTrue(
            "the allowlist must be reconciled at boot, not merely implemented",
            names.contains("apps"),
        )
    }

    @Test
    fun theBootStepDoesNotDecideForItselfWhetherThereIsAnythingToDo() {
        // A SOURCE-LEVEL GUARD, because what it protects cannot be reached from
        // a JVM test: `BootPlan.enroll` builds a FileIdentityStore from a
        // Context, so there is no way to exercise it without a device. The bug
        // it guards against is not hypothetical - it was here, and review found
        // it rather than anything failing.
        //
        // WHAT WENT WRONG. This step asked `identity.hasIdentity()` itself and
        // returned early, which reads as a cheap short-circuit and was a second
        // copy of a decision HandsFreeEnrollment already makes. So it returned
        // BEFORE that class's cleanup ran, and a device that scanned a
        // hands-free QR, failed to present, and was then enrolled by hand kept
        // its spent pairing code in device-protected storage for the life of the
        // phone - re-presenting it at every boot and being refused CODE_USED,
        // which is the refusal muster reports for somebody replaying a
        // photographed QR.
        //
        // The flow is a factory now, so the cheap path stays cheap without
        // anybody re-implementing the decision to keep it that way;
        // `nothingIsBuiltOnTheBootOfADeviceThatHasNothingToDo` pins that half.
        val code = readCode("BootPlan.kt")
        assertFalse(
            "BootPlan is deciding for itself whether this device is enrolled, " +
                "which is how it came to skip HandsFreeEnrollment's cleanup",
            code.contains("hasIdentity"),
        )
    }

    @Test
    fun everyStewardReadsItsFileByTheNameAFetchWrites() {
        // A SOURCE-LEVEL GUARD, because a steward's `configFile()` needs a
        // Context. ConfigurationSteward writes the names in
        // ConfigurationPolicy.MANAGED; each steward below reads one of them. If
        // a steward spelled its name out instead, the two could drift apart and
        // a device configured over the air would hold a file nothing reads,
        // while the same file pushed by hand under the steward's spelling was
        // enforced. ConfigurationPolicyTest checks the constants are MANAGED.
        val readers = mapOf(
            "RestrictionSteward.kt" to "RestrictionPolicy.FILE_NAME",
            "TelephonySteward.kt" to "TelephonyPolicy.FILE_NAME",
            "AppVisibilitySteward.kt" to "AppVisibilityPolicy.FILE_NAME",
            "AppConfigSteward.kt" to "AppConfigPolicy.FILE_NAME",
            "WallpaperSteward.kt" to "WallpaperPolicy.FILE_NAME",
            "AppInstallSteward.kt" to "AppInstallPolicy.FILE_NAME",
            "WipeSteward.kt" to "WipePolicy.FILE_NAME",
            "RebootSteward.kt" to "RebootPolicy.FILE_NAME",
            "WifiSteward.kt" to "WifiPolicy.FILE_NAME",
        )
        for ((steward, constant) in readers) {
            val code = readCode(steward)
            assertTrue("$steward must read its file as $constant", code.contains(constant))
            for (name in ConfigurationPolicy.MANAGED) {
                assertFalse(
                    "$steward spells out \"$name\" instead of reading the constant",
                    code.contains("\"$name\""),
                )
            }
        }
    }

    @Test
    fun thePeriodicCheckInRunsThePlanSoPolicyArrivesWithNobodyThere() {
        // Boot alone is not enough: an appliance may not reboot for months, so
        // a policy changed centrally reaches it through the periodic job. That
        // job must run this same plan - configuration included - and must be
        // scheduled both when the device becomes managed and at every boot.
        val job = readCode("CheckInJob.kt")
        assertTrue("CheckInJob must delegate the run", job.contains("CheckInRun.run"))
        for (scheduler in listOf("MusterDeviceAdminReceiver.kt", "BootReceiver.kt")) {
            assertTrue(
                "$scheduler must schedule the periodic check-in",
                readCode(scheduler).contains("CheckInJob.ensureScheduled(context)"),
            )
        }
    }

    @Test
    fun bootReceiverSchedulesCatchUpWhenFetchFails() {
        val code = readCode("BootReceiver.kt")
        val ensure = code.indexOf("CheckInJob.ensureScheduled(context)")
        val decision = code.indexOf(
            "CheckInSchedulePolicy.scheduleCatchUp(report.needsCatchUp, isCatchUpRun = false)"
        )
        val catchUp = code.indexOf("CheckInJob.scheduleCatchUp(context)")
        assertTrue("BootReceiver must ensure the periodic check-in is scheduled", ensure >= 0)
        assertTrue("BootReceiver must consult CheckInSchedulePolicy on report.needsCatchUp", decision > ensure)
        assertTrue("BootReceiver must schedule catch-up after ensureScheduled", catchUp > decision)
    }

    @Test
    fun appInstallStewardStagesArchivesInDeviceProtectedCache() {
        val code = readCode("AppInstallSteward.kt")
        assertFalse(
            "AppInstallSteward must not access credential-encrypted context.cacheDir",
            code.contains("context.cacheDir"),
        )
        assertTrue(
            "AppInstallSteward must stage temporary APKs in device-protected cacheDir",
            code.contains("context.createDeviceProtectedStorageContext().cacheDir"),
        )
    }

    @Test
    fun appInstallStewardFailsFastOnInstallReportVerdicts() {
        val steward = readCode("AppInstallSteward.kt")
        val installTook = steward.substringAfter("private fun installTook(")
            .substringBefore("private fun signerCheck(")
        assertTrue(
            "installTook must consult InstallVerdict.pollInstall with InstallReport.verdict",
            installTook.contains("InstallVerdict.pollInstall(at, wanted, InstallReport.verdict(packageName))"),
        )

        val uninstall = steward.substringAfter("private fun uninstall(")
            .substringBefore("private fun installedVersions(")
        val forgetIdx = uninstall.indexOf("InstallReport.forget(packageName)")
        val callIdx = uninstall.indexOf("packageInstaller.uninstall(")
        assertTrue(
            "uninstall must forget stale InstallReport verdicts before calling packageInstaller.uninstall",
            forgetIdx >= 0 && callIdx > forgetIdx,
        )
        assertTrue(
            "uninstall must consult InstallVerdict.pollUninstall with InstallReport.verdict",
            uninstall.contains("InstallVerdict.pollUninstall(present, InstallReport.verdict(packageName))"),
        )

        val report = readCode("InstallReport.kt")
        assertTrue(
            "InstallReport must classify broadcasts through InstallVerdict.classify",
            report.contains("InstallVerdict.classify(status, message)"),
        )
    }

    @Test
    fun everyCheckInThatRunsThePlanReportsWhatItDid() {
        // muster#146. A report nothing sends is the same as no report: the
        // console stays as blind as it was. Both places that run the plan and
        // have a network to send over must send one, after the steps.
        for (runner in listOf("CheckInJob.kt", "StatusActivity.kt")) {
            val code = readCode(runner)
            val steps = code.indexOf("CheckInRun.run")
            val report = code.indexOf("ReportSteward(this).send(steps)")
            assertTrue("$runner must send the check-in report", report >= 0)
            assertTrue("$runner must report after running the steps", report > steps)
        }
    }

    /**
     * A source with its comment lines dropped, so a guard is satisfied by code
     * and never by a sentence that mentions the code.
     */
    private fun readCode(name: String): String = readSource(name).lines()
        .map { it.trim() }
        .filterNot { it.startsWith("//") || it.startsWith("*") || it.startsWith("/*") }
        .joinToString("\n")

    /**
     * A file out of the agent's own sources, found from wherever the runner
     * started.
     *
     * Gradle runs unit tests with the working directory at `app/`; the local
     * no-SDK harness runs from elsewhere in the checkout. Walking up and trying
     * both shapes is what makes one test work under both. It FAILS rather than
     * skipping when the file cannot be found - a guard that quietly does nothing
     * looks exactly like a guard that passes.
     */
    private fun readSource(name: String): String {
        val relative = "src/main/java/app/muster/agent/$name"
        var here: java.io.File? = java.io.File(".").absoluteFile
        repeat(8) {
            val directory = here ?: return@repeat
            for (candidate in listOf(
                java.io.File(directory, relative),
                java.io.File(directory, "agent/android/app/$relative"),
            )) {
                if (candidate.isFile) return candidate.readText()
            }
            here = directory.parentFile
        }
        throw AssertionError(
            "could not find $name from ${java.io.File(".").absolutePath}; this " +
                "guard is not running, which looks exactly like it passing"
        )
    }

    @Test
    fun everyStepIsNamedForTheLog() {
        // The names end up in logcat as "boot (ACTION): <name> <outcome>", which
        // on a device nobody is holding is the entire diagnostic.
        assertTrue(names.all { it.isNotBlank() })
        assertTrue(names.toSet().size == names.size)
    }

    @Test
    fun restrictionAndTelephonyStewardsCoordinateClearingWithSiblingFile() {
        val restriction = readCode("RestrictionSteward.kt")
        assertTrue(
            "RestrictionSteward must read sibling telephony file via TelephonyPolicy.FILE_NAME",
            restriction.contains("TelephonyPolicy.FILE_NAME"),
        )
        assertTrue(
            "RestrictionSteward must pass protectedKeys to RestrictionPolicy.plan",
            restriction.contains("protectedKeys ="),
        )
        assertTrue(
            "RestrictionSteward must fail closed on IOException using TelephonyPolicy.MANAGED.values.toSet()",
            restriction.contains("TelephonyPolicy.MANAGED.values.toSet()"),
        )

        val telephony = readCode("TelephonySteward.kt")
        assertTrue(
            "TelephonySteward must read sibling restrictions file via RestrictionPolicy.FILE_NAME",
            telephony.contains("RestrictionPolicy.FILE_NAME"),
        )
        assertTrue(
            "TelephonySteward must pass protectedKeys to TelephonyPolicy.plan",
            telephony.contains("protectedKeys ="),
        )
        assertTrue(
            "TelephonySteward must fail closed on IOException using RestrictionPolicy.MANAGED.values.toSet()",
            telephony.contains("RestrictionPolicy.MANAGED.values.toSet()"),
        )
    }

    @Test
    fun wipeAndRebootStewardsClearTheirInstructionFileAfterAcknowledgement() {
        for (steward in listOf("WipeSteward.kt", "RebootSteward.kt")) {
            val code = readCode(steward)
            assertTrue(
                "$steward must pass afterAck to flow.run so acknowledged instruction files are deleted before the platform call",
                code.contains("flow.run(afterAck ="),
            )
        }
    }

    @Test
    fun rollbackStewardsConsultPolicyWithdrawalPolicyAndConfigurationStewardTracksMarkers() {
        val config = readCode("ConfigurationSteward.kt")
        assertTrue(
            "ConfigurationSteward must mark pending withdrawals when removing rollback-capable files",
            config.contains("PolicyWithdrawalPolicy.markPending"),
        )
        assertTrue(
            "ConfigurationSteward must clear withdrawal markers when writing policy files",
            config.contains("PolicyWithdrawalPolicy.clearMarker"),
        )
        for (steward in listOf(
            "RestrictionSteward.kt",
            "TelephonySteward.kt",
            "PrivateDnsSteward.kt",
            "AppVisibilitySteward.kt",
        )) {
            val code = readCode(steward)
            assertTrue("$steward must read PolicyWithdrawalPolicy state", code.contains("PolicyWithdrawalPolicy.readState"))
            assertTrue("$steward must settle PolicyWithdrawalPolicy marker", code.contains("PolicyWithdrawalPolicy.markSettled"))
        }
    }

    @Test
    fun privateDnsStewardLogsRollbackFailureAtErrorLevel() {
        val code = readCode("PrivateDnsSteward.kt")
        val rollback = code.substringAfter("private fun rollbackWithdrawal(")
            .substringBefore("private fun applyDesired(")
        assertTrue(
            "PrivateDnsSteward.rollbackWithdrawal must log rollback failures at error level via Log.e",
            rollback.contains("Log.e(TAG,"),
        )
    }

    @Test
    fun appConfigStewardGatesWakesAndSurfacesWakeFailures() {
        val code = readCode("AppConfigSteward.kt")
        assertTrue(
            "AppConfigSteward must pass failedPackages to AppConfigPolicy.shouldWake",
            code.contains("failedPackages = failedPackages"),
        )
        assertTrue(
            "AppConfigSteward.Outcome must emit AppConfigPolicy.wakeConcerns(wakeFailed)",
            code.contains("AppConfigPolicy.wakeConcerns(wakeFailed)"),
        )
        val wakeBody = code.substringAfter("private fun wake(")
            .substringBefore("private fun exemptionState(")
        assertTrue(
            "AppConfigSteward.wake must guard getApplicationEnabledSetting in try/catch",
            wakeBody.contains("try {\npm.getApplicationEnabledSetting("),
        )
        assertTrue(
            "AppConfigSteward.wake must guard getComponentEnabledSetting in try/catch",
            wakeBody.contains("try {\npm.getComponentEnabledSetting("),
        )
    }

    @Test
    fun wallpaperStewardBoundsBitmapDecodeRecyclesAndGuardsFileReads() {
        val code = readCode("WallpaperSteward.kt")
        assertTrue(
            "WallpaperSteward must inspect image bounds before decoding",
            code.contains("inJustDecodeBounds = true"),
        )
        assertTrue(
            "WallpaperSteward must compute sample size through WallpaperPolicy.sampleSize",
            code.contains("WallpaperPolicy.sampleSize("),
        )
        assertTrue(
            "WallpaperSteward must catch OutOfMemoryError during bitmap decode",
            code.contains("catch (error: OutOfMemoryError)"),
        )
        assertTrue(
            "WallpaperSteward must recycle decoded bitmaps in finally",
            code.contains("finally {\nbitmap.recycle()\n}"),
        )
        assertTrue(
            "WallpaperSteward must catch IOException on local file reads",
            code.contains("catch (e: IOException)"),
        )
    }
}
