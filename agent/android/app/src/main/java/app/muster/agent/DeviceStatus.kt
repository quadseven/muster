package app.muster.agent

// Spark-authored: deepseek-v4-flash-0731 on an on-prem DGX Spark, 2026-09-04; review pending

/**
 * What this device should say about itself, in one place a test can reach.
 *
 * WHY THIS EXISTS. The agent used to show an enrolled device an empty pairing
 * box and "Enroll this device", because EnrollActivity built a
 * `FileIdentityStore` and never asked it `hasIdentity()`. On a Device Owner that
 * is not a cosmetic bug: this app is the only thing on the phone representing
 * whatever manages it, and it was telling the person holding it something
 * untrue.
 *
 * THE STANCE VOCABULARY ALREADY EXISTED and nothing showed it. IdentityLifecycle
 * has modelled `Current`, `ShouldRenew`, `Lapsed`, `ClockBehind` and `Unenrolled`
 * since renewal was written, and only the renewal path ever read it. `ClockBehind`
 * especially is a diagnosis nothing else on the device will ever offer - a phone
 * whose clock is behind its own certificate looks, to every other tool, like a
 * phone with a networking problem.
 *
 * Rendering is separated from gathering so the interesting half runs on a JVM.
 * The half that talks to Android is a dozen lines of lookups in StatusActivity;
 * the half that decides what a person is told is all here.
 */
object DeviceStatus {

    /** One labelled line on the screen. */
    /**
     * One fact about this device.
     *
     * `machine` marks a value a person READS CHARACTER BY CHARACTER or compares
     * against another screen - a URL, a build stamp - as opposed to one they
     * read as a sentence. It is a property of the value, not a styling choice:
     * the screen renders those in the mono face for the same reason the console
     * and the splash page do, and something that only knew about fonts could
     * not have decided which ones.
     */
    data class Row(val label: String, val value: String, val machine: Boolean = false)

    /**
     * @param headline the one line somebody reads before deciding to care
     * @param detail what it means, and what to do about it if anything
     * @param canEnroll whether to offer enrollment at all
     */
    data class View(
        val headline: String,
        val detail: String,
        val rows: List<Row>,
        val canEnroll: Boolean,
    )

    /**
     * Everything the screen is allowed to know, gathered by the Activity.
     *
     * Passed in rather than looked up so this stays a function of its inputs -
     * every state below is one somebody would otherwise have to arrange on real
     * hardware, and two of them (a lapsed certificate, a clock behind its own
     * identity) cannot be staged on demand at all.
     */
    data class Facts(
        val deviceOwner: Boolean,
        val hasIdentity: Boolean,
        val stance: IdentityLifecycle.Stance,
        val revoked: Boolean,
        val renewalRefused: Boolean = false,
        val notAfter: Long?,
        val renewAfter: Long?,
        val serverUrl: String?,
        val restrictions: List<String>,
        val telephony: List<String>,
        val telephonyBlockIncomingRequested: Boolean = false,
        val telephonyIncomingScreened: Boolean = false,
        val agentVersion: String,
        val lastCheckIn: Long?,
        val now: Long,
        val screenLockConfigured: Boolean?,
    )

    fun render(facts: Facts): View {
        val headline: String
        val detail: String
        when {
            // Ownership first. Without it nothing else this app reports is
            // enforceable, so leading with a certificate would be misleading
            // about the only thing that matters.
            !facts.deviceOwner -> {
                headline = "Not managed"
                detail = "Muster does not own this device, so no policy applies. " +
                    "Device Owner is taken once, on a factory-reset device."
            }
            facts.revoked -> {
                headline = "Device revoked"
                detail = "An administrator revoked this device. It keeps enforcing its " +
                    "last known configuration, but Muster will not answer it until an " +
                    "administrator readmits it."
            }
            facts.stance is IdentityLifecycle.Stance.Unenrolled -> {
                if (facts.hasIdentity) {
                    headline = "Identity status unavailable"
                    detail = "This device has an identity, but its certificate dates " +
                        "could not be read. Check the identity files before enrolling again."
                } else {
                    headline = "Not enrolled"
                    detail = "This device is managed but has no identity yet. " +
                        "Enroll it with a pairing code from the console."
                }
            }
            facts.stance is IdentityLifecycle.Stance.ClockBehind -> {
                val skew = facts.stance.secondsOfSkew
                headline = "Clock is wrong"
                detail = "This device thinks it is ${humanize(skew)} before its own " +
                    "certificate was issued. Renewal and enrollment will both fail " +
                    "until the clock is right, and nothing else will say so."
            }
            facts.stance is IdentityLifecycle.Stance.Lapsed -> {
                headline = "Identity lapsed"
                detail = "The certificate expired ${humanize(facts.stance.secondsSinceExpiry)} " +
                    "ago and was not renewed. This device has left the kith and must " +
                    "enroll again."
            }
            facts.hasIdentity && facts.renewalRefused -> {
                headline = "Re-enrollment required"
                detail = "Muster refused to renew this device's certificate. " +
                    "Enroll it again with a pairing code from the console."
            }
            facts.stance is IdentityLifecycle.Stance.ShouldRenew -> {
                headline = "Renewal due"
                detail = "The certificate is still valid for " +
                    "${humanize(facts.stance.secondsUntilExpiry)} and renewal has " +
                    "started. Nothing to do unless this persists."
            }
            else -> {
                headline = "Managed and current"
                detail = "This device is owned by Muster and holds a valid identity."
            }
        }

        val rows = mutableListOf<Row>()
        rows += Row("Managed by", if (facts.deviceOwner) "Muster (Device Owner)" else "nothing")
        rows += Row(
            "Screen lock credential",
            when (facts.screenLockConfigured) {
                true -> "configured"
                false -> "not confirmed"
                null -> "unknown"
            },
        )
        facts.serverUrl?.takeIf { it.isNotBlank() }?.let {
            rows += Row("Control plane", it, machine = true)
        }
        rows += Row("Identity stance", stanceName(facts.stance, facts.hasIdentity))
        facts.notAfter?.let { rows += Row("Identity expires", when_(it, facts.now)) }
        facts.renewAfter?.let { rows += Row("Renews after", when_(it, facts.now)) }
        rows += Row(
            "Restrictions in force",
            // Read back from the platform by the caller, never echoed from the
            // config file. A config file says what was asked for; only the
            // device says what is true.
            if (facts.restrictions.isEmpty()) "none" else facts.restrictions.joinToString("\n"),
            // Platform restriction keys, not prose.
            machine = facts.restrictions.isNotEmpty(),
        )
        rows += Row(
            "Telephony in force",
            // Read back from the platform, same rule as restrictions: only the
            // device says what is true. `block-incoming` is in force only while
            // the platform says Muster holds the call-screening role; asked for
            // without it, the screen says so rather than claim the block.
            telephonyValue(facts),
            machine = facts.telephony.isNotEmpty() || facts.telephonyBlockIncomingRequested,
        )
        rows += Row("Agent version", shortSha(facts.agentVersion), machine = true)
        rows += Row(
            "Last check-in",
            facts.lastCheckIn?.let { "${humanize(facts.now - it)} ago" } ?: "never",
        )

        return View(
            headline = headline,
            detail = detail,
            rows = rows,
            // Shared with EnrollmentFlow and HandsFreeEnrollment so the Enroll
            // button and the enrollment screen always agree on eligibility.
            canEnroll = EnrollmentEligibility.canEnroll(
                hasIdentity = facts.hasIdentity,
                stance = facts.stance,
                revoked = facts.revoked,
                renewalRefused = facts.renewalRefused,
            ),
        )
    }

    private fun stanceName(stance: IdentityLifecycle.Stance, hasIdentity: Boolean): String = when (stance) {
        IdentityLifecycle.Stance.Current -> "current"
        is IdentityLifecycle.Stance.ShouldRenew -> "renewal due"
        is IdentityLifecycle.Stance.Lapsed -> "lapsed"
        is IdentityLifecycle.Stance.ClockBehind -> "clock behind"
        IdentityLifecycle.Stance.Unenrolled -> if (hasIdentity) "unavailable" else "unenrolled"
    }

    /**
     * What the screen says under "Telephony in force".
     *
     * Only platform-enforced keys appear as enforced. `block-incoming` has no
     * restriction key; it is enforced by IncomingCallScreen, so it is reported
     * in force only when the platform says Muster holds the call-screening
     * role. Requested without the role, it is reported as not in force, never
     * as a block the device is not performing.
     */
    private fun telephonyValue(facts: Facts): String {
        val parts = mutableListOf<String>()
        parts.addAll(facts.telephony)
        if (facts.telephonyBlockIncomingRequested) {
            parts.add(
                if (facts.telephonyIncomingScreened) "block-incoming (call screening)"
                else "block-incoming NOT in force - Muster is not the call-screening app"
            )
        }
        return if (parts.isEmpty()) "none" else parts.joinToString("\n")
    }

    /**
     * A version stamp fit to display on one line.
     *
     * The APK's versionName carries the full 40-character commit SHA
     * (`0.1.0-dfdc094af4269b01314c5ccd6a1fb828a9147e3e`), which is right for
     * the store and too wide for this column - at 12sp mono it wraps mid-hash.
     * The field exists to be COMPARED character by character, so a split at an
     * arbitrary point defeats it. This keeps the semver and the first 12 hex
     * characters, which is what `git rev-parse --short=12` gives and what the
     * image tags use, and passes anything else through unchanged.
     */
    fun shortSha(versionName: String): String {
        // A full SHA is <something>-<40 hex>; anything else is shown as it was
        // given. HEX IS CHECKED AS WELL AS LENGTH, because the only thing that
        // makes cutting a string safe is knowing the tail is a hash: 40
        // characters of prose lose their meaning when truncated, and
        // versionName arrives from the build, not from this file.
        val separator = versionName.lastIndexOf('-')
        if (separator < 0) return versionName
        val sha = versionName.substring(separator + 1)
        if (sha.length != SHA_LENGTH || !sha.all { it in HEX_DIGITS }) return versionName
        return versionName.substring(0, separator + 1) + sha.take(SHA_DISPLAY_LENGTH)
    }

    /** A git object name in full. */
    private const val SHA_LENGTH = 40

    /** What `git rev-parse --short=12` gives, and what the image tags carry. */
    private const val SHA_DISPLAY_LENGTH = 12

    private const val HEX_DIGITS = "0123456789abcdef"

    /**
     * A duration a person can act on.
     *
     * Deliberately coarse. "27 days" and "27 days 4 hours" lead to the same
     * decision, and the second invites reading precision into a number whose
     * inputs are a device clock and a certificate.
     */
    fun humanize(seconds: Long): String {
        val s = if (seconds < 0) 0 else seconds
        return when {
            s < 60 -> "less than a minute"
            s < 3600 -> "${s / 60} minute${plural(s / 60)}"
            s < 86400 -> "${s / 3600} hour${plural(s / 3600)}"
            else -> "${s / 86400} day${plural(s / 86400)}"
        }
    }

    private fun plural(n: Long) = if (n == 1L) "" else "s"

    /**
     * A date somebody can act on, with how far away it is.
     *
     * The wire format is an ISO instant to microseconds
     * (`2026-11-17T15:30:14.400660+00:00`), which is right for a protocol and
     * wrong for a screen: it is the longest string on the page and the part
     * that matters - roughly when - is the hardest to extract from it.
     *
     * UTC deliberately. A certificate's validity is not local to wherever the
     * phone currently is, and rendering it in a shifting local zone invites
     * somebody to compare it against a server log and find a mismatch that is
     * not there.
     */
    fun when_(epochSeconds: Long, now: Long): String {
        val date = java.time.Instant.ofEpochSecond(epochSeconds)
            .atZone(java.time.ZoneOffset.UTC)
            .format(java.time.format.DateTimeFormatter.ofPattern("d MMM yyyy"))
        val delta = epochSeconds - now
        return if (delta >= 0) "$date (in ${humanize(delta)})" else "$date (${humanize(-delta)} ago)"
    }
}
