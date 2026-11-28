package app.muster.agent

/**
 * Private DNS for a managed handset (muster#262): which DNS-over-TLS provider
 * hostname the device resolves through.
 *
 * WHY THIS EXISTS. A filtering resolver reached by Android's own Private DNS
 * setting needs no app on the device and covers every app, but by hand it is a
 * person in Settings on every phone, and nothing notices when it is changed.
 * As Device Owner muster can set it, lock it, and report it.
 *
 * THE FILE. One instruction, `#` starts a comment, blank lines ignored:
 *
 *     host dns.provider.example     the provider hostname, locked
 *     off                      hand the setting back to automatic, unlocked
 *
 * An absent or empty file leaves the device alone. Anything else is refused,
 * loudly, and the device is left as it is: a typo must never turn DNS off.
 *
 * NOTHING HERE TOUCHES ANDROID. The constants below are the values of the
 * `DevicePolicyManager` and `UserManager` constants, written as literals so
 * this object stays a plain JVM class the unit tests can run. PrivateDnsSteward
 * makes the calls and reads the result back.
 */
object PrivateDnsPolicy {

    /** The name muster serves the file by and ConfigurationSteward writes it as. */
    const val FILE_NAME = "private-dns"

    // DevicePolicyManager.PRIVATE_DNS_MODE_*.
    const val MODE_UNKNOWN = 0
    const val MODE_OFF = 1
    const val MODE_OPPORTUNISTIC = 2
    const val MODE_PROVIDER_HOSTNAME = 3

    /** UserManager.DISALLOW_CONFIG_PRIVATE_DNS: the user cannot change it while set. */
    const val LOCK_RESTRICTION = "disallow_config_private_dns"

    /** A hostname a provider can answer at: 253 bytes, labels of a-z, 0-9 and an inner `-`. */
    private val LABEL = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

    sealed interface Desired {
        /** No file, or nothing in it: leave the device alone. */
        data object Unset : Desired
        /** Hand the setting back to automatic. */
        data object Off : Desired
        data class Host(val hostname: String) : Desired
        /** Not acted on. [why] names no value from the file. */
        data class Refused(val why: String) : Desired
    }

    sealed interface Action {
        data class SetHost(val hostname: String) : Action
        data object SetOpportunistic : Action
    }

    fun read(text: String?): Desired {
        val lines = (text ?: "").lineSequence()
            .map { it.substringBefore('#').trim() }
            .filter { it.isNotEmpty() }
            .toList()
        if (lines.isEmpty()) return Desired.Unset
        if (lines.size > 1) return Desired.Refused("more than one instruction; the file holds one")
        val words = lines[0].lowercase().split(Regex("\\s+"))
        return when {
            words == listOf("off") -> Desired.Off
            words[0] == "host" && words.size == 2 ->
                if (validHostname(words[1])) Desired.Host(words[1])
                else Desired.Refused("host is not a DNS hostname")
            words[0] == "host" -> Desired.Refused("host takes exactly one hostname")
            else -> Desired.Refused("not a private-dns instruction; known are 'host <hostname>' and 'off'")
        }
    }

    fun validHostname(name: String): Boolean {
        if (name.length > 253) return false
        val labels = name.split('.')
        if (labels.size < 2 || labels.any { !LABEL.matches(it) }) return false
        // A dotted-quad or any all-digit top label is an address, not a provider.
        return !labels.last().all { it.isDigit() }
    }

    /**
     * What to do, or null for nothing. Decided from what is IN FORCE, so every
     * check-in re-asserts the policy rather than remembering having set it.
     */
    fun plan(desired: Desired, mode: Int, host: String?): Action? = when (desired) {
        is Desired.Host ->
            if (mode == MODE_PROVIDER_HOSTNAME && host.equals(desired.hostname, ignoreCase = true)) null
            else Action.SetHost(desired.hostname)
        Desired.Off -> if (mode == MODE_PROVIDER_HOSTNAME) Action.SetOpportunistic else null
        Desired.Unset, is Desired.Refused -> null
    }

    /** Whether the user lock belongs on: only while muster manages a host. */
    fun wantsLock(desired: Desired): Boolean = desired is Desired.Host

    /** DevicePolicyManager.PRIVATE_DNS_SET_* in words, for the configuration report. */
    fun describeResult(result: Int): String = when (result) {
        0 -> "no error"
        1 -> "host not serving DNS over TLS"
        2 -> "the platform failed to set it"
        else -> "unknown result $result"
    }
}
