package app.muster.agent

import android.content.Context

/**
 * Device-protected storage for terminal renewal refusals that require
 * re-enrollment with a pairing code.
 *
 * Cleared only after a replacement certificate is validated and atomically
 * written by `FileIdentityStore.save()`.
 */
object RenewalRefusalStore {
    private const val PREFS = "muster-renewal-refusal"
    private const val KEY = "refused"

    private fun prefs(context: Context) =
        context.createDeviceProtectedStorageContext()
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun current(context: Context): Boolean = prefs(context).getBoolean(KEY, false)

    fun markRefused(context: Context) {
        if (!current(context)) {
            prefs(context).edit().putBoolean(KEY, true).apply()
        }
    }

    fun clear(context: Context) {
        if (current(context)) {
            prefs(context).edit().putBoolean(KEY, false).apply()
        }
    }
}
