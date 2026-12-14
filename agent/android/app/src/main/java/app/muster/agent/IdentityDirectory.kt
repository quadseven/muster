package app.muster.agent

import java.io.File
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import org.json.JSONException
import org.json.JSONObject

/**
 * Pure-JVM atomic storage for a device's issued identity bundle.
 *
 * Stores `certificatePem`, `caPem`, `notAfter`, and `renewAfter` together in
 * one JSON file (`identity.json`) written through a single `StagedWrite.replace`
 * call under an in-process per-directory lock. That prevents power loss,
 * storage exhaustion, or concurrent check-ins from leaving a torn mix of old
 * and new identity files.
 *
 * Devices upgraded from the earlier four-file layout (`device.crt`, `ca.crt`,
 * `not-after`, `renew-after`) remain readable without re-enrollment; the next
 * renewal or `updateRenewAfter()` call writes `identity.json` atomically.
 *
 * Kept free of `android.*` imports so the standalone JVM test harness exercises
 * it directly. `FileIdentityStore` wraps this over device-protected storage.
 */
class IdentityDirectory(private val dir: File) : EnrollmentFlow.IdentityStore {

    data class Bundle(
        val certificatePem: String,
        val caPem: String,
        val notAfter: String,
        val renewAfter: String,
    )

    data class Snapshot(
        val certificatePem: String?,
        val dates: EnrollmentEligibility.CertificateDates?,
        val caPem: String?,
        val notAfter: String?,
        val renewAfter: String?,
    ) {
        val hasIdentity: Boolean get() = dates != null
    }

    private val bundleFile = File(dir, BUNDLE_FILE)

    override fun save(
        certificatePem: String,
        caPem: String,
        notAfter: String,
        renewAfter: String,
    ) {
        synchronized(lockFor(dir)) {
            ensureDir()
            writeBundleLocked(
                Bundle(
                    certificatePem = certificatePem,
                    caPem = caPem,
                    notAfter = notAfter,
                    renewAfter = renewAfter,
                ),
            )
        }
    }

    /**
     * Atomically update `renewAfter` inside `identity.json` under the same
     * in-process lock used by `save()`.
     *
     * Returns `true` if `identity.json` was written, or `false` when there is
     * no valid identity or `identity.json` already stores `renewAfter`.
     * Throws `IOException` if the staged write fails.
     */
    fun updateRenewAfter(renewAfter: String): Boolean = synchronized(lockFor(dir)) {
        val current = readBundle() ?: return false
        if (parseDates(current.certificatePem) == null) return false
        if (bundleFile.isFile && current.renewAfter == renewAfter) return false
        ensureDir()
        writeBundleLocked(current.copy(renewAfter = renewAfter))
        true
    }

    /**
     * Read all identity fields from one consistent snapshot of `identity.json`
     * (or the legacy four-file layout when `identity.json` does not exist).
     */
    fun snapshot(): Snapshot {
        val bundle = readBundle() ?: return Snapshot(null, null, null, null, null)
        val rawPem = bundle.certificatePem.takeIf { it.isNotBlank() }
            ?: return Snapshot(null, null, null, null, null)
        val dates = parseDates(rawPem)
            ?: return Snapshot(null, null, null, null, null)
        return Snapshot(
            certificatePem = rawPem,
            dates = dates,
            caPem = bundle.caPem.takeIf { it.isNotBlank() },
            notAfter = bundle.notAfter.trim().takeIf { it.isNotEmpty() },
            renewAfter = bundle.renewAfter.trim().takeIf { it.isNotEmpty() },
        )
    }

    /**
     * True only when the stored certificate PEM is non-blank and parses as a
     * valid X.509 certificate.
     */
    override fun hasIdentity(): Boolean = certificateDates() != null

    /**
     * The stored device certificate PEM, or `null` when absent, unreadable,
     * blank, or not a parseable X.509 certificate.
     */
    fun certificatePem(): String? = snapshot().certificatePem

    fun caPem(): String? = snapshot().caPem

    fun certificateDates(): EnrollmentEligibility.CertificateDates? = snapshot().dates

    fun stance(now: Long = System.currentTimeMillis() / 1000): IdentityLifecycle.Stance {
        val current = snapshot()
        return EnrollmentEligibility.stanceOf(
            dates = current.dates,
            renewAfter = EnrollmentEligibility.parseIsoEpoch(current.renewAfter),
            now = now,
        )
    }

    fun notAfter(): String? = snapshot().notAfter

    fun renewAfter(): String? = snapshot().renewAfter

    private fun ensureDir() {
        if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory) {
            throw IOException("could not create identity directory ${dir.path}")
        }
    }

    private fun writeBundleLocked(bundle: Bundle) {
        val payload = JSONObject()
            .put(KEY_CERTIFICATE_PEM, bundle.certificatePem)
            .put(KEY_CA_PEM, bundle.caPem)
            .put(KEY_NOT_AFTER, bundle.notAfter)
            .put(KEY_RENEW_AFTER, bundle.renewAfter)
            .toString()
        StagedWrite.replace(bundleFile, payload)
    }

    private fun readBundle(): Bundle? {
        if (bundleFile.exists()) {
            return readJsonBundle()
        }
        return readLegacyBundle()
    }

    private fun readJsonBundle(): Bundle? {
        if (!bundleFile.isFile) return null
        val raw = readTextOrNull(bundleFile) ?: return null
        if (raw.isBlank()) return null
        return try {
            val json = JSONObject(raw)
            Bundle(
                certificatePem = optStringOrEmpty(json, KEY_CERTIFICATE_PEM),
                caPem = optStringOrEmpty(json, KEY_CA_PEM),
                notAfter = optStringOrEmpty(json, KEY_NOT_AFTER),
                renewAfter = optStringOrEmpty(json, KEY_RENEW_AFTER),
            )
        } catch (_: JSONException) {
            null
        }
    }

    private fun readLegacyBundle(): Bundle? {
        val certFile = File(dir, LEGACY_CERTIFICATE_FILE)
        val caFile = File(dir, LEGACY_CA_FILE)
        val notAfterFile = File(dir, LEGACY_NOT_AFTER_FILE)
        val renewAfterFile = File(dir, LEGACY_RENEW_AFTER_FILE)
        if (!certFile.isFile && !caFile.isFile && !notAfterFile.isFile && !renewAfterFile.isFile) {
            return null
        }
        return Bundle(
            certificatePem = readTextOrNull(certFile) ?: "",
            caPem = readTextOrNull(caFile) ?: "",
            notAfter = readTextOrNull(notAfterFile)?.trim() ?: "",
            renewAfter = readTextOrNull(renewAfterFile)?.trim() ?: "",
        )
    }

    private fun readTextOrNull(file: File): String? {
        if (!file.isFile) return null
        return try {
            file.readText()
        } catch (_: IOException) {
            null
        }
    }

    private fun optStringOrEmpty(json: JSONObject, key: String): String =
        if (json.isNull(key)) "" else (json.opt(key) as? String ?: "")

    private fun parseDates(pem: String): EnrollmentEligibility.CertificateDates? =
        EnrollmentEligibility.readCertificateDates(pem.toByteArray(Charsets.UTF_8))

    companion object {
        const val BUNDLE_FILE = "identity.json"
        const val LEGACY_CERTIFICATE_FILE = "device.crt"
        const val LEGACY_CA_FILE = "ca.crt"
        const val LEGACY_NOT_AFTER_FILE = "not-after"
        const val LEGACY_RENEW_AFTER_FILE = "renew-after"

        private const val KEY_CERTIFICATE_PEM = "certificatePem"
        private const val KEY_CA_PEM = "caPem"
        private const val KEY_NOT_AFTER = "notAfter"
        private const val KEY_RENEW_AFTER = "renewAfter"

        private val locks = ConcurrentHashMap<String, Any>()

        private fun lockFor(dir: File): Any =
            locks.computeIfAbsent(dir.absoluteFile.normalize().path) { Any() }
    }
}
