package app.muster.agent

import java.security.PublicKey
import java.security.Signature

/**
 * Enrollment from the device's side, end to end: key, CSR, present, poll, store.
 *
 * THE BUG THIS IS SHAPED TO AVOID. The obvious implementation generates a key
 * pair at the start of `enroll()`. Retry after a wrong code and it generates
 * another - so the fingerprint on the device's screen CHANGES while the
 * operator is looking at it, and the one they eventually compare against the
 * console is not the one they were shown. Worse, on hardware-backed storage
 * every discarded key is one more entry the device can never clean up.
 *
 * So the key is created once, on first need, and reused for the life of the
 * device. `DeviceKeys.ensure()` is idempotent by contract, and there is
 * deliberately no way to ask this class to regenerate: a key that changes is a
 * device that loses its identity, and the recovery for that is a cable.
 *
 * WHAT IS NOT HERE. No threading, no timers, no lifecycle. `step()` is called
 * by whatever is driving - a WorkManager job, a foreground service, a test -
 * and returns what to do next. A state machine that owns its own clock cannot
 * be tested at the states that matter.
 */
class EnrollmentFlow(
    private val keys: DeviceKeys,
    private val client: EnrollmentClient,
    private val store: IdentityStore,
    private val deviceName: String,
) {

    /** The device's key material. Generated once, never exported. */
    interface DeviceKeys {
        /**
         * The key for this device, creating it only if absent.
         *
         * MUST be idempotent. Called on every retry, and a version that
         * generates each time changes the fingerprint under the operator.
         */
        fun ensure(): Material

        /**
         * Read-only lookup of the existing device key without generating one.
         *
         * Throws `KeyStoreException` when the alias is absent or unreadable so
         * signing, renewal, and certificate verification never overwrite an
         * enrolled hardware identity.
         */
        fun loadExisting(): Material

        data class Material(val publicKey: PublicKey, val signer: Signature)
    }

    /** Where the issued identity is kept. */
    interface IdentityStore {
        fun save(certificatePem: String, caPem: String, notAfter: String, renewAfter: String)
        fun hasIdentity(): Boolean

        /**
         * Whether the stored identity currently blocks enrollment.
         *
         * Defaults to `hasIdentity()` for simple fakes; production storage
         * delegates to `EnrollmentEligibility.blocksEnrollment(...)` so lapsed,
         * unreadable, and terminally renewal-refused certificates can re-enroll.
         */
        fun blocksEnrollment(): Boolean = hasIdentity()
    }

    sealed interface Step {
        /** Show this to the operator; they must compare it with the console. */
        data class AwaitingVouch(val requestId: String, val fingerprint: String) : Step
        /** Enrolled. The device has an identity. */
        object Enrolled : Step
        /** Tell the operator, in these words. Enrollment has stopped. */
        data class Stopped(val reason: String) : Step
        /** Waiting for an administrator to approve this device. Not a failure. */
        data class Waiting(val afterSeconds: Long) : Step
        /** Try again after this many seconds. */
        data class Retry(val afterSeconds: Long, val detail: String) : Step
    }

    private var failures = 0

    /**
     * Whether this device already holds an identity, by any route.
     *
     * The enrollment screen asks this before offering the form, and both
     * loops ask it before each attempt: a certificate that arrives while the
     * screen is open ends the loop, instead of the loop re-presenting a spent
     * code until somebody force-quits (muster#105).
     */
    fun isEnrolled(): Boolean = store.blocksEnrollment()

    /**
     * Present this device against a pairing code.
     *
     * Returns what the caller should do next. Note that a refusal which the
     * operator can fix - a mistyped code - is `Stopped` rather than `Retry`,
     * because retrying the SAME wrong code achieves nothing; the operator has
     * to act, and telling them so is more useful than a spinner.
     */
    fun present(code: String): Step {
        // Presenting when the device already holds an identity is how a spent
        // code gets back on the wire: the first presentation used it, and this
        // one can only be told so. Refused before the keystore is even
        // touched, let alone the network.
        if (store.blocksEnrollment()) return Step.Enrolled
        val (csr, localFingerprint) = try {
            val material = keys.ensure()
            val csrPem = CertificateRequest.toPem(
                CertificateRequest.build(deviceName, material.publicKey, material.signer)
            )
            // Compute from the device's own key rather than trusting the server's
            // HTTP 202 fingerprint field: an active intermediary that rewrites
            // csr_pem in transit could otherwise echo its own fingerprint back so
            // both screens appear to match.
            csrPem to CertificateRequest.fingerprint(material.publicKey)
        } catch (e: Exception) {
            val detail = e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
            return Step.Stopped("Could not prepare the device key for enrollment ($detail).")
        }

        return mapPresented(client.present(code, csr, deviceName), localFingerprint)
    }

    private fun mapPresented(
        outcome: EnrollmentClient.Presented,
        localFingerprint: String,
    ): Step = when (outcome) {
        is EnrollmentClient.Presented.Accepted -> {
            failures = 0
            Step.AwaitingVouch(outcome.requestId, localFingerprint)
        }
        is EnrollmentClient.Presented.WrongCode ->
            Step.Stopped("That code was not recognized. Check it and try again.")
        is EnrollmentClient.Presented.CodeExpired ->
            Step.Stopped("That code has expired. Generate a new one and try again.")
        is EnrollmentClient.Presented.CodeAlreadyUsed ->
            Step.Stopped("That code has already been used. Generate a new one.")
        is EnrollmentClient.Presented.TooManyAttempts ->
            Step.Stopped("Too many attempts on that code. Generate a new one.")
        is EnrollmentClient.Presented.MalformedRequest ->
            // Our CSR, our bug. Saying "check the code" would send the
            // operator hunting something that is not wrong.
            Step.Stopped("This device built a request the server could not read.")
        is EnrollmentClient.Presented.UnacceptableCsr ->
            Step.Stopped(
                "The server rejected this device's certificate request. " +
                    "Generate a new code and try again."
            )
        is EnrollmentClient.Presented.NotConfigured ->
            Step.Stopped(NOT_CONFIGURED_MESSAGE)
        is EnrollmentClient.Presented.ServiceUnavailable ->
            retryWithBackoff(SERVICE_UNAVAILABLE_MESSAGE)
        is EnrollmentClient.Presented.Unreachable ->
            retryWithBackoff(outcome.detail)
        is EnrollmentClient.Presented.Unexpected ->
            retryWithBackoff(formatUnexpected(outcome.status, outcome.reason))
    }

    /**
     * Poll for the administrator's vouch.
     *
     * `Waiting` is the expected answer for as long as it takes a human to walk
     * to a laptop, so it does not count as a failure and does not grow the
     * backoff. Counting it would push the poll interval out to an hour while
     * the operator is standing there wondering why nothing happens.
     */
    fun collect(requestId: String): Step {
        // A certificate that arrived by any route ends the loop: the poll is
        // waiting on the server, but the device already has what it was
        // waiting for. Checked before the network so a stray poll landing
        // after enrollment cannot overwrite "Enrolled" with "this enrollment
        // is no longer available".
        if (store.blocksEnrollment()) return Step.Enrolled
        return mapCollected(client.collect(requestId))
    }

    private fun mapCollected(outcome: EnrollmentClient.Collected): Step = when (outcome) {
        is EnrollmentClient.Collected.Issued -> acceptIssued(outcome)
        is EnrollmentClient.Collected.Waiting ->
            Step.Waiting(POLL_INTERVAL_S)
        is EnrollmentClient.Collected.Gone ->
            Step.Stopped("This enrollment is no longer available. Start again with a new code.")
        is EnrollmentClient.Collected.NotConfigured ->
            Step.Stopped(NOT_CONFIGURED_MESSAGE)
        is EnrollmentClient.Collected.ServiceUnavailable ->
            retryWithBackoff(SERVICE_UNAVAILABLE_MESSAGE)
        is EnrollmentClient.Collected.Unreachable ->
            retryWithBackoff(outcome.detail)
        is EnrollmentClient.Collected.Unexpected ->
            retryWithBackoff(formatUnexpected(outcome.status, outcome.reason))
    }

    private fun acceptIssued(outcome: EnrollmentClient.Collected.Issued): Step {
        val material = try {
            keys.loadExisting()
        } catch (e: Exception) {
            return retryWithBackoff(
                "could not verify issued certificate against device key " +
                    "(${ProvenExchange.describeFailure(e)})"
            )
        }
        val validation = IssuedIdentityValidator.validate(
            certificatePem = outcome.certificatePem,
            caPem = outcome.caPem,
            notAfter = outcome.notAfter,
            renewAfter = outcome.renewAfter,
            expectedPublicKey = material.publicKey,
        )
        if (validation is IssuedIdentityValidator.Result.Invalid) {
            return retryWithBackoff("invalid issued certificate (${validation.reason})")
        }
        store.save(
            outcome.certificatePem,
            outcome.caPem,
            outcome.notAfter,
            outcome.renewAfter,
        )
        failures = 0
        return Step.Enrolled
    }

    private fun retryWithBackoff(detail: String): Step.Retry {
        failures += 1
        return Step.Retry(IdentityLifecycle.backoffSeconds(failures), detail)
    }

    private fun formatUnexpected(status: Int, reason: String?): String =
        if (reason != null) "unexpected status $status ($reason)" else "unexpected status $status"

    companion object {
        /**
         * How often to ask whether a human has vouched yet.
         *
         * Short, because someone is standing there watching, and this is the
         * one part of the ceremony where a person is actively waiting on the
         * device rather than the other way round.
         */
        const val POLL_INTERVAL_S = 3L

        private const val NOT_CONFIGURED_MESSAGE =
            "No muster server URL is configured on this device."

        private const val SERVICE_UNAVAILABLE_MESSAGE =
            "The muster server is temporarily unavailable; waiting to retry - " +
                "do not start a new enrollment"
    }
}
