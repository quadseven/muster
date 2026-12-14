package app.muster.agent

import java.security.PublicKey

/**
 * One renewal decision and, only when due, one exchange and one store write.
 *
 * THE EXISTING KEY IS USED TWICE. It signs the CSR through [DeviceKeys], and
 * [RenewalClient] signs muster's nonce through the same keystore identity used
 * by configuration fetches. There is no key-generation option here. On Android
 * both adapters use `AndroidKeystoreKeys.DEFAULT_ALIAS` via read-only
 * `loadExisting`; changing that alias or generating a fresh key would change
 * the device's key_id and the server would refuse the CSR rather than rotate it
 * by accident.
 */
class RenewalFlow(
    private val keys: EnrollmentFlow.DeviceKeys,
    private val client: RenewalClient,
    private val store: EnrollmentFlow.IdentityStore,
    private val onTerminalRefusal: () -> Unit = {},
) {
    sealed interface Move : StepOutcome {
        object NotDue : Move {
            override fun concerns(): List<String> = emptyList()
            override fun toString(): String = "not due"
        }

        object Renewed : Move {
            override fun concerns(): List<String> = emptyList()
            override fun toString(): String = "renewed"
        }

        data class Failed(val detail: String) : Move {
            override fun concerns(): List<String> = listOf(detail)
            override fun toString(): String = detail
        }
    }

    fun advance(stance: IdentityLifecycle.Stance): Move =
        if (asks(stance)) renew() else Move.NotDue

    companion object {
        /**
         * Does this stance send a renewal to muster? The one rule, shared with
         * `RenewalSteward`, so the gate in front of the flow cannot disagree
         * with the flow.
         *
         * LAPSED ASKS (muster#228, DECISIONS.md D32). Lapsed is this device's
         * clock talking, and a clock far ahead says it of a current
         * certificate. muster checks expiry on its own clock and refuses a
         * truly expired one before signing anything, so asking costs one
         * refused request and staying silent costs the device.
         */
        fun asks(stance: IdentityLifecycle.Stance): Boolean = when (stance) {
            is IdentityLifecycle.Stance.ShouldRenew,
            is IdentityLifecycle.Stance.Lapsed -> true
            IdentityLifecycle.Stance.Current,
            is IdentityLifecycle.Stance.ClockBehind,
            IdentityLifecycle.Stance.Unenrolled -> false
        }
    }

    private fun renew(): Move {
        val material = try {
            keys.loadExisting()
        } catch (e: Exception) {
            return Move.Failed(
                "could not use the enrolled key (${ProvenExchange.describeFailure(e)}); " +
                    "unlock the device and retry, or re-enroll"
            )
        }
        val csr = try {
            CertificateRequest.toPem(
                CertificateRequest.build("renewal", material.publicKey, material.signer)
            )
        } catch (e: Exception) {
            return Move.Failed(
                "could not build a renewal request (${ProvenExchange.describeFailure(e)}); retry sync"
            )
        }
        return finish(client.renew(csr), material.publicKey)
    }

    private fun finish(renewed: RenewalClient.Renewed, expectedPublicKey: PublicKey): Move {
        if (EnrollmentEligibility.isTerminalRenewalRefusal(renewed)) {
            onTerminalRefusal()
        }
        return when (renewed) {
            is RenewalClient.Renewed.Identity -> saveIdentity(renewed, expectedPublicKey)
            is RenewalClient.Renewed.NotEnrolled ->
                Move.Failed("this device has no identity; enroll it with a pairing code")
            is RenewalClient.Renewed.Unrecognized ->
                Move.Failed("muster does not recognize this device's certificate; enroll it again with a pairing code")
            is RenewalClient.Renewed.Revoked ->
                Move.Failed("this device has been revoked and cannot renew; readmit it in the console or re-enroll")
            is RenewalClient.Renewed.Unavailable ->
                Move.Failed("muster is temporarily unavailable${detailSuffix(renewed.detail)}; retry later")
            is RenewalClient.Renewed.Unreachable ->
                Move.Failed("muster is unreachable (${renewed.detail}); check network connectivity and retry")
            is RenewalClient.Renewed.Refused ->
                Move.Failed(describeRefusal(renewed.status, renewed.detail))
            is RenewalClient.Renewed.DeviceCannotAsk ->
                Move.Failed(
                    "this device could not sign the renewal request (${renewed.detail}); " +
                        "unlock the device and retry, or re-enroll"
                )
        }
    }

    private fun saveIdentity(
        renewed: RenewalClient.Renewed.Identity,
        expectedPublicKey: PublicKey,
    ): Move {
        val validation = IssuedIdentityValidator.validate(
            certificatePem = renewed.certificatePem,
            caPem = renewed.caPem,
            notAfter = renewed.notAfter,
            renewAfter = renewed.renewAfter,
            expectedPublicKey = expectedPublicKey,
        )
        if (validation is IssuedIdentityValidator.Result.Invalid) {
            return Move.Failed("muster returned an invalid renewed certificate (${validation.reason}); retry later")
        }
        return try {
            store.save(
                renewed.certificatePem,
                renewed.caPem,
                renewed.notAfter,
                renewed.renewAfter,
            )
            Move.Renewed
        } catch (e: Exception) {
            // The old certificate remains usable until its expiry. Say
            // that the write failed instead of reporting a renewal the
            // next check-in cannot observe.
            Move.Failed(
                "renewed certificate did not land (${ProvenExchange.describeFailure(e)}); " +
                    "check device storage and retry"
            )
        }
    }

    private fun describeRefusal(status: Int, detail: String): String = when (status) {
        403 -> describeForbidden(detail)
        408 -> "renewal challenge expired${detailSuffix(detail)}; retry sync"
        409 -> describeConflict(detail)
        422 -> "renewal refused: certificate has no common name${detailSuffix(detail)}; re-enroll this device with a pairing code"
        201 -> "muster's renewal response could not be read${detailSuffix(detail)}; check network or proxy and retry"
        else -> "muster refused renewal (HTTP $status)${detailSuffix(detail)}; retry later or check server logs"
    }

    private fun describeForbidden(detail: String): String = when {
        detail.contains("not in the kith", ignoreCase = true) ->
            "renewal refused: this device is not in the kith; enroll it with a pairing code"
        detail.contains("different public key", ignoreCase = true) ->
            "renewal refused: CSR public key does not match the enrolled key; re-enroll with a pairing code"
        else -> "muster denied renewal${detailSuffix(detail)}; check device standing in the console or re-enroll"
    }

    private fun describeConflict(detail: String): String = when {
        detail.contains("expired", ignoreCase = true) ->
            "device certificate has expired and cannot renew; enroll again with a pairing code"
        detail.contains("too early", ignoreCase = true) ->
            "renewal is not due yet${detailSuffix(detail)}; wait until the renewal window opens"
        else -> "muster refused renewal${detailSuffix(detail)}; retry sync or re-enroll if the certificate expired"
    }

    private fun detailSuffix(detail: String): String =
        if (detail.isBlank()) "" else " ($detail)"
}
