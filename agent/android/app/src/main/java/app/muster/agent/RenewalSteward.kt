package app.muster.agent

import android.content.Context

/** Renew the identity during the same reconcile that already checks in. */
class RenewalSteward(private val context: Context) {

    fun reconcile(): RenewalFlow.Move {
        val store = FileIdentityStore(context)
        val snapshot = store.snapshot()
        if (!snapshot.hasIdentity) return RenewalFlow.Move.NotDue
        val dates = snapshot.dates
            ?: return RenewalFlow.Move.Failed(
                "could not read this device's identity certificate; re-enroll this device with a pairing code"
            )
        val stance = EnrollmentEligibility.stanceOf(
            dates = dates,
            renewAfter = EnrollmentEligibility.parseIsoEpoch(snapshot.renewAfter),
            now = System.currentTimeMillis() / 1000,
        )
        if (!RenewalFlow.asks(stance)) {
            return RenewalFlow.Move.NotDue
        }
        val baseUrl = KeystoreIdentity.serverBaseUrl(context)
        if (baseUrl.isBlank()) {
            return RenewalFlow.Move.Failed(
                "no muster server configured on this device; provision or set the server URL"
            )
        }
        return RenewalFlow(
            keys = AndroidKeystoreKeys(context),
            client = RenewalClient(
                HttpTransport(baseUrl, connectTimeoutMs = 5_000, readTimeoutMs = 8_000),
                KeystoreIdentity(context),
                trigger = RenewalTrigger.current(),
            ),
            store = store,
            onTerminalRefusal = { RenewalRefusalStore.markRefused(context) },
        ).advance(stance)
    }
}
