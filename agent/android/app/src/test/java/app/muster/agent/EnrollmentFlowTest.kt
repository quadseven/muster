package app.muster.agent

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Enrollment as the operator experiences it, including the states where they
 * are standing there holding a phone.
 *
 * The one to read is `theKeyIsGeneratedOnceEvenAcrossRetries`. Generating per
 * attempt changes the fingerprint on the screen while the operator is comparing
 * it with the console, and on hardware-backed storage leaves a key the device
 * can never clean up.
 */
class EnrollmentFlowTest {

    private class CountingKeys : EnrollmentFlow.DeviceKeys {
        var generated = 0
        private var material: EnrollmentFlow.DeviceKeys.Material? = null

        override fun ensure(): EnrollmentFlow.DeviceKeys.Material {
            material?.let { return it }
            generated += 1
            val pair = KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec("secp256r1"))
            }.generateKeyPair()
            val signer = Signature.getInstance(CertificateRequest.SIGNATURE_ALGORITHM)
            signer.initSign(pair.private)
            return EnrollmentFlow.DeviceKeys.Material(pair.public, signer).also { material = it }
        }

        override fun loadExisting(): EnrollmentFlow.DeviceKeys.Material =
            material ?: throw java.security.KeyStoreException("device key alias is absent")
    }

    private class RecordingStore(
        private var blocking: Boolean? = null,
    ) : EnrollmentFlow.IdentityStore {
        var saved: List<String>? = null
        override fun save(certificatePem: String, caPem: String, notAfter: String, renewAfter: String) {
            saved = listOf(certificatePem, caPem, notAfter, renewAfter)
            blocking = true
        }
        override fun hasIdentity() = saved != null
        override fun blocksEnrollment() = blocking ?: hasIdentity()
        fun markBlocking(value: Boolean) {
            blocking = value
        }
    }

    private class ScriptedTransport(
        private val replies: MutableList<EnrollmentClient.Transport.Reply>,
    ) : EnrollmentClient.Transport {
        override fun post(path: String, body: String) = replies.removeAt(0)
        override fun get(path: String) = replies.removeAt(0)
    }

    private fun accepted(requestId: String = "req-1", fingerprint: String = "1379 A19A 1F30 6D87") =
        EnrollmentClient.Transport.Reply(
            202,
            JSONObject().put("request_id", requestId).put("fingerprint", fingerprint).toString(),
        )

    private fun issued(bundle: TestCertificates.IssuedBundle) = EnrollmentClient.Transport.Reply(
        200,
        JSONObject()
            .put("certificate_pem", bundle.certificatePem)
            .put("ca_pem", bundle.caPem)
            .put("not_after", bundle.notAfter)
            .put("renew_after", bundle.renewAfter)
            .toString(),
    )

    private fun flow(
        replies: MutableList<EnrollmentClient.Transport.Reply>,
        keys: CountingKeys = CountingKeys(),
        store: RecordingStore = RecordingStore(),
    ) = Triple(
        EnrollmentFlow(keys, EnrollmentClient(ScriptedTransport(replies)), store, "pixel-6a-new"),
        keys,
        store,
    )

    // ---- THE one -------------------------------------------------------

    @Test
    fun theKeyIsGeneratedOnceEvenAcrossRetries() {
        // Three failed presentations then a good one. A key per attempt would
        // change the fingerprint under the operator mid-comparison.
        val replies = mutableListOf(
            EnrollmentClient.Transport.Reply(403, "{}"),
            EnrollmentClient.Transport.Reply(403, "{}"),
            EnrollmentClient.Transport.Reply(403, "{}"),
            accepted(),
        )
        val (subject, keys, _) = flow(replies)

        repeat(3) { subject.present("wrong") }
        val outcome = subject.present("714908")

        assertEquals("the key must be generated exactly once", 1, keys.generated)
        assertTrue(outcome is EnrollmentFlow.Step.AwaitingVouch)
    }

    @Test
    fun theFingerprintIsStableAcrossRetries() {
        val replies = mutableListOf(
            accepted(fingerprint = "AAAA BBBB CCCC DDDD"),
            accepted(fingerprint = "AAAA BBBB CCCC DDDD"),
        )
        val (subject, keys, _) = flow(replies)

        val first = subject.present("1") as EnrollmentFlow.Step.AwaitingVouch
        val second = subject.present("2") as EnrollmentFlow.Step.AwaitingVouch
        assertEquals(first.fingerprint, second.fingerprint)
        assertEquals(1, keys.generated)
    }

    @Test
    fun theDisplayedFingerprintComesFromTheLocalKeyNotTheServer() {
        // An active intermediary that rewrites csr_pem in transit could also
        // return its own fingerprint in HTTP 202. The handset must ignore the
        // server field and display the digest of its own keystore public key.
        val replies = mutableListOf(accepted(fingerprint = "DEAD BEEF CAFE BABE"))
        val (subject, keys, _) = flow(replies)

        val outcome = subject.present("714908") as EnrollmentFlow.Step.AwaitingVouch
        assertEquals(
            CertificateRequest.fingerprint(keys.ensure().publicKey),
            outcome.fingerprint,
        )
    }

    // ---- the happy path --------------------------------------------------

    @Test
    fun aVouchedDeviceStoresItsIdentity() {
        val keys = CountingKeys()
        val bundle = TestCertificates.issueBundle(keys.ensure().publicKey)
        val (subject, _, store) = flow(mutableListOf(accepted(), issued(bundle)), keys = keys)

        val presented = subject.present("714908") as EnrollmentFlow.Step.AwaitingVouch
        assertEquals("req-1", presented.requestId)
        assertNotNull(presented.fingerprint)

        assertSame(EnrollmentFlow.Step.Enrolled, subject.collect(presented.requestId))
        assertEquals(
            listOf(bundle.certificatePem, bundle.caPem, bundle.notAfter, bundle.renewAfter),
            store.saved,
        )
    }

    @Test
    fun aVouchedDeviceAcceptsAMultiCaChainBundle() {
        val keys = CountingKeys()
        val bundle = TestCertificates.issueChainedBundle(keys.ensure().publicKey)
        val (subject, _, store) = flow(mutableListOf(issued(bundle)), keys = keys)

        assertSame(EnrollmentFlow.Step.Enrolled, subject.collect("req-1"))
        assertEquals(
            listOf(bundle.certificatePem, bundle.caPem, bundle.notAfter, bundle.renewAfter),
            store.saved,
        )
    }

    @Test
    fun invalidIssuedCertificatesRetryWithBackoffWithoutSaving() {
        val keys = CountingKeys()
        val valid = TestCertificates.issueBundle(keys.ensure().publicKey)
        val otherKeys = TestCertificates.generateKeyPair()
        val mismatchedKey = TestCertificates.issueBundle(otherKeys.public)
        val wrongCa = valid.copy(caPem = TestCertificates.createRootCa("Other CA").pem)
        val cases = listOf(
            valid.copy(certificatePem = "raw-secret-not-a-cert") to IssuedIdentityValidator.INVALID_DEVICE_CERT,
            mismatchedKey to IssuedIdentityValidator.PUBLIC_KEY_MISMATCH,
            wrongCa to IssuedIdentityValidator.INVALID_CA_SIGNATURE,
            valid.copy(notAfter = "not-iso-8601") to IssuedIdentityValidator.INVALID_TIMESTAMPS,
        )
        val store = RecordingStore()
        val replies = cases.map { issued(it.first) }.toMutableList()
        val (subject, _, _) = flow(replies, keys = keys, store = store)

        var previousBackoff = 0L
        cases.forEach { (_, expectedReason) ->
            val step = subject.collect("req-1") as EnrollmentFlow.Step.Retry
            assertTrue("expected '$expectedReason' in '${step.detail}'", step.detail.contains(expectedReason))
            assertFalse("raw cert text leaked: ${step.detail}", step.detail.contains("raw-secret-not-a-cert"))
            assertTrue("backoff must grow across invalid replies", step.afterSeconds > previousBackoff)
            previousBackoff = step.afterSeconds
            assertNull("invalid certificate must never be saved", store.saved)
        }
    }

    @Test
    fun aKeystoreFailureDuringCollectRetriesWithoutSavingOrLeakingMessage() {
        val secret = "secret-keystore-detail"
        val valid = TestCertificates.issueBundle(TestCertificates.generateKeyPair().public)
        val brokenKeys = object : EnrollmentFlow.DeviceKeys {
            override fun ensure(): EnrollmentFlow.DeviceKeys.Material =
                throw AssertionError("collect must not call ensure()")

            override fun loadExisting(): EnrollmentFlow.DeviceKeys.Material {
                throw java.security.KeyStoreException(secret)
            }
        }
        val store = RecordingStore()
        val subject = EnrollmentFlow(
            brokenKeys,
            EnrollmentClient(ScriptedTransport(mutableListOf(issued(valid)))),
            store,
            "pixel-6a-new",
        )

        val step = subject.collect("req-1") as EnrollmentFlow.Step.Retry
        assertEquals(IdentityLifecycle.backoffSeconds(1), step.afterSeconds)
        assertTrue(step.detail.contains("keystore error"))
        assertFalse(step.detail.contains(secret))
        assertNull(store.saved)
    }

    @Test
    fun collectDoesNotGenerateAKeyWhenTheAliasIsAbsent() {
        val valid = TestCertificates.issueBundle(TestCertificates.generateKeyPair().public)
        val keys = CountingKeys()
        val store = RecordingStore()
        val (subject, _, _) = flow(mutableListOf(issued(valid)), keys = keys, store = store)

        val step = subject.collect("req-1") as EnrollmentFlow.Step.Retry

        assertEquals(0, keys.generated)
        assertTrue(step.detail.contains("keystore error"))
        assertNull(store.saved)
    }

    // ---- what the operator is told ---------------------------------------

    @Test
    fun aMistypedCodeStopsWithSomethingActionableRatherThanRetrying() {
        // Retrying the same wrong code achieves nothing. The operator has to
        // act, and a spinner hides that from them.
        val (subject, _, _) = flow(mutableListOf(EnrollmentClient.Transport.Reply(403, "{}")))
        val outcome = subject.present("000000")
        assertTrue(outcome is EnrollmentFlow.Step.Stopped)
        assertTrue((outcome as EnrollmentFlow.Step.Stopped).reason.contains("not recognized"))
    }

    @Test
    fun anExpiredCodeAsksForANewOneRatherThanForTheSameOne() {
        val (subject, _, _) = flow(mutableListOf(EnrollmentClient.Transport.Reply(410, "{}")))
        val outcome = subject.present("714908") as EnrollmentFlow.Step.Stopped
        assertTrue(outcome.reason.contains("expired"))
        assertTrue(outcome.reason.contains("new one"))
    }

    @Test
    fun ourOwnMalformedRequestIsNotBlamedOnTheOperator() {
        val (subject, _, _) = flow(mutableListOf(EnrollmentClient.Transport.Reply(400, "{}")))
        val outcome = subject.present("714908") as EnrollmentFlow.Step.Stopped
        assertTrue(outcome.reason.contains("This device"))
    }

    @Test
    fun anUnacceptableCsrStopsAndAsksForANewCode() {
        val (subject, _, _) = flow(mutableListOf(EnrollmentClient.Transport.Reply(422, "{}")))
        val outcome = subject.present("714908") as EnrollmentFlow.Step.Stopped
        assertTrue(outcome.reason.contains("certificate request"))
        assertTrue(outcome.reason.contains("new code"))
    }

    @Test
    fun aServiceUnavailableReplyBacksOffAndTellsOperatorNotToReEnroll() {
        val replies = mutableListOf(
            EnrollmentClient.Transport.Reply(503, "{}"),
            EnrollmentClient.Transport.Reply(503, "{}"),
        )
        val (subject, _, _) = flow(replies)

        val first = subject.present("714908") as EnrollmentFlow.Step.Retry
        val second = subject.collect("req-1") as EnrollmentFlow.Step.Retry
        assertTrue("backoff must grow", second.afterSeconds > first.afterSeconds)
        assertTrue(first.detail.contains("do not start a new enrollment"))
        assertTrue(second.detail.contains("do not start a new enrollment"))
    }

    @Test
    fun aMalformedReplyIncludesTheReasonInRetryDetail() {
        val html = "<html>sign in</html>"
        val (subject, _, _) = flow(
            mutableListOf(
                EnrollmentClient.Transport.Reply(202, html),
                EnrollmentClient.Transport.Reply(200, html),
            )
        )

        val presentRetry = subject.present("714908") as EnrollmentFlow.Step.Retry
        assertTrue(presentRetry.detail.contains(EnrollmentClient.MALFORMED))

        val collectRetry = subject.collect("req-1") as EnrollmentFlow.Step.Retry
        assertTrue(collectRetry.detail.contains(EnrollmentClient.MALFORMED))
    }

    @Test
    fun aBlankServerUrlStopsImmediatelyInsteadOfRetrying() {
        val subject = EnrollmentFlow(
            CountingKeys(),
            EnrollmentClient(HttpTransport("")),
            RecordingStore(),
            "pixel-6a-new",
        )

        val presented = subject.present("714908") as EnrollmentFlow.Step.Stopped
        assertTrue(presented.reason.contains("server URL"))

        val collected = subject.collect("req-1") as EnrollmentFlow.Step.Stopped
        assertTrue(collected.reason.contains("server URL"))
    }

    @Test
    fun aKeystoreFailureStopsInsteadOfCrashing() {
        val brokenKeys = object : EnrollmentFlow.DeviceKeys {
            override fun ensure(): EnrollmentFlow.DeviceKeys.Material {
                error("keystore unavailable")
            }

            override fun loadExisting(): EnrollmentFlow.DeviceKeys.Material {
                error("keystore unavailable")
            }
        }
        val subject = EnrollmentFlow(
            brokenKeys,
            EnrollmentClient(ScriptedTransport(mutableListOf())),
            RecordingStore(),
            "pixel-6a-new",
        )

        val outcome = subject.present("714908") as EnrollmentFlow.Step.Stopped
        assertTrue(outcome.reason.contains("device key"))
        assertTrue(outcome.reason.contains("keystore unavailable"))
    }

    @Test
    fun aCsrBuildFailureStopsInsteadOfCrashing() {
        val uninitializedSignerKeys = object : EnrollmentFlow.DeviceKeys {
            override fun ensure(): EnrollmentFlow.DeviceKeys.Material {
                val pair = KeyPairGenerator.getInstance("EC").apply {
                    initialize(ECGenParameterSpec("secp256r1"))
                }.generateKeyPair()
                val signer = Signature.getInstance(CertificateRequest.SIGNATURE_ALGORITHM)
                return EnrollmentFlow.DeviceKeys.Material(pair.public, signer)
            }

            override fun loadExisting(): EnrollmentFlow.DeviceKeys.Material = ensure()
        }
        val subject = EnrollmentFlow(
            uninitializedSignerKeys,
            EnrollmentClient(ScriptedTransport(mutableListOf())),
            RecordingStore(),
            "pixel-6a-new",
        )

        val outcome = subject.present("714908") as EnrollmentFlow.Step.Stopped
        assertTrue(outcome.reason.contains("device key"))
    }

    // ---- polling ---------------------------------------------------------

    @Test
    fun waitingForAHumanDoesNotGrowTheBackoff() {
        // Someone is standing there. Counting their thinking time as failure
        // pushes the poll interval towards an hour while they watch.
        val replies = MutableList(5) { EnrollmentClient.Transport.Reply(202, "{}") }
        val (subject, _, _) = flow(replies)

        repeat(5) {
            val step = subject.collect("req-1") as EnrollmentFlow.Step.Waiting
            assertEquals(EnrollmentFlow.POLL_INTERVAL_S, step.afterSeconds)
        }

        // Empty script throws next; backoff must start at the first failure step.
        val firstFailure = subject.collect("req-1") as EnrollmentFlow.Step.Retry
        assertEquals(IdentityLifecycle.backoffSeconds(1), firstFailure.afterSeconds)
    }

    @Test
    fun aNetworkFailureBacksOffAndGrows() {
        val (subject, _, _) = flow(mutableListOf())
        // Empty script: the transport throws IndexOutOfBounds, which the client
        // reports as Unreachable - a realistic stand-in for no network.
        val first = subject.collect("req-1") as EnrollmentFlow.Step.Retry
        val second = subject.collect("req-1") as EnrollmentFlow.Step.Retry
        assertTrue("backoff must grow", second.afterSeconds > first.afterSeconds)
    }

    @Test
    fun aGoneRequestStopsRatherThanPollingForever() {
        val (subject, _, _) = flow(mutableListOf(EnrollmentClient.Transport.Reply(404, "{}")))
        val outcome = subject.collect("req-1")
        assertTrue(outcome is EnrollmentFlow.Step.Stopped)
        assertTrue((outcome as EnrollmentFlow.Step.Stopped).reason.contains("new code"))
    }

    @Test
    fun aSuccessfulPresentationClearsEarlierBackoff() {
        // Otherwise a device that had no network for an hour then enrolls fine
        // is still sitting on an hour-long backoff for its next step.
        //
        // The script is fed step by step rather than up front: an empty list
        // makes the transport throw, which is the honest stand-in for no
        // network, and that only works if it is empty at the right moment.
        val replies = mutableListOf<EnrollmentClient.Transport.Reply>()
        val (subject, _, _) = flow(replies)

        // Three failures with no network. Backoff grows.
        repeat(3) { subject.collect("req-1") }
        val grown = (subject.collect("req-1") as EnrollmentFlow.Step.Retry).afterSeconds

        // Then the network comes back and a presentation succeeds.
        replies.add(accepted())
        assertTrue(subject.present("714908") is EnrollmentFlow.Step.AwaitingVouch)

        // The next failure must start from the floor again, not from where the
        // earlier run of failures left off.
        val afterReset = (subject.collect("req-1") as EnrollmentFlow.Step.Retry).afterSeconds
        assertTrue("backoff should have grown before the reset", grown > afterReset)
        assertEquals(IdentityLifecycle.backoffSeconds(1), afterReset)
    }

    // ---- muster#105: the already-enrolled device ---------------------------

    @Test
    fun anAlreadyEnrolledDeviceIsToldSoInsteadOfPresenting() {
        // The enrollment screen must refuse to present when the device already
        // holds an identity, by any route. The transport script is empty, so
        // any network touch would throw (surfaced as Unreachable) - returning
        // Enrolled without a single request is the whole assertion, and it is
        // also what keeps a spent code off the wire.
        val store = RecordingStore().also {
            it.saved = listOf("CERT", "CA", "not-after", "renew-after")
        }
        val (subject, _, _) = flow(mutableListOf(), store = store)

        assertSame(EnrollmentFlow.Step.Enrolled, subject.present("714908"))
    }

    @Test
    fun aCertificateArrivingByAnotherRouteEndsThePoll() {
        // The retry loop re-checks identity before each attempt, so a
        // certificate that arrives while the screen is open ends the loop
        // instead of the loop presenting a spent code forever.
        val store = RecordingStore()
        val (subject, _, _) = flow(
            mutableListOf(accepted(), EnrollmentClient.Transport.Reply(202, "{}")),
            store = store,
        )

        val presented = subject.present("714908") as EnrollmentFlow.Step.AwaitingVouch
        // The certificate arrives by another route: provisioning finishes, a
        // second screen enrolls, the setup wizard hands over.
        store.saved = listOf("CERT", "CA", "not-after", "renew-after")

        assertSame(EnrollmentFlow.Step.Enrolled, subject.collect(presented.requestId))
    }

    @Test
    fun aLapsedUnreadableOrRefusedIdentityCanReEnrollAndReplaceStoredCert() {
        val keys = CountingKeys()
        val existing = listOf("EXPIRED_CERT", "OLD_CA", "old-not-after", "old-renew-after")
        val replacement = TestCertificates.issueBundle(keys.ensure().publicKey)
        val store = RecordingStore(blocking = false).also { it.saved = existing }
        val (subject, _, _) = flow(mutableListOf(accepted(), issued(replacement)), keys = keys, store = store)

        assertFalse(subject.isEnrolled())
        val presented = subject.present("714908") as EnrollmentFlow.Step.AwaitingVouch
        assertSame(EnrollmentFlow.Step.Enrolled, subject.collect(presented.requestId))
        assertTrue(subject.isEnrolled())
        assertEquals(1, keys.generated)
        assertEquals(
            listOf(replacement.certificatePem, replacement.caPem, replacement.notAfter, replacement.renewAfter),
            store.saved,
        )
    }

    @Test
    fun abandoningReEnrollmentBeforeSaveLeavesExistingCertificateIntact() {
        val existing = listOf("LAPSED_CERT", "OLD_CA", "old-not-after", "old-renew-after")
        val store = RecordingStore(blocking = false).also { it.saved = existing }
        val (subject, _, _) = flow(
            mutableListOf(accepted(), EnrollmentClient.Transport.Reply(404, "{}")),
            store = store,
        )

        val presented = subject.present("714908") as EnrollmentFlow.Step.AwaitingVouch
        assertTrue(subject.collect(presented.requestId) is EnrollmentFlow.Step.Stopped)
        assertEquals(existing, store.saved)
    }

    @Test
    fun aUsableCertificateArrivingMidReEnrollmentEndsThePoll() {
        val store = RecordingStore(blocking = false).also {
            it.saved = listOf("LAPSED_CERT", "OLD_CA", "old-not-after", "old-renew-after")
        }
        val (subject, _, _) = flow(mutableListOf(accepted()), store = store)

        val presented = subject.present("714908") as EnrollmentFlow.Step.AwaitingVouch
        store.markBlocking(true)

        assertSame(EnrollmentFlow.Step.Enrolled, subject.collect(presented.requestId))
    }
}
