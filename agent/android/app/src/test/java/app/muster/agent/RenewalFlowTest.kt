package app.muster.agent

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import org.bouncycastle.pkcs.PKCS10CertificationRequest
import org.bouncycastle.util.io.pem.PemReader
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The existing lifecycle decision reaching an exchange and a durable write. */
class RenewalFlowTest {

    private class Keys : EnrollmentFlow.DeviceKeys {
        val pair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

        override fun ensure(): EnrollmentFlow.DeviceKeys.Material =
            throw AssertionError("renewal must not call ensure()")

        override fun loadExisting(): EnrollmentFlow.DeviceKeys.Material {
            val signer = Signature.getInstance(CertificateRequest.SIGNATURE_ALGORITHM)
            signer.initSign(pair.private)
            return EnrollmentFlow.DeviceKeys.Material(pair.public, signer)
        }
    }

    private inner class Transport(
        private val bundle: TestCertificates.IssuedBundle,
    ) : EnrollmentClient.Transport {
        var renewalBody: String? = null
        var calls = 0

        override fun post(path: String, body: String): EnrollmentClient.Transport.Reply {
            calls += 1
            return if (path == RenewalClient.CHALLENGE_PATH) {
                EnrollmentClient.Transport.Reply(
                    201, JSONObject().put("nonce", "server-nonce").toString()
                )
            } else {
                renewalBody = body
                issuedReply(bundle)
            }
        }

        override fun get(path: String): EnrollmentClient.Transport.Reply =
            throw AssertionError("renewal never GETs")
    }

    private fun issuedReply(bundle: TestCertificates.IssuedBundle) = EnrollmentClient.Transport.Reply(
        201,
        JSONObject()
            .put("certificate_pem", bundle.certificatePem)
            .put("ca_pem", bundle.caPem)
            .put("not_after", bundle.notAfter)
            .put("renew_after", bundle.renewAfter)
            .toString(),
    )

    private class Identity : ConfigurationClient.Identity {
        override fun certificatePem(): String = "certificate"
        override fun signBase64(nonce: String): String = "signature"
    }

    private class Store : EnrollmentFlow.IdentityStore {
        var saved: List<String>? = null

        override fun save(
            certificatePem: String,
            caPem: String,
            notAfter: String,
            renewAfter: String,
        ) {
            saved = listOf(certificatePem, caPem, notAfter, renewAfter)
        }

        override fun hasIdentity(): Boolean = true
    }

    @Test
    fun aDevicePastRenewAfterStoresTheNewCertificateAndRenewAfter() {
        val keys = Keys()
        val bundle = TestCertificates.issueBundle(
            publicKey = keys.pair.public,
            notAfter = "2026-12-01T00:00:00+00:00",
            renewAfter = "2026-10-01T00:00:00+00:00",
        )
        val transport = Transport(bundle)
        val store = Store()
        val flow = RenewalFlow(
            keys,
            RenewalClient(transport, Identity()),
            store,
        )

        val move = flow.advance(IdentityLifecycle.Stance.ShouldRenew(60))

        assertTrue(move is RenewalFlow.Move.Renewed)
        assertEquals(
            listOf(
                bundle.certificatePem,
                bundle.caPem,
                "2026-12-01T00:00:00+00:00",
                "2026-10-01T00:00:00+00:00",
            ),
            store.saved,
        )
    }

    @Test
    fun renewalAcceptsAMultiCaChainBundle() {
        val keys = Keys()
        val bundle = TestCertificates.issueChainedBundle(keys.pair.public)
        val store = Store()
        val flow = RenewalFlow(keys, RenewalClient(Transport(bundle), Identity()), store)

        val move = flow.advance(IdentityLifecycle.Stance.ShouldRenew(60))

        assertTrue(move is RenewalFlow.Move.Renewed)
        assertEquals(
            listOf(bundle.certificatePem, bundle.caPem, bundle.notAfter, bundle.renewAfter),
            store.saved,
        )
    }

    @Test
    fun renewalCertifiesTheExistingDeviceKey() {
        val keys = Keys()
        val transport = Transport(TestCertificates.issueBundle(keys.pair.public))
        val flow = RenewalFlow(keys, RenewalClient(transport, Identity()), Store())

        flow.advance(IdentityLifecycle.Stance.ShouldRenew(60))

        val pem = JSONObject(transport.renewalBody!!).getString("csr_pem")
        val der = PemReader(pem.reader()).use { it.readPemObject().content }
        val csr = PKCS10CertificationRequest(der)
        assertTrue(
            "renewal generated a different key, which changes key_id",
            csr.subjectPublicKeyInfo.encoded.contentEquals(keys.pair.public.encoded),
        )
    }

    @Test
    fun aCurrentDeviceMakesNoRenewalRequest() {
        val keys = Keys()
        val transport = Transport(TestCertificates.issueBundle(keys.pair.public))
        val store = Store()
        val flow = RenewalFlow(keys, RenewalClient(transport, Identity()), store)

        val move = flow.advance(IdentityLifecycle.Stance.Current)

        assertTrue(move is RenewalFlow.Move.NotDue)
        assertEquals(0, transport.calls)
        assertEquals(null, store.saved)
    }

    @Test
    fun aDeviceWhoseOwnClockSaysLapsedStillAsksAndLetsMusterDecide() {
        // muster#228, DECISIONS.md D32. A clock far ahead reads a current
        // certificate as expired. Staying silent left that device with no way
        // back but a re-enrollment `present` refuses. muster checks expiry
        // against its own clock, so asking costs one refused request when the
        // certificate really has lapsed and recovers the device when it has not.
        val keys = Keys()
        val bundle = TestCertificates.issueBundle(keys.pair.public)
        val transport = Transport(bundle)
        val store = Store()
        val flow = RenewalFlow(keys, RenewalClient(transport, Identity()), store)

        val move = flow.advance(IdentityLifecycle.Stance.Lapsed(secondsSinceExpiry = 86_400))

        assertTrue(move is RenewalFlow.Move.Renewed)
        assertEquals(bundle.certificatePem, store.saved?.first())
    }

    @Test
    fun onlyADueOrLapsedIdentityAsks() {
        assertTrue(RenewalFlow.asks(IdentityLifecycle.Stance.ShouldRenew(60)))
        assertTrue(RenewalFlow.asks(IdentityLifecycle.Stance.Lapsed(1)))
        assertFalse(RenewalFlow.asks(IdentityLifecycle.Stance.Current))
        assertFalse(RenewalFlow.asks(IdentityLifecycle.Stance.ClockBehind(1)))
        assertFalse(RenewalFlow.asks(IdentityLifecycle.Stance.Unenrolled))
    }

    private fun runRenewal(
        renewalReply: EnrollmentClient.Transport.Reply? = null,
        challengeReply: EnrollmentClient.Transport.Reply = EnrollmentClient.Transport.Reply(
            201,
            JSONObject().put("nonce", "server-nonce").toString(),
        ),
        transportError: Exception? = null,
        identity: ConfigurationClient.Identity = Identity(),
        keys: EnrollmentFlow.DeviceKeys = Keys(),
        store: EnrollmentFlow.IdentityStore = Store(),
        onTerminalRefusal: () -> Unit = {},
    ): RenewalFlow.Move {
        val transport = object : EnrollmentClient.Transport {
            override fun post(path: String, body: String): EnrollmentClient.Transport.Reply {
                if (transportError != null && path == RenewalClient.RENEW_PATH) throw transportError
                return if (path == RenewalClient.CHALLENGE_PATH) challengeReply else renewalReply!!
            }

            override fun get(path: String): EnrollmentClient.Transport.Reply =
                throw AssertionError("renewal never GETs")
        }
        return RenewalFlow(keys, RenewalClient(transport, identity), store, onTerminalRefusal)
            .advance(IdentityLifecycle.Stance.ShouldRenew(60))
    }

    private fun assertFailedWithGuidance(
        move: RenewalFlow.Move,
        expectedFragment: String,
        forbiddenSecret: String? = null,
    ) {
        assertTrue("expected Failed, got $move", move is RenewalFlow.Move.Failed)
        val detail = (move as RenewalFlow.Move.Failed).detail
        assertTrue("expected '$expectedFragment' in '$detail'", detail.contains(expectedFragment, ignoreCase = true))
        assertFalse("raw JSON leaked: $detail", detail.contains("{"))
        assertFalse("exception class leaked: $detail", detail.contains("Exception"))
        if (forbiddenSecret != null) {
            assertFalse("secret leaked: $detail", detail.contains(forbiddenSecret))
        }
        assertEquals(listOf(detail), move.concerns())
    }

    @Test
    fun renewalFailuresDistinguish403CausesAndHttpRefusalsWithNextSteps() {
        assertFailedWithGuidance(
            runRenewal(
                renewalReply = EnrollmentClient.Transport.Reply(
                    403,
                    "{\"detail\":\"this device has been revoked; readmit it in the console or re-enroll it\"}",
                ),
            ),
            expectedFragment = "revoked",
        )
        assertFailedWithGuidance(
            runRenewal(
                renewalReply = EnrollmentClient.Transport.Reply(
                    403,
                    "{\"detail\":\"this device is not in the kith and must enroll first\"}",
                ),
            ),
            expectedFragment = "not in the kith",
        )
        assertFailedWithGuidance(
            runRenewal(
                renewalReply = EnrollmentClient.Transport.Reply(
                    403,
                    "{\"detail\":\"the CSR carries a different public key. Renewal keeps the enrolled key\"}",
                ),
            ),
            expectedFragment = "public key",
        )
        assertFailedWithGuidance(
            runRenewal(
                renewalReply = EnrollmentClient.Transport.Reply(
                    408,
                    "{\"detail\":\"challenge nonce has expired\"}",
                ),
            ),
            expectedFragment = "retry sync",
        )
        assertFailedWithGuidance(
            runRenewal(
                renewalReply = EnrollmentClient.Transport.Reply(
                    409,
                    "{\"detail\":\"certificate expired; enroll again with a pairing code\"}",
                ),
            ),
            expectedFragment = "expired",
        )
        assertFailedWithGuidance(
            runRenewal(
                renewalReply = EnrollmentClient.Transport.Reply(
                    409,
                    "{\"detail\":\"too early; this certificate may be renewed from 2026-10-01\"}",
                ),
            ),
            expectedFragment = "not due yet",
        )
        assertFailedWithGuidance(
            runRenewal(
                renewalReply = EnrollmentClient.Transport.Reply(
                    422,
                    "{\"detail\":\"the presented certificate has no common name\"}",
                ),
            ),
            expectedFragment = "certificate has no common name (the presented certificate has no common name)",
        )
        assertFailedWithGuidance(
            runRenewal(
                renewalReply = EnrollmentClient.Transport.Reply(
                    503,
                    "{\"detail\":\"the kith store is unreachable\"}",
                ),
            ),
            expectedFragment = "temporarily unavailable",
        )
        assertFailedWithGuidance(
            runRenewal(
                renewalReply = EnrollmentClient.Transport.Reply(201, "<html>portal</html>"),
            ),
            expectedFragment = "could not be read",
        )
    }

    @Test
    fun renewalFailuresFormatTransportKeystoreAndStorageErrorsSafely() {
        val secret = "secret-value-never-show"
        assertFailedWithGuidance(
            runRenewal(transportError = java.net.SocketTimeoutException(secret)),
            expectedFragment = "request timed out",
            forbiddenSecret = secret,
        )
        assertFailedWithGuidance(
            runRenewal(
                identity = object : ConfigurationClient.Identity {
                    override fun certificatePem(): String? = null
                    override fun signBase64(nonce: String): String = ""
                },
            ),
            expectedFragment = "pairing code",
        )
        assertFailedWithGuidance(
            runRenewal(renewalReply = EnrollmentClient.Transport.Reply(401, "cert-not-ours")),
            expectedFragment = "does not recognize",
        )
        assertFailedWithGuidance(
            runRenewal(
                identity = object : ConfigurationClient.Identity {
                    override fun certificatePem(): String = "cert"
                    override fun signBase64(nonce: String): String =
                        throw java.security.KeyStoreException(secret)
                },
            ),
            expectedFragment = "keystore error",
            forbiddenSecret = secret,
        )
        assertFailedWithGuidance(
            runRenewal(
                keys = object : EnrollmentFlow.DeviceKeys {
                    override fun ensure(): EnrollmentFlow.DeviceKeys.Material =
                        throw AssertionError("renewal must not call ensure()")

                    override fun loadExisting(): EnrollmentFlow.DeviceKeys.Material =
                        throw java.security.KeyStoreException(secret)
                },
            ),
            expectedFragment = "keystore error",
            forbiddenSecret = secret,
        )
        val storageKeys = Keys()
        val storageBundle = TestCertificates.issueBundle(storageKeys.pair.public)
        assertFailedWithGuidance(
            runRenewal(
                renewalReply = issuedReply(storageBundle),
                keys = storageKeys,
                store = object : EnrollmentFlow.IdentityStore {
                    override fun save(c: String, ca: String, na: String, ra: String) {
                        throw java.io.IOException(secret)
                    }

                    override fun hasIdentity(): Boolean = true
                },
            ),
            expectedFragment = "check device storage",
            forbiddenSecret = secret,
        )
    }

    @Test
    fun renewalRejectsInvalidCertificatesWithoutOverwritingTheExistingIdentity() {
        val keys = Keys()
        val valid = TestCertificates.issueBundle(keys.pair.public)
        val secretPayload = "secret-raw-cert-payload"
        val cases = listOf(
            valid.copy(certificatePem = secretPayload) to IssuedIdentityValidator.INVALID_DEVICE_CERT,
            TestCertificates.issueBundle(TestCertificates.generateKeyPair().public) to
                IssuedIdentityValidator.PUBLIC_KEY_MISMATCH,
            valid.copy(caPem = TestCertificates.createRootCa("Wrong CA").pem) to
                IssuedIdentityValidator.INVALID_CA_SIGNATURE,
            valid.copy(notAfter = "not-a-timestamp") to IssuedIdentityValidator.INVALID_TIMESTAMPS,
            valid.copy(renewAfter = "not-a-timestamp") to IssuedIdentityValidator.INVALID_TIMESTAMPS,
        )

        cases.forEach { (bundle, expectedReason) ->
            val store = Store()
            val move = runRenewal(
                renewalReply = issuedReply(bundle),
                keys = keys,
                store = store,
            )
            assertFailedWithGuidance(
                move = move,
                expectedFragment = expectedReason,
                forbiddenSecret = secretPayload,
            )
            assertNull("invalid renewal must keep existing identity intact", store.saved)
        }
    }

    @Test
    fun terminalRenewalRefusalsInvokeTheRefusalCallback() {
        val terminalReplies = listOf(
            EnrollmentClient.Transport.Reply(401, "cert-not-ours"),
            EnrollmentClient.Transport.Reply(403, "{\"detail\":\"this device is not in the kith and must enroll first\"}"),
            EnrollmentClient.Transport.Reply(403, "{\"detail\":\"the CSR carries a different public key\"}"),
            EnrollmentClient.Transport.Reply(409, "{\"detail\":\"certificate expired; enroll again with a pairing code\"}"),
            EnrollmentClient.Transport.Reply(422, "{\"detail\":\"the presented certificate has no common name\"}"),
        )
        for (reply in terminalReplies) {
            var recorded = 0
            val move = runRenewal(renewalReply = reply, onTerminalRefusal = { recorded += 1 })
            assertTrue("expected Failed for ${reply.status}", move is RenewalFlow.Move.Failed)
            assertEquals("expected terminal refusal callback for ${reply.status}", 1, recorded)
        }
    }

    @Test
    fun transientRevokedAndSuccessfulRenewalsDoNotInvokeTerminalRefusalCallback() {
        val keys = Keys()
        val valid = TestCertificates.issueBundle(keys.pair.public)
        val nonTerminalReplies = listOf(
            issuedReply(valid),
            EnrollmentClient.Transport.Reply(403, "{\"detail\":\"this device has been revoked\"}"),
            EnrollmentClient.Transport.Reply(408, "{\"detail\":\"challenge nonce has expired\"}"),
            EnrollmentClient.Transport.Reply(409, "{\"detail\":\"too early; this certificate may be renewed later\"}"),
            EnrollmentClient.Transport.Reply(503, "{\"detail\":\"the kith store is unreachable\"}"),
        )
        for (reply in nonTerminalReplies) {
            var recorded = 0
            runRenewal(renewalReply = reply, keys = keys, onTerminalRefusal = { recorded += 1 })
            assertEquals("unexpected terminal refusal callback for ${reply.status}", 0, recorded)
        }
    }
}
