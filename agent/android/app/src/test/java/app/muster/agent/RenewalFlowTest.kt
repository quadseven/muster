package app.muster.agent

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import org.bouncycastle.pkcs.PKCS10CertificationRequest
import org.bouncycastle.util.io.pem.PemReader
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The existing lifecycle decision reaching an exchange and a durable write. */
class RenewalFlowTest {

    private class Keys : EnrollmentFlow.DeviceKeys {
        val pair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

        override fun ensure(): EnrollmentFlow.DeviceKeys.Material {
            val signer = Signature.getInstance(CertificateRequest.SIGNATURE_ALGORITHM)
            signer.initSign(pair.private)
            return EnrollmentFlow.DeviceKeys.Material(pair.public, signer)
        }
    }

    private class Transport : EnrollmentClient.Transport {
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
                EnrollmentClient.Transport.Reply(
                    201,
                    JSONObject()
                        .put("certificate_pem", "new certificate")
                        .put("ca_pem", "authority")
                        .put("not_after", "2026-12-01T00:00:00+00:00")
                        .put("renew_after", "2026-10-01T00:00:00+00:00")
                        .toString(),
                )
            }
        }

        override fun get(path: String): EnrollmentClient.Transport.Reply =
            throw AssertionError("renewal never GETs")
    }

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
        val transport = Transport()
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
                "new certificate",
                "authority",
                "2026-12-01T00:00:00+00:00",
                "2026-10-01T00:00:00+00:00",
            ),
            store.saved,
        )
    }

    @Test
    fun renewalCertifiesTheExistingDeviceKey() {
        val keys = Keys()
        val transport = Transport()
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
        val transport = Transport()
        val store = Store()
        val flow = RenewalFlow(Keys(), RenewalClient(transport, Identity()), store)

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
        val transport = Transport()
        val store = Store()
        val flow = RenewalFlow(Keys(), RenewalClient(transport, Identity()), store)

        val move = flow.advance(IdentityLifecycle.Stance.Lapsed(secondsSinceExpiry = 86_400))

        assertTrue(move is RenewalFlow.Move.Renewed)
        assertEquals("new certificate", store.saved?.first())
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
    ): RenewalFlow.Move {
        val transport = object : EnrollmentClient.Transport {
            override fun post(path: String, body: String): EnrollmentClient.Transport.Reply {
                if (transportError != null && path == RenewalClient.RENEW_PATH) throw transportError
                return if (path == RenewalClient.CHALLENGE_PATH) challengeReply else renewalReply!!
            }

            override fun get(path: String): EnrollmentClient.Transport.Reply =
                throw AssertionError("renewal never GETs")
        }
        return RenewalFlow(keys, RenewalClient(transport, identity), store)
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
                        throw java.security.KeyStoreException(secret)
                },
            ),
            expectedFragment = "keystore error",
            forbiddenSecret = secret,
        )
        assertFailedWithGuidance(
            runRenewal(
                renewalReply = EnrollmentClient.Transport.Reply(
                    201,
                    JSONObject()
                        .put("certificate_pem", "new certificate")
                        .put("ca_pem", "authority")
                        .put("not_after", "2026-12-01T00:00:00+00:00")
                        .put("renew_after", "2026-10-01T00:00:00+00:00")
                        .toString(),
                ),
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
}
