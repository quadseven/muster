package app.muster.agent

import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.KeyStoreException
import javax.net.ssl.SSLHandshakeException
import org.json.JSONException
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Every outcome of the proven exchange, once, at its own interface (muster#219).
 *
 * The clients above it translate these outcomes into their own; their tests
 * pin that translation. This file pins the rules they no longer repeat: the
 * order of challenge, signature and post, which leg a failure came from, and
 * what 401 and 403 mean on the proven leg and only there.
 */
class ProvenPostTest {

    private class FakeTransport(
        val challenge: EnrollmentClient.Transport.Reply =
            EnrollmentClient.Transport.Reply(201, JSONObject().put("nonce", "n0nce").toString()),
        val answer: EnrollmentClient.Transport.Reply =
            EnrollmentClient.Transport.Reply(200, "{\"ok\":true}"),
        val throwingOn: String? = null,
    ) : EnrollmentClient.Transport {
        val paths = mutableListOf<String>()
        val bodies = mutableListOf<String>()

        override fun post(path: String, body: String): EnrollmentClient.Transport.Reply {
            paths += path
            bodies += body
            if (path == throwingOn) throw java.net.UnknownHostException("enroll.muster.example")
            return if (path == ProvenExchange.CHALLENGE_PATH) challenge else answer
        }

        override fun get(path: String): EnrollmentClient.Transport.Reply =
            throw AssertionError("the proven exchange never GETs: $path")
    }

    private class FakeIdentity(
        val certificate: String? = "-----BEGIN CERTIFICATE-----\nexample\n",
        val certificateThrows: Exception? = null,
        val signingThrows: Exception? = null,
    ) : ConfigurationClient.Identity {
        var signed: String? = null
        val signedMessages = mutableListOf<String>()
        override fun certificatePem(): String? {
            certificateThrows?.let { throw it }
            return certificate
        }

        override fun signBase64(nonce: String): String {
            signingThrows?.let { throw it }
            signed = nonce
            signedMessages += nonce
            return "c2lnbmF0dXJl"
        }
    }

    private val path = "/v1/device/example"

    private fun reply(status: Int, body: String) = EnrollmentClient.Transport.Reply(status, body)

    @Test
    fun anAnswerCarriesItsStatusAndBodyAfterTheServersNonceWasSigned() {
        val transport = FakeTransport(answer = reply(200, "{\"ok\":true}"))
        val identity = FakeIdentity()
        val payload = JSONObject().put("name", "wallpaper")
        // SHA-256 of {"name":"wallpaper"} (UTF-8)
        val expectedDigest = "09a4c171af8b6052f4568f0c3418d8d5333fbf1aeedaaf4ceee51e21041db9c9"

        val outcome = ProvenExchange(transport, identity).post(path, payload)

        assertEquals(ProvenExchange.Outcome.Answered(200, "{\"ok\":true}"), outcome)
        assertEquals(listOf(ProvenExchange.CHALLENGE_PATH, path), transport.paths)
        assertEquals("{}", transport.bodies.first())
        assertEquals(
            "muster-proof-v2\nPOST\n$path\nn0nce\n$expectedDigest",
            identity.signed,
        )
        val sent = JSONObject(transport.bodies.last())
        assertEquals(
            setOf("name", "nonce", "signature_b64", "certificate_pem", "proof_version"),
            sent.keys().asSequence().toSet(),
        )
        assertEquals("n0nce", sent.getString("nonce"))
        assertEquals("c2lnbmF0dXJl", sent.getString("signature_b64"))
        assertEquals("wallpaper", sent.getString("name"))
        assertEquals(2, sent.getInt("proof_version"))
    }

    @Test
    fun malformedChallengeNonceIsRefusedWithoutSigning() {
        for (badNonce in listOf("abc\ndef", "abc def", "", "a/b", "n0nce\n")) {
            val transport = FakeTransport(
                challenge = reply(201, JSONObject().put("nonce", badNonce).toString()),
            )
            val identity = FakeIdentity()

            val outcome = ProvenExchange(transport, identity).post(path, JSONObject())

            assertTrue(outcome.toString(), outcome is ProvenExchange.Outcome.Refused)
            assertEquals(201, (outcome as ProvenExchange.Outcome.Refused).status)
            assertEquals(listOf(ProvenExchange.CHALLENGE_PATH), transport.paths)
            assertNull("malformed nonce must not be signed", identity.signed)
        }
    }

    @Test
    fun canonicalJsonSortsKeysAndPreservesSlashesAndUtf8() {
        val nested = JSONObject()
            .put("z", "a/b/c")
            .put("a", "café")
            .put("m", JSONObject().put("b", 2).put("a", true))
        assertEquals(
            "{\"a\":\"café\",\"m\":{\"a\":true,\"b\":2},\"z\":\"a/b/c\"}",
            ProvenExchange.canonicalJson(nested),
        )
    }

    @Test
    fun everyStatusButTheTwoProofAnswersIsAnAnswer() {
        // The caller decides which status is success; a 409 or a 502 is
        // muster or an intermediary answering, and the caller reads it.
        for (status in listOf(200, 201, 202, 404, 409, 502)) {
            val outcome = ProvenExchange(FakeTransport(answer = reply(status, "b")), FakeIdentity())
                .post(path, JSONObject())
            assertEquals(ProvenExchange.Outcome.Answered(status, "b"), outcome)
        }
    }

    @Test
    fun a401OnTheProvenLegIsUnrecognized() {
        val outcome = ProvenExchange(FakeTransport(answer = reply(401, "cert-not-ours")), FakeIdentity())
            .post(path, JSONObject())

        assertEquals(ProvenExchange.Outcome.Unrecognized, outcome)
    }

    @Test
    fun a403RevocationOnTheProvenLegIsRevokedAndKeepsABoundedDetail() {
        val longRevoked = "this device has been revoked: " + "r".repeat(10_000)
        val body = JSONObject().put("detail", longRevoked).toString()
        val outcome = ProvenExchange(FakeTransport(answer = reply(403, body)), FakeIdentity())
            .post(path, JSONObject())

        assertTrue(outcome.toString(), outcome is ProvenExchange.Outcome.Revoked)
        val detail = (outcome as ProvenExchange.Outcome.Revoked).detail
        assertEquals(ProvenExchange.REFUSAL_DETAIL_CHARS, detail.length)
        assertTrue(detail.startsWith("this device has been revoked:"))
    }

    @Test
    fun a403NonRevocationOnTheProvenLegIsForbiddenWithParsedDetail() {
        val body = JSONObject()
            .put("detail", "this device is not in the kith and must enroll first")
            .toString()
        val outcome = ProvenExchange(FakeTransport(answer = reply(403, body)), FakeIdentity())
            .post(path, JSONObject())

        assertEquals(
            ProvenExchange.Outcome.Forbidden("this device is not in the kith and must enroll first"),
            outcome,
        )
    }

    @Test
    fun a503OnEitherLegIsUnavailableWithParsedDetail() {
        val body = JSONObject().put("detail", "the kith store is unreachable").toString()

        val onChallenge = FakeTransport(challenge = reply(503, body))
        val challengeIdentity = FakeIdentity()
        assertEquals(
            ProvenExchange.Outcome.Unavailable("the kith store is unreachable"),
            ProvenExchange(onChallenge, challengeIdentity).post(path, JSONObject()),
        )
        assertNull(challengeIdentity.signed)
        assertEquals(listOf(ProvenExchange.CHALLENGE_PATH), onChallenge.paths)

        val onProven = FakeTransport(answer = reply(503, body))
        assertEquals(
            ProvenExchange.Outcome.Unavailable("the kith store is unreachable"),
            ProvenExchange(onProven, FakeIdentity()).post(path, JSONObject()),
        )
        assertEquals(listOf(ProvenExchange.CHALLENGE_PATH, path), onProven.paths)
    }

    @Test
    fun aChallengeThatIsNot201IsRefusedAndNothingIsSigned() {
        // 401 and 403 included: before any proof was sent, neither says
        // anything about this device's certificate.
        for (status in listOf(401, 403, 502)) {
            val transport = FakeTransport(challenge = reply(status, "x".repeat(500)))
            val identity = FakeIdentity()

            val outcome = ProvenExchange(transport, identity).post(path, JSONObject())

            assertEquals(
                ProvenExchange.Outcome.Refused(status, "x".repeat(ProvenExchange.REFUSAL_DETAIL_CHARS)),
                outcome,
            )
            assertEquals(listOf(ProvenExchange.CHALLENGE_PATH), transport.paths)
            assertNull(identity.signed)
        }
    }

    @Test
    fun anUnreadableChallengeIsRefusedWithPlainCauseAndNoClassName() {
        val transport = FakeTransport(challenge = reply(201, "<html>portal</html>"))

        val outcome = ProvenExchange(transport, FakeIdentity()).post(path, JSONObject())

        assertEquals(
            ProvenExchange.Outcome.Refused(201, "unreadable challenge (unreadable server reply)"),
            outcome,
        )
        assertEquals(listOf(ProvenExchange.CHALLENGE_PATH), transport.paths)
    }

    @Test
    fun anUnreachableChallengeReturnsPlainOperatorPhrase() {
        val transport = FakeTransport(throwingOn = ProvenExchange.CHALLENGE_PATH)
        val identity = FakeIdentity()

        val outcome = ProvenExchange(transport, identity).post(path, JSONObject())

        assertEquals(ProvenExchange.Outcome.Unreachable("DNS lookup failed"), outcome)
        assertNull(identity.signed)
    }

    @Test
    fun anUnreachableProvenLegReturnsPlainOperatorPhrase() {
        val transport = FakeTransport(throwingOn = path)

        val outcome = ProvenExchange(transport, FakeIdentity()).post(path, JSONObject())

        assertEquals(ProvenExchange.Outcome.Unreachable("DNS lookup failed"), outcome)
        assertEquals(listOf(ProvenExchange.CHALLENGE_PATH, path), transport.paths)
    }

    @Test
    fun parseDetailExtractsJsonDetailFallsBackOnHtmlAndKeepsPlainText() {
        assertEquals(
            "challenge nonce has expired",
            ProvenExchange.parseDetail("  {\"detail\": \"  challenge nonce   has expired  \"}  "),
        )
        assertEquals(
            ProvenExchange.UNEXPECTED_RESPONSE,
            ProvenExchange.parseDetail("<html><body>Captive Portal</body></html>"),
        )
        assertEquals(
            ProvenExchange.UNEXPECTED_RESPONSE,
            ProvenExchange.parseDetail("{not valid json"),
        )
        assertEquals(
            ProvenExchange.UNEXPECTED_RESPONSE,
            ProvenExchange.parseDetail("{\"error\": \"no detail key\"}"),
        )
        assertEquals(
            ProvenExchange.UNEXPECTED_RESPONSE,
            ProvenExchange.parseDetail("[\"raw array\"]"),
        )
        assertEquals("", ProvenExchange.parseDetail("   "))
        // Ordinary plain text passes through unchanged (bounded to REFUSAL_DETAIL_CHARS).
        assertEquals(
            "the kith store is unreachable",
            ProvenExchange.parseDetail("the kith store is unreachable"),
        )
        assertEquals(
            ProvenExchange.REFUSAL_DETAIL_CHARS,
            ProvenExchange.parseDetail(JSONObject().put("detail", "a".repeat(500)).toString()).length,
        )
    }

    @Test
    fun describeFailureClassifiesExceptionsWithoutLeakingMessages() {
        val secret = "secret_token_never_emit_12345"
        val cases = listOf(
            UnknownHostException(secret) to "DNS lookup failed",
            SocketTimeoutException(secret) to "request timed out",
            ConnectException(secret) to "could not connect to server",
            SSLHandshakeException(secret) to "TLS error",
            IOException(secret) to "network error",
            JSONException(secret) to "unreadable server reply",
            KeyStoreException(secret) to "keystore error",
            IllegalStateException(secret) to "unexpected error",
        )
        for ((error, expected) in cases) {
            val described = ProvenExchange.describeFailure(error)
            assertEquals(expected, described)
            assertFalse(described.contains(secret))
            assertFalse(described.contains("Exception"))
        }
    }

    @Test
    fun aDeviceWithNoCertificateAsksForNothing() {
        val transport = FakeTransport()

        val outcome = ProvenExchange(transport, FakeIdentity(certificate = null))
            .post(path, JSONObject())

        assertEquals(ProvenExchange.Outcome.NotEnrolled, outcome)
        assertTrue(transport.paths.isEmpty())
    }

    @Test
    fun aKeystoreThatWillNotSignCannotSignAndSendsNoProof() {
        val transport = FakeTransport()

        val outcome = ProvenExchange(
            transport,
            FakeIdentity(signingThrows = IllegalStateException("keystore")),
        ).post(path, JSONObject())

        assertEquals(
            ProvenExchange.Outcome.CannotSign("could not sign muster's nonce (unexpected error)"),
            outcome,
        )
        assertEquals(listOf(ProvenExchange.CHALLENGE_PATH), transport.paths)
    }

    @Test
    fun anIdentityThatCannotBeReadCannotSignAndAsksForNothing() {
        val transport = FakeTransport()

        val outcome = ProvenExchange(
            transport,
            FakeIdentity(certificateThrows = IllegalStateException("store")),
        ).post(path, JSONObject())

        assertEquals(ProvenExchange.Outcome.CannotSign("identity unavailable"), outcome)
        assertTrue(transport.paths.isEmpty())
    }

    @Test
    fun aCustomSenderCarriesItsOwnReplyType() {
        // The asset route answers bytes; the exchange hands back whatever the
        // sender read, with the status it read.
        val transport = FakeTransport()
        val outcome = ProvenExchange(transport, FakeIdentity()).exchange(path, JSONObject()) { p, body ->
            transport.post(p, body)
            ProvenExchange.Raw(200, byteArrayOf(1, 2, 3), detail = "")
        }

        outcome as ProvenExchange.Outcome.Answered<ByteArray>
        assertEquals(200, outcome.status)
        assertEquals(listOf<Byte>(1, 2, 3), outcome.body.toList())
    }

    // ---- ProvenPost, the upload built on the exchange ---------------------

    @Test
    fun anUploadIsAcceptedOnlyOnItsAcceptedStatus() {
        val post = ProvenPost(FakeTransport(answer = reply(202, "")), FakeIdentity())
        assertEquals(ProvenPost.Sent.Accepted, post.send(path, JSONObject()))

        val other = ProvenPost(FakeTransport(answer = reply(200, "")), FakeIdentity())
        assertEquals(ProvenPost.Sent.Refused(200), other.send(path, JSONObject()))
    }

    @Test
    fun anUploadKeepsItsOwnReadingOfEveryFailure() {
        fun send(transport: FakeTransport, identity: FakeIdentity = FakeIdentity()) =
            ProvenPost(transport, identity).send(path, JSONObject())

        assertEquals(ProvenPost.Sent.Refused(401), send(FakeTransport(answer = reply(401, ""))))
        assertEquals(
            ProvenPost.Sent.Refused(403, "this device has been revoked"),
            send(FakeTransport(answer = reply(403, "{\"detail\":\"this device has been revoked\"}"))),
        )
        assertEquals(
            ProvenPost.Sent.Refused(403, "not allowed"),
            send(FakeTransport(answer = reply(403, "{\"detail\":\"not allowed\"}"))),
        )
        assertEquals(
            ProvenPost.Sent.Refused(503, "store down"),
            send(FakeTransport(challenge = reply(503, "{\"detail\":\"store down\"}"))),
        )
        assertEquals(
            ProvenPost.Sent.Refused(429, "slow down"),
            send(FakeTransport(answer = reply(429, "{\"detail\":\"slow down\"}"))),
        )
        assertEquals(
            ProvenPost.Sent.Unreachable("unreadable challenge"),
            send(FakeTransport(challenge = reply(201, "not json"))),
        )
        assertEquals(
            ProvenPost.Sent.Unreachable("DNS lookup failed"),
            send(FakeTransport(throwingOn = path)),
        )
        assertEquals(ProvenPost.Sent.NotEnrolled, send(FakeTransport(), FakeIdentity(certificate = null)))
        assertEquals(
            ProvenPost.Sent.Unreachable("identity unavailable"),
            send(FakeTransport(), FakeIdentity(certificateThrows = IllegalStateException())),
        )
        assertEquals(
            ProvenPost.Sent.Unreachable("keystore signing failed"),
            send(FakeTransport(), FakeIdentity(signingThrows = IllegalStateException())),
        )
    }

    @Test
    fun parseErrorReadsStructuredCodeAndDetailAndValidationArrays() {
        val structured = ProvenExchange.parseError(
            """{"code":"renewal-too-early","detail":"too early to renew","retryable":false}"""
        )
        assertEquals("renewal-too-early", structured.code)
        assertEquals("too early to renew", structured.detail)

        val validation = ProvenExchange.parseError(
            """{"code":"validation-error","detail":[{"loc":["body","nonce"],"msg":"Field required"}]}"""
        )
        assertEquals("validation-error", validation.code)
        assertEquals("nonce: Field required", validation.detail)

        val codeOnly = ProvenExchange.parseError("""{"code":"service-unavailable"}""")
        assertEquals("service-unavailable", codeOnly.code)
        assertEquals("service unavailable", codeOnly.detail)
    }

    @Test
    fun forbidden403UsesStructuredCodeBeforeLegacyProseFallback() {
        val revokedByCode = ProvenExchange(
            FakeTransport(
                answer = reply(403, """{"code":"device-revoked","detail":"access cut off"}""")
            ),
            FakeIdentity(),
        ).post(path, JSONObject())
        assertEquals(ProvenExchange.Outcome.Revoked("access cut off"), revokedByCode)

        val keyMismatch = ProvenExchange(
            FakeTransport(
                answer = reply(
                    403,
                    """{"code":"key-mismatch","detail":"not revoked; key differs"}""",
                )
            ),
            FakeIdentity(),
        ).post(path, JSONObject())
        assertEquals(
            ProvenExchange.Outcome.Forbidden("not revoked; key differs"),
            keyMismatch,
        )

        val legacyRevoked = ProvenExchange(
            FakeTransport(answer = reply(403, """{"detail":"this device was revoked"}""")),
            FakeIdentity(),
        ).post(path, JSONObject())
        assertEquals(ProvenExchange.Outcome.Revoked("this device was revoked"), legacyRevoked)
    }

    private class SequencedTransport(
        challenges: List<EnrollmentClient.Transport.Reply>,
        answers: List<EnrollmentClient.Transport.Reply>,
    ) : EnrollmentClient.Transport {
        private val challengeQueue = ArrayDeque(challenges)
        private val answerQueue = ArrayDeque(answers)
        val paths = mutableListOf<String>()
        val bodies = mutableListOf<String>()

        override fun post(path: String, body: String): EnrollmentClient.Transport.Reply {
            paths += path
            bodies += body
            return if (path == ProvenExchange.CHALLENGE_PATH) {
                challengeQueue.removeFirst()
            } else {
                answerQueue.removeFirst()
            }
        }

        override fun get(path: String): EnrollmentClient.Transport.Reply =
            throw AssertionError("the proven exchange never GETs: $path")
    }

    @Test
    fun exchangeDoesNotMutateCallerFields() {
        val transport = FakeTransport(answer = reply(200, "{\"ok\":true}"))
        val payload = JSONObject().put("name", "wallpaper")

        val outcome = ProvenExchange(transport, FakeIdentity()).post(path, payload)

        assertEquals(ProvenExchange.Outcome.Answered(200, "{\"ok\":true}"), outcome)
        assertEquals(setOf("name"), payload.keys().asSequence().toSet())
        assertEquals("wallpaper", payload.getString("name"))
        assertFalse(payload.has("nonce"))
        assertFalse(payload.has("signature_b64"))
        assertFalse(payload.has("certificate_pem"))
        assertFalse(payload.has("proof_version"))
    }

    @Test
    fun a408NonceExpiredRetriesOnceWithFreshNonceAndOriginalPayloadDigest() {
        val transport = SequencedTransport(
            challenges = listOf(
                reply(201, JSONObject().put("nonce", "n0nce-1").toString()),
                reply(201, JSONObject().put("nonce", "n0nce-2").toString()),
            ),
            answers = listOf(
                reply(408, """{"code":"nonce-expired","detail":"challenge nonce has expired"}"""),
                reply(200, """{"ok":true}"""),
            ),
        )
        val identity = FakeIdentity()
        val payload = JSONObject().put("name", "wallpaper")
        val expectedDigest = "09a4c171af8b6052f4568f0c3418d8d5333fbf1aeedaaf4ceee51e21041db9c9"

        val outcome = ProvenExchange(transport, identity).post(path, payload)

        assertEquals(ProvenExchange.Outcome.Answered(200, """{"ok":true}"""), outcome)
        assertEquals(
            listOf(ProvenExchange.CHALLENGE_PATH, path, ProvenExchange.CHALLENGE_PATH, path),
            transport.paths,
        )
        assertEquals(
            listOf(
                "muster-proof-v2\nPOST\n$path\nn0nce-1\n$expectedDigest",
                "muster-proof-v2\nPOST\n$path\nn0nce-2\n$expectedDigest",
            ),
            identity.signedMessages,
        )
        val retriedBody = JSONObject(transport.bodies.last())
        assertEquals("n0nce-2", retriedBody.getString("nonce"))
        assertEquals("wallpaper", retriedBody.getString("name"))
        assertEquals(setOf("name"), payload.keys().asSequence().toSet())
    }

    @Test
    fun a408WithNullErrorCodeRetriesOnceAndSucceeds() {
        for (detailBody in listOf("""{"detail":"challenge nonce has expired"}""", "")) {
            val transport = SequencedTransport(
                challenges = listOf(
                    reply(201, JSONObject().put("nonce", "n0nce-1").toString()),
                    reply(201, JSONObject().put("nonce", "n0nce-2").toString()),
                ),
                answers = listOf(
                    reply(408, detailBody),
                    reply(200, """{"ok":true}"""),
                ),
            )
            val outcome = ProvenExchange(transport, FakeIdentity()).post(path, JSONObject())

            assertEquals(ProvenExchange.Outcome.Answered(200, """{"ok":true}"""), outcome)
            assertEquals(
                listOf(ProvenExchange.CHALLENGE_PATH, path, ProvenExchange.CHALLENGE_PATH, path),
                transport.paths,
            )
        }
    }

    @Test
    fun repeated408TerminatesAfterOneRetryAndReturnsSecondResponse() {
        val secondBody = """{"code":"nonce-expired","detail":"still expired"}"""
        val transport = SequencedTransport(
            challenges = listOf(
                reply(201, JSONObject().put("nonce", "n0nce-1").toString()),
                reply(201, JSONObject().put("nonce", "n0nce-2").toString()),
                reply(201, JSONObject().put("nonce", "n0nce-3").toString()),
            ),
            answers = listOf(
                reply(408, """{"code":"nonce-expired","detail":"first expired"}"""),
                reply(408, secondBody),
                reply(200, """{"ok":true}"""),
            ),
        )

        val outcome = ProvenExchange(transport, FakeIdentity()).post(path, JSONObject())

        assertEquals(ProvenExchange.Outcome.Answered(408, secondBody), outcome)
        assertEquals(
            listOf(ProvenExchange.CHALLENGE_PATH, path, ProvenExchange.CHALLENGE_PATH, path),
            transport.paths,
        )
    }

    @Test
    fun a408WithNonExpiredErrorCodePassesThroughWithoutRetry() {
        val nonExpiredBody = """{"code":"request-timeout","detail":"upstream timed out"}"""
        val transport = SequencedTransport(
            challenges = listOf(
                reply(201, JSONObject().put("nonce", "n0nce-1").toString()),
                reply(201, JSONObject().put("nonce", "n0nce-2").toString()),
            ),
            answers = listOf(
                reply(408, nonExpiredBody),
                reply(200, """{"ok":true}"""),
            ),
        )

        val outcome = ProvenExchange(transport, FakeIdentity()).post(path, JSONObject())

        assertEquals(ProvenExchange.Outcome.Answered(408, nonExpiredBody), outcome)
        assertEquals(listOf(ProvenExchange.CHALLENGE_PATH, path), transport.paths)
    }

    @Test
    fun aPayloadCopyFailureReturnsCannotSignWithoutSendingProof() {
        val transport = FakeTransport()
        val inconsistentPayload = object : JSONObject() {
            private var gets = 0
            override fun get(name: String): Any {
                gets += 1
                if (gets > 1) throw JSONException("missing key")
                return super.get(name)
            }
        }.put("name", "wallpaper")

        val outcome = ProvenExchange(transport, FakeIdentity()).post(path, inconsistentPayload)

        assertEquals(
            ProvenExchange.Outcome.CannotSign("could not sign muster's nonce (unreadable server reply)"),
            outcome,
        )
        assertEquals(listOf(ProvenExchange.CHALLENGE_PATH), transport.paths)
    }
}
