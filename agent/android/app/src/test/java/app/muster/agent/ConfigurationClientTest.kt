package app.muster.agent

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The device's reading of every answer muster can give a configuration fetch.
 *
 * THE TEST THAT CARRIES THE RULE IN CONTEXT.md is
 * [aServerThatIsNotThereIsNeverAnEmptyConfiguration], and its siblings for a
 * refusal and for a body that will not parse. An empty configuration is a real
 * instruction - it withdraws every file this device holds - so no failure may
 * be able to produce one. A device that loses its policy because a server went
 * away has broken the second rule this project is built on.
 *
 * The transport and the keystore are both faked, because the interesting cases
 * are failures: staging a real captive portal, or a keystore that refuses to
 * sign, means arranging the failure the class exists to handle.
 */
class ConfigurationClientTest {

    private class Reply(val status: Int, val body: String)

    private class FakeTransport(
        val challenge: Reply = Reply(201, JSONObject().put("nonce", "n0nce").toString()),
        val config: Reply? = null,
        val throwing: Exception? = null,
        // WHICH LEG THROWS, because the two are different failures. A device
        // that cannot reach the challenge endpoint never gets as far as asking
        // for a configuration; one that fails on the second leg has a nonce,
        // a signature, and no answer. Mutation testing found this: breaking the
        // fetch leg's catch changed nothing, because every test faked a failure
        // on the first leg.
        val throwingOn: String? = null,
    ) : EnrollmentClient.Transport {
        val paths = mutableListOf<String>()
        val bodies = mutableListOf<String>()

        override fun post(path: String, body: String): EnrollmentClient.Transport.Reply {
            paths.add(path)
            bodies.add(body)
            throwing?.let { if (throwingOn == null || throwingOn == path) throw it }
            val reply = if (path == ConfigurationClient.CHALLENGE_PATH) challenge else config!!
            return EnrollmentClient.Transport.Reply(reply.status, reply.body)
        }

        override fun get(path: String): EnrollmentClient.Transport.Reply =
            throw AssertionError("a configuration fetch never GETs: $path")
    }

    private class FakeIdentity(
        val certificate: String? = "-----BEGIN CERTIFICATE-----\nmine\n",
        val signingThrows: Exception? = null,
    ) : ConfigurationClient.Identity {
        var signed: String? = null
        override fun certificatePem(): String? = certificate
        override fun signBase64(nonce: String): String {
            signingThrows?.let { throw it }
            signed = nonce
            return "c2lnbmF0dXJl"
        }
    }

    private fun served(files: Map<String, String>, revision: String = "r1"): String {
        val body = JSONObject().put("revision", revision)
        val inner = JSONObject()
        files.forEach { (name, content) -> inner.put(name, content) }
        return body.put("files", inner).toString()
    }

    // ---- the rule that must not break ------------------------------------

    @Test
    fun aServerThatIsNotThereIsNeverAnEmptyConfiguration() {
        val client = ConfigurationClient(
            FakeTransport(throwing = java.net.UnknownHostException("enroll.muster.example")),
            FakeIdentity(),
        )

        val fetched = client.fetch()
        assertTrue(fetched.toString(), fetched is ConfigurationClient.Fetched.Unreachable)
    }

    @Test
    fun aServerThatDisappearsAfterTheChallengeIsNeverAnEmptyConfiguration() {
        // The SECOND leg, which the test above cannot reach: this device has a
        // nonce and a signature and the connection goes away. Wifi dropping
        // between two requests is an ordinary thing on a phone, and it must not
        // be the thing that strips a device of its policy.
        val client = ConfigurationClient(
            FakeTransport(
                throwing = java.net.SocketTimeoutException("read timed out"),
                throwingOn = ConfigurationClient.CONFIG_PATH,
            ),
            FakeIdentity(),
        )

        val fetched = client.fetch()
        assertTrue(fetched.toString(), fetched is ConfigurationClient.Fetched.Unreachable)
    }

    @Test
    fun aServerOutageIsUnavailableAndNeverAnEmptyConfiguration() {
        val client = ConfigurationClient(
            FakeTransport(config = Reply(503, "{\"detail\":\"the kith store is unreachable\"}")),
            FakeIdentity(),
        )

        val fetched = client.fetch()
        assertEquals(
            ConfigurationClient.Fetched.Unavailable("the kith store is unreachable"),
            fetched,
        )
    }

    @Test
    fun aNonRevocation403IsRefusedAndNotRevoked() {
        val client = ConfigurationClient(
            FakeTransport(config = Reply(403, "{\"detail\":\"proxy denied request\"}")),
            FakeIdentity(),
        )

        assertEquals(
            ConfigurationClient.Fetched.Refused(403, "proxy denied request"),
            client.fetch(),
        )
    }

    @Test
    fun aRevocationIsAnAnswerOfItsOwn() {
        // 403 is muster's deliberate answer after it has verified this
        // device's proof. It is not a transport failure and must not send the
        // operator looking at wifi while the device retries looking healthy.
        val client = ConfigurationClient(
            FakeTransport(config = Reply(403, "{\"detail\":\"this device has been revoked\"}")),
            FakeIdentity(),
        )

        assertTrue(client.fetch() is ConfigurationClient.Fetched.Revoked)
    }

    @Test
    fun aDifferentRefusalIsNotARevocation() {
        // A proxy refusal and an explicit answer from muster demand different
        // operator action. Status alone may distinguish them; body text may
        // not, because an intermediary controls its own response body.
        val client = ConfigurationClient(
            FakeTransport(config = Reply(502, "this device has been revoked")),
            FakeIdentity(),
        )

        assertTrue(client.fetch() is ConfigurationClient.Fetched.Refused)
    }

    @Test
    fun aBodyThatWillNotParseIsNeverAnEmptyConfiguration() {
        // A captive portal answers 200 with a login page. Reading that as "you
        // have no policy" would strip a device the moment it joined hotel wifi.
        val client = ConfigurationClient(
            FakeTransport(config = Reply(200, "<html>Sign in to continue</html>")),
            FakeIdentity(),
        )

        assertTrue(client.fetch() is ConfigurationClient.Fetched.Refused)
    }

    @Test
    fun aChallengeOutageIsUnavailableAndNeverAnEmptyConfiguration() {
        val client = ConfigurationClient(
            FakeTransport(challenge = Reply(503, "{\"detail\":\"proofs are not configured\"}")),
            FakeIdentity(),
        )

        assertEquals(
            ConfigurationClient.Fetched.Unavailable("proofs are not configured"),
            client.fetch(),
        )
    }

    @Test
    fun aRefusedChallengeStopsRatherThanSigningANonceItNeverGot() {
        // Mutation testing found this: replacing a challenge failure with an
        // empty nonce changed no assertion, because the fetch that followed
        // failed for its own reasons. It is still wrong - the device signs
        // nothing, sends it, and reads the server's 400 as a refusal, which
        // puts "muster refused this device" in the log for what is actually a
        // device that never got a challenge.
        val transport = FakeTransport(challenge = Reply(503, "proofs are not configured"))
        val identity = FakeIdentity()

        ConfigurationClient(transport, identity).fetch()

        assertEquals(listOf(ConfigurationClient.CHALLENGE_PATH), transport.paths)
        assertEquals("nothing should have been signed", null, identity.signed)
    }

    @Test
    fun anUnreachableChallengeStopsRatherThanSigningANonceItNeverGot() {
        // THE OTHER WAY A CHALLENGE FAILS, and it is a separate branch: a
        // refusal is a status code, an unreachable server is an exception. The
        // test above passes with either branch broken, which is exactly the
        // hole mutation testing exists to find.
        val transport = FakeTransport(
            throwing = java.net.UnknownHostException("enroll.muster.example"),
            throwingOn = ConfigurationClient.CHALLENGE_PATH,
        )
        val identity = FakeIdentity()

        ConfigurationClient(transport, identity).fetch()

        assertEquals(listOf(ConfigurationClient.CHALLENGE_PATH), transport.paths)
        assertEquals("nothing should have been signed", null, identity.signed)
    }

    @Test
    fun aKeystoreThatWillNotSignIsNeverAnEmptyConfiguration() {
        val client = ConfigurationClient(
            FakeTransport(config = Reply(200, served(emptyMap()))),
            FakeIdentity(signingThrows = IllegalStateException("keystore")),
        )

        val fetched = client.fetch()
        // ITS OWN CASE, NOT A `Refused` WITH A MADE-UP STATUS. The log is the
        // whole diagnostic on a phone nobody is holding, and "muster refused"
        // sends an operator to the control plane for a handset problem.
        assertTrue(fetched.toString(), fetched is ConfigurationClient.Fetched.DeviceCannotAsk)
        assertTrue(
            (fetched as ConfigurationClient.Fetched.DeviceCannotAsk).detail.contains("sign"),
        )
    }

    // ---- the happy path, and what it proves ------------------------------

    @Test
    fun aConfigurationCarriesItsFilesAndItsRevision() {
        val client = ConfigurationClient(
            FakeTransport(
                config = Reply(200, served(mapOf("restrictions" to "DISALLOW_SAFE_BOOT\n"), "abc"))
            ),
            FakeIdentity(),
        )

        val fetched = client.fetch()
        assertTrue(fetched is ConfigurationClient.Fetched.Configuration)
        fetched as ConfigurationClient.Fetched.Configuration
        assertEquals("abc", fetched.revision)
        assertEquals(mapOf("restrictions" to "DISALLOW_SAFE_BOOT\n"), fetched.files)
    }

    // ---- renew_after on a check-in (muster#22) ----------------------------

    private fun fetchedWith(renewAfter: Any?): ConfigurationClient.Fetched.Configuration {
        val body = JSONObject(served(mapOf("restrictions" to "DISALLOW_SAFE_BOOT\n")))
        if (renewAfter != null) body.put("renew_after", renewAfter)
        val fetched = ConfigurationClient(
            FakeTransport(config = Reply(200, body.toString())),
            FakeIdentity(),
        ).fetch()
        assertTrue(fetched is ConfigurationClient.Fetched.Configuration)
        return fetched as ConfigurationClient.Fetched.Configuration
    }

    @Test
    fun aCheckInCarriesWhenMusterSaysThisDeviceMayRenew() {
        val fetched = fetchedWith("2026-10-25T14:00:00+00:00")

        assertEquals("2026-10-25T14:00:00+00:00", fetched.renewAfter)
    }

    @Test
    fun aServerThatDoesNotSayWhenToRenewStillConfiguresTheDevice() {
        val fetched = fetchedWith(null)

        assertEquals(null, fetched.renewAfter)
        assertEquals(mapOf("restrictions" to "DISALLOW_SAFE_BOOT\n"), fetched.files)
    }

    @Test
    fun anUnreadableRenewAfterIsDroppedAndNeverCostsTheConfiguration() {
        val fetched = fetchedWith("next tuesday")

        assertEquals(null, fetched.renewAfter)
        assertEquals(mapOf("restrictions" to "DISALLOW_SAFE_BOOT\n"), fetched.files)
    }

    @Test
    fun anEmptyFilesObjectIsAConfigurationAndNotAFailure() {
        // A muster with no policy directory answers this, and it means
        // "nothing is configured" - which the stewards act on by leaving the
        // device alone. It has to be distinguishable from a refusal.
        val client = ConfigurationClient(
            FakeTransport(config = Reply(200, served(emptyMap()))),
            FakeIdentity(),
        )

        val fetched = client.fetch()
        assertTrue(fetched is ConfigurationClient.Fetched.Configuration)
        assertTrue((fetched as ConfigurationClient.Fetched.Configuration).files.isEmpty())
    }

    @Test
    fun theFetchReportsHowOftenThisAgentChecksIn() {
        // muster#77: the console reads this to decide whether a device is
        // inside its own cycle. It must be the schedule the job really uses.
        val transport = FakeTransport(config = Reply(200, served(emptyMap())))
        ConfigurationClient(transport, FakeIdentity()).fetch()

        val sent = JSONObject(transport.bodies.last())
        assertEquals(900L, sent.getLong("check_in_interval_s"))
        assertEquals(CheckInSchedulePolicy.INTERVAL_MS / 1000, sent.getLong("check_in_interval_s"))
    }

    @Test
    fun theServersNonceIsWhatGetsSigned() {
        // A client-chosen challenge is not a challenge: an attacker replays a
        // signature they already have. See server/muster/proof.py.
        val identity = FakeIdentity()
        val transport = FakeTransport(config = Reply(200, served(emptyMap())))
        ConfigurationClient(transport, identity).fetch()

        // SHA-256 of {"check_in_interval_s":900} (UTF-8)
        val expectedDigest = "b9cc5233b6d30c8d77a71b932b418439cf9cc3466ea046552de1cc121b8849d3"
        assertEquals(
            "muster-proof-v2\nPOST\n${ConfigurationClient.CONFIG_PATH}\nn0nce\n$expectedDigest",
            identity.signed,
        )
        assertEquals(
            listOf(ConfigurationClient.CHALLENGE_PATH, ConfigurationClient.CONFIG_PATH),
            transport.paths,
        )
        val sent = JSONObject(transport.bodies.last())
        assertEquals("n0nce", sent.getString("nonce"))
        assertEquals("c2lnbmF0dXJl", sent.getString("signature_b64"))
        assertTrue(sent.getString("certificate_pem").contains("BEGIN CERTIFICATE"))
    }

    @Test
    fun aDeviceWithNoIdentityAsksForNothing() {
        // NotEnrolled rather than a failure, and it must not reach the network:
        // an unenrolled device has nothing to fetch WITH, which is a different
        // problem from a server that will not answer, and it burns a nonce on
        // a control plane for a device that cannot use one.
        val transport = FakeTransport(config = Reply(200, served(emptyMap())))
        val fetched = ConfigurationClient(transport, FakeIdentity(certificate = null)).fetch()

        assertTrue(fetched is ConfigurationClient.Fetched.NotEnrolled)
        assertTrue("nothing should have been asked of the server", transport.paths.isEmpty())
    }

    @Test
    fun anUnrecognizedCertificateIsNotSomethingToRetry() {
        // 401 means muster does not know this device. Retrying an identity it
        // has never issued is a device hammering an endpoint hourly forever;
        // the recovery is enrollment, which needs a person.
        val client = ConfigurationClient(
            FakeTransport(config = Reply(401, "cert-not-ours")),
            FakeIdentity(),
        )

        assertTrue(client.fetch() is ConfigurationClient.Fetched.Unrecognized)
    }

    @Test
    fun aFetchedConfigurationNeverPrintsAValue() {
        // This object is logged at every boot, and `app-config` holds a write
        // token. A data class prints every field, which is why it overrides
        // toString.
        val client = ConfigurationClient(
            FakeTransport(
                config = Reply(
                    200,
                    served(
                        mapOf(
                            "app-config" to
                                "set app.zippie.companion announceToken zk_live_7f3a91c4e08b46d2a5\n"
                        )
                    ),
                )
            ),
            FakeIdentity(),
        )

        val rendered = client.fetch().toString()
        assertFalse(rendered.contains("zk_live_7f3a91c4e08b46d2a5"))
        assertTrue(rendered.contains("app-config"))
    }

    @Test
    fun aRefusalBodyIsNotKeptWhole() {
        // It goes into logcat at every boot, and an origin behind something
        // that is not muster answers with whatever it likes.
        val client = ConfigurationClient(
            FakeTransport(config = Reply(502, "x".repeat(10_000))),
            FakeIdentity(),
        )

        val fetched = client.fetch() as ConfigurationClient.Fetched.Refused
        assertEquals(ConfigurationClient.REFUSAL_DETAIL_CHARS, fetched.detail.length)
    }

    // ---- characterization of the proven exchange (muster#219) -------------
    //
    // Pinned before the exchange moved into ProvenExchange, and kept after,
    // so the move is proved not to change what a fetch answers.

    @Test
    fun anUnreadableChallengeIsARefusalWithTheChallengeStatus() {
        val client = ConfigurationClient(
            FakeTransport(challenge = Reply(201, "<html>not a nonce</html>")),
            FakeIdentity(),
        )

        val fetched = client.fetch() as ConfigurationClient.Fetched.Refused
        assertEquals(201, fetched.status)
        assertTrue(fetched.detail, fetched.detail.startsWith("unreadable challenge"))
    }

    @Test
    fun aChallengeAnsweredWith401IsARefusalAndNotUnrecognized() {
        // Only the proven leg can say who this device is; a 401 before any
        // proof was sent says nothing about the certificate.
        val fetched = ConfigurationClient(
            FakeTransport(challenge = Reply(401, "no")),
            FakeIdentity(),
        ).fetch()

        assertEquals(ConfigurationClient.Fetched.Refused(401, "no"), fetched)
    }

    @Test
    fun aChallengeAnsweredWith403IsARefusalAndNotARevocation() {
        val fetched = ConfigurationClient(
            FakeTransport(challenge = Reply(403, "a proxy said no")),
            FakeIdentity(),
        ).fetch()

        assertEquals(ConfigurationClient.Fetched.Refused(403, "a proxy said no"), fetched)
    }

    @Test
    fun theFetchCarriesExactlyTheProofAndTheInterval() {
        // The wire format, whole: nothing added, nothing dropped.
        val transport = FakeTransport(config = Reply(200, served(emptyMap())))
        ConfigurationClient(transport, FakeIdentity()).fetch()

        val sent = JSONObject(transport.bodies.last())
        assertEquals(
            setOf("nonce", "signature_b64", "certificate_pem", "proof_version", "check_in_interval_s"),
            sent.keys().asSequence().toSet(),
        )
        assertEquals("{}", transport.bodies.first())
    }

    @Test
    fun aSuccessStatusOtherThan200IsARefusal() {
        val fetched = ConfigurationClient(
            FakeTransport(config = Reply(202, served(emptyMap()))),
            FakeIdentity(),
        ).fetch()

        assertTrue(fetched.toString(), fetched is ConfigurationClient.Fetched.Refused)
        assertEquals(202, (fetched as ConfigurationClient.Fetched.Refused).status)
    }

    @Test
    fun anUnreachableFetchReturnsPlainOperatorPhrase() {
        val fetched = ConfigurationClient(
            FakeTransport(
                throwing = java.net.SocketTimeoutException("read timed out"),
                throwingOn = ConfigurationClient.CONFIG_PATH,
            ),
            FakeIdentity(),
        ).fetch()

        assertEquals(ConfigurationClient.Fetched.Unreachable("request timed out"), fetched)
    }

    @Test
    fun aRefusalParsesJsonDetailAndFallsBackOnHtml() {
        val jsonRefusal = ConfigurationClient(
            FakeTransport(config = Reply(409, "{\"detail\":\"device certificate has expired\"}")),
            FakeIdentity(),
        ).fetch()
        assertEquals(
            ConfigurationClient.Fetched.Refused(409, "device certificate has expired"),
            jsonRefusal,
        )

        val htmlRefusal = ConfigurationClient(
            FakeTransport(config = Reply(502, "<html>Bad Gateway</html>")),
            FakeIdentity(),
        ).fetch()
        assertEquals(
            ConfigurationClient.Fetched.Refused(502, ProvenExchange.UNEXPECTED_RESPONSE),
            htmlRefusal,
        )
    }
}
