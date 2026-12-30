package app.muster.agent

import java.io.OutputStream
import java.security.MessageDigest
import org.json.JSONObject

/**
 * Fetching one operator file from muster, over the identity this device holds.
 *
 * WHY THIS EXISTS (muster#45). Everything muster could apply used to travel
 * over a cable, and the wallpaper still came off a travel router. A phone
 * provisioned by QR is on somebody else's network and has neither. This is the
 * route the bytes take; the wallpaper is the first thing through it and an APK
 * is the same route with a bigger file (muster#42).
 *
 * THE SAME TWO-REQUEST PROOF AS ConfigurationClient, and deliberately not a new
 * one. muster issues the nonce, this device signs it with the key in its
 * keystore, and the signature travels WITH the fetch. A second authentication
 * scheme invented for the second thing a device asks for would be a second
 * chance to get it wrong, and the wrong one would be the one nobody tested
 * against a handset.
 *
 * THE DIGEST IS CHECKED HERE AND IT IS THE POINT OF THE CLASS. The device was
 * told what to expect by a policy file it fetched over this same identity, so
 * bytes that do not match are bytes something in the path substituted - and
 * Cloudflare serving a stale APK for hours, while the endpoint describing it
 * stayed current, is not hypothetical in this estate. The `X-Muster-Digest`
 * header the server sends is NOT what is checked: anything that could change
 * the body could change a header beside it.
 */
class AssetClient(
    private val transport: Transport,
    identity: ConfigurationClient.Identity,
    private val parts: AssetParts,
) {
    private val exchange = ProvenExchange(transport, identity)

    /**
     * An answer that is not text.
     *
     * A SEPARATE INTERFACE RATHER THAN A WIDER `EnrollmentClient.Transport`,
     * because every existing fake implements that one and would have to grow a
     * method it has no use for - and the obvious way to do that is a default
     * that throws, which is a trap wearing a convenience.
     */
    interface Transport : EnrollmentClient.Transport {
        /**
         * @param into opens the place for the bytes of a good answer, given the
         *   number of its first byte. Written AS THEY ARRIVE, so what came
         *   before a line broke is kept. Not called for a refusal.
         */
        fun postForBytes(path: String, body: String, into: (start: Int) -> OutputStream): BytesReply

        /** @param detail the error body, when there is one. Never the bytes. */
        data class BytesReply(val status: Int, val detail: String = "")
    }

    sealed interface Fetched {
        /** The bytes, and they match the digest that was asked for. */
        class Asset(val bytes: ByteArray) : Fetched {
            override fun toString(): String = "asset (${bytes.size} bytes, verified)"
        }

        /** This device has no identity to fetch with. Not a failure. */
        object NotEnrolled : Fetched

        /** Network, DNS, TLS. The device keeps what it already has. */
        data class Unreachable(val detail: String) : Fetched

        /** A certificate muster did not issue, or a signature that does not match. */
        object Unrecognized : Fetched

        /** muster answered and said no. 404 is "no such asset". */
        data class Refused(val status: Int, val detail: String) : Fetched

        /**
         * The bytes arrived and are not the bytes that were asked for.
         *
         * ITS OWN STATE, NOT AN `Unreachable`, because the two demand opposite
         * responses: a network that is down is retried and a wallpaper that
         * does not match its digest must never be applied and must be LOUD. It
         * is also the only state here that says something about the path
         * between muster and the device rather than about either end.
         */
        data class DigestMismatch(val expected: String, val actual: String) : Fetched

        /** The keystore would not sign. This device's problem, not the server's. */
        data class DeviceCannotAsk(val detail: String) : Fetched
    }

    /**
     * Fetch the asset, or the rest of it when an earlier try broke (muster#416).
     *
     * THE WHOLE FILE IS CHECKED, however many parts it came in, and the kept
     * file is removed by that check whatever it says: good bytes are in the
     * caller's hands, and wrong ones must not be the start of the next try.
     *
     * @param name the asset to fetch, as the policy file named it
     * @param expectedDigest lowercase hex sha256 the bytes must have
     */
    fun fetch(name: String, expectedDigest: String): Fetched {
        val start = parts.size(expectedDigest)
        val fields = JSONObject().put("name", name)
        if (start > 0) fields.put("start", start)
        val outcome = exchange.exchange(ASSET_PATH, fields) { path, body ->
            val reply = try {
                transport.postForBytes(path, body) { first -> parts.writer(expectedDigest, first) }
            } catch (declined: AssetParts.Declined) {
                parts.drop(expectedDigest)
                Transport.BytesReply(declined.status, declined.why)
            }
            ProvenExchange.Raw(reply.status, reply, reply.detail)
        }
        val reply = when (outcome) {
            is ProvenExchange.Outcome.Answered -> outcome.body
            ProvenExchange.Outcome.NotEnrolled -> return Fetched.NotEnrolled
            ProvenExchange.Outcome.Unrecognized -> return Fetched.Unrecognized
            // Fetched has no revoked outcome; a revoked device's asset fetch
            // stays the refusal it has always been.
            is ProvenExchange.Outcome.Revoked -> return Fetched.Refused(403, outcome.detail)
            is ProvenExchange.Outcome.Forbidden -> return Fetched.Refused(403, outcome.detail)
            is ProvenExchange.Outcome.Unavailable -> return Fetched.Refused(503, outcome.detail)
            is ProvenExchange.Outcome.Unreachable -> return Fetched.Unreachable(outcome.detail)
            is ProvenExchange.Outcome.Refused ->
                return Fetched.Refused(outcome.status, outcome.detail)
            is ProvenExchange.Outcome.CannotSign -> return Fetched.DeviceCannotAsk(outcome.detail)
        }

        // NOTHING_LEFT: every byte is here already, and an earlier try ended
        // before it checked them.
        if (reply.status !in listOf(WHOLE, REST, NOTHING_LEFT)) {
            return Fetched.Refused(reply.status, ProvenExchange.parseDetail(reply.detail))
        }

        val bytes = parts.read(expectedDigest)
        parts.drop(expectedDigest)
        val actual = sha256(bytes)
        // Compared lowercase because the policy file refuses anything else, and
        // a comparison that could fail on case would be a wallpaper that never
        // applies with no line saying why.
        if (!actual.equals(expectedDigest, ignoreCase = true)) {
            return Fetched.DigestMismatch(expected = expectedDigest, actual = actual)
        }
        return Fetched.Asset(bytes)
    }

    companion object {
        const val CHALLENGE_PATH = ProvenExchange.CHALLENGE_PATH
        const val ASSET_PATH = "/v1/device/asset"
        private const val WHOLE = 200
        private const val REST = 206
        private const val NOTHING_LEFT = 416
        private const val REFUSAL_DETAIL_CHARS = ProvenExchange.REFUSAL_DETAIL_CHARS

        fun sha256(bytes: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(bytes)
                .joinToString("") { "%02x".format(it) }
    }
}
