package app.muster.agent

import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.net.ssl.SSLException
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * The proven exchange: challenge, sign, post, and what the answer means.
 *
 * ONE MODULE FOR EVERY DEVICE ROUTE (muster#219), because the server
 * authenticates every device route in one place (`_proven_device`) and the
 * client side of that should be one place too. Configuration, renewal,
 * assets, uploads and the wipe and reboot acknowledgements all go through
 * [exchange]; each caller supplies a path and its extra fields and reads one
 * sealed [Outcome]. Before this, five copies of the handshake had drifted.
 *
 * TWO REQUESTS, AND THE ORDER MATTERS. muster issues the nonce, this device
 * signs it with the key in its keystore, and the signature travels WITH the
 * request. A client-chosen challenge is not a challenge. See
 * server/muster/proof.py.
 *
 * 401 AND 403 MEAN SOMETHING ONLY ON THE PROVEN LEG. Before any proof was
 * sent, a refused challenge says nothing about this certificate, so it is
 * [Outcome.Refused] (or [Outcome.Unavailable] on 503) whatever its status.
 * After the proof, 401 is a stranger, 403 is [Outcome.Revoked] when the parsed
 * server detail indicates revocation and [Outcome.Forbidden] otherwise, and
 * 503 is [Outcome.Unavailable]. Every other status is [Outcome.Answered], and
 * the caller decides which one is success.
 *
 * EXCEPTIONS ARE CLASSIFIED BY TYPE ONLY. A message can carry the URL or
 * the body, and these requests carry certificate material.
 */
class ProvenExchange(
    private val transport: EnrollmentClient.Transport,
    private val identity: ConfigurationClient.Identity,
) {
    sealed interface Outcome<out B> {
        /** muster, or something in front of it, answered the proven request. */
        data class Answered<out B>(val status: Int, val body: B) : Outcome<B>

        /** No certificate on this device. Nothing was sent. */
        object NotEnrolled : Outcome<Nothing>

        /** 401 on the proven leg: muster does not know this identity. */
        object Unrecognized : Outcome<Nothing>

        /** 403 on the proven leg: verified, and revoked by an administrator. */
        data class Revoked(val detail: String) : Outcome<Nothing>

        /** 403 on the proven leg for a non-revocation reason (e.g. not in kith, key mismatch). */
        data class Forbidden(val detail: String) : Outcome<Nothing>

        /** 503 on either leg: muster or its backing store is temporarily unavailable. */
        data class Unavailable(val detail: String) : Outcome<Nothing>

        /** Network, DNS, TLS, on either leg. */
        data class Unreachable(val detail: String) : Outcome<Nothing>

        /** The challenge was refused or could not be read. Nothing was signed. */
        data class Refused(val status: Int, val detail: String) : Outcome<Nothing>

        /** This device could not read its identity or sign the nonce. */
        data class CannotSign(val detail: String) : Outcome<Nothing>
    }

    /**
     * What a sender read off the wire.
     *
     * @param detail text for a log line when the status is not success; for
     *   a text route that is the body, for a byte route the error body.
     */
    class Raw<out B>(val status: Int, val body: B, val detail: String)

    /** The common case: a JSON body answered with text. */
    fun post(path: String, fields: JSONObject): Outcome<String> =
        exchange(path, fields) { p, body ->
            val reply = transport.post(p, body)
            Raw(reply.status, reply.body, reply.body)
        }

    /**
     * Sign a fresh nonce, copy [fields] with the proof added, and send it with [send].
     *
     * Caller [fields] are never mutated. If the proven leg answers HTTP 408
     * with a `nonce-expired` or absent error code, the challenge, sign, and
     * send sequence is retried once with a fresh nonce.
     *
     * [send] is the proven leg only; the challenge always goes over the
     * transport this was built with.
     */
    fun <B> exchange(
        path: String,
        fields: JSONObject,
        send: (String, String) -> Raw<B>,
    ): Outcome<B> {
        val certificate = try {
            identity.certificatePem() ?: return Outcome.NotEnrolled
        } catch (_: Exception) {
            return Outcome.CannotSign(IDENTITY_UNAVAILABLE)
        }
        val payloadSha256 = sha256Hex(canonicalJson(fields))
        for (attempt in 0..MAX_EXPIRED_NONCE_RETRIES) {
            val nonce = when (val challenged = challenge()) {
                is Challenged.Nonce -> challenged.value
                is Challenged.Failed -> return challenged.why
            }
            val signingMessage = "muster-proof-v2\nPOST\n$path\n$nonce\n$payloadSha256"
            val signature = try {
                identity.signBase64(signingMessage)
            } catch (e: Exception) {
                return Outcome.CannotSign("$SIGNING_FAILED (${describeFailure(e)})")
            }
            val body = try {
                copyJsonObject(fields)
                    .put("nonce", nonce)
                    .put("signature_b64", signature)
                    .put("certificate_pem", certificate)
                    .put("proof_version", PROOF_VERSION)
            } catch (e: Exception) {
                return Outcome.CannotSign("$SIGNING_FAILED (${describeFailure(e)})")
            }
            val reply = try {
                send(path, body.toString())
            } catch (e: Exception) {
                return Outcome.Unreachable(describeFailure(e))
            }
            if (attempt < MAX_EXPIRED_NONCE_RETRIES && isExpiredNonce(reply)) {
                continue
            }
            return classifyReply(reply)
        }
        error("unreachable")
    }

    private fun copyJsonObject(source: JSONObject): JSONObject {
        val copy = JSONObject()
        val keys = source.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            copy.put(key, source.get(key))
        }
        return copy
    }

    private fun <B> isExpiredNonce(reply: Raw<B>): Boolean {
        if (reply.status != 408) return false
        val code = parseError(reply.detail).code
        return code == null || code == CODE_NONCE_EXPIRED
    }

    private fun <B> classifyReply(reply: Raw<B>): Outcome<B> = when (reply.status) {
        401 -> Outcome.Unrecognized
        403 -> classifyForbidden(reply.detail)
        503 -> Outcome.Unavailable(parseDetail(reply.detail))
        else -> Outcome.Answered(reply.status, reply.body)
    }

    private fun classifyForbidden(rawDetail: String): Outcome<Nothing> {
        val parsed = parseError(rawDetail)
        val isRevoked = when (parsed.code) {
            CODE_DEVICE_REVOKED -> true
            null -> isRevocationDetail(parsed.detail)
            else -> false
        }
        return if (isRevoked) {
            Outcome.Revoked(parsed.detail)
        } else {
            Outcome.Forbidden(parsed.detail)
        }
    }

    private sealed interface Challenged {
        data class Nonce(val value: String) : Challenged
        data class Failed(val why: Outcome<Nothing>) : Challenged
    }

    private fun challenge(): Challenged {
        val reply = try {
            transport.post(CHALLENGE_PATH, "{}")
        } catch (e: Exception) {
            return Challenged.Failed(Outcome.Unreachable(describeFailure(e)))
        }
        if (reply.status == 503) {
            return Challenged.Failed(Outcome.Unavailable(parseDetail(reply.body)))
        }
        if (reply.status != CHALLENGE_ISSUED) {
            return Challenged.Failed(
                Outcome.Refused(reply.status, parseDetail(reply.body))
            )
        }
        val nonce = try {
            JSONObject(reply.body).getString("nonce")
        } catch (e: Exception) {
            return Challenged.Failed(
                Outcome.Refused(reply.status, "$UNREADABLE_CHALLENGE (${describeFailure(e)})")
            )
        }
        if (!VALID_NONCE.matches(nonce)) {
            return Challenged.Failed(
                Outcome.Refused(reply.status, "$UNREADABLE_CHALLENGE: malformed nonce")
            )
        }
        return Challenged.Nonce(nonce)
    }

    companion object {
        const val CHALLENGE_PATH = "/v1/auth/challenge"
        const val CHALLENGE_ISSUED = 201
        const val PROOF_VERSION = 2

        private val VALID_NONCE = Regex("^[A-Za-z0-9_-]{1,128}\\z")

        /**
         * How much of a refusal body is worth keeping for the log. Bounded,
         * because an origin behind a captive portal answers with a page.
         */
        const val REFUSAL_DETAIL_CHARS = 200

        const val IDENTITY_UNAVAILABLE = "identity unavailable"
        const val SIGNING_FAILED = "could not sign muster's nonce"
        const val UNREADABLE_CHALLENGE = "unreadable challenge"
        const val UNEXPECTED_RESPONSE = "unexpected server response"
        const val CODE_DEVICE_REVOKED = "device-revoked"
        const val CODE_NONCE_EXPIRED = "nonce-expired"
        private const val MAX_EXPIRED_NONCE_RETRIES = 1

        /**
         * What this client expects each proof-layer HTTP status and machine
         * `code` to mean, exported so CI can compare it symmetrically against
         * `server/muster/device_channel.py:PROOF_STATUS_CODES`.
         */
        val PROOF_STATUS_CODES: Map<Int, List<String>> = mapOf(
            400 to listOf("cert-unreadable", "malformed-request", "no-such-nonce"),
            401 to listOf("bad-signature", "cert-not-ours"),
            403 to listOf("device-revoked"),
            408 to listOf("nonce-expired"),
            409 to listOf("cert-expired"),
            429 to listOf("rate-limited"),
            503 to listOf("service-unavailable"),
        )

        /** Parsed structured error body from a muster HTTP refusal. */
        data class ErrorBody(val code: String?, val detail: String)

        private val WHITESPACE = Regex("\\s+")

        /**
         * Parse a structured `{"code": "...", "detail": "..."}` error body.
         *
         * Preserves backward compatibility with legacy servers that omit
         * `code` or send FastAPI validation `detail` arrays, and replaces
         * HTML or unreadable JSON bodies with [UNEXPECTED_RESPONSE].
         */
        fun parseError(raw: String): ErrorBody {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return ErrorBody(code = null, detail = "")
            if (trimmed.startsWith("{")) return parseJsonError(trimmed)
            if (trimmed.startsWith("<") || trimmed.startsWith("[")) {
                return ErrorBody(code = null, detail = UNEXPECTED_RESPONSE)
            }
            return ErrorBody(code = null, detail = normalize(trimmed))
        }

        /**
         * Extract a plain-text detail from a server error body.
         *
         * Parses FastAPI `{"code": "...", "detail": "..."}` payloads into
         * trimmed, bounded plain text, replaces HTML or malformed/non-detail
         * JSON bodies with [UNEXPECTED_RESPONSE], and keeps ordinary plain
         * text bounded.
         */
        fun parseDetail(raw: String): String = parseError(raw).detail

        private fun parseJsonError(raw: String): ErrorBody = try {
            val json = JSONObject(raw)
            val code = (json.opt("code") as? String)?.trim()?.ifEmpty { null }
            val value = json.opt("detail")
            val text = when (value) {
                is String -> normalize(value)
                is JSONArray -> formatValidationArray(value)
                else -> ""
            }
            val detail = text.ifEmpty {
                code?.replace('-', ' ')?.let { normalize(it) } ?: UNEXPECTED_RESPONSE
            }
            ErrorBody(code = code, detail = detail)
        } catch (_: JSONException) {
            ErrorBody(code = null, detail = UNEXPECTED_RESPONSE)
        }

        private fun formatValidationArray(items: JSONArray): String {
            val parts = mutableListOf<String>()
            for (i in 0 until items.length()) {
                val entry = items.opt(i)
                if (entry is String && entry.isNotBlank()) {
                    parts += entry.trim()
                    continue
                }
                if (entry !is JSONObject) continue
                val msg = (entry.opt("msg") as? String)?.trim().orEmpty()
                if (msg.isEmpty()) continue
                val locArray = entry.optJSONArray("loc")
                val locParts = mutableListOf<String>()
                if (locArray != null) {
                    for (j in 0 until locArray.length()) {
                        val segment = locArray.opt(j)?.toString()?.trim().orEmpty()
                        if (segment.isNotEmpty() && segment != "body") {
                            locParts += segment
                        }
                    }
                }
                val loc = locParts.joinToString(".")
                parts += if (loc.isNotEmpty()) "$loc: $msg" else msg
            }
            return if (parts.isEmpty()) "" else normalize(parts.joinToString("; "))
        }

        private fun normalize(text: String): String =
            text.trim().replace(WHITESPACE, " ").take(REFUSAL_DETAIL_CHARS)

        internal fun isRevocationDetail(detail: String): Boolean =
            detail.contains("revoked", ignoreCase = true)

        /**
         * Secret-safe plain-language classification of an exception by type only.
         *
         * NEVER inspects or emits `e.message` or `e.toString()`, which can carry
         * URLs, certificate material, or response bodies containing tokens.
         */
        fun describeFailure(e: Exception): String = when (e) {
            is UnknownHostException -> "DNS lookup failed"
            is SocketTimeoutException -> "request timed out"
            is ConnectException -> "could not connect to server"
            is SSLException -> "TLS error"
            is IOException -> "network error"
            is JSONException -> "unreadable server reply"
            is GeneralSecurityException -> "keystore error"
            else -> "unexpected error"
        }

        internal fun canonicalJson(value: Any?): String = when (value) {
            null, JSONObject.NULL -> "null"
            is Boolean -> if (value) "true" else "false"
            is Number -> {
                if (value is Double && (value.isNaN() || value.isInfinite())) {
                    throw IllegalArgumentException("non-finite JSON number")
                }
                if (value is Float && (value.isNaN() || value.isInfinite())) {
                    throw IllegalArgumentException("non-finite JSON number")
                }
                value.toString()
            }
            is String -> canonicalString(value)
            is JSONArray -> buildString {
                append('[')
                for (i in 0 until value.length()) {
                    if (i > 0) append(',')
                    append(canonicalJson(value.get(i)))
                }
                append(']')
            }
            is JSONObject -> buildString {
                append('{')
                val sortedKeys = value.keys().asSequence().toList().sorted()
                sortedKeys.forEachIndexed { index, key ->
                    if (index > 0) append(',')
                    append(canonicalString(key))
                    append(':')
                    append(canonicalJson(value.get(key)))
                }
                append('}')
            }
            else -> canonicalString(value.toString())
        }

        private fun canonicalString(text: String): String = buildString(text.length + 2) {
            append('"')
            for (ch in text) {
                when (ch) {
                    '"' -> append("\\\"")
                    '\\' -> append("\\\\")
                    '\b' -> append("\\b")
                    '\u000C' -> append("\\f")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else -> if (ch < ' ') {
                        append("\\u%04x".format(ch.code))
                    } else {
                        append(ch)
                    }
                }
            }
            append('"')
        }

        internal fun sha256Hex(text: String): String {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(text.toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}

/**
 * One upload to muster carrying this device's proof, accepted on one status.
 *
 * Diagnostics and the check-in report go up through this. It is the proven
 * exchange read the way an upload reads it: accepted or not, with the coarser
 * failure states those callers have always logged.
 */
class ProvenPost(
    transport: EnrollmentClient.Transport,
    identity: ConfigurationClient.Identity,
) {
    private val exchange = ProvenExchange(transport, identity)

    sealed interface Sent {
        object Accepted : Sent
        data class Refused(val status: Int, val detail: String = "") : Sent
        data class Unreachable(val cause: String) : Sent
        object NotEnrolled : Sent
    }

    /**
     * Sign a fresh nonce and POST [fields] with the proof added.
     *
     * @param accepted the status muster answers when it took the upload.
     */
    fun send(path: String, fields: JSONObject, accepted: Int = 202): Sent =
        when (val outcome = exchange.post(path, fields)) {
            is ProvenExchange.Outcome.Answered ->
                if (outcome.status == accepted) {
                    Sent.Accepted
                } else {
                    Sent.Refused(outcome.status, ProvenExchange.parseDetail(outcome.body))
                }
            ProvenExchange.Outcome.NotEnrolled -> Sent.NotEnrolled
            ProvenExchange.Outcome.Unrecognized -> Sent.Refused(401)
            is ProvenExchange.Outcome.Revoked -> Sent.Refused(403, outcome.detail)
            is ProvenExchange.Outcome.Forbidden -> Sent.Refused(403, outcome.detail)
            is ProvenExchange.Outcome.Unavailable -> Sent.Refused(503, outcome.detail)
            is ProvenExchange.Outcome.Unreachable -> Sent.Unreachable(outcome.detail)
            is ProvenExchange.Outcome.Refused ->
                // A challenge that arrived and would not parse has always read
                // as unreachable here, not as muster refusing the upload.
                if (outcome.status == ProvenExchange.CHALLENGE_ISSUED) {
                    Sent.Unreachable(ProvenExchange.UNREADABLE_CHALLENGE)
                } else {
                    Sent.Refused(outcome.status, outcome.detail)
                }
            is ProvenExchange.Outcome.CannotSign ->
                if (outcome.detail == ProvenExchange.IDENTITY_UNAVAILABLE) {
                    Sent.Unreachable(ProvenExchange.IDENTITY_UNAVAILABLE)
                } else {
                    Sent.Unreachable("keystore signing failed")
                }
        }

    companion object {
        const val CHALLENGE_PATH = ProvenExchange.CHALLENGE_PATH
    }
}
