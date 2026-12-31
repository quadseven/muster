package app.muster.agent

import java.io.BufferedReader
import java.io.EOFException
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Thrown when a transport call is attempted with no muster server URL configured.
 *
 * Subclasses [IllegalArgumentException] so existing callers stay compatible,
 * while [EnrollmentClient] can distinguish missing local configuration from a
 * transient network outage instead of retrying indefinitely.
 */
class NotConfiguredException(
    message: String = "no muster server configured on this device",
) : IllegalArgumentException(message)

/**
 * HttpURLConnection, which is enough and ships with the platform.
 *
 * No OkHttp, no Retrofit: this makes a handful of request shapes to one host,
 * and every dependency added to a Device Owner app is one that has to be
 * trusted with a device somebody cannot easily take back.
 *
 * The error stream is read on failure, not discarded. The server's refusals
 * carry the reason a human needs - "that code has expired" - and reading only
 * the success stream throws it away, leaving a status code and a shrug.
 *
 * THE TIMEOUTS ARE A PARAMETER BECAUSE THE CALLERS HAVE DIFFERENT BUDGETS.
 * Enrollment can wait: a person is standing in front of the device watching a
 * fingerprint. A configuration fetch runs inside a broadcast receiver at boot,
 * where the budget belongs to the whole boot plan and a request that takes
 * thirty seconds is thirty seconds the restrictions have not been applied for.
 * The defaults are enrollment's, so no existing call site changed.
 */
class HttpTransport(
    private val baseUrl: String,
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 20_000,
) : AssetClient.Transport {

    override fun post(path: String, body: String): EnrollmentClient.Transport.Reply =
        request(path, "POST", body)

    override fun get(path: String): EnrollmentClient.Transport.Reply =
        request(path, "GET", null)

    /**
     * A reply that is not text: an operator asset (muster#45).
     *
     * WRITTEN AS IT ARRIVES, into the place the caller opens, which also holds
     * the ceiling on its size. A line that breaks throws from here, and what
     * came before is already written (muster#416).
     *
     * The ERROR body is read as text and kept short: muster's refusals say the
     * reason, and a 404 body is worth having in the log.
     */
    override fun postForBytes(
        path: String,
        body: String,
        into: (start: Int) -> OutputStream,
    ): AssetClient.Transport.BytesReply {
        val connection = (URL(requireBaseUrl() + path).openConnection() as HttpURLConnection)
        connection.requestMethod = "POST"
        connection.connectTimeout = connectTimeoutMs
        connection.readTimeout = readTimeoutMs
        connection.doOutput = true
        connection.setRequestProperty("Content-Type", "application/json")
        connection.outputStream.use { it.write(body.toByteArray()) }
        return try {
            val status = connection.responseCode
            if (status !in 200..299) {
                val detail = connection.errorStream?.bufferedReader()
                    ?.use(BufferedReader::readText).orEmpty()
                AssetClient.Transport.BytesReply(status, detail.take(REFUSAL_CHARS))
            } else {
                val start =
                    if (status == PARTIAL) firstByte(connection.getHeaderField("Content-Range")) else 0
                val came = into(start).use { out ->
                    connection.inputStream.use { it.copyTo(out, CHUNK_BYTES) }
                }
                // Not every platform says that a body ended early, and a short
                // file would fail its digest and read as a substituted one.
                val announced = connection.contentLengthLong
                if (announced >= 0 && came < announced) {
                    throw EOFException("the answer ended after $came of $announced bytes")
                }
                AssetClient.Transport.BytesReply(status)
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun requireBaseUrl(): String {
        if (baseUrl.isBlank()) {
            throw NotConfiguredException("no muster server configured on this device")
        }
        return baseUrl.trimEnd('/')
    }

    private fun request(path: String, method: String, body: String?):
        EnrollmentClient.Transport.Reply {
        val connection = (URL(requireBaseUrl() + path).openConnection() as HttpURLConnection)
        connection.requestMethod = method
        connection.connectTimeout = connectTimeoutMs
        connection.readTimeout = readTimeoutMs
        if (body != null) {
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.outputStream.use { it.write(body.toByteArray()) }
        }
        return try {
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.bufferedReader()?.use(BufferedReader::readText).orEmpty()
            EnrollmentClient.Transport.Reply(status, text)
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        private const val REFUSAL_CHARS = 500

        private const val CHUNK_BYTES = 16 * 1024
        private const val PARTIAL = 206
        private val CONTENT_RANGE = Regex("bytes (\\d+)-.*")

        /** The first byte a part names, or -1, which no kept part ends at. */
        private fun firstByte(contentRange: String?): Int =
            CONTENT_RANGE.matchEntire(contentRange.orEmpty())?.groupValues?.get(1)?.toIntOrNull() ?: -1
    }
}
