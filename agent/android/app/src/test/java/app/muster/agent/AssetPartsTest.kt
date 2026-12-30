package app.muster.agent

import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.net.ServerSocket
import java.nio.file.Files
import kotlin.concurrent.thread
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** A download that broke goes on where it stopped (muster#416). */
class AssetPartsTest {

    private val asset = "0123456789".toByteArray()
    private val digest = AssetClient.sha256(asset)
    private val dir: File = Files.createTempDirectory("asset-parts").toFile()
    private val parts = AssetParts(dir)

    private object Identity : ConfigurationClient.Identity {
        override fun certificatePem() = "-----BEGIN CERTIFICATE-----"
        override fun signBase64(nonce: String) = "signature"
    }

    /** muster's asset route, on a line that breaks after [breaksAfter] bytes of an answer. */
    private open class Line(
        var served: ByteArray,
        var breaksAfter: Int? = null,
        val knowsParts: Boolean = true,
    ) : AssetClient.Transport {
        val starts = mutableListOf<Int?>()
        var nonces = 0

        override fun get(path: String) = EnrollmentClient.Transport.Reply(404, "")

        override fun post(path: String, body: String): EnrollmentClient.Transport.Reply {
            nonces += 1
            return EnrollmentClient.Transport.Reply(201, """{"nonce":"n-$nonces"}""")
        }

        override fun postForBytes(
            path: String,
            body: String,
            into: (start: Int) -> OutputStream,
        ): AssetClient.Transport.BytesReply {
            val asked = JSONObject(body)
            starts += if (asked.has("start")) asked.getInt("start") else null
            val start = if (knowsParts) asked.optInt("start", 0) else 0
            if (start > 0 && start >= served.size) {
                return AssetClient.Transport.BytesReply(416, "start is behind the end of the asset")
            }
            val rest = served.drop(start).toByteArray()
            into(start).use { it.write(rest, 0, minOf(rest.size, breaksAfter ?: rest.size)) }
            if (breaksAfter != null) throw IOException("the line broke")
            return AssetClient.Transport.BytesReply(if (start > 0) 206 else 200)
        }
    }

    private fun fetch(line: AssetClient.Transport, expected: String = digest, held: AssetParts = parts) =
        AssetClient(line, Identity, held).fetch("agent.apk", expected)

    private fun assertWhole(fetched: AssetClient.Fetched) {
        assertTrue(fetched.toString(), fetched is AssetClient.Fetched.Asset)
        assertArrayEquals(asset, (fetched as AssetClient.Fetched.Asset).bytes)
    }

    private fun kept(): List<String> = dir.list().orEmpty().toList()

    @Test
    fun aBrokenDownloadAsksForTheByteAfterTheLastOneKept() {
        val line = Line(asset, breaksAfter = 4)
        assertTrue(fetch(line) is AssetClient.Fetched.Unreachable)
        assertTrue(fetch(line) is AssetClient.Fetched.Unreachable)
        line.breaksAfter = null
        assertWhole(fetch(line))
        assertEquals(listOf(null, 4, 8), line.starts)
        assertEquals("a new proof for each part", 3, line.nonces)
    }

    @Test
    fun aPartOfAFileWithAnotherDigestIsNotUsed() {
        fetch(Line("abcdefghij".toByteArray(), breaksAfter = 4), AssetClient.sha256("abcdefghij".toByteArray()))
        val line = Line(asset)
        assertWhole(fetch(line))
        assertEquals(listOf<Int?>(null), line.starts)
    }

    @Test
    fun aChangedByteInTheFirstPartIsReportedAndTheNextTryStartsAtZero() {
        fetch(Line("0X23456789".toByteArray(), breaksAfter = 4))
        val line = Line(asset)
        val wrong = fetch(line)
        assertTrue(wrong.toString(), wrong is AssetClient.Fetched.DigestMismatch)
        assertEquals("nothing wrong is kept", emptyList<String>(), kept())
        assertWhole(fetch(line))
        assertEquals(listOf(4, null), line.starts)
    }

    @Test
    fun aServerThatKnowsNoPartsSendsTheWholeFileAndItReplacesThePart() {
        val line = Line(asset, breaksAfter = 4, knowsParts = false)
        fetch(line)
        line.breaksAfter = null
        assertWhole(fetch(line))
    }

    @Test
    fun aWholeFileThatWasNeverCheckedIsCheckedWithoutLoadingItAgain() {
        // The process ended between the last byte and the check.
        fetch(Line(asset, breaksAfter = asset.size))
        assertWhole(fetch(Line(asset)))
        assertEquals(emptyList<String>(), kept())
    }

    @Test
    fun aRefusalKeepsThePartForTheNextTry() {
        fetch(Line(asset, breaksAfter = 4))
        val refusing = object : Line(asset) {
            override fun postForBytes(path: String, body: String, into: (start: Int) -> OutputStream) =
                AssetClient.Transport.BytesReply(503, "asset store did not answer")
        }
        assertTrue(fetch(refusing) is AssetClient.Fetched.Refused)
        assertEquals(4, parts.size(digest))
    }

    @Test
    fun anAnswerFromAnotherByteIsRefusedAndNotGluedOn() {
        fetch(Line(asset, breaksAfter = 4))
        val odd = object : Line(asset) {
            override fun postForBytes(
                path: String,
                body: String,
                into: (start: Int) -> OutputStream,
            ): AssetClient.Transport.BytesReply {
                into(5).use { it.write(served, 5, 5) }
                return AssetClient.Transport.BytesReply(206)
            }
        }
        assertEquals(502, (fetch(odd) as AssetClient.Fetched.Refused).status)
        assertEquals(0, parts.size(digest))
    }

    @Test
    fun thePartsTogetherAreHeldToTheLimitOfAnAsset() {
        val small = AssetParts(dir, maxBytes = 9)
        fetch(Line(asset, breaksAfter = 6), held = small)
        assertEquals(6, small.size(digest))
        val refused = fetch(Line(asset), held = small)
        assertEquals(413, (refused as AssetClient.Fetched.Refused).status)
        assertEquals(emptyList<String>(), kept())

        assertWhole(fetch(Line(asset), held = AssetParts(dir, maxBytes = 10)))
    }

    @Test
    fun nothingIsKeptOfAnAssetThatArrivedWhole() {
        fetch(Line(asset, breaksAfter = 4))
        assertWhole(fetch(Line(asset)))
        assertEquals(emptyList<String>(), kept())
    }

    @Test
    fun aPartIsRemovedWhenThePolicyNoLongerNamesItsFile() {
        fetch(Line(asset, breaksAfter = 4))
        parts.keepOnly(setOf(digest))
        assertEquals(listOf(digest), kept())
        parts.keepOnly(emptySet())
        assertEquals(emptyList<String>(), kept())
    }

    @Test
    fun aDeviceThatCannotStoreSaysSoAndNotThatTheNetworkIsDown() {
        val file = File.createTempFile("not-a-directory", "")
        val refused = fetch(Line(asset), held = AssetParts(File(file, "parts")))
        assertEquals(507, (refused as AssetClient.Fetched.Refused).status)
    }

    @Test
    fun theRealTransportKeepsWhatCameBeforeTheServerHungUp() {
        val asked = mutableListOf<String>()
        val answers = listOf(
            "201 Created\r\nContent-Length: 13" to """{"nonce":"n"}""",
            "200 OK\r\nContent-Length: 10" to "0123",
            "201 Created\r\nContent-Length: 13" to """{"nonce":"n"}""",
            "206 Partial Content\r\nContent-Range: bytes 4-9/10\r\nContent-Length: 6" to "456789",
        )
        ServerSocket(0).use { server ->
            val muster = thread {
                for ((head, body) in answers) server.accept().use { socket ->
                    asked += readRequest(socket.getInputStream())
                    socket.getOutputStream().write(
                        "HTTP/1.1 $head\r\nConnection: close\r\n\r\n$body".toByteArray()
                    )
                }
            }
            val transport = HttpTransport("http://127.0.0.1:${server.localPort}", 5_000, 5_000)
            assertTrue(fetch(transport) is AssetClient.Fetched.Unreachable)
            assertEquals(4, parts.size(digest))
            assertWhole(fetch(transport))
            muster.join(5_000)
        }
        assertEquals(4, JSONObject(asked[3]).getInt("start"))
    }

    /** The body of one HTTP request. */
    private fun readRequest(input: java.io.InputStream): String {
        val head = StringBuilder()
        while (!head.endsWith("\r\n\r\n")) head.append(input.read().toChar())
        val length = Regex("(?i)content-length: (\\d+)").find(head)!!.groupValues[1].toInt()
        return String(input.readNBytes(length))
    }
}
