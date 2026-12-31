package app.muster.agent

import java.io.File
import java.io.FileOutputStream
import java.io.FilterOutputStream
import java.io.IOException
import java.io.OutputStream

/**
 * What came of an asset before its download broke (muster#416).
 *
 * NAMED BY THE DIGEST THE POLICY EXPECTS, so a part of another build can never
 * be taken for a part of this one. Nothing here is trusted: `AssetClient`
 * checks the whole file against that digest before anybody gets the bytes.
 */
class AssetParts(
    private val dir: File,
    private val maxBytes: Int = AssetCeiling.MAX_BYTES,
) {

    /**
     * This device declined the bytes. Not an `IOException`, because the callers
     * read those as the network, and this is not the network.
     */
    class Declined(val status: Int, val why: String) : RuntimeException(why)

    private fun file(digest: String) = File(dir, digest.lowercase())

    /** How many bytes are kept, and so the number of the first one missing. */
    fun size(digest: String): Int = file(digest).length().toInt()

    fun read(digest: String): ByteArray =
        file(digest).takeIf { it.isFile }?.readBytes() ?: ByteArray(0)

    fun drop(digest: String) {
        file(digest).delete()
    }

    /** Remove the part of every asset the policy no longer names. */
    fun keepOnly(digests: Set<String>) {
        val named = digests.map { it.lowercase() }.toSet()
        dir.listFiles()?.filter { it.name !in named }?.forEach { it.delete() }
    }

    /**
     * Where the bytes of an answer go, from byte [start] of the file on.
     *
     * An answer from zero replaces what was kept: a server that does not know
     * about parts always sends the whole file. Each write reaches the file at
     * once, so a process that is killed keeps its part too.
     */
    fun writer(digest: String, start: Int): OutputStream {
        if (start != 0 && start != size(digest)) {
            throw Declined(BAD_GATEWAY, "the answer starts at another byte than the one asked for")
        }
        val out = storing {
            dir.mkdirs()
            FileOutputStream(file(digest), start != 0)
        }
        return Bounded(out, maxBytes - start)
    }

    private inner class Bounded(out: OutputStream, private var room: Int) : FilterOutputStream(out) {
        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len > room) {
                throw Declined(
                    TOO_LARGE, "asset is larger than this device will hold ($maxBytes bytes)"
                )
            }
            storing { out.write(b, off, len) }
            room -= len
        }
    }

    private fun <T> storing(write: () -> T): T = try {
        write()
    } catch (_: IOException) {
        throw Declined(NO_ROOM, "this device could not store the asset")
    }

    private companion object {
        // Said by the DEVICE, not statuses muster sent: they are how "I
        // stopped" reaches the caller as a refusal.
        const val TOO_LARGE = 413
        const val BAD_GATEWAY = 502
        const val NO_ROOM = 507
    }
}
