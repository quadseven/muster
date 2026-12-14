package app.muster.agent

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption

/**
 * Replace a file by writing a unique stage file beside it, syncing its bytes
 * to disk, renaming it into place, and syncing the parent directory.
 *
 * A rename within one filesystem is atomic, so a reader gets the old file or
 * the new one and never half of either. Using a unique temp file prevents
 * concurrent writers from colliding on a shared stage path, and syncing both
 * the file descriptor and the parent directory keeps the replacement durable
 * across power loss.
 *
 * Throws rather than returning false: the caller of an identity write has to
 * know it did not land, and the previous file is still in place when it does.
 */
object StagedWrite {
    fun replace(target: File, content: String) {
        val parent = target.absoluteFile.parentFile
            ?: throw IOException("could not stage ${target.name}: target has no parent directory")
        val staged = try {
            File.createTempFile(".${target.name}.staged-", ".tmp", parent)
        } catch (e: IOException) {
            throw IOException("could not stage ${target.name}", e)
        }
        var renamed = false
        try {
            FileOutputStream(staged).use { out ->
                out.write(content.toByteArray(Charsets.UTF_8))
                out.fd.sync()
            }
            if (!staged.renameTo(target)) {
                throw IOException(
                    "could not replace ${target.name}; it still holds the previous contents"
                )
            }
            renamed = true
            syncDirectory(parent)
        } catch (e: IOException) {
            if (!renamed) staged.delete()
            throw e
        } catch (t: Throwable) {
            if (!renamed) staged.delete()
            throw t
        }
    }

    private fun syncDirectory(dir: File) {
        FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { channel ->
            channel.force(true)
        }
    }
}
