package app.muster.agent

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-JVM tests for handover persistence, exact on-disk filenames, and
 * IOException-safe readers.
 */
class HandoverDirectoryTest {

    private fun tempDir(): File = Files.createTempDirectory("handover-dir").toFile()

    @Test
    fun rememberRequestWritesAtomicallyAndLeavesNoStageFiles() {
        val dir = tempDir()
        try {
            val files = HandoverDirectory(dir)

            files.rememberRequest("req-atomic-1")

            assertEquals("req-atomic-1", files.requestId())
            assertEquals("req-atomic-1", File(dir, HandoverDirectory.REQUEST_ID).readText())
            assertEquals(listOf(HandoverDirectory.REQUEST_ID), dir.listFiles()?.map { it.name })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun failedStagingPreservesExistingRequestAndReportsErrorWithoutThrowing() {
        val dir = tempDir()
        try {
            File(dir, HandoverDirectory.REQUEST_ID).writeText("req-original")
            val errors = mutableListOf<String>()
            val files = HandoverDirectory(dir, onError = { msg, _ -> errors.add(msg) })

            assertTrue("test requires non-root read-only directory support", dir.setWritable(false))
            try {
                files.rememberRequest("req-replacement")
            } finally {
                dir.setWritable(true)
            }

            assertEquals("req-original", files.requestId())
            assertEquals(1, errors.size)
            assertTrue(errors.single().contains(HandoverDirectory.REQUEST_ID))
            assertEquals(listOf(HandoverDirectory.REQUEST_ID), dir.listFiles()?.map { it.name })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun pairingCodeServerUrlAndForgetPreserveExactFilenames() {
        val dir = tempDir()
        try {
            File(dir, "pairing-code").writeText("scanned-code-123")
            File(dir, "server-url").writeText("https://muster.example.invalid\n")
            val files = HandoverDirectory(dir)

            assertEquals("scanned-code-123", files.pairingCode())
            assertEquals("https://muster.example.invalid", files.serverUrl())
            files.rememberRequest("req-2")
            assertEquals("req-2", files.requestId())

            files.forget()

            assertNull(files.pairingCode())
            assertNull(files.requestId())
            assertFalse(File(dir, "pairing-code").exists())
            assertFalse(File(dir, "enroll-request").exists())
            // forget() drops one-shot handover secrets but keeps server-url intact.
            assertEquals("https://muster.example.invalid", files.serverUrl())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun unreadableHandoverFilesReturnNullInsteadOfThrowingIOException() {
        val dir = tempDir()
        val pairingFile = File(dir, HandoverDirectory.PAIRING_CODE).apply { writeText("code-123") }
        val requestFile = File(dir, HandoverDirectory.REQUEST_ID).apply { writeText("req-123") }
        val serverFile = File(dir, HandoverDirectory.SERVER_URL).apply {
            writeText("https://muster.example.invalid")
        }
        val warnings = mutableListOf<String>()
        val files = HandoverDirectory(dir, onWarn = { warnings.add(it) })
        try {
            assertTrue(pairingFile.setReadable(false))
            assertTrue(requestFile.setReadable(false))
            assertTrue(serverFile.setReadable(false))

            assertNull(files.pairingCode())
            assertNull(files.requestId())
            assertNull(files.serverUrl())
            assertEquals(
                listOf(
                    "could not read ${HandoverDirectory.PAIRING_CODE}: FileNotFoundException",
                    "could not read ${HandoverDirectory.REQUEST_ID}: FileNotFoundException",
                    "could not read ${HandoverDirectory.SERVER_URL}: FileNotFoundException",
                ),
                warnings,
            )
        } finally {
            pairingFile.setReadable(true)
            requestFile.setReadable(true)
            serverFile.setReadable(true)
            dir.deleteRecursively()
        }
    }
}
