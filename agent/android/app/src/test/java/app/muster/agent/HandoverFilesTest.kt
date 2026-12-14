package app.muster.agent

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Atomic persistence for the hands-free enrollment handover files.
 *
 * `enroll-request` is the one file whose loss strands a vouched certificate,
 * because the pairing code is spent the instant the server accepts it.
 */
class HandoverFilesTest {

    private fun tempDir(): File = Files.createTempDirectory("handover-files").toFile()

    @Test
    fun rememberRequestWritesAtomicallyAndLeavesNoStageFile() {
        val dir = tempDir()
        val files = HandoverFiles(dir)

        files.rememberRequest("req-atomic-1")

        assertEquals("req-atomic-1", files.requestId())
        assertEquals("req-atomic-1", File(dir, "enroll-request").readText())
        assertFalse(File(dir, "enroll-request.incoming").exists())
    }

    @Test
    fun failedStagingPreservesExistingRequestAndReportsErrorWithoutThrowing() {
        val dir = tempDir()
        File(dir, "enroll-request").writeText("req-original")
        // A directory at the stage path forces StagedWrite.replace() to fail.
        File(dir, "enroll-request.incoming").mkdirs()
        val errors = mutableListOf<String>()
        val files = HandoverFiles(dir, onError = { msg, _ -> errors.add(msg) })

        files.rememberRequest("req-replacement")

        assertEquals("req-original", files.requestId())
        assertEquals(1, errors.size)
        assertTrue(errors.single().contains("enroll-request"))
    }

    @Test
    fun pairingCodeAndForgetPreserveExactFilenames() {
        val dir = tempDir()
        File(dir, "pairing-code").writeText("scanned-code-123")
        val files = HandoverFiles(dir)

        assertEquals("scanned-code-123", files.pairingCode())
        files.rememberRequest("req-2")
        assertEquals("req-2", files.requestId())

        files.forget()

        assertNull(files.pairingCode())
        assertNull(files.requestId())
        assertFalse(File(dir, "pairing-code").exists())
        assertFalse(File(dir, "enroll-request").exists())
    }
}
