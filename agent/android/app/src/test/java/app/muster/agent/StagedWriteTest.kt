package app.muster.agent

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Pure-JVM tests for durable atomic file replacement via `StagedWrite`.
 *
 * A certificate or handover file written in place and cut off part way can
 * strand a device. Staged replacement with unique temp files and disk sync
 * ensures failures leave the previous file intact and concurrent writers do
 * not collide.
 */
class StagedWriteTest {

    private fun dir(): File = Files.createTempDirectory("staged-write").toFile()

    @Test
    fun aSuccessfulWriteReplacesTheFileAndLeavesNoStage() {
        val dir = dir()
        try {
            val target = File(dir, "device.crt").apply { writeText("OLD") }

            StagedWrite.replace(target, "NEW")

            assertEquals("NEW", target.readText())
            assertEquals(listOf("device.crt"), dir.listFiles()?.map { it.name })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun aFailedStageLeavesTheOldFileReadableAndLeavesNoTempFiles() {
        val dir = dir()
        val target = File(dir, "device.crt").apply { writeText("OLD") }
        try {
            assertTrue("test requires non-root read-only directory support", dir.setWritable(false))
            try {
                StagedWrite.replace(target, "NEW")
                fail("a stage that could not be created must throw IOException")
            } catch (_: IOException) {
            }
        } finally {
            dir.setWritable(true)
        }

        try {
            assertEquals("OLD", target.readText())
            assertEquals(listOf("device.crt"), dir.listFiles()?.map { it.name })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun aFailedRenameOverDirectoryCleansUpItsUniqueTempFile() {
        val dir = dir()
        try {
            // Replacing a directory with a regular file fails renameTo() on POSIX.
            val target = File(dir, "device.crt").apply { mkdirs() }

            try {
                StagedWrite.replace(target, "NEW")
                fail("a failed rename must throw IOException")
            } catch (_: IOException) {
            }

            assertTrue(target.isDirectory)
            assertEquals(listOf("device.crt"), dir.listFiles()?.map { it.name })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun aFirstWriteNeedsNoPreviousFile() {
        val dir = dir()
        try {
            val target = File(dir, "device.crt")

            StagedWrite.replace(target, "FIRST")

            assertEquals("FIRST", target.readText())
            assertEquals(listOf("device.crt"), dir.listFiles()?.map { it.name })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun concurrentStagedWritesDoNotCollideOrLeaveTempFiles() {
        val dir = dir()
        val target = File(dir, "config.txt")
        val threads = 8
        val iterations = 15
        val validPayloads = (0 until threads).flatMap { t ->
            (0 until iterations).map { i -> "writer-$t-iteration-$i" }
        }.toSet()
        val start = CountDownLatch(1)
        val failure = AtomicReference<Throwable?>(null)
        val pool = Executors.newFixedThreadPool(threads)
        try {
            val futures = (0 until threads).map { t ->
                pool.submit {
                    start.await()
                    try {
                        for (i in 0 until iterations) {
                            StagedWrite.replace(target, "writer-$t-iteration-$i")
                        }
                    } catch (e: Throwable) {
                        failure.compareAndSet(null, e)
                    }
                }
            }
            start.countDown()
            futures.forEach { it.get() }
            failure.get()?.let { throw AssertionError("concurrent staged write failed", it) }

            assertTrue(target.isFile)
            assertTrue(
                "final content must be a complete payload",
                target.readText() in validPayloads,
            )
            assertEquals(listOf("config.txt"), dir.listFiles()?.map { it.name })
        } finally {
            pool.shutdownNow()
            dir.deleteRecursively()
        }
    }
}
