package app.muster.agent

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Single-flight behavior for hands-free enrollment across activity recreations.
 *
 * A screen rotation during Setup Wizard used to spawn a second executor, post
 * the single-use pairing code twice, and delete `enroll-request` on HTTP 409.
 * These tests pin the process-scoped coordinator without needing Android.
 */
class HandsFreeSessionTest {

    private class ManualExecutor : java.util.concurrent.Executor {
        val pending = mutableListOf<Runnable>()
        override fun execute(command: Runnable) {
            pending.add(command)
        }
        fun drainOne() {
            pending.removeAt(0).run()
        }
    }

    @Test
    fun reattachingListenerReusesSingleRunAndDeliversToLatestActivity() {
        var clock = 1_000L
        val executor = ManualExecutor()
        val session = HandsFreeSession(executor = executor, now = { clock })
        val adoptCalls = AtomicInteger(0)
        val runCalls = AtomicInteger(0)
        val firstOutcomes = mutableListOf<String>()
        val secondOutcomes = mutableListOf<String>()

        val first = session.attachOrStart(
            adopt = { adoptCalls.incrementAndGet(); true },
            run = { _, _ -> runCalls.incrementAndGet(); "Enrolled" },
            onComplete = { firstOutcomes.add(it) },
        )
        assertTrue(first is HandsFreeSession.Attachment.Started)
        assertEquals(90_000L, (first as HandsFreeSession.Attachment.Started).remainingMillis)

        clock = 26_000L
        val second = session.attachOrStart(
            adopt = { adoptCalls.incrementAndGet(); true },
            run = { _, _ -> runCalls.incrementAndGet(); "ShouldNotRun" },
            onComplete = { secondOutcomes.add(it) },
        )
        assertTrue(second is HandsFreeSession.Attachment.Reattached)
        assertEquals(65_000L, (second as HandsFreeSession.Attachment.Reattached).remainingMillis)

        executor.drainOne()

        assertEquals(1, adoptCalls.get())
        assertEquals(1, runCalls.get())
        assertTrue(firstOutcomes.isEmpty())
        assertEquals(listOf("Enrolled"), secondOutcomes)
    }

    @Test
    fun concurrentTriggersStartOnlyOneEnrollmentRun() {
        val pool = Executors.newSingleThreadExecutor()
        try {
            val session = HandsFreeSession(executor = pool)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val startGate = CountDownLatch(1)
            val adoptCalls = AtomicInteger(0)
            val postCalls = AtomicInteger(0)
            val delivered = CountDownLatch(1)
            val winnerOutcome = AtomicReference<String>()

            val callers = (1..4).map {
                Thread {
                    startGate.await(5, TimeUnit.SECONDS)
                    session.attachOrStart(
                        adopt = { adoptCalls.incrementAndGet(); true },
                        run = { _, _ ->
                            postCalls.incrementAndGet()
                            entered.countDown()
                            release.await(5, TimeUnit.SECONDS)
                            "Enrolled"
                        },
                        onComplete = {
                            winnerOutcome.set(it)
                            delivered.countDown()
                        },
                    )
                }.apply { start() }
            }

            startGate.countDown()
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            callers.forEach { it.join(5_000) }
            release.countDown()

            assertTrue(delivered.await(5, TimeUnit.SECONDS))
            assertEquals(1, adoptCalls.get())
            assertEquals(1, postCalls.get())
            assertEquals("Enrolled", winnerOutcome.get())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun outcomeSettlingWhileDetachedIsDeliveredToNextReattachedActivity() {
        val executor = ManualExecutor()
        val session = HandsFreeSession(executor = executor)
        val firstOutcomes = mutableListOf<String>()

        val first = session.attachOrStart(
            adopt = { true },
            run = { _, _ -> "Enrolled" },
            onComplete = { firstOutcomes.add(it) },
        ) as HandsFreeSession.Attachment.Started

        first.handle.detach()
        executor.drainOne()
        assertTrue(firstOutcomes.isEmpty())

        val adoptCalls = AtomicInteger(0)
        val second = session.attachOrStart(
            adopt = { adoptCalls.incrementAndGet(); true },
            run = { _, _ -> "SecondRun" },
            onComplete = {},
        )
        assertEquals(HandsFreeSession.Attachment.Completed("Enrolled"), second)
        assertEquals(0, adoptCalls.get())
    }

    @Test
    fun staleDetachDoesNotClearNewerListener() {
        val executor = ManualExecutor()
        val session = HandsFreeSession(executor = executor)
        val secondOutcomes = mutableListOf<String>()

        val first = session.attachOrStart(
            adopt = { true },
            run = { _, _ -> "Enrolled" },
            onComplete = {},
        ) as HandsFreeSession.Attachment.Started
        session.attachOrStart(
            adopt = { true },
            run = { _, _ -> "Unused" },
            onComplete = { secondOutcomes.add(it) },
        )

        first.handle.detach()
        executor.drainOne()

        assertEquals(listOf("Enrolled"), secondOutcomes)
    }

    @Test
    fun cancelSignalsCooperativelyWithoutInterruptingWorker() {
        val pool = Executors.newSingleThreadExecutor()
        try {
            val session = HandsFreeSession(executor = pool)
            val entered = CountDownLatch(1)
            val allowExit = CountDownLatch(1)
            val finished = CountDownLatch(1)
            val sawCancelled = AtomicBoolean(false)
            val wasInterrupted = AtomicBoolean(false)
            val delivered = AtomicBoolean(false)

            session.attachOrStart(
                adopt = { true },
                run = { _, isCancelled ->
                    entered.countDown()
                    allowExit.await(5, TimeUnit.SECONDS)
                    sawCancelled.set(isCancelled())
                    wasInterrupted.set(Thread.currentThread().isInterrupted)
                    finished.countDown()
                    "Retry"
                },
                onComplete = { delivered.set(true) },
            )

            assertTrue(entered.await(5, TimeUnit.SECONDS))
            session.cancel()
            allowExit.countDown()

            assertTrue(finished.await(5, TimeUnit.SECONDS))
            assertTrue(sawCancelled.get())
            assertFalse(wasInterrupted.get())
            assertFalse(delivered.get())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun workerThrowableIsCapturedAndResetsSession() {
        val executor = ManualExecutor()
        val session = HandsFreeSession(executor = executor)
        val outcomes = mutableListOf<String>()
        val errors = mutableListOf<Throwable>()

        session.attachOrStart(
            adopt = { true },
            run = { _, _ -> throw AssertionError("simulated error") },
            onComplete = { outcomes.add(it) },
            onError = { errors.add(it) },
        )
        executor.drainOne()

        assertEquals(listOf("failed: AssertionError"), outcomes)
        assertEquals(1, errors.size)

        val next = session.attachOrStart(
            adopt = { false },
            run = { _, _ -> "Unused" },
            onComplete = {},
        )
        assertEquals(HandsFreeSession.Attachment.NotAdopted, next)
    }
}
