package app.muster.agent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class PolicyWithdrawalPolicyTest {

    @Test
    fun rollbackCapableSetMatchesExactFourPolicies() {
        assertEquals(
            setOf("restrictions", "telephony", "private-dns", "visible-apps"),
            PolicyWithdrawalPolicy.ROLLBACK_CAPABLE,
        )
        assertTrue(PolicyWithdrawalPolicy.isRollbackCapable("restrictions"))
        assertTrue(PolicyWithdrawalPolicy.isRollbackCapable("telephony"))
        assertTrue(PolicyWithdrawalPolicy.isRollbackCapable("private-dns"))
        assertTrue(PolicyWithdrawalPolicy.isRollbackCapable("visible-apps"))
    }

    @Test
    fun leaveAlonePoliciesAreNotRollbackCapable() {
        for (name in listOf("app-config", "wifi", "wallpaper", "install-apps", "wipe", "reboot", "system-update", "server-url")) {
            assertFalse("$name must not be rollback-capable", PolicyWithdrawalPolicy.isRollbackCapable(name))
            assertNull(PolicyWithdrawalPolicy.onConfigRemoved(name))
        }
    }

    @Test
    fun markerNamesAreRefusedOverTheWire() {
        for (policy in PolicyWithdrawalPolicy.ROLLBACK_CAPABLE) {
            val marker = PolicyWithdrawalPolicy.markerFileName(policy)
            assertFalse("$marker must not be in ConfigurationPolicy.MANAGED", marker in ConfigurationPolicy.MANAGED)
            val plan = ConfigurationPolicy.plan(
                served = mapOf(marker to "pending\n"),
                onDevice = emptyMap(),
                present = emptySet(),
            )
            assertTrue(plan.write.isEmpty())
            assertEquals(listOf(marker), plan.refused.map { it.name })
        }
    }

    @Test(expected = IllegalArgumentException::class)
    fun markerFileNameRejectsUnsupportedPolicy() {
        PolicyWithdrawalPolicy.markerFileName("app-config")
    }

    @Test
    fun parseClassifiesAbsentPendingSettledAndCorruptMarkers() {
        assertEquals(PolicyWithdrawalPolicy.State.NONE, PolicyWithdrawalPolicy.parse(null))
        assertEquals(PolicyWithdrawalPolicy.State.PENDING, PolicyWithdrawalPolicy.parse("pending\n"))
        assertEquals(PolicyWithdrawalPolicy.State.PENDING, PolicyWithdrawalPolicy.parse("  pending  "))
        assertEquals(PolicyWithdrawalPolicy.State.SETTLED, PolicyWithdrawalPolicy.parse("settled\n"))
        assertEquals(PolicyWithdrawalPolicy.State.PENDING, PolicyWithdrawalPolicy.parse(""))
        assertEquals(PolicyWithdrawalPolicy.State.PENDING, PolicyWithdrawalPolicy.parse("corrupt"))
    }

    @Test
    fun stateTransitionsRequireVerifiedSuccessToSettle() {
        assertEquals(PolicyWithdrawalPolicy.State.PENDING, PolicyWithdrawalPolicy.onConfigRemoved("restrictions"))
        assertEquals(
            PolicyWithdrawalPolicy.State.SETTLED,
            PolicyWithdrawalPolicy.afterRollback(PolicyWithdrawalPolicy.State.PENDING, succeeded = true),
        )
        assertEquals(
            PolicyWithdrawalPolicy.State.PENDING,
            PolicyWithdrawalPolicy.afterRollback(PolicyWithdrawalPolicy.State.PENDING, succeeded = false),
        )
        assertEquals(
            PolicyWithdrawalPolicy.State.SETTLED,
            PolicyWithdrawalPolicy.afterRollback(PolicyWithdrawalPolicy.State.SETTLED, succeeded = false),
        )
        assertEquals(
            PolicyWithdrawalPolicy.State.NONE,
            PolicyWithdrawalPolicy.afterRollback(PolicyWithdrawalPolicy.State.NONE, succeeded = true),
        )
    }

    @Test
    fun onlySettledWithdrawalIsQuietHealthy() {
        assertFalse(PolicyWithdrawalPolicy.isQuietHealthy(PolicyWithdrawalPolicy.State.NONE))
        assertFalse(PolicyWithdrawalPolicy.isQuietHealthy(PolicyWithdrawalPolicy.State.PENDING))
        assertTrue(PolicyWithdrawalPolicy.isQuietHealthy(PolicyWithdrawalPolicy.State.SETTLED))

        assertEquals(
            "nothing enforced - no restrictions file",
            PolicyWithdrawalPolicy.absentConcern(PolicyWithdrawalPolicy.State.NONE, "no restrictions file"),
        )
        assertEquals(
            "nothing enforced - rollback pending",
            PolicyWithdrawalPolicy.absentConcern(PolicyWithdrawalPolicy.State.PENDING, "rollback pending"),
        )
        assertNull(
            PolicyWithdrawalPolicy.absentConcern(PolicyWithdrawalPolicy.State.SETTLED, "no restrictions file"),
        )
    }

    @Test
    fun fileStorePersistsPendingSettledAndClearLifecycle() {
        val dir = Files.createTempDirectory("muster-withdrawal-test").toFile()
        try {
            val policy = "visible-apps"
            assertEquals(PolicyWithdrawalPolicy.State.NONE, PolicyWithdrawalPolicy.readState(dir, policy))

            PolicyWithdrawalPolicy.markPending(dir, policy)
            assertEquals(PolicyWithdrawalPolicy.State.PENDING, PolicyWithdrawalPolicy.readState(dir, policy))
            assertTrue(File(dir, ".withdrawal-visible-apps").isFile)

            PolicyWithdrawalPolicy.markSettled(dir, policy)
            assertEquals(PolicyWithdrawalPolicy.State.SETTLED, PolicyWithdrawalPolicy.readState(dir, policy))

            assertTrue(PolicyWithdrawalPolicy.clearMarker(dir, policy))
            assertEquals(PolicyWithdrawalPolicy.State.NONE, PolicyWithdrawalPolicy.readState(dir, policy))
            assertFalse(File(dir, ".withdrawal-visible-apps").exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun fileStoreIgnoresNonRollbackPolicies() {
        val dir = Files.createTempDirectory("muster-withdrawal-noop").toFile()
        try {
            PolicyWithdrawalPolicy.markPending(dir, "app-config")
            PolicyWithdrawalPolicy.markSettled(dir, "wifi")
            assertEquals(PolicyWithdrawalPolicy.State.NONE, PolicyWithdrawalPolicy.readState(dir, "app-config"))
            assertTrue(PolicyWithdrawalPolicy.clearMarker(dir, "wallpaper"))
            assertEquals(0, dir.listFiles()?.size ?: 0)
        } finally {
            dir.deleteRecursively()
        }
    }
}
