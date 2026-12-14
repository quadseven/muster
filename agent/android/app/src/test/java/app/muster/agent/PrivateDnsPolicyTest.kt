package app.muster.agent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PrivateDnsPolicyTest {

    private fun read(text: String?) = PrivateDnsPolicy.read(text)

    // ---- reading the file -------------------------------------------------

    @Test
    fun aHostLineNamesTheProviderHostname() {
        assertEquals(PrivateDnsPolicy.Desired.Host("dns.provider.example"), read("host dns.provider.example\n"))
    }

    @Test
    fun commentsBlankLinesAndCaseAreIgnored() {
        val text = "# the filtering resolver\n\nHOST   DNS.Provider.example   # trailing\n"
        assertEquals(PrivateDnsPolicy.Desired.Host("dns.provider.example"), read(text))
    }

    @Test
    fun offHandsTheSettingBackToAutomatic() {
        assertEquals(PrivateDnsPolicy.Desired.Off, read("off\n"))
    }

    @Test
    fun anAbsentOrEmptyFileAsksForNothing() {
        assertEquals(PrivateDnsPolicy.Desired.Unset, read(null))
        assertEquals(PrivateDnsPolicy.Desired.Unset, read(""))
        assertEquals(PrivateDnsPolicy.Desired.Unset, read("# only a comment\n"))
    }

    @Test
    fun anInvalidHostnameIsRefusedAndNamesNoValue() {
        for (bad in listOf(
            "host",
            "host -dns.provider.example",
            "host dns..provider.example",
            "host dns.provider.example.",
            "host localhost",
            "host dns_x.provider.example",
            "host https://dns.provider.example",
            "host 192.0.2.1",
            "host " + "a".repeat(64) + ".provider.example",
            "host dns.provider.example extra",
        )) {
            val desired = read(bad)
            assertTrue("$bad must be refused", desired is PrivateDnsPolicy.Desired.Refused)
        }
    }

    @Test
    fun anUnknownInstructionOrTwoInstructionsAreRefused() {
        assertTrue(read("strict dns.provider.example") is PrivateDnsPolicy.Desired.Refused)
        assertTrue(read("host dns.provider.example\noff\n") is PrivateDnsPolicy.Desired.Refused)
    }

    // ---- planning ---------------------------------------------------------

    @Test
    fun aHostAlreadyInForceChangesNothing() {
        val plan = PrivateDnsPolicy.plan(
            PrivateDnsPolicy.Desired.Host("dns.provider.example"),
            mode = PrivateDnsPolicy.MODE_PROVIDER_HOSTNAME,
            host = "dns.provider.example",
        )
        assertNull(plan)
    }

    @Test
    fun aDifferentHostOrModeIsSetAgain() {
        val want = PrivateDnsPolicy.Desired.Host("dns.provider.example")
        assertEquals(
            PrivateDnsPolicy.Action.SetHost("dns.provider.example"),
            PrivateDnsPolicy.plan(want, PrivateDnsPolicy.MODE_OPPORTUNISTIC, null),
        )
        assertEquals(
            PrivateDnsPolicy.Action.SetHost("dns.provider.example"),
            PrivateDnsPolicy.plan(want, PrivateDnsPolicy.MODE_PROVIDER_HOSTNAME, "other.provider.example"),
        )
    }

    @Test
    fun offIsAppliedOnlyWhenAHostnameIsInForce() {
        assertEquals(
            PrivateDnsPolicy.Action.SetOpportunistic,
            PrivateDnsPolicy.plan(PrivateDnsPolicy.Desired.Off, PrivateDnsPolicy.MODE_PROVIDER_HOSTNAME, "dns.provider.example"),
        )
        assertNull(PrivateDnsPolicy.plan(PrivateDnsPolicy.Desired.Off, PrivateDnsPolicy.MODE_OPPORTUNISTIC, null))
    }

    @Test
    fun unsetAndRefusedNeverTouchTheDevice() {
        assertNull(PrivateDnsPolicy.plan(PrivateDnsPolicy.Desired.Unset, PrivateDnsPolicy.MODE_OFF, null))
        assertNull(
            PrivateDnsPolicy.plan(
                PrivateDnsPolicy.Desired.Refused("x"), PrivateDnsPolicy.MODE_PROVIDER_HOSTNAME, "dns.provider.example",
            ),
        )
    }

    @Test
    fun theLockIsWantedOnlyWhileAHostIsManaged() {
        assertTrue(PrivateDnsPolicy.wantsLock(PrivateDnsPolicy.Desired.Host("dns.provider.example")))
        assertTrue(!PrivateDnsPolicy.wantsLock(PrivateDnsPolicy.Desired.Off))
        assertTrue(!PrivateDnsPolicy.wantsLock(PrivateDnsPolicy.Desired.Unset))
    }

    @Test
    fun aSetErrorIsNamedForTheReport() {
        assertEquals("no error", PrivateDnsPolicy.describeResult(0))
        assertEquals("host not serving DNS over TLS", PrivateDnsPolicy.describeResult(1))
        assertEquals("the platform failed to set it", PrivateDnsPolicy.describeResult(2))
        assertEquals("unknown result 9", PrivateDnsPolicy.describeResult(9))
    }

    @Test
    fun withdrawalUsesDesiredOffToRestoreOpportunisticAndDropLock() {
        assertEquals(
            PrivateDnsPolicy.Action.SetOpportunistic,
            PrivateDnsPolicy.plan(
                PrivateDnsPolicy.Desired.Off,
                mode = PrivateDnsPolicy.MODE_PROVIDER_HOSTNAME,
                host = "dns.provider.example",
            ),
        )
        assertNull(
            PrivateDnsPolicy.plan(
                PrivateDnsPolicy.Desired.Off,
                mode = PrivateDnsPolicy.MODE_OPPORTUNISTIC,
                host = null,
            ),
        )
        assertTrue(!PrivateDnsPolicy.wantsLock(PrivateDnsPolicy.Desired.Off))
    }
}
