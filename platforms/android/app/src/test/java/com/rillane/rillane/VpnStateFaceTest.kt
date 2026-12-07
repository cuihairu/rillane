package com.rillane.rillane

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

/** Pins the VPN state-face semantics the UI branches on (HomeFragment.renderState). */
class VpnStateFaceTest {
    @Test
    fun revokedIsADistinctStateNotAnAliasOfDisconnected() {
        // REVOKED = authorization withdrawn by the system; the UI renders a dedicated
        // color/label for it — collapsing into DISCONNECTED would hide the consent loss
        assertNotEquals(VpnState.REVOKED, VpnState.DISCONNECTED)
        assertEquals(5, VpnState.values().size)
    }

    @Test
    fun snapshotEqualityCoversAllCarriedFields() {
        assertEquals(
            VpnSnapshot(VpnState.CONNECTED, "wifi", "test"),
            VpnSnapshot(VpnState.CONNECTED, "wifi", "test"),
        )
        assertNotEquals(
            VpnSnapshot(VpnState.CONNECTED, "wifi", null),
            VpnSnapshot(VpnState.CONNECTED, "wifi", "test"),
        )
    }
}
