package com.rillane.rillane

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM unit tests for the subscription import preview face (RIL-164 segment
 * one: no device, no native library — the envelope JSON is exactly what the
 * Rust C ABI emits, pinned from the FFI unit tests on the Rust side).
 */
class SubscriptionPreviewTest {
    @Test
    fun parsesCleanEnvelopeWithRows() {
        val p = SubscriptionPreviews.parse(
            """{"schema_version":1,"detected":"clash","node_count":2,""" +
                """"egress":[{"name":"jp-01","type":"shadowsocks"},{"name":"edge-a","type":"socks5"}],""" +
                """"error":null,"message":null}""",
        )!!
        assertTrue(p.ok)
        assertNull(p.errorCode)
        assertNull(p.errorMessage)
        assertEquals("clash", p.detected)
        assertEquals(2, p.nodeCount)
        assertEquals(listOf("jp-01" to "shadowsocks", "edge-a" to "socks5"), p.rows.map { it.name to it.type })
    }

    @Test
    fun parsesInBandFailureEnvelope() {
        val p = SubscriptionPreviews.parse(
            """{"schema_version":1,"detected":null,"node_count":0,"egress":[],""" +
                """"error":"subscription.parse.failed","message":"strict import rejected a lossy conversion"}""",
        )!!
        assertTrue(!p.ok)
        assertEquals("subscription.parse.failed", p.errorCode)
        assertEquals("strict import rejected a lossy conversion", p.errorMessage)
        assertNull(p.detected)
        assertEquals(0, p.nodeCount)
        assertTrue(p.rows.isEmpty())
    }

    @Test
    fun detectedJsonNullDoesNotLeakTheStringNull() {
        // optString would coerce JSON null to the string "null"; the isNull
        // guard in the face must keep detected null instead
        val p = SubscriptionPreviews.parse(
            """{"schema_version":1,"detected":null,"node_count":0,"egress":[],""" +
                """"error":"subscription.parse.failed","message":"custom format does not support automatic conversion yet; configure it manually"}""",
        )!!
        assertNull(p.detected)
    }

    @Test
    fun malformedPayloadFailsSoft() {
        assertNull(SubscriptionPreviews.parse("not json at all"))
        assertNull(SubscriptionPreviews.parse("""{"schema_version""""))
    }

    @Test
    fun rowsSurviveMixedItemShapes() {
        val p = SubscriptionPreviews.parse(
            """{"schema_version":1,"detected":"v2ray","node_count":1,""" +
                """"egress":[{"name":"keep","type":"socks5"},"not-an-object"],""" +
                """"error":null,"message":null}""",
        )
        assertNotNull(p)
        assertEquals(1, p!!.rows.size)
        assertEquals("keep", p.rows[0].name)
    }
}
