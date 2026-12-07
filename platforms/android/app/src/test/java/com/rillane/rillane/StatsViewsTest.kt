package com.rillane.rillane

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM unit tests for the usage-panel formatting face (RIL-162 CI leg: no
 * device, no native library). The absent-fields-never-fall-back-to-0 rule is
 * the documented HomeFragment contract and stays pinned here.
 */
class StatsViewsTest {
    @Test
    fun fullPayloadRendersEveryField() {
        val text = StatsViews.formatStats(
            """{"uptime_seconds":3725,"active_connections":3,"total_connections":12,""" +
                """"bytes_uploaded":1073741824,"bytes_downloaded":1536,"error_count":0}""",
        )!!
        assertTrue(text.contains("运行 1:02:05"))
        assertTrue(text.contains("活动连接 3 / 总计 12"))
        // decimal separator is locale-dependent at runtime; accept either form
        assertTrue(Regex("上行 1[.,]0 GiB").containsMatchIn(text))
        assertTrue(Regex("下行 1[.,]5 KiB").containsMatchIn(text))
        assertTrue(text.contains("错误 0"))
    }

    @Test
    fun absentFieldsRenderUnknownPlaceholderNotZero() {
        val text = StatsViews.formatStats("{}")!!
        assertTrue(text.contains("运行 未知"))
        assertTrue(text.contains("活动连接 未知 / 总计 未知"))
        assertTrue(text.contains("上行 未知"))
        assertTrue(text.contains("下行 未知"))
        assertTrue(text.contains("错误 未知"))
        // an explicit zero is real data and must render as 0, unlike absent fields
        val zero = StatsViews.formatStats("""{"error_count":0}""")!!
        assertTrue(zero.contains("错误 0"))
    }

    @Test
    fun malformedPayloadReturnsNullForNoDataFallback() {
        assertNull(StatsViews.formatStats("not-json"))
        assertNull(StatsViews.formatStats(""))
    }

    @Test
    fun byteFormattingWalksTheUnitTiers() {
        assertEquals("0 B", StatsViews.formatBytes(0))
        assertEquals("1023 B", StatsViews.formatBytes(1023))
        assertTrue(Regex("^1[.,]0 KiB$").matches(StatsViews.formatBytes(1024)))
        assertTrue(Regex("^1[.,]5 MiB$").matches(StatsViews.formatBytes(1572864)))
        assertTrue(Regex("^2[.,]0 GiB$").matches(StatsViews.formatBytes(2147483648)))
        assertEquals("未知", StatsViews.formatBytes(-1))
    }
}
