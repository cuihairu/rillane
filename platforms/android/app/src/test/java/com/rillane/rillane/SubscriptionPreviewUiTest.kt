package com.rillane.rillane

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM unit tests for the import-sheet copy face (RIL-164 segment two: no
 * device, no native library — pins the user-visible strings assembled from
 * the preview envelope).
 */
class SubscriptionPreviewUiTest {
    private fun okPreview(): SubscriptionPreview = SubscriptionPreview(
        detected = "clash",
        nodeCount = 2,
        rows = listOf(
            SubscriptionPreviewRow("jp-01", "shadowsocks"),
            SubscriptionPreviewRow("edge-a", "socks5"),
        ),
        errorCode = null,
        errorMessage = null,
    )

    private fun failedPreview(): SubscriptionPreview = SubscriptionPreview(
        detected = null,
        nodeCount = 0,
        rows = emptyList(),
        errorCode = "subscription.parse.failed",
        errorMessage = "strict import rejected a lossy conversion:\n- unsupported type",
    )

    @Test
    fun okPreviewHeadlineCarriesDetectedTypeAndCount() {
        assertEquals("检测到 clash：2 个节点", SubscriptionPreviewUi.title(okPreview()))
    }

    @Test
    fun failedPreviewHeadlineIsParseFailure() {
        assertEquals("解析失败", SubscriptionPreviewUi.title(failedPreview()))
    }

    @Test
    fun nullPreviewRendersUnavailableNeverBlank() {
        assertEquals("预览不可用（返回的不是合法预览结果）", SubscriptionPreviewUi.title(null))
    }

    @Test
    fun okPreviewWithNullDetectedUsesUnknownFormat() {
        val p = okPreview().copy(detected = null)
        assertEquals("检测到 未知格式：2 个节点", SubscriptionPreviewUi.title(p))
    }

    @Test
    fun errorTextCarriesCodeAndFullReason() {
        val text = SubscriptionPreviewUi.errorText(failedPreview())!!
        assertTrue(text.startsWith("subscription.parse.failed"))
        // the strict-mode loss list must survive intact — truncation hides failures
        assertTrue(text.contains("strict import rejected a lossy conversion:\n- unsupported type"))
    }

    @Test
    fun errorTextIsNullWhenParsedOrPreviewMissing() {
        assertNull(SubscriptionPreviewUi.errorText(okPreview()))
        assertNull(SubscriptionPreviewUi.errorText(null))
    }

    @Test
    fun rowMetaFallsBackOnAbsentType() {
        assertEquals("shadowsocks", SubscriptionPreviewUi.rowMeta(SubscriptionPreviewRow("jp-01", "shadowsocks")))
        assertEquals("未知类型", SubscriptionPreviewUi.rowMeta(SubscriptionPreviewRow("mystery", "")))
    }

    @Test
    fun emptyResultOnlyForValidPreviewWithNoRows() {
        val parsedEmpty = okPreview().copy(rows = emptyList(), nodeCount = 0)
        assertEquals("未解析出节点", SubscriptionPreviewUi.emptyResultText(parsedEmpty))
        assertNull(SubscriptionPreviewUi.emptyResultText(okPreview()))
        assertNull(SubscriptionPreviewUi.emptyResultText(failedPreview()))
        assertNull(SubscriptionPreviewUi.emptyResultText(null))
    }
}
