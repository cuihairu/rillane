package com.rillane.rillane

/**
 * Pure JVM face mapping the import preview to the import-sheet display copy
 * (RIL-164 segment two; extracted so the CI unit-test leg pins the
 * user-visible strings without a device or the native library — no Android
 * imports, StatsViews pattern).
 *
 * Honest states: a null preview (schema drift / not an envelope) still gets a
 * named "preview unavailable" line; a failed parse shows the stable code plus
 * the converter reason (under RIL-093 strict import that reason is the
 * complete loss list, so it must not be truncated away).
 */
object SubscriptionPreviewUi {
    // i18n-keep: all copy assembled here is user-visible import-sheet text

    /** Sheet headline; a null preview renders the unavailable line, never blank */
    fun title(preview: SubscriptionPreview?): String = when {
        preview == null -> "预览不可用（返回的不是合法预览结果）"
        !preview.ok -> "解析失败"
        else -> "检测到 ${preview.detected ?: "未知格式"}：${preview.nodeCount} 个节点"
    }

    /** Node-row meta line: the normalized egress type; absent type = 未知类型 */
    fun rowMeta(row: SubscriptionPreviewRow): String = row.type.ifEmpty { "未知类型" }

    /** Failure detail (stable code + reason, e.g. the strict-import loss list); null when parsed */
    fun errorText(preview: SubscriptionPreview?): String? = when {
        preview == null || preview.ok -> null
        else -> buildString {
            append(preview.errorCode ?: "subscription.parse.failed")
            if (!preview.errorMessage.isNullOrEmpty()) {
                append("\n").append(preview.errorMessage)
            }
        }
    }

    /** Status line for an empty-but-valid preview (parsed, zero nodes) */
    fun emptyResultText(preview: SubscriptionPreview?): String? =
        if (preview != null && preview.ok && preview.rows.isEmpty()) "未解析出节点" else null
}
