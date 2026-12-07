package com.rillane.rillane

import org.json.JSONObject

/**
 * Pure JVM face of the home usage panel (extracted from HomeFragment so the
 * CI unit-test leg can pin it without a device or the native library; no
 * Android imports — org.json only).
 *
 * Documented contract, kept behavior-identical from the HomeFragment
 * original: absent statsJson fields render the 未知 placeholder and never
 * fall back to 0; a malformed payload returns null so the caller can render
 * the no-data copy.
 */
object StatsViews {
    /** Usage panel text; null = malformed payload (caller shows the no-data copy) */
    fun formatStats(raw: String): String? = try {
        val o = JSONObject(raw)
        buildString {
            append("运行 ").append(formatUptime(o.optLong("uptime_seconds", -1)))
            append("\n活动连接 ").append(formatCount(o.optLong("active_connections", -1)))
            append(" / 总计 ").append(formatCount(o.optLong("total_connections", -1)))
            append("\n上行 ").append(formatBytes(o.optLong("bytes_uploaded", -1)))
            append("　下行 ").append(formatBytes(o.optLong("bytes_downloaded", -1)))
            append("\n错误 ").append(formatCount(o.optLong("error_count", -1)))
        }
    } catch (t: Throwable) {
        null
    }

    // i18n-keep: the labels and placeholders assembled here are user-visible usage copy
    private fun formatUptime(seconds: Long): String =
        if (seconds < 0) "未知" else "%d:%02d:%02d".format(seconds / 3600, (seconds % 3600) / 60, seconds % 60)

    private fun formatCount(v: Long): String = if (v < 0) "未知" else v.toString()

    fun formatBytes(v: Long): String = if (v < 0) "未知" else when {
        v >= 1 shl 30 -> "%.1f GiB".format(v.toDouble() / (1 shl 30))
        v >= 1 shl 20 -> "%.1f MiB".format(v.toDouble() / (1 shl 20))
        v >= 1 shl 10 -> "%.1f KiB".format(v.toDouble() / (1 shl 10))
        else -> "$v B"
    }
}
