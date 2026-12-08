package com.rillane.rillane

import org.json.JSONObject

/**
 * Pure JVM face of the on-demand node latency probe (RIL-164 segment five;
 * extracted so the CI unit-test leg pins it without a device or the native
 * library — no Android imports, org.json only, StatsViews pattern).
 *
 * The envelope comes from RillaneFfi.probeNodesJson (RIL-164 segment four):
 * `{schema_version, target, path, timeout_ms, node_count, ok_count,
 * results:[{name, ok, rtt_ms, error}]}`. A per-node failure is an ordinary
 * outcome (`ok=false` + a named error), and `rtt_ms` is then JSON null — it is
 * never coerced to 0 ("0 ms" would be fabricated data the probe face refuses
 * to produce). NULL from the FFI verb is reserved for ABI faults and is
 * handled at the call site, not here.
 */
data class NodeProbeRow(
    val name: String,
    val ok: Boolean,
    /** Measured round-trip in ms; null when the probe failed (never 0) */
    val rttMs: Long?,
    /** Stable failure code (probe.unavailable / probe.target.invalid[: ...]); null when ok */
    val error: String?,
)

data class NodeProbeReport(
    val target: String,
    val timeoutMs: Long,
    val nodeCount: Int,
    val okCount: Int,
    /** Per-node outcomes in probe order (serial, egress config order) */
    val rows: List<NodeProbeRow>,
)

object NodeProbes {
    /**
     * Parse the probe envelope. null = malformed envelope (not produced by the
     * current FFI face, kept defensive so a schema drift fails soft at the call
     * site instead of crashing the sheet).
     */
    fun parse(raw: String): NodeProbeReport? = try {
        val o = JSONObject(raw)
        val rows = o.optJSONArray("results")?.let { a ->
            (0 until a.length()).mapNotNull { i ->
                val r = a.optJSONObject(i) ?: return@mapNotNull null
                // optLong would coerce JSON null to 0 — a fabricated 0 ms is
                // exactly the dishonesty this face must not produce
                val rtt: Long? = if (r.isNull("rtt_ms")) null else r.optLong("rtt_ms")
                val error: String? =
                    if (r.isNull("error")) null else r.optString("error").takeUnless { it.isEmpty() }
                NodeProbeRow(
                    name = r.optString("name"),
                    ok = r.optBoolean("ok", false),
                    rttMs = rtt,
                    error = error,
                )
            }
        }.orEmpty()
        NodeProbeReport(
            target = o.optString("target"),
            timeoutMs = o.optLong("timeout_ms", 0),
            nodeCount = o.optInt("node_count", rows.size),
            okCount = o.optInt("ok_count", 0),
            rows = rows,
        )
    } catch (t: Throwable) {
        null
    }
}

/**
 * Pure JVM face mapping the probe report to the latency-sheet display copy.
 * Honest states: a null report still gets a named "result unavailable" line;
 * per-node failures show the stable code; an all-failed round is classified by
 * its shared cause (invalid target / no probe handle / plain unreachable)
 * instead of a generic "failed".
 */
object NodeProbeUi {
    // i18n-keep: all copy assembled here is user-visible latency-sheet text

    /** Sheet headline: target + reachability counts; null report = unavailable line */
    fun title(report: NodeProbeReport?): String =
        if (report == null) {
            "测速结果不可用（返回的不是合法结果）"
        } else {
            "测速目标 ${report.target.ifEmpty { "未知目标" }}：${report.okCount}/${report.nodeCount} 个节点可达"
        }

    /** Row meta: measured RTT on success, stable failure code on failure (never a fake 0) */
    fun rowMeta(row: NodeProbeRow): String =
        if (row.ok) {
            row.rttMs?.let { "$it ms" } ?: "已连通（延迟未知）"
        } else {
            "失败：" + (row.error ?: "原因未知")
        }

    /** Status line for a valid-but-empty result (zero egress nodes to probe) */
    fun emptyResultText(report: NodeProbeReport?): String? =
        if (report != null && report.rows.isEmpty()) "没有可测速的节点" else null

    /**
     * Aggregate status line for a completed round: null when at least one node
     * is reachable; otherwise the shared cause. An all-invalid-target round
     * dialed nothing (the engine rejects it before probing), so it must not be
     * described as "unreachable".
     */
    fun statusText(report: NodeProbeReport?): String? = when {
        report == null || report.rows.isEmpty() || report.okCount > 0 -> null
        report.rows.all { it.error?.startsWith("probe.target.invalid") == true } ->
            "测速目标无效（需要 host:port）"
        report.rows.all { it.error == "probe.unavailable" } ->
            "探测不可用（运行时未注入探测句柄）"
        else -> "全部节点不可达"
    }
}