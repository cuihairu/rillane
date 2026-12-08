package com.rillane.rillane

import org.json.JSONArray
import org.json.JSONObject

/**
 * Pure JVM face of the traffic-split page (RIL-164 segment six; no Android
 * imports — org.json only, so the CI unit-test leg pins the user-visible copy
 * without a device or the native library).
 *
 * Data source is the existing `routing_json` read-only projection (mode /
 * default / global / direct bindings / groups / rules_count). Switching modes
 * needs a control-plane config transaction that mobile deliberately does not
 * expose, so this page renders the split topology **read-only** and says so;
 * it never fabricates a writable control.
 *
 * Honest edges: a malformed payload parses to null (caller renders the
 * unavailable copy); JSON-null global/direct bindings stay null (never the
 * literal "null" string, never coerced to empty); an unknown mode or strategy
 * keeps its raw token in the 未知 fallback instead of guessing one of the
 * known values; an absent rules_count renders 未知 rather than 0.
 */
data class SplitMember(val name: String, val kind: String, val weight: Int?)

data class SplitGroup(
    val name: String,
    val strategy: String,
    val members: List<SplitMember>,
)

data class SplitReport(
    val mode: String,
    val defaultNode: String,
    val globalNode: String?,
    val directNode: String?,
    val rulesCount: Int,
    val groups: List<SplitGroup>,
)

object SplitViews {
    /** routing_json → report; null = malformed payload (caller shows the unavailable copy) */
    fun parse(raw: String): SplitReport? = try {
        val o = JSONObject(raw)
        val groups = mutableListOf<SplitGroup>()
        val array = o.optJSONArray("groups") ?: JSONArray()
        for (i in 0 until array.length()) {
            val g = array.optJSONObject(i) ?: continue
            val members = mutableListOf<SplitMember>()
            val memberArray = g.optJSONArray("members") ?: JSONArray()
            for (j in 0 until memberArray.length()) {
                val m = memberArray.optJSONObject(j) ?: continue
                members.add(
                    SplitMember(
                        name = m.optString("name", "?"),
                        kind = m.optString("type", "unknown"),
                        // isNull guard: absent vs JSON null both mean no weight
                        weight = if (m.isNull("weight")) null else m.optInt("weight", 0),
                    ),
                )
            }
            groups.add(
                SplitGroup(
                    name = g.optString("name", "?"),
                    strategy = g.optString("strategy", "unknown"),
                    members = members,
                ),
            )
        }
        SplitReport(
            mode = o.optString("mode", "unknown"),
            defaultNode = o.optString("default_node", ""),
            // JSON null must stay null: optString would return the string "null"
            globalNode = if (o.isNull("global_node")) null else o.optString("global_node", ""),
            directNode = if (o.isNull("direct_node")) null else o.optString("direct_node", ""),
            rulesCount = o.optInt("rules_count", -1),
            groups = groups,
        )
    } catch (t: Throwable) {
        null
    }
}

object SplitUi {
    fun title(report: SplitReport?): String =
        if (report == null) "分流开关" else "分流模式：${modeLabel(report.mode)}"

    /**
     * The page body. The three ways it can fail to obtain a routing_json are
     * kept **distinct** — different diagnoses must not collapse into one
     * "malformed payload" line (the same honesty the latency-test page applies
     * to its runtime/native/parse states):
     *  - `handleMissing`: no running runtime, so there is nothing to read yet
     *    (the page is openable before the tunnel is up);
     *  - `nativeFailed`: the runtime answered but the native library is
     *    missing/failed to load;
     *  - otherwise a real malformed payload (parse returned null).
     */
    fun bodyText(handleMissing: Boolean, nativeFailed: Boolean, report: SplitReport?): String = when {
        handleMissing -> "隧道未运行，分流配置需要运行时"
        nativeFailed -> "分流配置不可用（native 库未加载）"
        report == null -> "分流配置不可用（返回的不是合法结果）"
        else -> body(report)
    }

    // i18n-keep: labels assembled below are user-visible traffic-split copy
    fun modeLabel(mode: String): String = when (mode) {
        "rule" -> "规则"
        "global" -> "全局"
        "direct" -> "直连"
        else -> "未知"
    }

    /** Node-binding lines; missing global/direct bindings are named, not blank */
    fun nodeLines(report: SplitReport): List<String> = listOf(
        "默认出口：${report.defaultNode.ifEmpty { "未配置" }}",
        "全局出口：${report.globalNode ?: "未配置"}",
        "直连出口：${report.directNode ?: "未配置"}",
    )

    fun rulesLine(report: SplitReport): String =
        if (report.rulesCount < 0) "规则数：未知" else "规则数：${report.rulesCount}"

    fun emptyGroupsText(report: SplitReport?): String? =
        if (report != null && report.groups.isEmpty()) "未配置分组" else null

    fun groupTitle(group: SplitGroup): String =
        "${group.name}（${strategyLabel(group.strategy)}）· ${group.members.size} 个成员"

    fun memberMeta(member: SplitMember): String {
        val label = when (member.kind) {
            "node" -> "节点"
            "group" -> "子分组"
            "weighted_node" -> "带权重节点"
            "weighted_group" -> "带权重子分组"
            "provider" -> "提供者"
            else -> "未知类型"
        }
        return if (member.weight == null) label else "$label · 权重 ${member.weight}"
    }

    fun strategyLabel(strategy: String): String = when (strategy) {
        "fixed" -> "固定"
        "latency" -> "延迟"
        "fallback" -> "按序回退"
        "random" -> "随机"
        "bandwidth" -> "带宽"
        "weighted" -> "加权随机"
        "consistent_hash" -> "一致性哈希"
        "round_robin" -> "轮询"
        else -> "未知策略"
    }

    /** Full body text for the read-only page (nodes/rules/groups, one line per item) */
    fun body(report: SplitReport): String {
        val lines = mutableListOf<String>()
        lines.addAll(nodeLines(report))
        lines.add(rulesLine(report))
        emptyGroupsText(report)?.let { lines.add(it) }
        for (group in report.groups) {
            lines.add(groupTitle(group))
            for (member in group.members) {
                lines.add("· ${member.name}｜${memberMeta(member)}")
            }
        }
        return lines.joinToString("\n")
    }
}