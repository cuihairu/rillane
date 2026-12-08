package com.rillane.rillane

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * JVM unit tests for the traffic-split face (RIL-164 segment six: no device,
 * no native library — pins the routing_json projection parsing and the
 * user-visible copy, including the JSON-null and unknown-token rules).
 */
class SplitViewsTest {
    private val envelope = """
        {"schema_version":1,"mode":"rule","default_node":"direct-main",
         "global_node":null,"direct_node":null,"rules_count":3,
         "groups":[
           {"name":"proxy","strategy":"latency","members":[
             {"type":"node","name":"jp-01"},
             {"type":"weighted_node","name":"us-02","weight":5},
             {"type":"provider","name":"remote-catalog"}
           ]}
         ]}
    """.trimIndent()

    @Test
    fun parseKeepsModeBindingsCountsAndGroupOrder() {
        val r = SplitViews.parse(envelope)!!
        assertEquals("rule", r.mode)
        assertEquals("direct-main", r.defaultNode)
        assertEquals(3, r.rulesCount)
        assertEquals(listOf("proxy"), r.groups.map { it.name })
        assertEquals("latency", r.groups[0].strategy)
        assertEquals(
            listOf("jp-01", "us-02", "remote-catalog"),
            r.groups[0].members.map { it.name },
        )
    }

    @Test
    fun jsonNullBindingsStayNullInsteadOfLiteralNullString() {
        val r = SplitViews.parse(envelope)!!
        // optString on JSON null would yield the string "null"
        assertNull(r.globalNode)
        assertNull(r.directNode)
    }

    @Test
    fun absentWeightIsNullAndPresentWeightKeepsValue() {
        val r = SplitViews.parse(envelope)!!
        assertNull(r.groups[0].members[0].weight)
        assertEquals(5, r.groups[0].members[1].weight)
    }

    @Test
    fun malformedEnvelopeParsesToNull() {
        assertNull(SplitViews.parse("not json"))
    }

    @Test
    fun titleNamesTheModeAndIsNeutralWhenUnreadable() {
        assertEquals("分流模式：规则", SplitUi.title(SplitViews.parse(envelope)))
        assertEquals("分流模式：未知", SplitUi.title(SplitViews.parse("""{"mode":"bogus"}""")))
        // The title carries no verdict; the status line says why it is unreadable
        assertEquals("分流开关", SplitUi.title(null))
    }

    @Test
    fun bodyTextKeepsTheThreeFailureStatesDistinct() {
        // no running runtime -> nothing to read yet (a different diagnosis than a bad payload)
        assertEquals(
            "隧道未运行，分流配置需要运行时",
            SplitUi.bodyText(true, false, null),
        )
        // live runtime, native library missing/failed to load
        assertEquals(
            "分流配置不可用（native 库未加载）",
            SplitUi.bodyText(false, true, null),
        )
        // live runtime, native library fine, unparseable payload
        assertEquals(
            "分流配置不可用（返回的不是合法结果）",
            SplitUi.bodyText(false, false, SplitViews.parse("not json")),
        )
        // a readable report renders the topology, not a failure line
        val report = SplitViews.parse(envelope)!!
        assertEquals(SplitUi.body(report), SplitUi.bodyText(false, false, report))
    }

    @Test
    fun nodeLinesNameMissingBindingsInsteadOfBlank() {
        // absent keys (not just JSON null) are the same honest state
        val r = SplitViews.parse("""{"mode":"rule","default_node":""}""")!!
        assertEquals(
            listOf("默认出口：未配置", "全局出口：未配置", "直连出口：未配置"),
            SplitUi.nodeLines(r),
        )
    }

    @Test
    fun absentRulesCountRendersUnknownNotZero() {
        val r = SplitViews.parse("""{"mode":"rule"}""")!!
        assertEquals("规则数：未知", SplitUi.rulesLine(r))
        assertEquals("规则数：3", SplitUi.rulesLine(SplitViews.parse(envelope)!!))
    }

    @Test
    fun emptyGroupsIsNamedOnlyWhenReportIsReal() {
        val empty = SplitViews.parse("""{"mode":"rule","groups":[]}""")!!
        assertEquals("未配置分组", SplitUi.emptyGroupsText(empty))
        assertNull(SplitUi.emptyGroupsText(SplitViews.parse(envelope)))
        assertNull(SplitUi.emptyGroupsText(null))
    }

    @Test
    fun groupTitleCarriesStrategyLabelAndMemberCount() {
        val g = SplitViews.parse(envelope)!!.groups[0]
        assertEquals("proxy（延迟）· 3 个成员", SplitUi.groupTitle(g))
    }

    @Test
    fun memberMetaKindsAndWeightsAreNamed() {
        assertEquals("节点", SplitUi.memberMeta(SplitMember("a", "node", null)))
        assertEquals("带权重节点 · 权重 5", SplitUi.memberMeta(SplitMember("b", "weighted_node", 5)))
        assertEquals("子分组", SplitUi.memberMeta(SplitMember("c", "group", null)))
        assertEquals("提供者", SplitUi.memberMeta(SplitMember("d", "provider", null)))
        assertEquals("未知类型", SplitUi.memberMeta(SplitMember("e", "mystery", null)))
    }

    @Test
    fun unknownStrategyKeepsRawTokenInFallbackLabel() {
        val r = SplitViews.parse("""{"mode":"rule","groups":[{"name":"g","strategy":"mystery"}]}""")!!
        assertEquals("未知策略", SplitUi.strategyLabel(r.groups[0].strategy))
        assertEquals("mystery", r.groups[0].strategy)
        assertEquals("固定", SplitUi.strategyLabel("fixed"))
        assertEquals("按序回退", SplitUi.strategyLabel("fallback"))
        assertEquals("一致性哈希", SplitUi.strategyLabel("consistent_hash"))
    }

    @Test
    fun bodyAssemblesBindingsRulesGroupsAndMembersInOrder() {
        val r = SplitViews.parse(envelope)!!
        assertEquals(
            "默认出口：direct-main\n" +
                "全局出口：未配置\n" +
                "直连出口：未配置\n" +
                "规则数：3\n" +
                "proxy（延迟）· 3 个成员\n" +
                "· jp-01｜节点\n" +
                "· us-02｜带权重节点 · 权重 5\n" +
                "· remote-catalog｜提供者",
            SplitUi.body(r),
        )
    }
}