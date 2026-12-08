package com.rillane.rillane

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * JVM unit tests for the latency-sheet face (RIL-164 segment five: no device,
 * no native library — pins envelope parsing and the user-visible copy
 * assembled from the probe report, including the no-fabricated-0ms rule).
 */
class NodeProbeTest {
    private val okEnvelope = """
        {"schema_version":1,"target":"1.1.1.1:443","path":"/generate_204",
         "timeout_ms":3000,"node_count":3,"ok_count":1,
         "results":[
           {"name":"jp-01","ok":true,"rtt_ms":42,"error":null},
           {"name":"edge-a","ok":false,"rtt_ms":null,"error":"probe.unavailable"},
           {"name":"edge-b","ok":false,"rtt_ms":null,"error":"edge-b probe timed out"}
         ]}
    """.trimIndent()

    @Test
    fun parseKeepsCountsOrderAndMeasuredRtt() {
        val report = NodeProbes.parse(okEnvelope)!!
        assertEquals("1.1.1.1:443", report.target)
        assertEquals(3000L, report.timeoutMs)
        assertEquals(3, report.nodeCount)
        assertEquals(1, report.okCount)
        assertEquals(listOf("jp-01", "edge-a", "edge-b"), report.rows.map { it.name })
        assertEquals(42L, report.rows[0].rttMs ?: -1L)
        assertNull(report.rows[0].error)
    }

    @Test
    fun failedRowsKeepNullRttInsteadOfCoercingToZero() {
        val report = NodeProbes.parse(okEnvelope)!!
        // optLong would turn JSON null into 0 — a fabricated "0 ms" is exactly
        // what the probe face must never render
        assertNull(report.rows[1].rttMs)
        assertEquals("probe.unavailable", report.rows[1].error)
        assertNull(report.rows[2].rttMs)
    }

    @Test
    fun malformedEnvelopeParsesToNull() {
        assertNull(NodeProbes.parse("not json"))
    }

    @Test
    fun headlineCarriesTargetAndReachability() {
        assertEquals(
            "测速目标 1.1.1.1:443：1/3 个节点可达",
            NodeProbeUi.title(NodeProbes.parse(okEnvelope)),
        )
        assertEquals(
            "测速结果不可用（返回的不是合法结果）",
            NodeProbeUi.title(null),
        )
    }

    @Test
    fun rowMetaShowsRttOnSuccessAndStableCodeOnFailure() {
        val report = NodeProbes.parse(okEnvelope)!!
        assertEquals("42 ms", NodeProbeUi.rowMeta(report.rows[0]))
        assertEquals("失败：probe.unavailable", NodeProbeUi.rowMeta(report.rows[1]))
    }

    @Test
    fun okRowWithoutRttSaysLatencyUnknownNotZero() {
        val row = NodeProbeRow(name = "x", ok = true, rttMs = null, error = null)
        assertEquals("已连通（延迟未知）", NodeProbeUi.rowMeta(row))
    }

    @Test
    fun allInvalidTargetIsNamedAsTargetProblemNotUnreachable() {
        val report = NodeProbeReport(
            target = "not-a-target",
            timeoutMs = 3000,
            nodeCount = 2,
            okCount = 0,
            rows = listOf(
                NodeProbeRow("a", false, null, "probe.target.invalid: \"not-a-target\""),
                NodeProbeRow("b", false, null, "probe.target.invalid: \"not-a-target\""),
            ),
        )
        assertEquals("测速目标无效（需要 host:port）", NodeProbeUi.statusText(report))
    }

    @Test
    fun allUnavailableIsNamedAsMissingProbeHandle() {
        val report = NodeProbeReport(
            target = "1.1.1.1:443",
            timeoutMs = 3000,
            nodeCount = 2,
            okCount = 0,
            rows = listOf(
                NodeProbeRow("a", false, null, "probe.unavailable"),
                NodeProbeRow("b", false, null, "probe.unavailable"),
            ),
        )
        assertEquals("探测不可用（运行时未注入探测句柄）", NodeProbeUi.statusText(report))
    }

    @Test
    fun mixedFailuresFallBackToPlainUnreachable() {
        val report = NodeProbeReport(
            target = "1.1.1.1:443",
            timeoutMs = 3000,
            nodeCount = 2,
            okCount = 0,
            rows = listOf(
                NodeProbeRow("a", false, null, "timeout"),
                NodeProbeRow("b", false, null, "probe.unavailable"),
            ),
        )
        assertEquals("全部节点不可达", NodeProbeUi.statusText(report))
    }

    @Test
    fun reachableRoundHasNoAggregateStatusLine() {
        assertNull(NodeProbeUi.statusText(NodeProbes.parse(okEnvelope)))
    }

    @Test
    fun emptyResultIsNamedAndHasNoAggregateStatus() {
        val report = NodeProbeReport(
            target = "1.1.1.1:443",
            timeoutMs = 3000,
            nodeCount = 0,
            okCount = 0,
            rows = emptyList(),
        )
        assertEquals("没有可测速的节点", NodeProbeUi.emptyResultText(report))
        assertNull(NodeProbeUi.statusText(report))
    }
}