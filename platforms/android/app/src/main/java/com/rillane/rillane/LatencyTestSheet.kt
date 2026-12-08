package com.rillane.rillane

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import androidx.core.view.isVisible
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.bottomsheet.BottomSheetDialogFragment

/**
 * Node latency test sheet (RIL-164 segment five): the 延迟测试 face for the
 * on-demand probe verb delivered in segment four. A target is entered
 * (host:port), one serial probe round runs over the runtime's egress nodes
 * via RillaneFfi.probeNodesJson, and each node shows its measured round-trip
 * or the named failure code.
 *
 * Two honest boundaries, both rendered as named states rather than blanks:
 * the probe needs a **running** runtime handle (unlike the static subscription
 * verbs) — no handle = "隧道未运行"; and the round walks the network, so it runs
 * off the main thread and the button is disabled for its duration.
 */
class LatencyTestSheet : BottomSheetDialogFragment() {
    private val adapter = ProbeAdapter()
    private var running = false

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View? = inflater.inflate(R.layout.sheet_latency_test, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val rows = view.findViewById<RecyclerView>(R.id.latency_rows)
        rows.layoutManager = LinearLayoutManager(context)
        rows.adapter = adapter
        view.findViewById<View>(R.id.latency_close_btn).setOnClickListener { dismiss() }
        view.findViewById<View>(R.id.latency_run_btn).setOnClickListener { runProbe(view) }
    }

    private fun runProbe(view: View) {
        val targetView = view.findViewById<EditText>(R.id.latency_target)
        val target = targetView.text?.toString().orEmpty().trim()
        val status = view.findViewById<TextView>(R.id.latency_status)
        val runBtn = view.findViewById<View>(R.id.latency_run_btn)
        if (running) return
        if (target.isEmpty()) {
            status.text = getString(R.string.latency_target_empty)
            return
        }
        val handle = RillaneVpnService.ffiHandle
        if (handle == 0L) {
            // the probe walks the runtime's egress pipe: no running tunnel, no probe
            status.text = getString(R.string.latency_no_runtime)
            return
        }
        running = true
        runBtn.isEnabled = false
        status.text = getString(R.string.latency_running, target)
        adapter.submit(emptyList())
        Thread {
            val raw: String? = try {
                RillaneFfi.probeNodesJson(handle, target, TIMEOUT_MS)
            } catch (t: Throwable) {
                // native library missing/failed to load — a named state, not a crash
                null
            }
            val report = raw?.let { NodeProbes.parse(it) }
            if (isAdded) {
                requireActivity().runOnUiThread {
                    running = false
                    runBtn.isEnabled = true
                    render(view, report, raw == null)
                }
            }
        }.start()
    }

    // i18n-keep: the inline fallbacks below are user-visible copy
    private fun render(view: View, report: NodeProbeReport?, nativeFailed: Boolean) {
        val status = view.findViewById<TextView>(R.id.latency_status)
        val lines = buildList {
            if (nativeFailed) add(getString(R.string.latency_native_failed))
            NodeProbeUi.emptyResultText(report)?.let { add(it) }
            NodeProbeUi.statusText(report)?.let { add(it) }
        }
        status.text = lines.joinToString("\n")
        status.isVisible = lines.isNotEmpty()
        view.findViewById<TextView>(R.id.latency_title).text = NodeProbeUi.title(report)
        adapter.submit(report?.rows.orEmpty())
    }

    /** Probe rows reuse the node-member item face (name + RTT/failure meta; no badge) */
    private class ProbeAdapter : RecyclerView.Adapter<ProbeAdapter.RowHolder>() {
        private val rows = mutableListOf<NodeProbeRow>()

        fun submit(newRows: List<NodeProbeRow>) {
            rows.clear()
            rows.addAll(newRows)
            notifyDataSetChanged()
        }

        override fun getItemCount(): Int = rows.size

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RowHolder {
            val v = LayoutInflater.from(parent.context)
                .inflate(R.layout.item_node_member, parent, false)
            return RowHolder(v)
        }

        override fun onBindViewHolder(holder: RowHolder, position: Int) {
            val row = rows[position]
            holder.name.text = row.name
            holder.meta.text = NodeProbeUi.rowMeta(row)
        }

        class RowHolder(view: View) : RecyclerView.ViewHolder(view) {
            val name: TextView = view.findViewById(R.id.member_name)
            val meta: TextView = view.findViewById(R.id.member_meta)

            init {
                view.findViewById<TextView>(R.id.member_status).isVisible = false
            }
        }
    }

    companion object {
        /** Per-node probe timeout; the FFI face's own 5000 ms default is not relied on */
        private const val TIMEOUT_MS = 3000
    }
}