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
 * Subscription import preview (RIL-164 segment two): paste a payload, parse it
 * with the static no-handle FFI verb (segment one) and render the node preview
 * before anything is imported — garbage paste / a strict-mode loss list render
 * the in-band failure (stable code + full reason), never a fake node list.
 *
 * Persistence is NOT here yet: the mobile runtime currently starts from the
 * bundled asset config (read-only on mobile, see SettingsFragment) — wiring the
 * confirmed preview into a runtime config transaction is the next segment.
 */
class SubscriptionImportSheet : BottomSheetDialogFragment() {
    private val adapter = PreviewAdapter()

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View? = inflater.inflate(R.layout.sheet_subscription_import, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val rows = view.findViewById<RecyclerView>(R.id.sub_import_rows)
        rows.layoutManager = LinearLayoutManager(context)
        rows.adapter = adapter
        view.findViewById<View>(R.id.sub_import_close_btn).setOnClickListener { dismiss() }
        view.findViewById<View>(R.id.sub_import_parse_btn).setOnClickListener {
            val input = view.findViewById<EditText>(R.id.sub_import_input)
            parseAndRender(input.text?.toString().orEmpty().trim(), view)
        }
    }

    // i18n-keep: the two inline status fallbacks below are user-visible copy
    private fun parseAndRender(payload: String, view: View) {
        val status = view.findViewById<TextView>(R.id.sub_import_status)
        if (payload.isEmpty()) {
            renderResult(view, null, getString(R.string.sub_import_paste_empty))
            return
        }
        val raw = try {
            RillaneFfi.subscriptionNodesJson(payload)
        } catch (t: Throwable) {
            // native library missing/failed to load — a named state, not a crash
            renderResult(view, null, getString(R.string.sub_import_native_failed))
            return
        }
        val preview = raw?.let { SubscriptionPreviews.parse(it) }
        renderResult(view, preview, if (raw == null) getString(R.string.sub_import_native_failed) else null)
    }

    private fun renderResult(view: View, preview: SubscriptionPreview?, statusOverride: String?) {
        val status = view.findViewById<TextView>(R.id.sub_import_status)
        val lines = buildList {
            statusOverride?.let { add(it) }
            SubscriptionPreviewUi.emptyResultText(preview)?.let { add(it) }
            SubscriptionPreviewUi.errorText(preview)?.let { add(it) }
        }
        status.text = lines.joinToString("\n")
        status.isVisible = lines.isNotEmpty()
        adapter.submit(preview?.rows.orEmpty())
        view.findViewById<TextView>(R.id.sub_import_title).text =
            SubscriptionPreviewUi.title(preview)
    }

    /** Preview rows reuse the node-member item face (name + type meta; no status badge) */
    private class PreviewAdapter : RecyclerView.Adapter<PreviewAdapter.RowHolder>() {
        private val rows = mutableListOf<SubscriptionPreviewRow>()

        fun submit(newRows: List<SubscriptionPreviewRow>) {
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
            holder.meta.text = SubscriptionPreviewUi.rowMeta(row)
        }

        class RowHolder(view: View) : RecyclerView.ViewHolder(view) {
            val name: TextView = view.findViewById(R.id.member_name)
            val meta: TextView = view.findViewById(R.id.member_meta)

            init {
                view.findViewById<TextView>(R.id.member_status).isVisible = false
            }
        }
    }
}
