package com.rillane.rillane

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.core.view.isVisible
import com.google.android.material.bottomsheet.BottomSheetDialogFragment

/**
 * Traffic-split page (RIL-164 segment six): the read-only 分流开关 face.
 *
 * The page renders the current selection mode with its three switch labels,
 * keeps all three buttons **disabled**, and shows the read-only note next to
 * them: switching modes needs a control-plane config transaction that mobile
 * does not expose, so the switch is rendered as the real state (read-only)
 * rather than as a control that pretends to work. Below it the split topology
 * is read from the existing `routing_json` projection (default/global/direct
 * bindings, rule count, policy groups and their members).
 *
 * No network walk here — routing_json is an in-memory projection of the loaded
 * config — so the read runs on the calling thread with the handle guard the
 * other query faces use (no runtime → named state, never a crash).
 */
class SplitSheet : BottomSheetDialogFragment() {

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View? = inflater.inflate(R.layout.sheet_split, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val group = view.findViewById<com.google.android.material.button.MaterialButtonToggleGroup>(
            R.id.split_mode_group,
        )
        val title = view.findViewById<TextView>(R.id.split_title)
        val body = view.findViewById<TextView>(R.id.split_body)
        view.findViewById<View>(R.id.split_close_btn).setOnClickListener { dismiss() }

        val handle = RillaneVpnService.ffiHandle
        val raw: String? = if (handle != 0L) {
            try {
                RillaneFfi.routingJson(handle)
            } catch (t: Throwable) {
                // native library missing/failed to load — a named state, not a crash
                null
            }
        } else null
        val report = raw?.let { SplitViews.parse(it) }
        val handleMissing = handle == 0L
        // A null read on a live handle is the native-library failure, not a bad payload
        val nativeFailed = !handleMissing && raw == null

        title.text = SplitUi.title(report)
        // The three failure states stay distinct: no runtime / native library /
        // malformed payload are different diagnoses, so bodyText takes them apart
        body.text = SplitUi.bodyText(handleMissing, nativeFailed, report)
        group.isVisible = report != null
        if (report != null) {
            // Select the current mode FIRST, then disable: the group refuses
            // programmatic selection of a disabled button, so disabling before
            // check() would leave the real mode unhighlighted.
            group.check(
                when (report.mode) {
                    "global" -> R.id.split_mode_global
                    "direct" -> R.id.split_mode_direct
                    else -> R.id.split_mode_rule
                },
            )
            // All three switches stay disabled: mobile has no config-transaction face
            listOf(R.id.split_mode_rule, R.id.split_mode_global, R.id.split_mode_direct)
                .forEach { id -> view.findViewById<View>(id).isEnabled = false }
        }
    }
}