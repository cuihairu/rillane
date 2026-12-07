package com.rillane.rillane

import org.json.JSONObject

/**
 * Pure JVM face of the subscription import preview (RIL-164 segment one;
 * extracted so the CI unit-test leg can pin it without a device or the
 * native library; no Android imports — org.json only).
 *
 * The envelope comes from RillaneFfi.subscriptionNodesJson (which never
 * returns NULL for parse failures — those are in-band):
 * `{schema_version, detected, node_count, egress:[{name,type}], error, message}`.
 * `error != null` means the whole payload is rejected (RIL-093 strict import:
 * a lossy conversion never imports half a config), and rows is then empty —
 * the caller renders errorMessage instead of a node list.
 */
data class SubscriptionPreviewRow(
    val name: String,
    val type: String,
)

data class SubscriptionPreview(
    /** Detected subscription type ("clash" / "v2ray" / ...); null when parsing failed */
    val detected: String?,
    /** Number of egress rows (0 when parsing failed) */
    val nodeCount: Int,
    /** Egress rows in import order (same {name, type} shape the runtime nodes face renders) */
    val rows: List<SubscriptionPreviewRow>,
    /** Stable failure code ("subscription.parse.failed"); null = parsed cleanly */
    val errorCode: String?,
    /** Human-readable failure reason (complete loss list under strict import); null when parsed */
    val errorMessage: String?,
) {
    val ok: Boolean get() = errorCode == null
}

object SubscriptionPreviews {
    /**
     * Parse the preview envelope. null = malformed envelope (not produced by
     * the current FFI face, kept defensive so a schema drift fails soft at the
     * call site instead of crashing the import dialog).
     */
    fun parse(raw: String): SubscriptionPreview? = try {
        val o = JSONObject(raw)
        // optString would coerce the JSON null to the string "null"; the
        // isNull guard keeps absent/JSON-null distinct from real values
        val errorCode: String? =
            if (o.isNull("error")) null else o.optString("error").takeUnless { it.isEmpty() }
        val errorMessage: String? =
            if (o.isNull("message")) null else o.optString("message").takeUnless { it.isEmpty() }
        val detected: String? =
            if (o.isNull("detected")) null else o.optString("detected").takeUnless { it.isEmpty() }
        val rows = o.optJSONArray("egress")?.let { a ->
            (0 until a.length()).mapNotNull { i ->
                val r = a.optJSONObject(i) ?: return@mapNotNull null
                SubscriptionPreviewRow(
                    name = r.optString("name"),
                    type = r.optString("type"),
                )
            }
        }.orEmpty()
        SubscriptionPreview(
            detected = detected,
            nodeCount = o.optInt("node_count", 0),
            rows = rows,
            errorCode = errorCode,
            errorMessage = errorMessage,
        )
    } catch (t: Throwable) {
        null
    }
}
