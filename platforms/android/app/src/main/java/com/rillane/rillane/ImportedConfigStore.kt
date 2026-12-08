package com.rillane.rillane

import android.content.Context
import android.util.Log
import java.io.File

/**
 * Persistence for the imported runtime config (RIL-164 segment three).
 *
 * Writes are atomic — a temp file in the same directory, then `renameTo` — so
 * the boot path in RillaneVpnService can never read a half-written document.
 * A failed rename leaves the previous document intact (import simply does not
 * take effect), which the importer reports as a named failure rather than a
 * crash. There is deliberately no truncation or in-place rewrite.
 */
object ImportedConfigStore {
    private const val TAG = "ImportedConfigStore"

    private fun dir(context: Context): File = File(context.filesDir, "config")

    private fun target(context: Context): File =
        File(dir(context), ImportedConfigSource.FILE_NAME)

    private fun tmp(context: Context): File =
        File(dir(context), "${ImportedConfigSource.FILE_NAME}.tmp")

    /** Persist an imported document; false when the write or rename failed. */
    fun write(context: Context, yaml: String): Boolean {
        val d = dir(context)
        if (!d.exists() && !d.mkdirs()) {
            Log.e(TAG, "cannot create config dir: ${d.absolutePath}")
            return false
        }
        val tmp = tmp(context)
        val out = target(context)
        try {
            tmp.writeText(yaml)
            // a stale target must still be replaced; writeText already truncated tmp
            if (!tmp.renameTo(out)) {
                Log.e(TAG, "rename failed: ${tmp.absolutePath} -> ${out.absolutePath}")
                tmp.delete()
                return false
            }
        } catch (t: Throwable) {
            Log.e(TAG, "import config write failed: ${t.message}")
            tmp.delete()
            return false
        }
        return true
    }

    /** Read back the imported document, or null when absent/unreadable. */
    fun read(context: Context): String? =
        runCatching { target(context).takeIf { it.isFile }?.readText() }.getOrNull()

    /** Drop the import; the bundled asset becomes the source of truth again. */
    fun clear(context: Context): Boolean = runCatching {
        target(context).delete()
    }.getOrElse {
        Log.e(TAG, "import config clear failed: ${it.message}")
        false
    }
}
