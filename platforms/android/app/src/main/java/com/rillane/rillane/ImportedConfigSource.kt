package com.rillane.rillane

/**
 * Runtime config source resolution for mobile subscription import (RIL-164
 * segment three) — a pure decision face, extracted so the rule is unit-testable
 * on the JVM without a device or the native library.
 *
 * Precedence: a user-imported config document wins over the bundled asset; the
 * bundled asset remains the source of truth whenever there is no usable import.
 * "Usable" is deliberately strict (non-blank after trimming): a blank, missing
 * or partially written file must fall back to the bundled asset rather than
 * brick the tunnel on startup.
 *
 * The write side is [ImportedConfigStore], which persists atomically so this
 * resolver can never observe a half-written file.
 */
object ImportedConfigSource {
    /** App-private file holding the imported runtime config document. */
    const val FILE_NAME = "imported_config.yaml"

    /** Normalize an imported document read back from disk: blank == absent. */
    fun importedText(raw: String?): String? =
        raw?.trim()?.takeIf { it.isNotEmpty() }

    /** Pick the document the runtime starts from: import when usable, else asset. */
    fun resolve(imported: String?, bundled: String): String =
        importedText(imported) ?: bundled

    /** Which source wins, as a stable name (diagnostics, not user copy). */
    fun sourceName(imported: String?, bundled: String): String =
        if (importedText(imported) != null) SOURCE_IMPORTED else SOURCE_BUNDLED

    const val SOURCE_IMPORTED = "imported_file"
    const val SOURCE_BUNDLED = "bundled_asset"
}
