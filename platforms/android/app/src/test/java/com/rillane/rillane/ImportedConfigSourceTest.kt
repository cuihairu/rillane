package com.rillane.rillane

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM unit tests for the mobile config source resolver (RIL-164 segment
 * three: the boot path picks the imported document when one is usable, and
 * falls back to the bundled asset otherwise).
 *
 * The rule is pinned here, not in a device test: "no usable import" is the
 * fallback that keeps the tunnel startable, so it is worth testing without a
 * device or the native library.
 */
class ImportedConfigSourceTest {
    private val bundled = "bundled-asset-config"

    @Test
    fun importedDocumentWinsWhenPresent() {
        val imported = "imported-config"
        assertEquals(imported, ImportedConfigSource.resolve(imported, bundled))
        assertEquals(
            ImportedConfigSource.SOURCE_IMPORTED,
            ImportedConfigSource.sourceName(imported, bundled),
        )
    }

    @Test
    fun missingImportFallsBackToBundledAsset() {
        assertEquals(bundled, ImportedConfigSource.resolve(null, bundled))
        assertEquals(
            ImportedConfigSource.SOURCE_BUNDLED,
            ImportedConfigSource.sourceName(null, bundled),
        )
    }

    @Test
    fun blankImportFallsBackToBundledAsset() {
        // a blank import (e.g. a failed/empty write) must never brick startup
        assertEquals(bundled, ImportedConfigSource.resolve("", bundled))
        assertEquals(bundled, ImportedConfigSource.resolve("   \n\t  ", bundled))
        assertEquals(
            ImportedConfigSource.SOURCE_BUNDLED,
            ImportedConfigSource.sourceName("  ", bundled),
        )
    }

    @Test
    fun importedTextTrimsSurroundingWhitespace() {
        assertEquals("cfg", ImportedConfigSource.importedText("\n  cfg  \n"))
        assertEquals(null, ImportedConfigSource.importedText("   "))
        assertEquals(null, ImportedConfigSource.importedText(null))
    }

    @Test
    fun resolveUsesTheTrimmedImport() {
        // the persisted document is what the runtime loads, not the raw bytes
        assertEquals("cfg", ImportedConfigSource.resolve("  cfg  ", bundled))
    }

    @Test
    fun sourceNameReportsBundledForWhitespaceOnlyImport() {
        assertTrue(ImportedConfigSource.sourceName("\n", bundled).startsWith("bundled"))
    }
}
