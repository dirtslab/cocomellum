package dev.cocomellum.plugin.scan

import dev.cocomellum.plugin.bridge.Span

/**
 * The text the bridge scans: the document text (always `\n` in IntelliJ) with the file's real line separator put
 * back, so the detector sees what the gateways see in the file. [toDocument] maps offsets back to the document.
 */
class WireText private constructor(val text: String, private val insertedCr: IntArray) {
    /** A wire offset → the document offset (each `\r` put in before it counts one less). */
    fun toDocument(offset: Int): Int {
        if (insertedCr.isEmpty()) return offset
        var lo = 0
        var hi = insertedCr.size
        while (lo < hi) { // number of inserted \r at positions < offset
            val mid = (lo + hi) ushr 1
            if (insertedCr[mid] < offset) lo = mid + 1 else hi = mid
        }
        return offset - lo
    }

    fun toDocument(span: Span): Span =
        if (insertedCr.isEmpty()) span
        else Span(toDocument(span.start), toDocument(span.end), span.source, span.parts.map(::toDocument))

    companion object {
        fun of(documentText: String, separator: String): WireText = when (separator) {
            "\r\n" -> {
                val positions = ArrayList<Int>()
                val sb = StringBuilder(documentText.length + documentText.length / 16)
                for (c in documentText) {
                    if (c == '\n') {
                        positions += sb.length
                        sb.append('\r')
                    }
                    sb.append(c)
                }
                WireText(sb.toString(), positions.toIntArray())
            }
            "\r" -> WireText(documentText.replace('\n', '\r'), IntArray(0))
            else -> WireText(documentText, IntArray(0))
        }
    }
}
