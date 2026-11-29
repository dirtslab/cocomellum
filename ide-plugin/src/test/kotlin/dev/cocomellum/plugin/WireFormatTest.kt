package dev.cocomellum.plugin

import dev.cocomellum.plugin.bridge.BridgeProcess
import dev.cocomellum.plugin.bridge.Span
import dev.cocomellum.plugin.bridge.SpanSource
import dev.cocomellum.plugin.scan.WireText
import org.junit.Assert.assertEquals
import org.junit.Test

/** What goes over the wire to the bridge: request encoding, key scrubbing, line separators. */
class WireFormatTest {
    @Test
    fun requestsEscapeEveryNonAsciiUnitIncludingLoneSurrogates() {
        val line = BridgeProcess.encodeRequest(7, mapOf("op" to "scan", "text" to "a\uD800b \"q\" \\ 😀\n\té"))
        val expected = "{\"id\":7,\"op\":\"scan\",\"text\":\"a\\ud800b \\\"q\\\" \\\\ \\ud83d\\ude00\\n\\t\\u00e9\"}"
        assertEquals(expected, line)
    }

    @Test
    fun scrubReplacesTheKeyEverywhere() {
        assertEquals("key *** and *** again", BridgeProcess.scrub("key KEY1 and KEY1 again", "KEY1"))
        assertEquals("no key here", BridgeProcess.scrub("no key here", null))
        assertEquals("abc stays: a key that short is not scrubbed", BridgeProcess.scrub("abc stays: a key that short is not scrubbed", "abc"))
    }

    @Test
    fun wireTextMapsOffsetsBack() {
        val doc = "a=1\npassword=x\n\nkey=yy"
        val wire = WireText.of(doc, "\r\n")
        assertEquals("a=1\r\npassword=x\r\n\r\nkey=yy", wire.text)
        for (needle in listOf("a=1", "x", "key", "yy")) {
            val w = wire.text.indexOf(needle)
            assertEquals(needle, doc.indexOf(needle), wire.toDocument(w))
            assertEquals(needle, doc.indexOf(needle) + needle.length, wire.toDocument(w + needle.length))
        }
        val span = wire.toDocument(Span(wire.text.indexOf("yy"), wire.text.length, SpanSource.USER, listOf(Span(wire.text.indexOf("yy"), wire.text.length, SpanSource.USER))))
        assertEquals(Span(doc.indexOf("yy"), doc.length, SpanSource.USER, listOf(Span(doc.indexOf("yy"), doc.length, SpanSource.USER))), span)
        assertEquals("x\ry", WireText.of("x\ny", "\r").text)
        assertEquals(5, WireText.of("x\ny", "\n").toDocument(5))
    }
}
