package dev.cocomellum.plugin

import dev.cocomellum.plugin.bridge.HelloInfo
import dev.cocomellum.plugin.bridge.RuleEntry
import dev.cocomellum.plugin.bridge.RulesList
import dev.cocomellum.plugin.bridge.ScanResult
import dev.cocomellum.plugin.bridge.ScannerException
import dev.cocomellum.plugin.bridge.SecretScanner
import dev.cocomellum.plugin.bridge.Span
import dev.cocomellum.plugin.bridge.SpanSource

/**
 * In-memory stand-in for the bridge: the "detector" finds every occurrence of [detected]; the rules behave like
 * gateway/rules.py (allowlist drops detector spans, user secrets are found everywhere, latest action wins), and
 * overlapping or touching spans are merged with their pieces in [Span.parts] like gateway/ide_bridge.py does.
 */
class FakeScanner(vararg detected: String) : SecretScanner {
    val detected = detected.toMutableList()
    val secrets = linkedSetOf<String>()
    val notSecrets = linkedSetOf<String>()
    val calls = mutableListOf<String>()

    /** The text of the last scan, as the plugin sent it. */
    var lastText: String? = null

    /** Runs inside every scan, before the answer (to edit the document meanwhile, say). */
    var onScan: (() -> Unit)? = null

    /** Thrown by every scan when set, like a failing detector. */
    var scanError: ScannerException? = null

    override fun hello() = HelloInfo(1, "fake", listOf("fake"))

    override fun scan(project: String, path: String, text: String): ScanResult {
        calls += "scan $path"
        lastText = text
        onScan?.invoke()
        scanError?.let { throw it }
        val spans = mutableListOf<Span>()
        for (v in detected) if (v !in notSecrets) spans += occurrences(text, v).map { Span(it.first, it.last + 1, SpanSource.DETECTOR) }
        for (v in secrets) spans += occurrences(text, v).map { Span(it.first, it.last + 1, SpanSource.USER) }
        return ScanResult(merge(spans), "/fake/rules.json")
    }

    private fun merge(spans: List<Span>): List<Span> {
        val pref = mapOf(SpanSource.USER to 3, SpanSource.DETECTOR to 2, SpanSource.KNOWN to 1)
        val groups = mutableListOf<MutableList<Span>>()
        for (s in spans.sortedWith(compareBy({ it.start }, { it.end }))) {
            val g = groups.lastOrNull()
            if (g != null && s.start <= g.maxOf { it.end }) g += s else groups += mutableListOf(s)
        }
        return groups.map { g ->
            val start = g.minOf { it.start }
            val end = g.maxOf { it.end }
            val pieces = g.groupBy { it.start to it.end }.values.map { l -> l.maxBy { pref.getValue(it.source) } }
            val single = pieces.size == 1 && pieces[0].start == start && pieces[0].end == end
            Span(start, end, g.maxBy { pref.getValue(it.source) }.source, if (single) emptyList() else pieces)
        }
    }

    override fun markSecret(project: String, value: String) {
        calls += "mark_secret $value"
        if (value.length < 4) throw ScannerException("the value is shorter than 4 characters")
        notSecrets -= value
        secrets += value
    }

    override fun markNotSecret(project: String, value: String) {
        calls += "mark_not_secret $value"
        secrets -= value
        notSecrets += value
    }

    override fun unmark(project: String, value: String): Boolean {
        calls += "unmark $value"
        return secrets.remove(value) or notSecrets.remove(value)
    }

    /** The ids of [listRules] are the values themselves here. */
    override fun unmarkById(project: String, id: String): Boolean {
        calls += "unmark_by_id $id"
        return secrets.remove(id) or notSecrets.remove(id)
    }

    override fun listRules(project: String) =
        RulesList("/fake/rules.json", secrets.map { RuleEntry(it, it.take(3)) }, notSecrets.map { RuleEntry(it, it.take(3)) })

    private fun occurrences(text: String, v: String): List<IntRange> {
        val out = mutableListOf<IntRange>()
        var i = text.indexOf(v)
        while (i >= 0) {
            out += i until i + v.length
            i = text.indexOf(v, i + 1)
        }
        return out
    }
}
