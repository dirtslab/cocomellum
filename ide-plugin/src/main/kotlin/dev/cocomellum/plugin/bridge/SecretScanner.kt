package dev.cocomellum.plugin.bridge

/**
 * What the plugin needs from the gateway side: the detector plus the per-project rules.
 * The real implementation is [BridgeProcess] (gateway/ide_bridge.py); tests swap in a fake through [ScannerProvider].
 *
 * Every call blocks until the answer arrives, so call it off the EDT. Failures throw [ScannerException].
 */
interface SecretScanner {
    fun hello(): HelloInfo

    /** [text] is the document text; the returned offsets are UTF-16 offsets into it (what IntelliJ counts). */
    fun scan(project: String, path: String, text: String): ScanResult

    fun markSecret(project: String, value: String)

    fun markNotSecret(project: String, value: String)

    /** Removes [value] from either list. Returns whether something was removed. */
    fun unmark(project: String, value: String): Boolean

    /** Removes the entry with this id (the value's sha256, as listed by [listRules]) from either list. */
    fun unmarkById(project: String, id: String): Boolean

    fun listRules(project: String): RulesList
}

enum class SpanSource(val wire: String) {
    /** The detector found it. */
    DETECTOR("detector"),

    /** The user marked this value as a secret. */
    USER("user"),

    /** The gateways already masked this value elsewhere in the project. */
    KNOWN("known");

    companion object {
        fun fromWire(s: String?): SpanSource = entries.firstOrNull { it.wire == s } ?: DETECTOR
    }
}

/**
 * A range to highlight. A span the bridge merged from several overlapping or touching pieces (a value you marked
 * next to a detector finding, say) lists them in [parts]: those are the values the rules know, so Not a Secret
 * and Unmark act on them. Empty when the span is a single piece.
 */
data class Span(val start: Int, val end: Int, val source: SpanSource, val parts: List<Span> = emptyList())

data class ScanResult(val spans: List<Span>, val rulesPath: String?)

data class HelloInfo(val protocol: Int, val detector: String, val detectors: List<String>)

/** One rules entry. [id] is the sha256 of the value; the raw value never leaves the bridge. */
data class RuleEntry(val id: String, val hint: String)

data class RulesList(val rulesPath: String?, val secrets: List<RuleEntry>, val notSecrets: List<RuleEntry>)

class ScannerException(message: String, val kind: Kind = Kind.BRIDGE_ERROR, cause: Throwable? = null) :
    Exception(message, cause) {
    enum class Kind {
        /** gateway/ide_bridge.py not found: the settings point to the wrong checkout. */
        BRIDGE_MISSING,

        /** The Python interpreter could not be started. */
        PYTHON_NOT_FOUND,

        /** The bridge answered ok:false (detector error, invalid value, ...). */
        BRIDGE_ERROR,

        /** The bridge speaks another protocol version, or lacks the configured detector (found at start by `hello`). */
        BAD_SETUP,

        /** The bridge died or did not answer in time. */
        BRIDGE_CRASHED,
        TIMEOUT,
    }

    /** Problems the user fixes in the settings. */
    val isSetupProblem: Boolean get() = kind == Kind.BRIDGE_MISSING || kind == Kind.PYTHON_NOT_FOUND || kind == Kind.BAD_SETUP
}
