package dev.cocomellum.plugin.highlight

import com.intellij.openapi.editor.colors.TextAttributesKey
import com.intellij.openapi.editor.markup.GutterIconRenderer
import com.intellij.openapi.util.IconLoader
import com.intellij.openapi.util.Key
import dev.cocomellum.plugin.bridge.SpanSource
import javax.swing.Icon

object SecretColors {
    /** Values found by the detector, or already masked elsewhere in the project. */
    val SECRET: TextAttributesKey = TextAttributesKey.createTextAttributesKey("COCOMELLUM_SECRET")

    /** Values the user marked as secret. */
    val USER_SECRET: TextAttributesKey = TextAttributesKey.createTextAttributesKey("COCOMELLUM_USER_SECRET")

    fun forSource(source: SpanSource): TextAttributesKey = if (source == SpanSource.USER) USER_SECRET else SECRET
}

object CocoIcons {
    @JvmField
    val Secret: Icon = IconLoader.getIcon("/icons/secret.svg", CocoIcons::class.java)

    @JvmField
    val ToolWindow: Icon = IconLoader.getIcon("/icons/toolWindow.svg", CocoIcons::class.java)
}

/**
 * Attached to each of our highlighters: the value it stood for when scanned, and why it is a secret. A highlight
 * the bridge merged from several pieces keeps them in [parts] (value and source of each); the overrides act on
 * those, because the merged text itself is not a value any rule or detector span knows.
 */
data class SecretInfo(val value: String, val source: SpanSource, val parts: List<Part> = emptyList()) {
    data class Part(val value: String, val source: SpanSource)

    /** What Not a Secret allowlists: every piece of the highlight. */
    val notSecretValues: List<String>
        get() = if (parts.isEmpty()) listOf(value) else parts.map { it.value }.distinct()

    /** What Unmark removes: the pieces you marked as secret. */
    val userValues: List<String>
        get() = if (parts.isEmpty()) listOfNotNull(value.takeIf { source == SpanSource.USER })
        else parts.filter { it.source == SpanSource.USER }.map { it.value }.distinct()

    val tooltip: String
        get() = when (source) {
            SpanSource.USER -> "Secret (marked by you) — Co-Co Mellum masks this before it reaches the model. Right-click → Unmark"
            SpanSource.KNOWN -> "Secret (a value the gateways already masked in this project; they mask it at every occurrence) — " +
                "Co-Co Mellum masks this before it reaches the model. Right-click → Not a Secret"
            SpanSource.DETECTOR -> "Secret — Co-Co Mellum masks this before it reaches the model. Right-click → Not a Secret"
        }

    companion object {
        val KEY: Key<SecretInfo> = Key.create("cocomellum.secret")
    }
}

/** Gutter icon for the first secret on a line. */
class SecretGutterRenderer(private val info: SecretInfo) : GutterIconRenderer() {
    override fun getIcon(): Icon = CocoIcons.Secret

    override fun getTooltipText(): String = info.tooltip

    override fun getAlignment(): Alignment = Alignment.LEFT

    override fun equals(other: Any?): Boolean = other is SecretGutterRenderer && other.info.source == info.source

    override fun hashCode(): Int = info.source.hashCode()
}
