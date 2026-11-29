package dev.cocomellum.plugin.highlight

import com.intellij.openapi.editor.colors.TextAttributesKey
import com.intellij.openapi.editor.markup.EffectType
import com.intellij.openapi.editor.markup.TextAttributes
import com.intellij.openapi.editor.markup.GutterIconRenderer
import com.intellij.openapi.util.IconLoader
import com.intellij.openapi.util.Key
import dev.cocomellum.plugin.bridge.SpanSource
import java.awt.Color
import java.awt.Font
import javax.swing.Icon

object SecretColors {
    /** Values found by the detector, or already masked elsewhere in the project. */
    val SECRET: TextAttributesKey = TextAttributesKey.createTextAttributesKey("COCOMELLUM_SECRET")

    /** Values the user marked as secret. */
    val USER_SECRET: TextAttributesKey = TextAttributesKey.createTextAttributesKey("COCOMELLUM_USER_SECRET")

    fun forSource(source: SpanSource): TextAttributesKey = if (source == SpanSource.USER) USER_SECRET else SECRET

    /**
     * Used when the editor's color scheme has no attributes for our keys (a third-party or custom scheme we
     * didn't register colors for), so the box around the secret is never invisible. Same colors as the bundled
     * scheme files.
     */
    fun fallback(source: SpanSource, dark: Boolean): TextAttributes {
        val (background, effect) = when {
            source == SpanSource.USER && dark -> 0x3E3560 to 0x9C84E0
            source == SpanSource.USER -> 0xECE6FB to 0x7B5CD6
            dark -> 0x582D2D to 0xD25252
            else -> 0xFCE4E4 to 0xD9534F
        }
        return TextAttributes(null, Color(background), Color(effect), EffectType.ROUNDED_BOX, Font.PLAIN)
            .apply { errorStripeColor = Color(effect) }
    }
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
