package dev.cocomellum.plugin.highlight

import com.intellij.openapi.editor.colors.TextAttributesKey
import com.intellij.openapi.fileTypes.PlainSyntaxHighlighter
import com.intellij.openapi.fileTypes.SyntaxHighlighter
import com.intellij.openapi.options.colors.AttributesDescriptor
import com.intellij.openapi.options.colors.ColorDescriptor
import com.intellij.openapi.options.colors.ColorSettingsPage
import javax.swing.Icon

/** Settings | Editor | Color Scheme | Co-Co Mellum. */
class SecretColorSettingsPage : ColorSettingsPage {
    override fun getDisplayName() = "Co-Co Mellum"

    override fun getIcon(): Icon = CocoIcons.Secret

    override fun getHighlighter(): SyntaxHighlighter = PlainSyntaxHighlighter()

    override fun getDemoText() = """
        # config/app.yaml
        database:
          host: <user>db-internal.corp</user>
          password: <secret>hunter2-but-longer</secret>
        aws_access_key_id: <secret>AKIAEXAMPLEEXAMPLE00</secret>
    """.trimIndent()

    override fun getAdditionalHighlightingTagToDescriptorMap(): Map<String, TextAttributesKey> =
        mapOf("secret" to SecretColors.SECRET, "user" to SecretColors.USER_SECRET)

    override fun getAttributeDescriptors(): Array<AttributesDescriptor> = arrayOf(
        AttributesDescriptor("Secret found by the detector", SecretColors.SECRET),
        AttributesDescriptor("Secret marked by you", SecretColors.USER_SECRET),
    )

    override fun getColorDescriptors(): Array<ColorDescriptor> = ColorDescriptor.EMPTY_ARRAY
}
