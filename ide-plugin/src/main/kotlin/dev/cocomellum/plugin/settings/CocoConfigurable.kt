package dev.cocomellum.plugin.settings

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ModalityState
import com.intellij.openapi.fileChooser.FileChooserDescriptorFactory
import com.intellij.openapi.options.BoundConfigurable
import com.intellij.openapi.ui.DialogPanel
import com.intellij.ui.components.JBPasswordField
import com.intellij.ui.dsl.builder.AlignX
import com.intellij.ui.dsl.builder.bindIntValue
import com.intellij.ui.dsl.builder.bindText
import com.intellij.ui.dsl.builder.panel
import dev.cocomellum.plugin.bridge.ScannerProvider

/** Settings | Tools | Co-Co Mellum. */
class CocoConfigurable : BoundConfigurable("Co-Co Mellum") {
    private val settings get() = CocoSettings.getInstance().state
    private lateinit var keyField: JBPasswordField

    /** The stored key, once read. The field stays disabled (and the key unmodified) until then. */
    private var keyLoaded: String? = null

    private var keyReady = false

    override fun createPanel(): DialogPanel {
        loadKey()
        return panel {
            group("Bridge") {
                row("Python:") {
                    textField()
                        .bindText({ settings.pythonPath ?: "" }, { settings.pythonPath = it.trim() })
                        .comment("Interpreter that runs gateway/ide_bridge.py (Python 3.9+, stdlib only).")
                        .align(AlignX.FILL)
                }
                row("Co-Co Mellum checkout:") {
                    textFieldWithBrowseButton(FileChooserDescriptorFactory.singleDir().withTitle("Co-Co Mellum Checkout"))
                        .bindText({ settings.gatewayHome ?: "" }, { settings.gatewayHome = it.trim() })
                        .comment(
                            "Folder that contains gateway/ide_bridge.py. Empty: \$COCOMELLUM_HOME, else found above the open project." +
                                (CocoSettings.getInstance().resolveGatewayHome()?.let { "<br>Currently: $it" } ?: "<br>Currently: not found")
                        )
                        .align(AlignX.FILL)
                }
            }
            group("Detection") {
                row("Detector:") {
                    textField()
                        .bindText({ settings.detector ?: "" }, { settings.detector = it.trim() })
                        .comment("MPG_DETECTOR for the bridge: pre_mellum (default: rules, then Mellum2), pre, pre_strict, regex, entropy, noop, mellum. Use the same as the gateway.")
                }
                row("MPG_CACHE:") {
                    textFieldWithBrowseButton(FileChooserDescriptorFactory.singleDir().withTitle("MPG_CACHE"))
                        .bindText({ settings.mpgCache ?: "" }, { settings.mpgCache = it.trim() })
                        .comment("Where the rules, shadow maps and vaults live. Empty: the default (~/.cache/mpg). Must match the gateways.")
                        .align(AlignX.FILL)
                }
                row("Mellum key:") {
                    keyField = passwordField()
                        .comment("For pre_mellum and mellum. Without it pre_mellum asks nothing and highlights everything its rules are unsure of. Stored in the IDE password safe and passed to the bridge as MELLUM_KEY.")
                        .align(AlignX.FILL)
                        .component
                    keyField.isEnabled = false
                }
                row("Scan timeout (s):") {
                    spinner(1..3600).bindIntValue({ settings.scanTimeoutSeconds }, { settings.scanTimeoutSeconds = it })
                }
            }
        }
    }

    /** Reads the key off the EDT (the password safe may block or prompt) and fills the field when it arrives. */
    private fun loadKey() {
        val app = ApplicationManager.getApplication()
        app.executeOnPooledThread {
            val key = MellumKey.get()
            app.invokeLater({
                keyLoaded = key
                keyReady = true
                if (::keyField.isInitialized) {
                    keyField.text = key ?: ""
                    keyField.isEnabled = true
                }
            }, ModalityState.any())
        }
    }

    override fun isModified(): Boolean = super.isModified() || keyChanged()

    override fun reset() {
        super.reset()
        if (keyReady && ::keyField.isInitialized) keyField.text = keyLoaded ?: ""
    }

    override fun apply() {
        super.apply()
        val keyChanged = keyChanged()
        val key = currentKey()
        if (keyChanged) keyLoaded = key.ifEmpty { null }
        // Off the EDT: the password safe and stopping the process may block. Restart after the key is stored,
        // so the next bridge sees it.
        ApplicationManager.getApplication().executeOnPooledThread {
            if (keyChanged) MellumKey.set(key)
            ScannerProvider.getInstance().restartBridge()
        }
    }

    private fun keyChanged(): Boolean = keyReady && currentKey() != (keyLoaded ?: "")

    private fun currentKey(): String = if (::keyField.isInitialized) String(keyField.password) else keyLoaded ?: ""
}
