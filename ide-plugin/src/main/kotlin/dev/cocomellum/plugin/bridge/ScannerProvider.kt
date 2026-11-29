package dev.cocomellum.plugin.bridge

import com.intellij.openapi.Disposable
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.util.Disposer
import dev.cocomellum.plugin.settings.CocoSettings
import org.jetbrains.annotations.TestOnly

/** Owns the IDE's single [BridgeProcess]; tests replace it with [overrideForTests]. */
@Service(Service.Level.APP)
class ScannerProvider : Disposable {
    private val bridge = BridgeProcess { CocoSettings.getInstance().bridgeConfig() }.also { Disposer.register(this, it) }

    @Volatile
    private var override: SecretScanner? = null

    val scanner: SecretScanner get() = override ?: bridge

    /** Settings changed: the next request starts a bridge with the new environment. */
    fun restartBridge() = bridge.restart()

    @TestOnly
    fun overrideForTests(scanner: SecretScanner?, parent: Disposable) {
        override = scanner
        Disposer.register(parent) { override = null }
    }

    override fun dispose() {}

    companion object {
        fun getInstance(): ScannerProvider = service()

        val scanner: SecretScanner get() = getInstance().scanner
    }
}
