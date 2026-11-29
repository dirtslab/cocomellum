package dev.cocomellum.plugin.settings

import com.intellij.credentialStore.CredentialAttributes
import com.intellij.credentialStore.Credentials
import com.intellij.credentialStore.generateServiceName
import com.intellij.ide.passwordSafe.PasswordSafe
import com.intellij.openapi.components.BaseState
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.SimplePersistentStateComponent
import com.intellij.openapi.components.State
import com.intellij.openapi.components.Storage
import com.intellij.openapi.components.service
import com.intellij.openapi.project.ProjectManager
import dev.cocomellum.plugin.bridge.BridgeConfig
import java.io.File

/** Application settings. Holds no secret: the Mellum key lives in [MellumKey] (PasswordSafe). */
@Service(Service.Level.APP)
@State(name = "CoCoMellumSettings", storages = [Storage("cocomellum.xml")])
class CocoSettings : SimplePersistentStateComponent<CocoSettings.SettingsState>(SettingsState()) {
    class SettingsState : BaseState() {
        var pythonPath by string(DEFAULT_PYTHON)

        /** Empty: \$COCOMELLUM_HOME, else a checkout found above an open project. */
        var gatewayHome by string("")
        var detector by string(DEFAULT_DETECTOR)

        /** Empty: the bridge's default (\$MPG_CACHE of the IDE, else ~/.cache/mpg). */
        var mpgCache by string("")
        var scanTimeoutSeconds by property(DEFAULT_SCAN_TIMEOUT_S)
    }

    /**
     * The checkout that contains gateway/ide_bridge.py: the setting, else \$COCOMELLUM_HOME,
     * else the first open project (or one of its parents) that contains it.
     */
    fun resolveGatewayHome(): File? {
        state.gatewayHome?.takeIf { it.isNotBlank() }?.let { return File(it) }
        System.getenv("COCOMELLUM_HOME")?.takeIf { it.isNotBlank() }?.let { return File(it) }
        for (start in ProjectManager.getInstance().openProjects.mapNotNull { it.basePath }) {
            var dir: File? = File(start)
            while (dir != null) {
                if (dir.resolve(BridgeConfig.BRIDGE_SCRIPT).isFile) return dir
                dir = dir.parentFile
            }
        }
        return null
    }

    /** Called when the bridge starts (off the EDT: reading PasswordSafe may block). */
    fun bridgeConfig(): BridgeConfig = BridgeConfig(
        python = state.pythonPath?.takeIf { it.isNotBlank() } ?: DEFAULT_PYTHON,
        gatewayHome = resolveGatewayHome(),
        detector = state.detector?.takeIf { it.isNotBlank() } ?: DEFAULT_DETECTOR,
        mpgCache = state.mpgCache?.takeIf { it.isNotBlank() },
        mellumKey = MellumKey.get(),
        scanTimeoutMs = state.scanTimeoutSeconds.coerceAtLeast(1) * 1000L,
    )

    companion object {
        const val DEFAULT_PYTHON = "python3"
        /** The team detector (gateway/detector_registry.py DEFAULT): step 1 rules, then Mellum2 on what they are unsure of. */
        const val DEFAULT_DETECTOR = "pre_mellum"
        const val DEFAULT_SCAN_TIMEOUT_S = 300

        fun getInstance(): CocoSettings = service()
    }
}

/** The Mellum key for the Mellum2 detectors (`pre_mellum`, `mellum`), kept in the IDE's password safe, never in settings XML. */
object MellumKey {
    private val attributes get() = CredentialAttributes(generateServiceName("Co-Co Mellum", "MELLUM_KEY"))

    fun get(): String? = PasswordSafe.instance.getPassword(attributes)?.takeIf { it.isNotEmpty() }

    fun set(value: String?) {
        PasswordSafe.instance.set(attributes, value?.takeIf { it.isNotEmpty() }?.let { Credentials("MELLUM_KEY", it) })
    }
}
