package dev.cocomellum.plugin.scan

import com.intellij.notification.NotificationAction
import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.options.ShowSettingsUtil
import com.intellij.openapi.project.Project
import com.intellij.util.messages.Topic
import dev.cocomellum.plugin.bridge.ScannerException
import dev.cocomellum.plugin.settings.CocoConfigurable

object CocoNotifications {
    private const val GROUP = "Co-Co Mellum"

    fun info(project: Project, content: String) = notify(project, content, NotificationType.INFORMATION)

    fun error(project: Project, title: String, e: ScannerException) {
        val hint = when (e.kind) {
            ScannerException.Kind.BRIDGE_MISSING -> "Set the Co-Co Mellum checkout in the settings."
            ScannerException.Kind.PYTHON_NOT_FOUND -> "Set the Python interpreter in the settings."
            ScannerException.Kind.BAD_SETUP -> "Check the Co-Co Mellum checkout and the detector in the settings."
            else -> null
        }
        val content = listOfNotNull(e.message?.let(::escape)?.replace("\n", "<br>"), hint).joinToString("<br>")
        val n = NotificationGroupManager.getInstance().getNotificationGroup(GROUP)
            .createNotification(title, content, NotificationType.ERROR)
        n.addAction(NotificationAction.createSimple("Open settings") {
            ShowSettingsUtil.getInstance().showSettingsDialog(project, CocoConfigurable::class.java)
        })
        n.notify(project)
    }

    private fun notify(project: Project, content: String, type: NotificationType) {
        NotificationGroupManager.getInstance().getNotificationGroup(GROUP)
            .createNotification(escape(content), type)
            .notify(project)
    }

    private fun escape(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
}

/** Published on the project message bus after the rules file changed through the plugin. */
fun interface RulesListener {
    fun rulesChanged()

    companion object {
        @JvmField
        val TOPIC: Topic<RulesListener> = Topic.create("Co-Co Mellum rules", RulesListener::class.java)
    }
}
