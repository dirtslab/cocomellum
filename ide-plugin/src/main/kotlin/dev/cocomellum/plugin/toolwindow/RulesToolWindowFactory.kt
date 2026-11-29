package dev.cocomellum.plugin.toolwindow

import com.intellij.icons.AllIcons
import com.intellij.openapi.Disposable
import com.intellij.openapi.actionSystem.ActionManager
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.DefaultActionGroup
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ModalityState
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.SimpleToolWindowPanel
import com.intellij.openapi.util.Disposer
import com.intellij.openapi.wm.ToolWindow
import com.intellij.openapi.wm.ToolWindowFactory
import com.intellij.ui.CollectionListModel
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBList
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.content.ContentFactory
import com.intellij.ui.dsl.builder.Align
import com.intellij.ui.dsl.builder.panel
import com.intellij.ui.dsl.listCellRenderer.textListCellRenderer
import dev.cocomellum.plugin.bridge.RuleEntry
import dev.cocomellum.plugin.bridge.ScannerException
import dev.cocomellum.plugin.bridge.ScannerProvider
import dev.cocomellum.plugin.scan.RulesListener
import dev.cocomellum.plugin.scan.ScanService
import javax.swing.ListSelectionModel

/** The "Co-Co Mellum" tool window: the project's rules (hints only, never the raw values). */
class RulesToolWindowFactory : ToolWindowFactory, DumbAware {
    override fun createToolWindowContent(project: Project, toolWindow: ToolWindow) {
        val view = RulesView(project)
        val content = ContentFactory.getInstance().createContent(view, null, false)
        Disposer.register(content, view)
        toolWindow.contentManager.addContent(content)
    }
}

private class RulesView(private val project: Project) : SimpleToolWindowPanel(true, true), Disposable {
    private val secrets = CollectionListModel<RuleEntry>()
    private val notSecrets = CollectionListModel<RuleEntry>()
    private val secretList = list(secrets, "No values marked as secret")
    private val notSecretList = list(notSecrets, "No values marked as not a secret")
    private val pathLabel = JBLabel().apply { setCopyable(true) }

    init {
        secretList.addListSelectionListener { if (!secretList.isSelectionEmpty) notSecretList.clearSelection() }
        notSecretList.addListSelectionListener { if (!notSecretList.isSelectionEmpty) secretList.clearSelection() }

        val actions = DefaultActionGroup(RefreshAction(), RemoveAction())
        val toolbar = ActionManager.getInstance().createActionToolbar("CoCoMellumRules", actions, true)
        toolbar.targetComponent = this
        setToolbar(toolbar.component)

        setContent(panel {
            row { label("Marked as secret (masked everywhere in this project):") }
            row { cell(JBScrollPane(secretList)).align(Align.FILL) }.resizableRow()
            row { label("Not a secret (never masked in this project):") }
            row { cell(JBScrollPane(notSecretList)).align(Align.FILL) }.resizableRow()
            row { cell(pathLabel).align(Align.FILL) }
        })

        project.messageBus.connect(this).subscribe(RulesListener.TOPIC, RulesListener { refresh() })
        refresh()
    }

    private fun list(model: CollectionListModel<RuleEntry>, empty: String) = JBList(model).apply {
        selectionMode = ListSelectionModel.SINGLE_SELECTION
        emptyText.text = empty
        cellRenderer = textListCellRenderer { it?.hint ?: "" }
    }

    fun refresh() {
        val root = project.basePath ?: return
        ApplicationManager.getApplication().executeOnPooledThread {
            val result = runCatching { ScannerProvider.scanner.listRules(root) }
            ApplicationManager.getApplication().invokeLater({
                result.onSuccess { rules ->
                    secrets.replaceAll(rules.secrets)
                    notSecrets.replaceAll(rules.notSecrets)
                    pathLabel.text = "Rules file: ${rules.rulesPath ?: "?"}"
                }.onFailure { e ->
                    secrets.removeAll()
                    notSecrets.removeAll()
                    pathLabel.text = "Rules unavailable: ${(e as? ScannerException)?.message ?: e.toString()}"
                }
            }, ModalityState.any()) { project.isDisposed }
        }
    }

    private fun selected(): RuleEntry? = secretList.selectedValue ?: notSecretList.selectedValue

    private inner class RefreshAction : DumbAwareAction("Refresh", "Reload the rules file", AllIcons.Actions.Refresh) {
        override fun actionPerformed(e: AnActionEvent) = refresh()
    }

    private inner class RemoveAction : DumbAwareAction("Remove", "Remove the selected rule (the value is then masked only if the detector finds it or a gateway already masked it)", AllIcons.General.Remove) {
        override fun getActionUpdateThread() = ActionUpdateThread.EDT

        override fun update(e: AnActionEvent) {
            e.presentation.isEnabled = selected() != null
        }

        override fun actionPerformed(e: AnActionEvent) {
            val entry = selected() ?: return
            ScanService.getInstance(project).unmarkById(entry.id)
        }
    }

    override fun dispose() {}
}
