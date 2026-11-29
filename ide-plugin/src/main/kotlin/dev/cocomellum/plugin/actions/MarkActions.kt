package dev.cocomellum.plugin.actions

import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.editor.Editor
import com.intellij.openapi.fileEditor.FileDocumentManager
import dev.cocomellum.plugin.highlight.SecretTarget
import dev.cocomellum.plugin.scan.ScanService

/**
 * Not a Secret: allowlists the value under the right-click (or the caret) for this project, in the IDE and in
 * both gateways. Allowed for every highlight, token formats included: the user can override anything. A merged
 * highlight allowlists each of its pieces. Without a highlight there, it allowlists the selected text, so a value
 * the IDE does not highlight (the live gateway runs the detector on chat text, which can flag more) can be
 * overridden too.
 */
class MarkNotSecretAction : CocoAction() {
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabledAndVisible = values(e) != null
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val editor = e.getData(CommonDataKeys.EDITOR) ?: return
        val values = values(e) ?: return
        ScanService.getInstance(project).markNotSecret(values, editor.file())
    }

    companion object {
        /** The highlight under the right-click (or caret) wins; else a non-blank single-line selection; else null. */
        fun values(e: AnActionEvent): List<String>? {
            SecretTarget.from(e)?.let { return it.info.notSecretValues }
            val selection = e.getData(CommonDataKeys.EDITOR)?.selectionModel?.selectedText
            return if (selection.isNullOrBlank() || '\n' in selection || '\r' in selection) null else listOf(selection)
        }
    }
}

/** Unmark: removes the value(s) the user marked as secret (visible on a highlight that has one). */
class UnmarkSecretAction : CocoAction() {
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabledAndVisible = SecretTarget.from(e)?.info?.userValues?.isNotEmpty() == true
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val target = SecretTarget.from(e) ?: return
        val values = target.info.userValues.ifEmpty { return }
        ScanService.getInstance(project).unmark(values, target.editor.file())
    }
}

/** Mark as Secret: the selected value is masked at every occurrence in the project. */
class MarkSecretAction : CocoAction() {
    override fun update(e: AnActionEvent) {
        val editor = e.getData(CommonDataKeys.EDITOR)
        val p = e.presentation
        p.isVisible = e.project != null && editor != null
        if (editor == null) return
        val problem = problem(editor.selectionModel.selectedText)
        p.isEnabled = problem == null
        p.description = problem ?: DESCRIPTION
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val editor = e.getData(CommonDataKeys.EDITOR) ?: return
        val value = editor.selectionModel.selectedText ?: return
        if (problem(value) != null) return
        ScanService.getInstance(project).markSecret(value, editor.file())
    }

    companion object {
        const val DESCRIPTION = "Mask the selected value everywhere in this project, in the IDE and in the Co-Co Mellum gateways"
        const val MIN_LENGTH = 4
        private val PLACEHOLDER = Regex("<SECRET_\\d+>|<GATEWAY_SECRET>")

        /** Why [selection] cannot be marked, or null if it can (the bridge checks the same rules again). */
        fun problem(selection: String?): String? = when {
            selection.isNullOrBlank() -> "Select the value to mark as secret"
            '\n' in selection || '\r' in selection -> "Select a value on a single line"
            selection.length < MIN_LENGTH -> "Select at least $MIN_LENGTH characters"
            PLACEHOLDER.containsMatchIn(selection) -> "A gateway placeholder cannot be marked"
            else -> null
        }
    }
}

internal fun Editor.file() = FileDocumentManager.getInstance().getFile(document)
