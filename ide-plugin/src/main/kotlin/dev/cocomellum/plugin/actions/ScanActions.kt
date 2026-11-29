package dev.cocomellum.plugin.actions

import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.vfs.VirtualFile
import dev.cocomellum.plugin.highlight.SecretHighlightService
import dev.cocomellum.plugin.scan.ScanService

/** Base for our actions: data is read in update(), so update runs in the background. */
abstract class CocoAction : AnAction(), DumbAware {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT
}

/** The file of the current editor, else the selected file. */
internal fun AnActionEvent.currentFile(): VirtualFile? =
    getData(CommonDataKeys.EDITOR)?.let { FileDocumentManager.getInstance().getFile(it.document) }
        ?: getData(CommonDataKeys.VIRTUAL_FILE)?.takeIf { !it.isDirectory }

/** Scan File for Secrets: highlights what the gateway would mask in the current file (unsaved text included). */
class ScanFileAction : CocoAction() {
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabledAndVisible = e.project != null && e.currentFile() != null
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val file = e.currentFile() ?: return
        ScanService.getInstance(project).scan(listOf(file))
    }
}

/** Scan for Secrets on files and folders picked in the Project view (folders recursively). */
class ScanSelectedFilesAction : CocoAction() {
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabledAndVisible = e.project != null && !e.getData(CommonDataKeys.VIRTUAL_FILE_ARRAY).isNullOrEmpty()
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val files = e.getData(CommonDataKeys.VIRTUAL_FILE_ARRAY)?.toList().orEmpty()
        if (files.isNotEmpty()) ScanService.getInstance(project).scan(files, recursive = true)
    }
}

/** Removes every Co-Co Mellum highlight in the project. The rules are not touched. */
class ClearHighlightsAction : CocoAction() {
    override fun update(e: AnActionEvent) {
        val project = e.project
        e.presentation.isVisible = project != null
        e.presentation.isEnabled = project != null && SecretHighlightService.getInstance(project).filesWithHighlights().isNotEmpty()
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        SecretHighlightService.getInstance(project).clearAll()
    }
}
