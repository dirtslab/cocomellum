package dev.cocomellum.plugin.intentions

import com.intellij.codeInsight.intention.IntentionAction
import com.intellij.codeInsight.intention.PriorityAction
import com.intellij.codeInsight.intention.preview.IntentionPreviewInfo
import com.intellij.openapi.editor.Editor
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.psi.PsiFile
import dev.cocomellum.plugin.highlight.SecretInfo
import dev.cocomellum.plugin.highlight.SecretTarget
import dev.cocomellum.plugin.scan.ScanService

/** Alt+Enter on a highlight. The rules file is outside the project, so there is nothing to preview or write. */
abstract class SecretIntention : IntentionAction, PriorityAction, DumbAware {
    override fun getFamilyName() = "Co-Co Mellum"

    override fun startInWriteAction() = false

    override fun getPriority() = PriorityAction.Priority.HIGH

    override fun generatePreview(project: Project, editor: Editor, file: PsiFile): IntentionPreviewInfo = IntentionPreviewInfo.EMPTY

    protected abstract fun accepts(info: SecretInfo): Boolean

    protected abstract fun run(service: ScanService, info: SecretInfo, editor: Editor)

    private fun target(project: Project, editor: Editor?): SecretTarget? =
        editor?.let { SecretTarget.at(project, it, it.caretModel.offset) }?.takeIf { accepts(it.info) }

    override fun isAvailable(project: Project, editor: Editor?, file: PsiFile?) = target(project, editor) != null

    override fun invoke(project: Project, editor: Editor?, file: PsiFile?) {
        val target = target(project, editor) ?: return
        run(ScanService.getInstance(project), target.info, target.editor)
    }

    protected fun Editor.file() = FileDocumentManager.getInstance().getFile(document)
}

class MarkNotSecretIntention : SecretIntention() {
    override fun getText() = "Co-Co Mellum: Not a secret"

    override fun accepts(info: SecretInfo) = true

    override fun run(service: ScanService, info: SecretInfo, editor: Editor) = service.markNotSecret(info.notSecretValues, editor.file())
}

class UnmarkSecretIntention : SecretIntention() {
    override fun getText() = "Co-Co Mellum: Unmark secret"

    override fun accepts(info: SecretInfo) = info.userValues.isNotEmpty()

    override fun run(service: ScanService, info: SecretInfo, editor: Editor) = service.unmark(info.userValues, editor.file())
}
