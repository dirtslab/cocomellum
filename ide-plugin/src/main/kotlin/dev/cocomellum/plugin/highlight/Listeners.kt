package dev.cocomellum.plugin.highlight

import com.intellij.openapi.actionSystem.ActionPlaces
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.editor.Editor
import com.intellij.openapi.editor.event.EditorMouseEvent
import com.intellij.openapi.editor.event.EditorMouseEventArea
import com.intellij.openapi.editor.event.EditorMouseListener
import com.intellij.openapi.editor.markup.RangeHighlighter
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.fileEditor.FileEditorManagerListener
import com.intellij.openapi.project.Project
import com.intellij.openapi.util.Key
import com.intellij.openapi.vfs.VirtualFile
import javax.swing.SwingUtilities

/**
 * Remembers where the user right-clicked, so the editor popup's *Not a Secret* acts on the highlight under the
 * mouse even when the caret stays elsewhere (the editor does not move the caret on a right-click inside a selection).
 */
class PopupOffsetRecorder : EditorMouseListener {
    override fun mousePressed(event: EditorMouseEvent) {
        val mouse = event.mouseEvent
        if (event.area != EditorMouseEventArea.EDITING_AREA) return
        if (mouse.isPopupTrigger || SwingUtilities.isRightMouseButton(mouse)) {
            event.editor.putUserData(KEY, Click(event.offset, System.currentTimeMillis()))
        }
    }

    private data class Click(val offset: Int, val at: Long)

    companion object {
        private val KEY = Key.create<Click>("cocomellum.popupOffset")
        private const val MAX_AGE_MS = 10_000

        /** Right-click offset for actions shown in the editor popup, else the caret offset. */
        fun offset(editor: Editor, place: String?): Int {
            if (place == ActionPlaces.EDITOR_POPUP) {
                val click = editor.getUserData(KEY)
                if (click != null && System.currentTimeMillis() - click.at < MAX_AGE_MS && click.offset <= editor.document.textLength) {
                    return click.offset
                }
            }
            return editor.caretModel.offset
        }
    }
}

/** The highlight an editor action acts on: under the right-click in the popup, else at the caret ([offset]). */
data class SecretTarget(val editor: Editor, val highlighter: RangeHighlighter, val info: SecretInfo, val offset: Int) {
    /** [offset] lies inside the highlight, not on one of its two edges. */
    val strictlyInside: Boolean get() = offset > highlighter.startOffset && offset < highlighter.endOffset

    companion object {
        fun at(project: Project, editor: Editor, offset: Int): SecretTarget? {
            val h = SecretHighlightService.getInstance(project).highlightAt(editor.document, offset) ?: return null
            return SecretTarget(editor, h, h.getUserData(SecretInfo.KEY) ?: return null, offset)
        }

        fun from(e: AnActionEvent): SecretTarget? {
            val project = e.project ?: return null
            val editor = e.getData(CommonDataKeys.EDITOR) ?: return null
            return at(project, editor, PopupOffsetRecorder.offset(editor, e.place))
        }
    }
}

/** Puts highlights back on reopened files whose document was unloaded, and snapshots them on close. */
class SecretFileListener(private val project: Project) : FileEditorManagerListener {
    override fun fileOpened(source: FileEditorManager, file: VirtualFile) =
        SecretHighlightService.getInstance(project).onFileOpened(file)

    override fun fileClosed(source: FileEditorManager, file: VirtualFile) =
        SecretHighlightService.getInstance(project).onFileClosed(file)
}
