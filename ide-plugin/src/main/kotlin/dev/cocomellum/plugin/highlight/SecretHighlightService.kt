package dev.cocomellum.plugin.highlight

import com.intellij.openapi.Disposable
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ModalityState
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.editor.Document
import com.intellij.openapi.editor.EditorFactory
import com.intellij.openapi.editor.event.DocumentEvent
import com.intellij.openapi.editor.colors.EditorColorsManager
import com.intellij.openapi.editor.event.DocumentListener
import com.intellij.openapi.editor.ex.RangeHighlighterEx
import com.intellij.openapi.editor.impl.DocumentMarkupModel
import com.intellij.openapi.editor.markup.HighlighterLayer
import com.intellij.openapi.editor.markup.HighlighterTargetArea
import com.intellij.openapi.editor.markup.MarkupModel
import com.intellij.openapi.editor.markup.RangeHighlighter
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.Project
import com.intellij.ui.ColorUtil
import com.intellij.openapi.vfs.VirtualFile
import dev.cocomellum.plugin.bridge.Span
import java.util.concurrent.ConcurrentHashMap

/**
 * Our highlighters live on the document's markup model (DocumentMarkupModel), so every editor of the document
 * shows them and they survive closing and reopening the editor. Each carries a [SecretInfo] in its user data.
 *
 * For files whose document gets unloaded (a file scanned from the Project view and never opened, or closed),
 * the highlights are kept as a snapshot and put back when the file is opened again, if the text still matches.
 *
 * Mutating methods run on the EDT.
 */
@Service(Service.Level.PROJECT)
class SecretHighlightService(private val project: Project) : Disposable {
    data class Stored(val start: Int, val end: Int, val info: SecretInfo)

    private val stored = ConcurrentHashMap<VirtualFile, List<Stored>>()

    init {
        EditorFactory.getInstance().eventMulticaster.addDocumentListener(object : DocumentListener {
            override fun beforeDocumentChange(event: DocumentEvent) = dropEditedHighlights(event)
        }, this)
    }

    /** Replaces our highlights in [document] with [spans] (UTF-16 offsets into [text], the text that was scanned). */
    fun apply(document: Document, text: CharSequence, spans: List<Span>) {
        ApplicationManager.getApplication().assertIsDispatchThread()
        val markup = markup(document, create = true)!!
        removeOurs(markup)
        val lines = HashSet<Int>()
        for (span in spans) {
            if (span.start < 0 || span.end > text.length || span.start >= span.end || span.end > document.textLength) continue
            val value = text.subSequence(span.start, span.end).toString()
            if ('\n' in value) continue
            val parts = span.parts.filter { it.start >= span.start && it.end <= span.end && it.start < it.end }
                .map { SecretInfo.Part(text.subSequence(it.start, it.end).toString(), it.source) }
            add(markup, document, span.start, span.end, SecretInfo(value, span.source, parts), lines)
        }
        remember(document)
    }

    fun clear(document: Document) {
        markup(document, create = false)?.let(::removeOurs)
        FileDocumentManager.getInstance().getFile(document)?.let { stored.remove(it) }
    }

    fun clearAll() {
        for (file in stored.keys.toList()) {
            FileDocumentManager.getInstance().getCachedDocument(file)?.let { clear(it) }
            stored.remove(file)
        }
    }

    /** Our valid highlighters in [document], in document order. Safe to call from a read action. */
    fun highlighters(document: Document): List<RangeHighlighter> =
        markup(document, create = false)?.allHighlighters
            ?.filter { it.isValid && it.getUserData(SecretInfo.KEY) != null }
            ?.sortedBy { it.startOffset }
            ?: emptyList()

    /** The highlight at [offset] (start ≤ offset ≤ end), if any. */
    fun highlightAt(document: Document, offset: Int): RangeHighlighter? =
        highlighters(document).firstOrNull { offset >= it.startOffset && offset <= it.endOffset }

    /** Files with highlights (open or not): rescanned after a rule change. */
    fun filesWithHighlights(): List<VirtualFile> = stored.filterValues { it.isNotEmpty() }.keys.filter { it.isValid }

    /** Called when an editor for [file] closes: keep the current highlights in case the document is unloaded. */
    fun onFileClosed(file: VirtualFile) {
        FileDocumentManager.getInstance().getCachedDocument(file)?.let(::remember)
    }

    /** Called when [file] is opened: if its document was unloaded and lost the highlights, put them back. */
    fun onFileOpened(file: VirtualFile) {
        val snapshot = stored[file] ?: return
        val document = FileDocumentManager.getInstance().getDocument(file) ?: return
        if (highlighters(document).isNotEmpty()) return
        val markup = markup(document, create = true)!!
        val text = document.immutableCharSequence
        val lines = HashSet<Int>()
        for (s in snapshot) {
            if (s.end <= text.length && text.subSequence(s.start, s.end).toString() == s.info.value) {
                add(markup, document, s.start, s.end, s.info, lines)
            }
        }
        remember(document)
    }

    private fun add(markup: MarkupModel, document: Document, start: Int, end: Int, info: SecretInfo, linesWithIcon: MutableSet<Int>) {
        val key = SecretColors.forSource(info.source)
        val h = markup.addRangeHighlighter(key, start, end, HighlighterLayer.WARNING + 1, HighlighterTargetArea.EXACT_RANGE)
        val scheme = EditorColorsManager.getInstance().globalScheme
        val fromScheme = scheme.getAttributes(key)
        if (fromScheme == null || fromScheme.isEmpty) {
            (h as? RangeHighlighterEx)?.setTextAttributes(SecretColors.fallback(info.source, ColorUtil.isDark(scheme.defaultBackground)))
        }
        h.putUserData(SecretInfo.KEY, info)
        h.errorStripeTooltip = info.tooltip
        h.isGreedyToLeft = false
        h.isGreedyToRight = false
        if (linesWithIcon.add(document.getLineNumber(start))) h.gutterIconRenderer = SecretGutterRenderer(info)
    }

    private fun remember(document: Document) {
        val file = FileDocumentManager.getInstance().getFile(document) ?: return
        val now = highlighters(document).map { Stored(it.startOffset, it.endOffset, it.getUserData(SecretInfo.KEY)!!) }
        if (now.isEmpty()) stored.remove(file) else stored[file] = now
    }

    /** The value a highlight stood for is gone once the text inside it changes: drop that highlight. */
    private fun dropEditedHighlights(event: DocumentEvent) {
        val document = event.document
        val file = FileDocumentManager.getInstance().getFile(document) ?: return
        if (!stored.containsKey(file)) return
        val from = event.offset
        val to = event.offset + event.oldLength
        val hit = highlighters(document).filter { h ->
            if (event.oldLength == 0) from > h.startOffset && from < h.endOffset
            else from < h.endOffset && to > h.startOffset
        }
        if (hit.isEmpty()) return
        val markup = markup(document, create = false) ?: return
        hit.forEach(markup::removeHighlighter)
        remember(document)
    }

    private fun removeOurs(markup: MarkupModel) {
        markup.allHighlighters.filter { it.getUserData(SecretInfo.KEY) != null }.forEach(markup::removeHighlighter)
    }

    private fun markup(document: Document, create: Boolean): MarkupModel? =
        DocumentMarkupModel.forDocument(document, project, create)

    /**
     * The highlighters live on the documents, not in the plugin: remove them, or a dynamic unload/update would
     * leave them (and our renderer and key classes) in every open document, out of reach of the new plugin.
     */
    override fun dispose() {
        val documents = LinkedHashSet<Document>()
        val fdm = FileDocumentManager.getInstance()
        stored.keys.forEach { file -> fdm.getCachedDocument(file)?.let(documents::add) }
        EditorFactory.getInstance().allEditors.filter { it.project == null || it.project === project }.mapTo(documents) { it.document }
        stored.clear()
        val removeAll = {
            for (d in documents) runCatching { markup(d, create = false)?.let(::removeOurs) }
        }
        val app = ApplicationManager.getApplication()
        if (app.isDispatchThread) removeAll() else app.invokeLater(removeAll, ModalityState.any())
    }

    companion object {
        fun getInstance(project: Project): SecretHighlightService = project.service()
    }
}
