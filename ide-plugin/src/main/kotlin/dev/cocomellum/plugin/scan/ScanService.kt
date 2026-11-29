package dev.cocomellum.plugin.scan

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ModalityState
import com.intellij.openapi.application.runReadActionBlocking
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.editor.Document
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.progress.Task
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VfsUtilCore
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.openapi.vfs.VirtualFileVisitor
import dev.cocomellum.plugin.bridge.ScanResult
import dev.cocomellum.plugin.bridge.ScannerException
import dev.cocomellum.plugin.bridge.ScannerProvider
import dev.cocomellum.plugin.bridge.SecretScanner
import dev.cocomellum.plugin.bridge.SpanSource
import dev.cocomellum.plugin.highlight.SecretHighlightService

/**
 * Runs scans and rule changes in cancellable background tasks and applies the results on the EDT.
 *
 * The document text is captured in a read action (unsaved edits included) and sent with the file's own line
 * separators, since the gateways scan the file's bytes (\r\n kept) and the detector may see the two differently;
 * the offsets are mapped back to the document. If the document changed while the bridge was scanning, the file
 * is scanned again (at most [MAX_ATTEMPTS] times).
 */
@Service(Service.Level.PROJECT)
class ScanService(private val project: Project) {

    /** Scans [roots] (files, or folders recursively when [recursive]) and reports the result in a balloon. */
    fun scan(roots: List<VirtualFile>, recursive: Boolean = false) {
        val root = projectRoot() ?: return
        run("Scan") { indicator ->
            val files = if (recursive) runReadActionBlocking { collect(roots) } else roots
            if (files.isEmpty()) {
                CocoNotifications.info(project, "No text files to scan.")
                return@run
            }
            val scanned = scanFiles(root, files, indicator) ?: return@run
            CocoNotifications.info(project, summary(scanned.results, scanned.skipped))
        }
    }

    fun markSecret(value: String, alsoRescan: VirtualFile?) =
        changeRules("Mark as Secret", alsoRescan) { s, root -> s.markSecret(root, value) }

    /** Allowlists every value of [values] (the pieces of one highlight, or a selection). */
    fun markNotSecret(values: List<String>, alsoRescan: VirtualFile?) =
        changeRules("Not a Secret", alsoRescan) { s, root -> values.forEach { s.markNotSecret(root, it) } }

    /** Removes [values] from the rules; says so when none of them was there. */
    fun unmark(values: List<String>, alsoRescan: VirtualFile?) =
        changeRules("Unmark", alsoRescan) { s, root ->
            if (values.map { s.unmark(root, it) }.none { it }) {
                CocoNotifications.info(project, "Nothing to unmark: this value is not in your rules (any more). Refresh the Co-Co Mellum tool window to see them.")
            }
        }

    fun unmarkById(id: String) = changeRules("Unmark", null) { s, root ->
        if (!s.unmarkById(root, id)) CocoNotifications.info(project, "Nothing to remove: the entry is no longer in the rules file.")
    }

    /** Changes the rules, then rescans every file that has highlights (and [alsoRescan]) so all occurrences update. */
    private fun changeRules(title: String, alsoRescan: VirtualFile?, op: (SecretScanner, String) -> Unit) {
        val root = projectRoot() ?: return
        run(title) { indicator ->
            try {
                op(ScannerProvider.scanner, root)
            } finally {
                project.messageBus.syncPublisher(RulesListener.TOPIC).rulesChanged()
            }
            val files = (SecretHighlightService.getInstance(project).filesWithHighlights() + listOfNotNull(alsoRescan)).distinct()
            scanFiles(root, files, indicator)
        }
    }

    private fun run(title: String, body: (ProgressIndicator) -> Unit) {
        ProgressManager.getInstance().run(object : Task.Backgroundable(project, "Co-Co Mellum: $title", true) {
            override fun run(indicator: ProgressIndicator) {
                try {
                    body(indicator)
                } catch (e: ScannerException) {
                    CocoNotifications.error(project, "Co-Co Mellum: $title failed", e)
                }
            }
        })
    }

    internal data class FileResult(val file: VirtualFile, val result: ScanResult)

    /** [skipped]: files that were not scanned (not loadable as text, or changed during every attempt). */
    private data class Scanned(val results: List<FileResult>, val skipped: List<VirtualFile>)

    /** Null when the scan was abandoned (project closed). Throws [ScannerException] on the first failure. */
    private fun scanFiles(root: String, files: List<VirtualFile>, indicator: ProgressIndicator): Scanned? {
        val results = ArrayList<FileResult>()
        val skipped = ArrayList<VirtualFile>()
        indicator.isIndeterminate = files.size == 1
        for ((i, file) in files.withIndex()) {
            indicator.checkCanceled()
            if (project.isDisposed) return null
            indicator.text2 = file.presentableUrl
            indicator.fraction = i.toDouble() / files.size
            val result = scanFile(root, file)
            if (result != null) results += FileResult(file, result) else skipped += file
        }
        return Scanned(results, skipped)
    }

    /** Null when the file was not scanned: invalid, no text document, or changed during all [MAX_ATTEMPTS]. */
    private fun scanFile(root: String, file: VirtualFile): ScanResult? {
        repeat(MAX_ATTEMPTS) {
            val captured = runReadActionBlocking {
                if (!file.isValid) return@runReadActionBlocking null
                val fdm = FileDocumentManager.getInstance()
                val doc = fdm.getDocument(file) ?: return@runReadActionBlocking null
                Captured(doc, doc.immutableCharSequence.toString(), doc.modificationStamp, fdm.getLineSeparator(file, project))
            } ?: return null
            val wire = WireText.of(captured.text, captured.separator)
            val raw = ScannerProvider.scanner.scan(root, relativePath(root, file), wire.text)
            val result = raw.copy(spans = raw.spans.map(wire::toDocument))
            var applied = false
            ApplicationManager.getApplication().invokeAndWait({
                if (!project.isDisposed && captured.document.modificationStamp == captured.stamp) {
                    SecretHighlightService.getInstance(project).apply(captured.document, captured.text, result.spans)
                    applied = true
                }
            }, ModalityState.defaultModalityState())
            if (applied) return result
        }
        return null
    }

    private data class Captured(val document: Document, val text: String, val stamp: Long, val separator: String)

    private fun projectRoot(): String? = project.basePath ?: run {
        CocoNotifications.error(project, "Co-Co Mellum", ScannerException("This project has no base directory."))
        null
    }

    companion object {
        const val MAX_ATTEMPTS = 3
        private const val MAX_FILE_BYTES = 5L * 1024 * 1024
        private val SKIPPED_DIRS = setOf(".git", ".hg", ".svn", "node_modules", "build", "out", ".gradle", ".idea", ".venv", "venv", "__pycache__")

        fun getInstance(project: Project): ScanService = project.service()

        /** The path the bridge gets: relative to the project root if inside it, else absolute. */
        fun relativePath(root: String, file: VirtualFile): String {
            val prefix = root.trimEnd('/') + "/"
            return if (file.path.startsWith(prefix)) file.path.removePrefix(prefix) else file.path
        }

        /** Text files under [roots], skipping VCS/dependency/build folders, binaries and files over 5 MB. */
        fun collect(roots: List<VirtualFile>): List<VirtualFile> {
            val out = LinkedHashSet<VirtualFile>()
            for (r in roots) {
                VfsUtilCore.visitChildrenRecursively(r, object : VirtualFileVisitor<Unit>() {
                    override fun visitFile(file: VirtualFile): Boolean {
                        if (file.isDirectory) return file == r || file.name !in SKIPPED_DIRS
                        if (!file.fileType.isBinary && file.length <= MAX_FILE_BYTES) out += file
                        return true
                    }
                })
            }
            return out.toList()
        }

        /** The balloon after a scan. Never says "no secrets" about a file in [skipped], which was not scanned. */
        internal fun summary(r: List<FileResult>, skipped: List<VirtualFile>): String {
            val notScanned = when (skipped.size) {
                0 -> null
                1 -> "${skipped[0].name} was not scanned: it changed during the scan or is not a text file. Scan it again."
                else -> "${skipped.size} files were not scanned: they changed during the scan or are not text files. Scan them again."
            }
            if (r.isEmpty()) return notScanned ?: "No files scanned."
            return if (notScanned == null) found(r) else "${found(r)}. $notScanned"
        }

        private fun found(r: List<FileResult>): String {
            val spans = r.flatMap { it.result.spans }
            val user = spans.count { it.source == SpanSource.USER }
            val known = spans.count { it.source == SpanSource.KNOWN }
            val details = listOfNotNull(
                user.takeIf { it > 0 }?.let { "$it marked by you" },
                known.takeIf { it > 0 }?.let { "$it known from other files" },
            ).joinToString(", ").let { if (it.isEmpty()) "" else " ($it)" }
            fun secrets(n: Int) = if (n == 1) "1 secret" else "$n secrets"
            if (r.size == 1) {
                val name = r[0].file.name
                return if (spans.isEmpty()) "$name: no secrets found" else "$name: ${secrets(spans.size)}$details"
            }
            val withSecrets = r.count { it.result.spans.isNotEmpty() }
            val files = "${r.size} files"
            return if (spans.isEmpty()) "$files scanned: no secrets found"
            else "$files scanned: ${secrets(spans.size)} in $withSecrets ${if (withSecrets == 1) "file" else "files"}$details"
        }
    }
}
