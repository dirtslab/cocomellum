package dev.cocomellum.plugin

import com.intellij.openapi.actionSystem.ActionManager
import com.intellij.openapi.actionSystem.ActionPlaces
import com.intellij.openapi.actionSystem.ActionUiKind
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.actionSystem.impl.SimpleDataContext
import com.intellij.openapi.command.WriteCommandAction
import com.intellij.openapi.editor.event.EditorMouseEvent
import com.intellij.openapi.editor.event.EditorMouseEventArea
import com.intellij.testFramework.PlatformTestUtil
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import dev.cocomellum.plugin.actions.MarkSecretAction
import dev.cocomellum.plugin.bridge.ScannerProvider
import dev.cocomellum.plugin.bridge.Span
import dev.cocomellum.plugin.bridge.SpanSource
import dev.cocomellum.plugin.highlight.PopupOffsetRecorder
import dev.cocomellum.plugin.highlight.SecretColors
import dev.cocomellum.plugin.highlight.SecretHighlightService
import dev.cocomellum.plugin.highlight.SecretInfo
import dev.cocomellum.plugin.intentions.MarkNotSecretIntention
import dev.cocomellum.plugin.intentions.UnmarkSecretIntention
import dev.cocomellum.plugin.scan.ScanService
import dev.cocomellum.plugin.scan.WireText
import java.awt.event.InputEvent
import java.awt.event.MouseEvent

class SecretHighlightTest : BasePlatformTestCase() {
    private lateinit var fake: FakeScanner

    override fun setUp() {
        super.setUp()
        fake = FakeScanner("hunter2xyz", "AKIAEXAMPLEEXAMPLE00")
        ScannerProvider.getInstance().overrideForTests(fake, testRootDisposable)
    }

    private val service get() = SecretHighlightService.getInstance(project)

    /** Highlighted texts with their source, in document order. */
    private fun highlights(): List<Pair<String, SpanSource>> = service.highlighters(myFixture.editor.document).map {
        myFixture.editor.document.getText(it.textRange) to it.getUserData(SecretInfo.KEY)!!.source
    }

    private fun action(id: String): AnAction = ActionManager.getInstance().getAction(id) ?: error("no action $id")

    private fun event(action: AnAction, place: String = ActionPlaces.UNKNOWN): AnActionEvent {
        val ctx = SimpleDataContext.builder()
            .add(CommonDataKeys.PROJECT, project)
            .add(CommonDataKeys.EDITOR, myFixture.editor)
            .add(CommonDataKeys.VIRTUAL_FILE, myFixture.file.virtualFile)
            .add(CommonDataKeys.PSI_FILE, myFixture.file)
            .build()
        return AnActionEvent.createEvent(action, ctx, action.templatePresentation.clone(), place, ActionUiKind.POPUP, null)
    }

    /** Runs update() and returns the event, whose presentation tells whether the action is visible/enabled. */
    private fun update(id: String, place: String = ActionPlaces.UNKNOWN): AnActionEvent {
        val a = action(id)
        return event(a, place).also { a.update(it) }
    }

    private fun perform(id: String, place: String = ActionPlaces.UNKNOWN) {
        val e = update(id, place)
        assertTrue("$id should be enabled", e.presentation.isEnabledAndVisible)
        action(id).actionPerformed(e)
        PlatformTestUtil.dispatchAllInvocationEventsInIdeEventQueue()
    }

    private fun scan() = perform("CocoMellum.ScanFile")

    fun testScanHighlightsDetectedValues() {
        myFixture.configureByText("app.yaml", "password: hunter2xyz\nkey: AKIAEXAMPLEEXAMPLE00\nother: hunter2xyz\n")
        scan()
        assertEquals(
            listOf("hunter2xyz" to SpanSource.DETECTOR, "AKIAEXAMPLEEXAMPLE00" to SpanSource.DETECTOR, "hunter2xyz" to SpanSource.DETECTOR),
            highlights(),
        )
        val h = service.highlighters(myFixture.editor.document).first()
        assertEquals(10, h.startOffset)
        assertEquals(20, h.endOffset)
        assertEquals(SecretColors.SECRET, h.textAttributesKey)
        assertNotNull(h.gutterIconRenderer)
        assertTrue(h.errorStripeTooltip.toString().contains("Not a Secret"))
        assertTrue(fake.calls.contains("scan app.yaml") || fake.calls.any { it.startsWith("scan ") && it.endsWith("app.yaml") })
    }

    fun testHighlightAlwaysHasVisibleColors() {
        // Whatever the color scheme (ours registered or not), the exact range gets a box and a background.
        myFixture.configureByText("app.yaml", "password: hunter2xyz\n")
        scan()
        val scheme = com.intellij.openapi.editor.colors.EditorColorsManager.getInstance().globalScheme
        val attrs = service.highlighters(myFixture.editor.document).single().getTextAttributes(scheme)
        assertNotNull(attrs)
        assertNotNull(attrs!!.backgroundColor)
        assertTrue(attrs.effectType in setOf(com.intellij.openapi.editor.markup.EffectType.ROUNDED_BOX,
                                             com.intellij.openapi.editor.markup.EffectType.BOXED))
        assertNotNull(attrs.effectColor)
    }

    fun testAstralCharactersBeforeASpan() {
        // UTF-16 offsets: each emoji is two code units, as the bridge reports them.
        myFixture.configureByText("notes.txt", "😀🚀 token=hunter2xyz 🔑 AKIAEXAMPLEEXAMPLE00")
        scan()
        assertEquals(listOf("hunter2xyz", "AKIAEXAMPLEEXAMPLE00"), highlights().map { it.first })
    }

    fun testApplyIgnoresSpansOutOfRangeOrOverLines() {
        myFixture.configureByText("a.txt", "abc\ndefgh")
        val doc = myFixture.editor.document
        service.apply(doc, doc.text, listOf(Span(0, 6, SpanSource.DETECTOR), Span(4, 8, SpanSource.USER), Span(5, 99, SpanSource.DETECTOR)))
        assertEquals(listOf("defg" to SpanSource.USER), highlights())
        assertEquals(SecretColors.USER_SECRET, service.highlighters(doc).single().textAttributesKey)
    }

    fun testMarkSecretEnablement() {
        myFixture.configureByText("a.txt", "host: db-internal.corp\nnext line\n")
        val editor = myFixture.editor

        editor.selectionModel.removeSelection()
        var p = update("CocoMellum.MarkSecret").presentation
        assertTrue(p.isVisible)
        assertFalse("no selection", p.isEnabled)
        assertEquals("Select the value to mark as secret", p.description)

        editor.selectionModel.setSelection(6, 8)
        p = update("CocoMellum.MarkSecret").presentation
        assertFalse("too short", p.isEnabled)
        assertEquals("Select at least 4 characters", p.description)

        editor.selectionModel.setSelection(6, 28)
        p = update("CocoMellum.MarkSecret").presentation
        assertFalse("multi-line", p.isEnabled)
        assertEquals("Select a value on a single line", p.description)

        editor.selectionModel.setSelection(6, 22)
        p = update("CocoMellum.MarkSecret").presentation
        assertTrue(p.isEnabled)
        assertEquals(MarkSecretAction.DESCRIPTION, p.description)

        assertNotNull(MarkSecretAction.problem("<SECRET_12>"))
    }

    fun testMarkSecretHighlightsEveryOccurrence() {
        myFixture.configureByText("a.txt", "host: db-internal.corp\nurl: https://db-internal.corp/x\n")
        myFixture.editor.selectionModel.setSelection(6, 22)
        perform("CocoMellum.MarkSecret")
        assertTrue(fake.calls.contains("mark_secret db-internal.corp"))
        assertEquals(listOf("db-internal.corp" to SpanSource.USER, "db-internal.corp" to SpanSource.USER), highlights())

        // Unmark is offered on a user highlight only.
        myFixture.editor.caretModel.moveToOffset(10)
        perform("CocoMellum.UnmarkSecret")
        assertTrue(fake.calls.contains("unmark db-internal.corp"))
        assertEmpty(highlights())
    }

    fun testNotASecretOnlyOnHighlights() {
        myFixture.configureByText("a.txt", "password: hunter2xyz plain text\nagain hunter2xyz\n")
        scan()
        myFixture.editor.caretModel.moveToOffset(24) // "plain"
        assertFalse(update("CocoMellum.MarkNotSecret").presentation.isVisible)
        assertFalse(update("CocoMellum.UnmarkSecret").presentation.isVisible)

        myFixture.editor.caretModel.moveToOffset(13) // inside hunter2xyz
        assertTrue(update("CocoMellum.MarkNotSecret").presentation.isEnabledAndVisible)
        assertFalse("detector highlight: no Unmark", update("CocoMellum.UnmarkSecret").presentation.isVisible)

        perform("CocoMellum.MarkNotSecret")
        assertTrue(fake.calls.contains("mark_not_secret hunter2xyz"))
        assertEmpty("every occurrence is gone after the rescan", highlights())
    }

    fun testNotASecretUsesTheRightClickOffsetInThePopup() {
        myFixture.configureByText("a.txt", "password: hunter2xyz plain text\n")
        scan()
        val editor = myFixture.editor
        editor.caretModel.moveToOffset(24) // the caret stays on plain text
        assertFalse(update("CocoMellum.MarkNotSecret", ActionPlaces.EDITOR_POPUP).presentation.isVisible)

        val mouse = MouseEvent(editor.contentComponent, MouseEvent.MOUSE_PRESSED, System.currentTimeMillis(), InputEvent.BUTTON3_DOWN_MASK, 0, 0, 1, true, MouseEvent.BUTTON3)
        val pos = editor.offsetToLogicalPosition(14)
        PopupOffsetRecorder().mousePressed(
            EditorMouseEvent(editor, mouse, EditorMouseEventArea.EDITING_AREA, 14, pos, editor.logicalToVisualPosition(pos), true, null, null, null)
        )
        assertTrue(update("CocoMellum.MarkNotSecret", ActionPlaces.EDITOR_POPUP).presentation.isEnabledAndVisible)
        // Elsewhere (keyboard, main menu) the caret counts.
        assertFalse(update("CocoMellum.MarkNotSecret", ActionPlaces.MAIN_MENU).presentation.isVisible)
    }

    fun testEditInsideHighlightRemovesIt() {
        myFixture.configureByText("a.txt", "a hunter2xyz b AKIAEXAMPLEEXAMPLE00 c\n")
        scan()
        assertEquals(2, highlights().size)
        val doc = myFixture.editor.document

        WriteCommandAction.runWriteCommandAction(project) { doc.insertString(0, "zz ") } // before: highlights move
        assertEquals(listOf("hunter2xyz", "AKIAEXAMPLEEXAMPLE00"), highlights().map { it.first })

        WriteCommandAction.runWriteCommandAction(project) { doc.insertString(15, " ") } // right after hunter2xyz: kept
        assertEquals(listOf("hunter2xyz", "AKIAEXAMPLEEXAMPLE00"), highlights().map { it.first })

        WriteCommandAction.runWriteCommandAction(project) { doc.insertString(9, "Q") } // inside hunter2xyz
        assertEquals(listOf("AKIAEXAMPLEEXAMPLE00"), highlights().map { it.first })

        val start = doc.text.indexOf("AKIA")
        WriteCommandAction.runWriteCommandAction(project) { doc.deleteString(start - 2, start + 1) } // overlaps the start
        assertEmpty(highlights())
    }

    fun testIntentions() {
        myFixture.configureByText("a.txt", "password: hunter2xyz\n")
        scan()
        val editor = myFixture.editor
        editor.caretModel.moveToOffset(2)
        assertFalse(MarkNotSecretIntention().isAvailable(project, editor, myFixture.file))
        editor.caretModel.moveToOffset(12)
        assertTrue(MarkNotSecretIntention().isAvailable(project, editor, myFixture.file))
        assertFalse(UnmarkSecretIntention().isAvailable(project, editor, myFixture.file))
        MarkNotSecretIntention().invoke(project, editor, myFixture.file)
        PlatformTestUtil.dispatchAllInvocationEventsInIdeEventQueue()
        assertTrue(fake.calls.contains("mark_not_secret hunter2xyz"))
        assertEmpty(highlights())
    }

    fun testClearHighlights() {
        myFixture.configureByText("a.txt", "password: hunter2xyz\n")
        scan()
        assertEquals(1, highlights().size)
        perform("CocoMellum.ClearHighlights")
        assertEmpty(highlights())
        assertFalse(update("CocoMellum.ClearHighlights").presentation.isEnabled)
    }

    fun testMergedHighlightOverridesActOnItsParts() {
        myFixture.configureByText("a.txt", "password: hunter2xyz@db.internal\n")
        val editor = myFixture.editor
        editor.selectionModel.setSelection(20, 32)
        perform("CocoMellum.MarkSecret")
        assertEquals(listOf("hunter2xyz@db.internal" to SpanSource.USER), highlights())

        // Unmark sends the piece you marked, not the merged text (which is no rule).
        editor.selectionModel.removeSelection()
        editor.caretModel.moveToOffset(12)
        perform("CocoMellum.UnmarkSecret")
        assertTrue(fake.calls.contains("unmark @db.internal"))
        assertFalse(fake.calls.contains("unmark hunter2xyz@db.internal"))
        assertEquals(listOf("hunter2xyz" to SpanSource.DETECTOR), highlights())

        // Not a Secret on a merged highlight allowlists every piece.
        editor.selectionModel.setSelection(20, 32)
        perform("CocoMellum.MarkSecret")
        editor.selectionModel.removeSelection()
        editor.caretModel.moveToOffset(12)
        perform("CocoMellum.MarkNotSecret")
        assertTrue(fake.calls.contains("mark_not_secret hunter2xyz"))
        assertTrue(fake.calls.contains("mark_not_secret @db.internal"))
        assertEmpty(highlights())
    }

    fun testNotASecretOnASelectionWithoutHighlight() {
        myFixture.configureByText("a.txt", "api_token = abcdefgh1234\nnext\n")
        val editor = myFixture.editor
        editor.selectionModel.setSelection(12, 29)
        assertFalse("multi-line selection", update("CocoMellum.MarkNotSecret").presentation.isVisible)
        editor.selectionModel.setSelection(12, 24)
        perform("CocoMellum.MarkNotSecret")
        assertTrue(fake.calls.contains("mark_not_secret abcdefgh1234"))
    }

    fun testCrlfFileIsScannedWithItsOwnLineSeparators() {
        myFixture.configureByText("crlf.ini", "a=1\npassword: hunter2xyz\nkey: AKIAEXAMPLEEXAMPLE00\n")
        myFixture.file.virtualFile.detectedLineSeparator = "\r\n"
        scan()
        assertEquals("a=1\r\npassword: hunter2xyz\r\nkey: AKIAEXAMPLEEXAMPLE00\r\n", fake.lastText)
        // the fake answers in offsets of the CRLF text: mapped back onto the document
        assertEquals(listOf("hunter2xyz", "AKIAEXAMPLEEXAMPLE00"), highlights().map { it.first })
    }

    fun testWireTextMapsOffsetsBack() {
        val doc = "a=1\npassword=x\n\nkey=yy"
        val wire = WireText.of(doc, "\r\n")
        assertEquals("a=1\r\npassword=x\r\n\r\nkey=yy", wire.text)
        for (needle in listOf("a=1", "x", "key", "yy")) {
            val w = wire.text.indexOf(needle)
            assertEquals(needle, doc.indexOf(needle), wire.toDocument(w))
            assertEquals(needle, doc.indexOf(needle) + needle.length, wire.toDocument(w + needle.length))
        }
        val span = wire.toDocument(Span(wire.text.indexOf("yy"), wire.text.length, SpanSource.USER, listOf(Span(wire.text.indexOf("yy"), wire.text.length, SpanSource.USER))))
        assertEquals(Span(doc.indexOf("yy"), doc.length, SpanSource.USER, listOf(Span(doc.indexOf("yy"), doc.length, SpanSource.USER))), span)
        assertEquals("x\ry", WireText.of("x\ny", "\r").text)
        assertEquals(5, WireText.of("x\ny", "\n").toDocument(5))
    }

    fun testDisposeRemovesTheHighlightersFromTheDocument() {
        myFixture.configureByText("a.txt", "password: hunter2xyz\n")
        scan()
        assertEquals(1, highlights().size)
        service.dispose() // as on a dynamic unload of the plugin
        val markup = com.intellij.openapi.editor.impl.DocumentMarkupModel.forDocument(myFixture.editor.document, project, true)
        assertTrue(markup.allHighlighters.none { it.getUserData(SecretInfo.KEY) != null })
    }

    fun testRelativePathAndSummary() {
        myFixture.configureByText("a.txt", "x")
        val file = myFixture.file.virtualFile
        val parent = file.parent.path
        assertEquals("a.txt", ScanService.relativePath(parent, file))
        assertEquals(file.path, ScanService.relativePath("/somewhere/else", file))
    }
}

class ScanSelectedFilesTest : BasePlatformTestCase() {
    fun testFoldersAreScannedRecursivelySkippingBuildAndBinaryFiles() {
        val fake = FakeScanner("hunter2xyz")
        ScannerProvider.getInstance().overrideForTests(fake, testRootDisposable)
        val a = myFixture.addFileToProject("proj/a.txt", "password: hunter2xyz")
        myFixture.addFileToProject("proj/sub/b.yaml", "x: hunter2xyz")
        myFixture.addFileToProject("proj/node_modules/c.txt", "hunter2xyz")
        myFixture.addFileToProject("proj/build/d.txt", "hunter2xyz")
        myFixture.addFileToProject("proj/lib.jar", "hunter2xyz")
        val dir = a.virtualFile.parent
        // Held from before the scan: a never-opened document can be collected (and recreated bare) otherwise.
        val doc = com.intellij.openapi.fileEditor.FileDocumentManager.getInstance().getDocument(a.virtualFile)!!

        val action = ActionManager.getInstance().getAction("CocoMellum.ScanSelectedFiles")
        val ctx = SimpleDataContext.builder()
            .add(CommonDataKeys.PROJECT, project)
            .add(CommonDataKeys.VIRTUAL_FILE_ARRAY, arrayOf(dir))
            .build()
        val e = AnActionEvent.createEvent(action, ctx, action.templatePresentation.clone(), ActionPlaces.PROJECT_VIEW_POPUP, ActionUiKind.POPUP, null)
        action.update(e)
        assertTrue(e.presentation.isEnabledAndVisible)
        action.actionPerformed(e)
        PlatformTestUtil.dispatchAllInvocationEventsInIdeEventQueue()

        val scanned = fake.calls.filter { it.startsWith("scan ") }.map { it.substringAfterLast('/') }.sorted()
        assertEquals(listOf("a.txt", "b.yaml"), scanned)
        assertEquals(1, SecretHighlightService.getInstance(project).highlighters(doc).size)
    }
}

class SettingsTest : BasePlatformTestCase() {
    fun testSettingsPageBuildsAndApplies() {
        val c = dev.cocomellum.plugin.settings.CocoConfigurable()
        try {
            assertNotNull(c.createComponent())
            c.reset()
            assertFalse(c.isModified)
            c.apply()
        } finally {
            c.disposeUIResources()
        }
    }

    fun testColorSettingsPage() {
        val page = dev.cocomellum.plugin.highlight.SecretColorSettingsPage()
        val tags = Regex("<(\\w+)>").findAll(page.demoText).map { it.groupValues[1] }.toSet()
        assertEquals(page.additionalHighlightingTagToDescriptorMap.keys, tags)
    }
}
