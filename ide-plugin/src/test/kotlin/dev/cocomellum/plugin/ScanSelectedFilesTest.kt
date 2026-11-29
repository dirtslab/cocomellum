package dev.cocomellum.plugin

import com.intellij.openapi.actionSystem.ActionManager
import com.intellij.openapi.actionSystem.ActionPlaces
import com.intellij.openapi.actionSystem.ActionUiKind
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.actionSystem.impl.SimpleDataContext
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.testFramework.PlatformTestUtil
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import dev.cocomellum.plugin.bridge.ScannerProvider
import dev.cocomellum.plugin.highlight.SecretHighlightService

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
        val doc = FileDocumentManager.getInstance().getDocument(a.virtualFile)!!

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
