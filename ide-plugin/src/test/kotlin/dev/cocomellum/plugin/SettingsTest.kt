package dev.cocomellum.plugin

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import dev.cocomellum.plugin.highlight.SecretColorSettingsPage
import dev.cocomellum.plugin.settings.CocoConfigurable

class SettingsTest : BasePlatformTestCase() {
    fun testSettingsPageBuildsAndApplies() {
        val c = CocoConfigurable()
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
        val page = SecretColorSettingsPage()
        val tags = Regex("<(\\w+)>").findAll(page.demoText).map { it.groupValues[1] }.toSet()
        assertEquals(page.additionalHighlightingTagToDescriptorMap.keys, tags)
    }
}
