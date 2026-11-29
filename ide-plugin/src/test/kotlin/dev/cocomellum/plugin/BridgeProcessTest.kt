package dev.cocomellum.plugin

import dev.cocomellum.plugin.bridge.BridgeConfig
import dev.cocomellum.plugin.bridge.BridgeProcess
import dev.cocomellum.plugin.bridge.ScannerException
import dev.cocomellum.plugin.bridge.SpanSource
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Against the real gateway/ide_bridge.py (python3, regex detector, temporary MPG_CACHE).
 * Skipped when the checkout has no bridge.
 */
class BridgeProcessTest {
    private val home = File("..").canonicalFile
    private lateinit var cache: File
    private lateinit var project: File
    private lateinit var bridge: BridgeProcess

    @Before
    fun setUp() {
        assumeTrue("gateway/ide_bridge.py not found in $home", home.resolve(BridgeConfig.BRIDGE_SCRIPT).isFile)
        cache = Files.createTempDirectory("cocomellum-cache").toFile()
        project = Files.createTempDirectory("cocomellum-project").toFile()
        bridge = BridgeProcess { BridgeConfig("python3", home, "regex", cache.path, null, scanTimeoutMs = 60_000) }
    }

    @After
    fun tearDown() {
        if (::bridge.isInitialized) bridge.dispose()
        if (::cache.isInitialized) cache.deleteRecursively()
        if (::project.isInitialized) project.deleteRecursively()
    }

    private fun texts(text: String, path: String = "app.cfg") =
        bridge.scan(project.path, path, text).spans.map { text.substring(it.start, it.end) to it.source }

    @Test
    fun helloScanAndMarks() {
        val hello = bridge.hello()
        assertEquals(1, hello.protocol)
        assertEquals("regex", hello.detector)
        assertTrue(hello.detectors.contains("regex"))

        val text = "password = hunter2xyz\n"
        val found = texts(text)
        assertTrue("password found: $found", found.any { "hunter2xyz" in it.first && it.second == SpanSource.DETECTOR })

        bridge.markNotSecret(project.path, found.first { "hunter2xyz" in it.first }.first)
        assertTrue("allowlisted: ${texts(text)}", texts(text).none { "hunter2xyz" in it.first })

        val hosts = "db = db-internal.corp\nurl = https://db-internal.corp/x\n"
        bridge.markSecret(project.path, "db-internal.corp")
        assertEquals(listOf("db-internal.corp" to SpanSource.USER, "db-internal.corp" to SpanSource.USER), texts(hosts, "other/file.txt"))

        val rules = bridge.listRules(project.path)
        assertEquals(1, rules.secrets.size)
        assertEquals(1, rules.notSecrets.size)
        assertFalse("hints only", rules.secrets.single().hint.contains("db-internal.corp"))
        assertTrue(rules.rulesPath!!.startsWith(cache.path))

        assertTrue(bridge.unmark(project.path, "db-internal.corp"))
        assertTrue(texts(hosts).isEmpty())
        assertTrue(bridge.unmarkById(project.path, rules.notSecrets.single().id))
        assertTrue(texts(text).any { "hunter2xyz" in it.first })
    }

    @Test
    fun utf16OffsetsAfterAstralCharacters() {
        bridge.markSecret(project.path, "db-internal.corp")
        val text = "😀 x 🚀🚀 host db-internal.corp 🔑 db-internal.corp"
        assertEquals(listOf("db-internal.corp", "db-internal.corp"), texts(text).map { it.first })
    }

    @Test
    fun loneSurrogateBeforeAMarkedValueKeepsTheOffsets() {
        bridge.markSecret(project.path, "db-internal.corp")
        val text = "x\uD800 y \uDFFF host db-internal.corp"
        assertEquals(listOf("db-internal.corp" to SpanSource.USER), texts(text))
    }

    @Test
    fun mergedSpanPartsAndKnownValuesAreParsed() {
        // A value the gateways already masked (shadow map, same tag as the rules file) shows up as known.
        val tag = File(bridge.listRules(project.path).rulesPath!!).nameWithoutExtension
        cache.resolve("maps").apply { mkdirs() }.resolve("$tag.json").writeText("""{"<SECRET_1>": "known-value-42"}""")
        bridge.markSecret(project.path, "@db.internal")
        val text = "password = hunter2xyz@db.internal\nalso known-value-42\n"
        val spans = bridge.scan(project.path, "app.env", text).spans
        assertEquals(listOf("hunter2xyz@db.internal" to SpanSource.USER, "known-value-42" to SpanSource.KNOWN),
            spans.map { text.substring(it.start, it.end) to it.source })
        assertEquals(listOf("hunter2xyz@db.internal" to SpanSource.DETECTOR, "@db.internal" to SpanSource.USER),
            spans[0].parts.map { text.substring(it.start, it.end) to it.source })
        assertTrue(spans[1].parts.isEmpty())
    }

    @Test
    fun invalidValueIsRefusedAndTheBridgeKeepsWorking() {
        val e = runCatching { bridge.markSecret(project.path, "two\nlines") }.exceptionOrNull()
        assertTrue("got $e", e is ScannerException && e.kind == ScannerException.Kind.BRIDGE_ERROR)
        assertEquals(1, bridge.hello().protocol)
    }

    @Test
    fun restartAfterStop() {
        assertEquals(1, bridge.hello().protocol)
        bridge.restart()
        assertEquals(1, bridge.hello().protocol)
    }
}
