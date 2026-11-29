package dev.cocomellum.plugin

import dev.cocomellum.plugin.bridge.BridgeConfig
import dev.cocomellum.plugin.bridge.BridgeProcess
import dev.cocomellum.plugin.bridge.ScannerException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/** [BridgeProcess] against misbehaving stand-ins for gateway/ide_bridge.py (python3 required, else skipped). */
class BridgeProcessStubTest {
    private lateinit var home: File
    private var bridge: BridgeProcess? = null

    @Before
    fun setUp() {
        val python = runCatching { ProcessBuilder("python3", "-c", "pass").start().waitFor(10, TimeUnit.SECONDS) }.getOrDefault(false)
        assumeTrue("python3 not available", python)
        home = Files.createTempDirectory("cocomellum-stub").toFile()
    }

    @After
    fun tearDown() {
        bridge?.dispose()
        if (::home.isInitialized) home.deleteRecursively()
    }

    private fun start(script: String, requestTimeoutMs: Long): BridgeProcess {
        home.resolve("gateway").mkdirs()
        home.resolve(BridgeConfig.BRIDGE_SCRIPT).writeText(script.trimIndent() + "\n")
        return BridgeProcess { BridgeConfig("python3", home, "regex", null, null, scanTimeoutMs = 60_000, requestTimeoutMs = requestTimeoutMs) }
            .also { bridge = it }
    }

    private fun pid(): Long {
        val f = home.resolve("gateway/pid")
        val deadline = System.currentTimeMillis() + 10_000
        while (!f.isFile || f.readText().isBlank()) {
            check(System.currentTimeMillis() < deadline) { "stub never started" }
            Thread.sleep(20)
        }
        return f.readText().trim().toLong()
    }

    private fun assertDiesSoon(pid: Long) {
        val deadline = System.currentTimeMillis() + 3_000
        while (ProcessHandle.of(pid).map { it.isAlive }.orElse(false)) {
            assertTrue("bridge process $pid left running", System.currentTimeMillis() < deadline)
            Thread.sleep(20)
        }
    }

    private fun failure(body: () -> Unit): ScannerException? =
        runCatching(body).exceptionOrNull()?.let { it as? ScannerException ?: throw it }

    @Test
    fun aRequestStuckInWriteDoesNotBlockTimeoutOrDispose() {
        // Reads one request, then hangs without reading stdin again (like a slow detector).
        val b = start(
            """
            import sys, time
            sys.stdin.buffer.readline()
            time.sleep(3600)
            """, requestTimeoutMs = 1_000
        )
        val first = CompletableFuture.supplyAsync { failure { b.hello() } }
        Thread.sleep(300)
        // Far more than the pipe buffer: the write blocks until the process is gone.
        val big = CompletableFuture.supplyAsync { failure { b.scan("/p", "a.txt", "a".repeat(2_000_000)) } }
        assertEquals(ScannerException.Kind.TIMEOUT, first.get(10, TimeUnit.SECONDS)?.kind)
        assertTrue(big.get(10, TimeUnit.SECONDS) is ScannerException)
        val t0 = System.nanoTime()
        b.dispose()
        assertTrue("dispose took too long", System.nanoTime() - t0 < TimeUnit.SECONDS.toNanos(3))
    }

    @Test
    fun anAnswerWithABadIdNeitherStopsTheReaderNorLeaksTheProcess() {
        val b = start(
            """
            import os, sys, pathlib
            pathlib.Path(__file__).with_name("pid").write_text(str(os.getpid()))
            for line in sys.stdin:
                sys.stdout.write('{"id":"x","ok":true}\n'); sys.stdout.flush()
            """, requestTimeoutMs = 1_500
        )
        assertEquals(ScannerException.Kind.TIMEOUT, failure { b.hello() }?.kind)
        assertDiesSoon(pid())
    }

    @Test
    fun aBridgeThatClosesItsStdoutIsKilled() {
        val b = start(
            """
            import os, sys, time, pathlib
            pathlib.Path(__file__).with_name("pid").write_text(str(os.getpid()))
            sys.stdin.readline()
            sys.stdout.write('{"id":"x"}\n'); sys.stdout.flush()
            sys.stdout = sys.stderr
            os.close(1)
            time.sleep(3600)
            """, requestTimeoutMs = 20_000
        )
        val e = failure { b.hello() }
        assertEquals(ScannerException.Kind.BRIDGE_CRASHED, e?.kind)
        assertFalse(e!!.message!!.contains("did not answer"))
        assertDiesSoon(pid())
    }
}
