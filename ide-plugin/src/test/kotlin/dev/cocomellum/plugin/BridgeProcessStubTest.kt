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

/** [BridgeProcess] against small stand-ins for gateway/ide_bridge.py (python3 required, else skipped). */
class BridgeProcessStubTest {
    private lateinit var home: File
    private val bridges = mutableListOf<BridgeProcess>()

    @Before
    fun setUp() {
        val python = runCatching { ProcessBuilder("python3", "-c", "pass").start().waitFor(10, TimeUnit.SECONDS) }.getOrDefault(false)
        assumeTrue("python3 not available", python)
        home = Files.createTempDirectory("cocomellum-stub").toFile()
    }

    @After
    fun tearDown() {
        bridges.forEach { it.dispose() }
        if (::home.isInitialized) home.deleteRecursively()
    }

    /** Writes [script] after [PRELUDE] as the bridge and returns a [BridgeProcess] that runs it. */
    private fun start(
        script: String,
        requestTimeoutMs: Long,
        scanTimeoutMs: Long = 60_000,
        detector: String = "regex",
        mellumKey: String? = null,
    ): BridgeProcess {
        home.resolve("gateway").mkdirs()
        home.resolve(BridgeConfig.BRIDGE_SCRIPT).writeText(PRELUDE.trimIndent() + "\n" + script.trimIndent() + "\n")
        return BridgeProcess { BridgeConfig("python3", home, detector, null, mellumKey, scanTimeoutMs = scanTimeoutMs, requestTimeoutMs = requestTimeoutMs) }
            .also { bridges += it }
    }

    /** Pids of the stub processes started so far, in order. */
    private fun pids(): List<Long> = home.resolve("gateway/pids").takeIf { it.isFile }?.readLines()?.filter { it.isNotBlank() }?.map { it.toLong() }.orEmpty()

    private fun waitFor(what: String, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + 10_000
        while (!condition()) {
            check(System.currentTimeMillis() < deadline) { "timed out waiting: $what" }
            Thread.sleep(20)
        }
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
    fun aShortRequestWaitingBehindASlowScanIsNotTimedOut() {
        // The scan takes 2 s, longer than the 1 s request timeout: the mark queued behind it must still get through.
        val b = start(
            """
            for line in sys.stdin:
                req = json.loads(line)
                if req["op"] == "hello":
                    hello(req)
                elif req["op"] == "scan":
                    (HERE / "scanning").touch()
                    time.sleep(2)
                    reply(req, spans=[])
                else:
                    reply(req)
            """, requestTimeoutMs = 1_000
        )
        val scan = CompletableFuture.supplyAsync { b.scan("/p", "a.txt", "text") }
        waitFor("scan started") { home.resolve("gateway/scanning").isFile }
        b.markSecret("/p", "db-internal.corp")
        assertTrue(scan.get(10, TimeUnit.SECONDS).spans.isEmpty())
        assertEquals("the bridge was never restarted", 1, pids().size)
    }

    @Test
    fun aCancelledRequestStopsTheBridgeAndTheNextRequestGetsAFreshOne() {
        val b = start(
            """
            for line in sys.stdin:
                req = json.loads(line)
                if req["op"] == "hello":
                    hello(req)
                elif req["op"] == "scan":
                    (HERE / "scanning").touch()
                    time.sleep(3600)
                else:
                    reply(req)
            """, requestTimeoutMs = 20_000
        )
        var scanError: Throwable? = null
        val scanner = Thread { scanError = runCatching { b.scan("/p", "a.txt", "text") }.exceptionOrNull() }.apply { start() }
        waitFor("scan started") { home.resolve("gateway/scanning").isFile }
        val mark = CompletableFuture.supplyAsync { b.markSecret("/p", "db-internal.corp") }
        Thread.sleep(200) // the mark is queued behind the scan
        scanner.interrupt() // gives up on the scan, as a cancelled progress indicator does
        scanner.join(5_000)
        assertTrue("got $scanError", scanError is InterruptedException)
        mark.get(10, TimeUnit.SECONDS)
        val pids = pids()
        assertEquals("a fresh bridge answered the mark", 2, pids.size)
        assertDiesSoon(pids[0])
    }

    @Test
    fun aBridgeWithAnotherProtocolIsRefusedWithASetupMessage() {
        val b = start(
            """
            for line in sys.stdin:
                req = json.loads(line)
                reply(req, protocol=2, detector="regex", detectors=["regex"])
            """, requestTimeoutMs = 10_000
        )
        val e = failure { b.markSecret("/p", "db-internal.corp") }
        assertEquals(ScannerException.Kind.BAD_SETUP, e?.kind)
        assertTrue(e!!.message, e.message!!.contains("protocol 2") && e.message!!.contains("needs 1"))
        assertDiesSoon(pids().single())
    }

    @Test
    fun anUnknownDetectorIsRefusedWithASetupMessage() {
        val b = start(
            """
            for line in sys.stdin:
                req = json.loads(line)
                reply(req, protocol=1, detector=os.environ["MPG_DETECTOR"], detectors=["entropy", "regex"])
            """, requestTimeoutMs = 10_000, detector = "regexx"
        )
        val e = failure { b.scan("/p", "a.txt", "text") }
        assertEquals(ScannerException.Kind.BAD_SETUP, e?.kind)
        assertTrue(e!!.message, e.message!!.contains("\"regexx\"") && e.message!!.contains("entropy, regex"))
    }

    @Test
    fun aBridgeThatCannotBeConfiguredFailsTheRequestInsteadOfHangingIt() {
        // The settings are read on the writer thread when the bridge starts: a failure there must reach the caller.
        val b = BridgeProcess { throw IllegalStateException("settings unreadable") }.also { bridges += it }
        val e = CompletableFuture.supplyAsync { failure { b.hello() } }.get(10, TimeUnit.SECONDS)
        assertEquals(ScannerException.Kind.BRIDGE_CRASHED, e?.kind)
        assertTrue(e!!.message, e.message!!.contains("settings unreadable"))
    }

    @Test
    fun aRequestStuckInWriteDoesNotBlockTimeoutOrDispose() {
        // Answers hello, then never reads stdin again (like a hung detector): a big write blocks on the full pipe.
        val b = start(
            """
            hello(json.loads(sys.stdin.readline()))
            time.sleep(3600)
            """, requestTimeoutMs = 10_000, scanTimeoutMs = 1_000
        )
        val big = "a".repeat(2_000_000) // far more than the pipe buffer
        assertEquals(ScannerException.Kind.TIMEOUT, failure { b.scan("/p", "a.txt", big) }?.kind)
        assertDiesSoon(pids().single())

        val stuck = CompletableFuture.supplyAsync { failure { b.scan("/p", "a.txt", big) } }
        waitFor("second bridge started") { pids().size == 2 }
        Thread.sleep(300)
        val t0 = System.nanoTime()
        b.dispose()
        assertTrue("dispose took too long", System.nanoTime() - t0 < TimeUnit.SECONDS.toNanos(3))
        assertTrue(stuck.get(10, TimeUnit.SECONDS) is ScannerException)
        assertDiesSoon(pids()[1])
    }

    @Test
    fun anAnswerWithABadIdNeitherStopsTheReaderNorLeaksTheProcess() {
        val b = start(
            """
            for line in sys.stdin:
                sys.stdout.write('{"id":"x","ok":true}\n'); sys.stdout.flush()
            """, requestTimeoutMs = 1_500
        )
        assertEquals(ScannerException.Kind.TIMEOUT, failure { b.hello() }?.kind)
        assertDiesSoon(pids().single())
    }

    @Test
    fun aBridgeThatClosesItsStdoutIsKilled() {
        val b = start(
            """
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
        assertDiesSoon(pids().single())
    }

    @Test
    fun theMellumKeyIsScrubbedFromTheCrashMessageWhetherInheritedOrFromTheSettings() {
        // build.gradle.kts sets a fake MELLUM_KEY for the test JVM, as an IDE started from a shell with it would have.
        assumeTrue("MELLUM_KEY of the test JVM is not the fake one", System.getenv("MELLUM_KEY") == INHERITED_KEY)
        val script = """
            sys.stdin.readline()
            print("detector failed, key was " + os.environ.get("MELLUM_KEY", "unset"), file=sys.stderr, flush=True)
            sys.exit(3)
            """
        for ((settingsKey, childKey) in listOf(null to INHERITED_KEY, "settings-fake-key-5678" to "settings-fake-key-5678")) {
            val e = failure { start(script, requestTimeoutMs = 20_000, mellumKey = settingsKey).hello() }
            assertEquals(ScannerException.Kind.BRIDGE_CRASHED, e?.kind)
            assertTrue(e!!.message, e.message!!.contains("key was ***"))
            assertFalse(e.message, e.message!!.contains(childKey))
        }
    }

    companion object {
        const val INHERITED_KEY = "inherited-fake-key-1234"

        /** Shared by every stub: records its pid, and answers like the real bridge. */
        const val PRELUDE = """
            import json, os, sys, time, pathlib
            HERE = pathlib.Path(__file__).parent
            with open(HERE / "pids", "a") as f:
                f.write(f"{os.getpid()}\n")
            def reply(req, **fields):
                sys.stdout.write(json.dumps({"id": req["id"], "ok": True, **fields}) + "\n")
                sys.stdout.flush()
            def hello(req):
                reply(req, protocol=1, detector=os.environ["MPG_DETECTOR"], detectors=["regex"])
            """
    }
}
