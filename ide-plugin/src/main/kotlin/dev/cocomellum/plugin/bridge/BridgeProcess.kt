package dev.cocomellum.plugin.bridge

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.intellij.execution.ExecutionException
import com.intellij.execution.configurations.GeneralCommandLine
import com.intellij.openapi.Disposable
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.diagnostic.logger
import com.intellij.openapi.progress.ProgressManager
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.io.Writer
import java.nio.charset.StandardCharsets
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicLong

/** How to start the bridge. [mellumKey] goes only into the child's environment. */
data class BridgeConfig(
    val python: String,
    val gatewayHome: File?,
    val detector: String,
    val mpgCache: String?,
    val mellumKey: String?,
    val scanTimeoutMs: Long,
    val requestTimeoutMs: Long = 30_000,
) {
    val script: File? get() = gatewayHome?.resolve(BRIDGE_SCRIPT)

    companion object {
        const val BRIDGE_SCRIPT = "gateway/ide_bridge.py"
    }
}

/**
 * The long-lived `python gateway/ide_bridge.py` child process, speaking JSON lines over stdio.
 *
 * Started lazily on the first request, restarted on the next request after it dies, killed on [dispose]
 * or [restart] (settings changed). The configuration is read at every start, so new settings apply after [restart].
 * The first request to every new process is a `hello` handshake: a bridge that speaks another protocol, or lacks the
 * configured detector, is stopped and every request fails with a [ScannerException.Kind.BAD_SETUP] message.
 *
 * Requests may come from any thread. The bridge handles them one at a time, so one writer thread sends them in
 * order and sends the next only once the bridge has answered the previous one. A request's timeout starts when it
 * is sent, so time spent waiting behind a slow scan never counts against it. Nothing is written under [lock]: a
 * write can block on a full pipe, and the timeout, [restart] and [dispose] must still get the lock and kill the
 * process, which makes the blocked write fail.
 */
class BridgeProcess(private val configProvider: () -> BridgeConfig) : SecretScanner, Disposable {
    private val log = logger<BridgeProcess>()
    private val ids = AtomicLong()
    private val lock = Any()

    private var running: Running? = null
    private var disposed = false

    /** Sends the requests one by one ([send]). Its thread ends when idle and comes back with the next request. */
    private val writer = ThreadPoolExecutor(0, 1, 30, TimeUnit.SECONDS, LinkedBlockingQueue()) {
        Thread(it, "Co-Co Mellum bridge writer").apply { isDaemon = true }
    }

    /** One bridge process and the request it is working on. */
    private class Running(val process: Process, val writer: Writer, val config: BridgeConfig) {
        val pending = ConcurrentHashMap<Long, CompletableFuture<JsonObject>>()

        /** The hello handshake passed (writer thread only). */
        var checked = false

        fun failPending(e: ScannerException) {
            for (id in pending.keys.toList()) pending.remove(id)?.completeExceptionally(e)
        }

        /** Ends the process. A write blocked on the pipe fails once the child is gone. */
        fun kill() {
            process.destroy()
            if (!runCatching { process.waitFor(1, TimeUnit.SECONDS) }.getOrDefault(false)) process.destroyForcibly()
        }
    }

    /** A request: queued until the bridge is free, then sent to [sentTo] at [sentAt] (System.nanoTime). */
    private class Call(val id: Long, val line: String) {
        val answer = CompletableFuture<JsonObject>()

        @Volatile
        var sentAt = 0L

        @Volatile
        var sentTo: Running? = null
    }

    // --- SecretScanner -------------------------------------------------------------------------------

    override fun hello(): HelloInfo {
        val r = request(mapOf("op" to "hello"))
        return HelloInfo(
            protocol = r.get("protocol")?.asInt ?: 0,
            detector = r.get("detector")?.asString ?: "?",
            detectors = r.getAsJsonArray("detectors")?.map { it.asString } ?: emptyList(),
        )
    }

    override fun scan(project: String, path: String, text: String): ScanResult {
        val r = request(mapOf("op" to "scan", "project" to project, "path" to path, "text" to text), scan = true)
        fun span(o: JsonObject) = Span(o.get("start").asInt, o.get("end").asInt, SpanSource.fromWire(o.get("source")?.asString))
        val spans = r.getAsJsonArray("spans")?.map {
            val o = it.asJsonObject
            span(o).copy(parts = o.getAsJsonArray("parts")?.map { p -> span(p.asJsonObject) } ?: emptyList())
        } ?: emptyList()
        return ScanResult(spans, r.get("rules_path")?.asString)
    }

    override fun markSecret(project: String, value: String) {
        request(mapOf("op" to "mark_secret", "project" to project, "value" to value))
    }

    override fun markNotSecret(project: String, value: String) {
        request(mapOf("op" to "mark_not_secret", "project" to project, "value" to value))
    }

    override fun unmark(project: String, value: String): Boolean =
        request(mapOf("op" to "unmark", "project" to project, "value" to value)).get("removed")?.asBoolean ?: false

    override fun unmarkById(project: String, id: String): Boolean =
        request(mapOf("op" to "unmark", "project" to project, "sha256" to id)).get("removed")?.asBoolean ?: false

    override fun listRules(project: String): RulesList {
        val r = request(mapOf("op" to "list_rules", "project" to project))
        fun entries(key: String) = r.getAsJsonArray(key)?.map {
            val o = it.asJsonObject
            RuleEntry(o.get("id").asString, o.get("hint").asString)
        } ?: emptyList()
        return RulesList(r.get("rules_path")?.asString, entries("secrets"), entries("not_secrets"))
    }

    // --- process -------------------------------------------------------------------------------------

    /** Stops the current process; the next request starts a new one with the current settings. */
    fun restart() = synchronized(lock) { stopLocked("bridge restarted") }

    override fun dispose() = synchronized(lock) {
        disposed = true
        stopLocked("the IDE is shutting down")
    }

    private fun request(fields: Map<String, String>, scan: Boolean = false): JsonObject {
        val id = ids.incrementAndGet()
        val call = Call(id, encodeRequest(id, fields) + "\n")
        writer.execute { send(call) }
        val response = await(call, scan)
        if (response.get("ok")?.asBoolean != true) {
            throw ScannerException(response.get("error")?.asString ?: "bridge error", ScannerException.Kind.BRIDGE_ERROR)
        }
        return response
    }

    /**
     * On the writer thread: starts the bridge if needed, sends [call] and waits until it is answered or given up.
     * Every failure completes [Call.answer]: the caller has no timeout while its request is still unsent.
     */
    private fun send(call: Call) {
        try {
            val r = synchronized(lock) {
                if (call.answer.isDone) return // given up while it was queued
                ensureRunningLocked()
            }
            if (!r.checked) {
                val problem = handshake(r)
                if (problem != null) {
                    synchronized(lock) { if (running === r) stopLocked("handshake failed") }
                    call.answer.completeExceptionally(problem)
                    return
                }
                r.checked = true
            }
            if (transmit(r, call)) runCatching { call.answer.join() }
        } catch (e: Exception) {
            call.answer.completeExceptionally(
                e as? ScannerException ?: ScannerException("Could not start the bridge: ${e.message}", ScannerException.Kind.BRIDGE_CRASHED, e)
            )
        }
    }

    /** Writes [call] to [r]. False if it was not sent: given up meanwhile, or failed (then [Call.answer] says why). */
    private fun transmit(r: Running, call: Call): Boolean {
        synchronized(lock) {
            if (call.answer.isDone) return false
            if (running !== r) {
                call.answer.completeExceptionally(ScannerException("The bridge was stopped before the request was sent.", ScannerException.Kind.BRIDGE_CRASHED))
                return false
            }
            r.pending[call.id] = call.answer
            call.sentAt = System.nanoTime()
            call.sentTo = r
        }
        try {
            r.writer.write(call.line)
            r.writer.flush()
            return true
        } catch (e: Exception) {
            call.answer.completeExceptionally(
                ScannerException("Could not send the request to the bridge: ${e.message}", ScannerException.Kind.BRIDGE_CRASHED, e)
            )
            synchronized(lock) { if (running === r) stopLocked("write failed") }
            return false
        }
    }

    /**
     * The first request to a new bridge: it must speak [PROTOCOL] and have the configured detector, so a wrong
     * checkout or a misspelled detector gets a clear message instead of odd failures later. Null when all is well.
     */
    private fun handshake(r: Running): ScannerException? {
        val id = ids.incrementAndGet()
        val call = Call(id, encodeRequest(id, mapOf("op" to "hello")) + "\n")
        transmit(r, call)
        val answer = try {
            call.answer.get(r.config.requestTimeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            return ScannerException("The bridge did not answer within ${r.config.requestTimeoutMs / 1000} s (it was restarted).", ScannerException.Kind.TIMEOUT)
        } catch (e: java.util.concurrent.ExecutionException) {
            return e.cause as? ScannerException ?: ScannerException(e.cause?.message ?: "bridge failed", ScannerException.Kind.BRIDGE_CRASHED, e.cause)
        } finally {
            r.pending.remove(id)
        }
        val protocol = runCatching { answer.get("protocol")?.asInt }.getOrNull()
        if (answer.get("ok")?.asBoolean != true || protocol != PROTOCOL) {
            return ScannerException(
                "${r.config.script} speaks bridge protocol ${protocol ?: "?"}, but this plugin needs $PROTOCOL. " +
                    "Use the plugin built from the same Co-Co Mellum checkout.",
                ScannerException.Kind.BAD_SETUP,
            )
        }
        val detector = runCatching { answer.get("detector")?.asString }.getOrNull()
        val detectors = runCatching { answer.getAsJsonArray("detectors")?.map { it.asString } }.getOrNull().orEmpty()
        if (detector !in detectors) {
            return ScannerException(
                "Unknown detector \"$detector\". The bridge has: ${detectors.joinToString(", ")}. Change it in Settings | Tools | Co-Co Mellum.",
                ScannerException.Kind.BAD_SETUP,
            )
        }
        return null
    }

    /**
     * Waits for the answer, honouring progress cancellation when called from a background task. The timeout only
     * runs once the request was sent, i.e. once the bridge has answered every request before it.
     */
    private fun await(call: Call, scan: Boolean): JsonObject {
        try {
            while (true) {
                try {
                    return call.answer.get(100, TimeUnit.MILLISECONDS)
                } catch (_: TimeoutException) {
                    if (ApplicationManager.getApplication() != null) ProgressManager.checkCanceled()
                    val r = call.sentTo ?: continue // still queued: the bridge is busy with earlier requests
                    val timeoutMs = if (scan) r.config.scanTimeoutMs else r.config.requestTimeoutMs
                    if (System.nanoTime() - call.sentAt > TimeUnit.MILLISECONDS.toNanos(timeoutMs)) {
                        // The bridge is stuck on this very request: kill it, the next request starts a fresh process.
                        synchronized(lock) { if (running === r) stopLocked("request timed out") }
                        throw ScannerException(
                            "The bridge did not answer within ${timeoutMs / 1000} s (it was restarted).",
                            ScannerException.Kind.TIMEOUT,
                        )
                    }
                }
            }
        } catch (e: java.util.concurrent.ExecutionException) {
            val cause = e.cause
            throw cause as? ScannerException ?: ScannerException(cause?.message ?: "bridge failed", ScannerException.Kind.BRIDGE_CRASHED, cause)
        } finally {
            if (call.answer.cancel(false)) {
                // Given up (cancelled, interrupted) before the answer. A bridge already working on it would go on
                // (spending Mellum2 quota) and hold up every later request: stop it.
                synchronized(lock) { call.sentTo?.let { if (running === it) stopLocked("request cancelled") } }
            }
            call.sentTo?.pending?.remove(call.id)
        }
    }

    private fun ensureRunningLocked(): Running {
        running?.let { if (it.process.isAlive) return it }
        running = null
        if (disposed) throw ScannerException("The bridge was stopped (the IDE is shutting down).", ScannerException.Kind.BRIDGE_CRASHED)
        val config = configProvider()
        val script = config.script
        if (script == null || !script.isFile) {
            throw ScannerException(
                if (config.gatewayHome == null) "Co-Co Mellum checkout not found: set it in Settings | Tools | Co-Co Mellum."
                else "${BridgeConfig.BRIDGE_SCRIPT} not found in ${config.gatewayHome}.",
                ScannerException.Kind.BRIDGE_MISSING,
            )
        }
        val cmd = GeneralCommandLine(config.python, "-u", script.absolutePath)
            .withWorkDirectory(config.gatewayHome)
            .withCharset(StandardCharsets.UTF_8)
            .withParentEnvironmentType(GeneralCommandLine.ParentEnvironmentType.CONSOLE)
        val env = cmd.environment
        env["PYTHONIOENCODING"] = "utf-8"
        env["MPG_DETECTOR"] = config.detector.ifBlank { "pre_mellum" } // CocoSettings.DEFAULT_DETECTOR
        if (!config.mpgCache.isNullOrBlank()) env["MPG_CACHE"] = config.mpgCache
        if (!config.mellumKey.isNullOrEmpty()) env["MELLUM_KEY"] = config.mellumKey
        // The key the child really gets: the settings one, else one inherited from the IDE's environment.
        val key = cmd.effectiveEnvironment["MELLUM_KEY"]
        val process = try {
            cmd.createProcess()
        } catch (e: ExecutionException) {
            throw ScannerException(scrub("Could not start Python (${config.python}): ${e.message}", key), ScannerException.Kind.PYTHON_NOT_FOUND, e)
        }
        log.info("Co-Co Mellum bridge started: ${config.python} ${script.absolutePath} (detector ${env["MPG_DETECTOR"]})")
        val r = Running(process, OutputStreamWriter(process.outputStream, StandardCharsets.UTF_8), config)
        running = r
        val stderrTail = ArrayDeque<String>()
        thread("Co-Co Mellum bridge stderr") {
            try {
                BufferedReader(InputStreamReader(process.errorStream, StandardCharsets.UTF_8)).useLines { lines ->
                    for (line in lines) {
                        val clean = scrub(line, key)
                        log.debug("bridge: $clean")
                        synchronized(stderrTail) {
                            stderrTail.addLast(clean)
                            if (stderrTail.size > 5) stderrTail.removeFirst()
                        }
                    }
                }
            } catch (_: java.io.IOException) {
                // stream closed: the process was stopped
            }
        }
        thread("Co-Co Mellum bridge reader") {
            try {
                BufferedReader(InputStreamReader(process.inputStream, StandardCharsets.UTF_8)).useLines { lines ->
                    for (line in lines) dispatch(r, line)
                }
            } catch (e: Exception) {
                log.debug("bridge reader stopped", e)
            }
            val exit = runCatching { process.waitFor(2, TimeUnit.SECONDS); process.exitValue() }.getOrNull()
            // Nobody reads its answers any more: never leave the process behind (it may hold MELLUM_KEY).
            r.kill()
            runCatching { r.writer.close() } // the child is gone, so a blocked write has failed by now
            Thread.sleep(50) // let the stderr thread catch the last lines
            val tail = synchronized(stderrTail) { stderrTail.joinToString("\n") }
            val msg = buildString {
                append("The bridge exited")
                if (exit != null) append(" (code $exit)")
                if (tail.isNotBlank()) append(":\n").append(tail)
            }
            synchronized(lock) { if (running === r) running = null }
            r.failPending(ScannerException(msg, ScannerException.Kind.BRIDGE_CRASHED))
        }
        return r
    }

    /** One answer line. A malformed line is logged and skipped; it never stops the reader. */
    private fun dispatch(r: Running, line: String) {
        if (line.isBlank()) return
        try {
            val obj = JsonParser.parseString(line).asJsonObject
            val idElement = obj.get("id")
            if (idElement == null || idElement.isJsonNull) {
                log.warn("bridge error without id: ${obj.get("error")?.let { if (it.isJsonPrimitive) it.asString else it.toString() }}")
                return
            }
            r.pending.remove(idElement.asLong)?.complete(obj)
        } catch (e: Exception) {
            log.warn("bridge sent a line that is not a valid answer (${line.length} chars): ${e.javaClass.simpleName}")
        }
    }

    private fun stopLocked(reason: String) {
        val r = running ?: return
        running = null
        r.kill()
        r.failPending(ScannerException("The bridge was stopped ($reason).", ScannerException.Kind.BRIDGE_CRASHED))
    }

    private fun thread(name: String, body: () -> Unit) =
        Thread(body, name).apply { isDaemon = true; start() }

    companion object {
        /** The bridge protocol version this plugin speaks (`PROTOCOL` in gateway/ide_bridge.py). */
        const val PROTOCOL = 1

        /**
         * One JSON request line. Every non-ASCII char is written as \uXXXX, so the bridge sees exactly the
         * UTF-16 units of the document (lone surrogates included) and the offsets it returns line up.
         */
        fun encodeRequest(id: Long, fields: Map<String, String>): String = buildString {
            append("{\"id\":").append(id)
            for ((k, v) in fields) {
                append(',')
                appendJsonString(k)
                append(':')
                appendJsonString(v)
            }
            append('}')
        }

        private fun StringBuilder.appendJsonString(s: String) {
            append('"')
            for (c in s) {
                when {
                    c == '"' -> append("\\\"")
                    c == '\\' -> append("\\\\")
                    c == '\n' -> append("\\n")
                    c == '\r' -> append("\\r")
                    c == '\t' -> append("\\t")
                    c < ' ' || c.code > 0x7e -> append("\\u").append(String.format("%04x", c.code))
                    else -> append(c)
                }
            }
            append('"')
        }

        /** The key must never reach a log or a notification, even if a detector prints it. Keys under 4 chars are left alone. */
        internal fun scrub(line: String, key: String?): String =
            if (key.isNullOrEmpty() || key.length < 4) line else line.replace(key, "***")
    }
}
