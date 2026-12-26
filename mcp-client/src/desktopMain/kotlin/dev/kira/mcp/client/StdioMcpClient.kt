package dev.kira.mcp.client

import dev.kira.mcp.core.McpError
import dev.kira.mcp.core.McpOutcome
import dev.kira.security.secrets.SecretStore
import dev.kira.mcp.core.McpCallResult
import dev.kira.mcp.core.McpClientPort
import dev.kira.mcp.core.McpServerEndpoint
import dev.kira.mcp.core.McpStdioSpec
import dev.kira.mcp.core.McpToolSpec
import dev.kira.mcp.core.McpTransportKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/**
 * MCP over `stdio` for local servers on desktop (X-02, T-R1-MCP-01, AT-MCP-03, #99). Kira starts the server with
 * [StdioLauncher] (scrubbed environment, explicit working directory) and exchanges newline-delimited JSON-RPC on its
 * standard input and output. One process per server, started on first use and restarted after it exits.
 *
 * A call whose server stops before answering is reported as a network failure, so a write's outcome is recorded as
 * unknown rather than failed. Messages are capped at [maxMessageBytes]; a server that sends a larger one is stopped.
 */
class StdioMcpClient(
    private val secrets: SecretStore,
    private val requestTimeoutMillis: Long = REQUEST_TIMEOUT_MILLIS,
    private val maxMessageBytes: Int = MAX_MESSAGE_BYTES,
) : McpClientPort, AutoCloseable {
    override val supportsStdio: Boolean get() = true

    private val json = Json { ignoreUnknownKeys = true; explicitNulls = false }
    private val sessions = ConcurrentHashMap<String, Session>()
    private val startLocks = ConcurrentHashMap<String, Mutex>()
    private val shutdownHook = Thread({ close() }, "kira-mcp-stdio-shutdown")

    init {
        Runtime.getRuntime().addShutdownHook(shutdownHook)
    }

    private inner class Session(val serverId: String, val process: Process) {
        private val writer = process.outputStream.bufferedWriter(Charsets.UTF_8)
        private val pending = ConcurrentHashMap<Long, CompletableDeferred<JsonObject>>()
        private val nextId = AtomicLong(1)
        private val stoppedFlag = AtomicBoolean(false)

        val stopped: Boolean get() = stoppedFlag.get()
        var initializeResult: JsonObject = JsonObject(emptyMap())

        init {
            thread(isDaemon = true, name = "kira-mcp-stdio-out") { readLoop() }
            // Whatever the server logs is read and dropped, so a full pipe never blocks it.
            thread(isDaemon = true, name = "kira-mcp-stdio-err") {
                runCatching { process.errorStream.use { err -> val buf = ByteArray(8 * 1024); while (err.read(buf) >= 0) Unit } }
            }
        }

        fun send(message: JsonObject) = synchronized(writer) {
            writer.write(message.toString())
            writer.write("\n")
            writer.flush()
        }

        suspend fun request(method: String, params: JsonObject): McpOutcome<JsonElement> {
            if (stopped) return McpOutcome.Failure(McpError.Network(STOPPED))
            val id = nextId.getAndIncrement()
            val answer = CompletableDeferred<JsonObject>()
            pending[id] = answer
            if (stopped) {
                pending.remove(id)
                return McpOutcome.Failure(McpError.Network(STOPPED))
            }
            return try {
                try {
                    withContext(Dispatchers.IO) {
                        send(
                            buildJsonObject {
                                put("jsonrpc", "2.0")
                                put("id", id)
                                put("method", method)
                                put("params", params)
                            },
                        )
                    }
                } catch (_: IOException) {
                    stop()
                    return McpOutcome.Failure(McpError.Network(STOPPED))
                }
                val message: JsonObject? = try {
                    withTimeoutOrNull(requestTimeoutMillis) { answer.await() }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    return McpOutcome.Failure(McpError.Network(STOPPED))
                }
                if (message == null) {
                    return McpOutcome.Failure(McpError.Network("the local MCP server did not answer in time"))
                }
                (message["error"] as? JsonObject)?.let { error ->
                    val text = (error["message"] as? JsonPrimitive)?.contentOrNull ?: "error"
                    val code = (error["code"] as? JsonPrimitive)?.contentOrNull?.toIntOrNull()
                    val detail = "local MCP server: ${text.take(200)}"
                    return if (code == -32600 || code == -32601 || code == -32602) {
                        McpOutcome.Failure(McpError.InvalidRequest(detail))
                    } else {
                        McpOutcome.Failure(McpError.ProviderUnavailable(detail))
                    }
                }
                McpOutcome.Success(message["result"] ?: JsonNull)
            } finally {
                pending.remove(id)
            }
        }

        fun notify(method: String, params: JsonObject) {
            runCatching {
                send(buildJsonObject { put("jsonrpc", "2.0"); put("method", method); put("params", params) })
            }
        }

        fun stop() {
            if (!stoppedFlag.compareAndSet(false, true)) return
            sessions.remove(serverId, this)
            runCatching { process.outputStream.close() }
            runCatching { process.destroy() }
            runCatching {
                if (!process.waitFor(500, TimeUnit.MILLISECONDS)) {
                    process.descendants().forEach { child -> runCatching { child.destroyForcibly() } }
                    process.destroyForcibly()
                }
            }
            val drained = pending.keys.toList()
            for (k in drained) {
                pending.remove(k)?.completeExceptionally(IOException(STOPPED))
            }
        }

        private fun readLoop() {
            try {
                process.inputStream.buffered().use { input ->
                    while (true) {
                        val line = input.readBoundedLine(maxMessageBytes) ?: break
                        if (line.isBlank()) continue
                        val message = runCatching { json.parseToJsonElement(line).jsonObject }.getOrNull() ?: continue
                        val method = (message["method"] as? JsonPrimitive)?.contentOrNull
                        val id = message["id"]
                        if (method != null) {
                            // A request from the server: answer ping; Kira offers no other client features.
                            if (id != null && id != JsonNull) answerServerRequest(id, method)
                            continue
                        }
                        val key = (id as? JsonPrimitive)?.longOrNull ?: continue
                        pending.remove(key)?.complete(message)
                    }
                }
            } catch (_: Exception) {
                // An oversized message or a broken pipe ends the session below.
            }
            stop()
        }

        private fun answerServerRequest(id: JsonElement, method: String) {
            runCatching {
                send(
                    buildJsonObject {
                        put("jsonrpc", "2.0")
                        put("id", id)
                        if (method == "ping") {
                            put("result", JsonObject(emptyMap()))
                        } else {
                            put(
                                "error",
                                buildJsonObject {
                                    put("code", -32601)
                                    put("message", "method not supported by Kira")
                                },
                            )
                        }
                    },
                )
            }
        }
    }

    /** The running session for [server], started and initialized when there is none. */
    private suspend fun session(server: McpServerEndpoint): McpOutcome<Session> {
        if (server.transport != McpTransportKind.STDIO) {
            return McpOutcome.Failure(McpError.InvalidRequest("not a local MCP server"))
        }
        sessions[server.serverId]?.takeUnless { it.stopped }?.let { return McpOutcome.Success(it) }
        val serverLock = startLocks.computeIfAbsent(server.serverId) { Mutex() }
        return serverLock.withLock {
            sessions[server.serverId]?.takeUnless { it.stopped }?.let { return@withLock McpOutcome.Success(it) }
            start(server)
        }
    }

    private suspend fun start(server: McpServerEndpoint): McpOutcome<Session> {
        val spec = McpStdioSpec.parse(server.endpoint)
            ?: return McpOutcome.Failure(McpError.InvalidRequest("the local MCP server's command is missing"))
        val env = server.secretRef?.let { ref ->
            val raw = secrets.get(ref) ?: return@let null
            try {
                McpStdioSpec.decodeEnv(raw)
            } finally {
                raw.fill(0)
            }
        }.orEmpty()
        val process = try {
            withContext(Dispatchers.IO) {
                StdioLauncher.prepareProcess(listOf(spec.command) + spec.args, File(spec.workingDirectory), env).start()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return McpOutcome.Failure(McpError.InvalidRequest("could not start the local MCP server: ${e.message.orEmpty().take(200)}"))
        }
        val session = Session(server.serverId, process)
        return try {
            val init = session.request(
                "initialize",
                buildJsonObject {
                    put("protocolVersion", StreamableHttpMcpClient.PROTOCOL_VERSION)
                    put("capabilities", buildJsonObject {})
                    put(
                        "clientInfo",
                        buildJsonObject {
                            put("name", StreamableHttpMcpClient.CLIENT_NAME)
                            put("version", StreamableHttpMcpClient.CLIENT_VERSION)
                        },
                    )
                },
            )
            val result = when (init) {
                is McpOutcome.Failure -> {
                    session.stop()
                    return init
                }
                is McpOutcome.Success -> init.value as? JsonObject ?: JsonObject(emptyMap())
            }
            val version = (result["protocolVersion"] as? JsonPrimitive)?.contentOrNull
            if (version != null && version !in StreamableHttpMcpClient.SUPPORTED_PROTOCOL_VERSIONS) {
                session.stop()
                return McpOutcome.Failure(McpError.InvalidRequest("unsupported MCP protocolVersion: $version"))
            }
            session.initializeResult = result
            session.notify("notifications/initialized", JsonObject(emptyMap()))
            sessions[server.serverId] = session
            McpOutcome.Success(session)
        } catch (t: Throwable) {
            session.stop()
            throw t
        }
    }

    override suspend fun initialize(server: McpServerEndpoint): McpOutcome<JsonObject> =
        when (val s = session(server)) {
            is McpOutcome.Failure -> s
            is McpOutcome.Success -> McpOutcome.Success(s.value.initializeResult)
        }

    override suspend fun listTools(server: McpServerEndpoint): McpOutcome<List<McpToolSpec>> {
        val session = when (val s = session(server)) {
            is McpOutcome.Failure -> return s
            is McpOutcome.Success -> s.value
        }
        val tools = mutableListOf<McpToolSpec>()
        var cursor: String? = null
        val seen = mutableSetOf<String>()
        repeat(StreamableHttpMcpClient.MAX_LIST_PAGES) {
            val params = if (cursor == null) JsonObject(emptyMap()) else buildJsonObject { put("cursor", cursor) }
            when (val res = session.request("tools/list", params)) {
                is McpOutcome.Failure -> return res
                is McpOutcome.Success -> {
                    val page = res.value as? JsonObject ?: return McpOutcome.Success(tools)
                    tools += dev.kira.mcp.core.McpResults.tools(page)
                    val next = dev.kira.mcp.core.McpResults.nextCursor(page)
                    if (next == null || !seen.add(next)) return McpOutcome.Success(tools)
                    cursor = next
                }
            }
        }
        return McpOutcome.Success(tools)
    }

    override suspend fun callTool(server: McpServerEndpoint, toolName: String, arguments: JsonObject): McpOutcome<McpCallResult> {
        val session = when (val s = session(server)) {
            is McpOutcome.Failure -> return s
            is McpOutcome.Success -> s.value
        }
        val params = buildJsonObject {
            put("name", toolName)
            put("arguments", arguments)
        }
        return when (val res = session.request("tools/call", params)) {
            is McpOutcome.Failure -> res
            is McpOutcome.Success -> McpOutcome.Success(dev.kira.mcp.core.McpResults.callResult(res.value as? JsonObject))
        }
    }

    override suspend fun callExtension(server: McpServerEndpoint, method: String, params: JsonObject): McpOutcome<JsonElement> =
        when (val s = session(server)) {
            is McpOutcome.Failure -> s
            is McpOutcome.Success -> s.value.request(method, params)
        }

    override fun release(serverId: String) {
        sessions[serverId]?.stop()
    }

    /** Stops every local server Kira started and unregisters the JVM shutdown hook. */
    override fun close() {
        runCatching { Runtime.getRuntime().removeShutdownHook(shutdownHook) }
        sessions.values.toList().forEach { it.stop() }
    }

    companion object {
        const val REQUEST_TIMEOUT_MILLIS: Long = 30_000
        const val MAX_MESSAGE_BYTES: Int = 512 * 1024
        private const val STOPPED = "the local MCP server stopped"

        /** One line of at most [max] bytes, without its newline; null at the end of the stream. */
        internal fun InputStream.readBoundedLine(max: Int): String? {
            val out = ByteArrayOutputStream()
            while (true) {
                val b = read()
                if (b < 0) return if (out.size() == 0) null else out.toString(Charsets.UTF_8)
                if (b == '\n'.code) return out.toString(Charsets.UTF_8).trimEnd('\r')
                if (out.size() >= max) throw IOException("MCP message too large")
                out.write(b)
            }
        }
    }
}
