package dev.kira.mcp.core

import dev.kira.security.secrets.SecretRef
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

enum class McpTransportKind(val wire: String) { HTTP("http"), STDIO("stdio") }
enum class McpAuthKind(val wire: String) { NONE("none"), HEADER("header"), OAUTH("oauth") }
enum class McpToolPolicyKind(val wire: String) { ALLOW("allow"), ASK("ask"), DENY("deny") }

data class McpToolSpec(
    val name: String,
    val description: String,
    val inputSchema: JsonObject,
    val annotations: JsonObject = JsonObject(emptyMap()),
) {
    /**
     * Respects explicit MCP annotations (`destructiveHint`, `readOnlyHint`) plus deterministic read-only
     * name heuristics when `readOnlyHint` is omitted, so pure read tools are never misclassified as writes.
     */
    val isWriteLike: Boolean
        get() = !isReadOnlyMcpTool(name, annotations)
}

data class McpCallResult(
    val text: String,
    val structured: JsonObject = JsonObject(emptyMap()),
    val isError: Boolean = false,
)

data class McpServerEndpoint(
    val serverId: String,
    val transport: McpTransportKind,
    val endpoint: String,
    val authKind: McpAuthKind,
    val secretRef: SecretRef?,
    val extraHeaders: Map<String, String> = emptyMap(),
    val daemonId: String? = null,
)

/**
 * Hexagonal port implemented by `mcp-client` (Streamable HTTP `2025-11-25`..`2024-11-05`,
 * stateless `2026-07-28`, JSON-RPC extensions, and desktop stdio).
 */
interface McpClientPort {
    /** True only where local `stdio` servers can be started (desktop JVM). */
    val supportsStdio: Boolean get() = false

    /** Stops whatever this client keeps running for [serverId] (a local server's process). */
    fun release(serverId: String) {}

    suspend fun initialize(server: McpServerEndpoint): McpOutcome<JsonObject>
    suspend fun listTools(server: McpServerEndpoint): McpOutcome<List<McpToolSpec>>
    suspend fun callTool(server: McpServerEndpoint, toolName: String, arguments: JsonObject): McpOutcome<McpCallResult>
    suspend fun callExtension(server: McpServerEndpoint, method: String, params: JsonObject): McpOutcome<JsonElement>

    /**
     * One request in the per-request form of MCP `2026-07-28`: no session, with the protocol version, client
     * capabilities and client info in `params._meta` and the `Mcp-Method`/`Mcp-Name` headers.
     */
    suspend fun callStateless(
        server: McpServerEndpoint,
        method: String,
        params: JsonObject,
        name: String? = null,
        extensions: Set<String> = emptySet(),
    ): McpOutcome<JsonElement> = McpOutcome.Failure(McpError.Policy("this MCP client does not send stateless requests"))
}

/**
 * A local MCP server started as a child process (desktop JVM). The values of [envNames] are secrets
 * kept in the secret store under the server's secret reference.
 */
data class McpStdioSpec(
    val command: String,
    val args: List<String> = emptyList(),
    val workingDirectory: String,
    val envNames: List<String> = emptyList(),
) {
    fun toJson(): String = buildJsonObject {
        put("command", command)
        put("args", JsonArray(args.map(::JsonPrimitive)))
        put("cwd", workingDirectory)
        put("env", JsonArray(envNames.map(::JsonPrimitive)))
    }.toString()

    companion object {
        private val ENV_NAME = Regex("[A-Za-z_][A-Za-z0-9_]*")

        fun isValidEnvName(name: String): Boolean = ENV_NAME.matches(name)

        fun parse(endpoint: String): McpStdioSpec? = runCatching {
            val obj = Json.parseToJsonElement(endpoint).jsonObject
            McpStdioSpec(
                command = obj["command"]!!.jsonPrimitive.content,
                args = obj["args"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty(),
                workingDirectory = obj["cwd"]!!.jsonPrimitive.content,
                envNames = obj["env"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty(),
            )
        }.getOrNull()

        /** Explicit environment values, as stored in the secret store. */
        fun encodeEnv(env: Map<String, String>): ByteArray =
            JsonObject(env.mapValues { JsonPrimitive(it.value) }).toString().encodeToByteArray()

        fun decodeEnv(bytes: ByteArray): Map<String, String> = runCatching {
            Json.parseToJsonElement(bytes.decodeToString()).jsonObject.mapValues { it.value.jsonPrimitive.content }
        }.getOrDefault(emptyMap())
    }
}

data class SyncToolsReport(
    val discovered: Int,
    val changedTools: List<String>,
)
