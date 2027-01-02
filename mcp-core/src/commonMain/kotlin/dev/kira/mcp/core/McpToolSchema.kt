package dev.kira.mcp.core

import dev.kira.security.crypto.CanonicalJson
import dev.kira.security.crypto.Sha256
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlin.math.floor

/** Deterministic SHA-256 tool digest over canonical JSON of name, description, inputSchema, and annotations. */
object ToolDigest {
    fun compute(spec: McpToolSpec): String {
        val canonical = CanonicalJson.canonicalize(
            buildJsonObject {
                put("name", spec.name)
                put("description", spec.description)
                put("inputSchema", spec.inputSchema)
                put("annotations", spec.annotations)
            },
        )
        return Sha256.hex(canonical)
    }
}

private val MCP_READ_ONLY_SUFFIXES = listOf(
    "_read", "_get", "_list", "_search", "_status", "_inspect", "_capabilities",
    "_query", "_fetch", "_describe", "_show", "_find", "_count", "_info",
    "_health", "_logs", "_history", "_summary", "_diff", "_view", "_check",
)
private val MCP_READ_ONLY_PREFIXES = listOf(
    "read_", "get_", "list_", "search_", "inspect_", "find_", "describe_",
    "show_", "fetch_", "query_", "check_", "status_",
)
private val MCP_MUTATING_VERBS = setOf(
    "write", "create", "delete", "remove", "update", "edit", "set", "put",
    "post", "send", "launch", "run", "exec", "execute", "approve", "deny",
    "interrupt", "cancel", "stop", "kill", "push", "commit", "merge",
    "deploy", "install", "revoke", "mutate", "publish", "submit", "archive",
    "trash", "restore", "reset", "clear", "drop", "start", "spawn", "close",
    "patch", "upsert", "rename", "move", "transfer", "charge", "pay",
    "trigger", "invoke", "apply", "upload", "rotate", "enable", "disable",
    "lock", "unlock", "purge", "revert", "rollback",
)

private fun JsonElement?.stringOrNull(): String? =
    (this as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

/**
 * Splits a raw MCP tool name on camelCase boundaries and `_`, `-`, `.` delimiters BEFORE lowercasing,
 * so camelCase mutating verbs (e.g. `deleteUser_info`, `dropTable_check`, `createToken_status`)
 * always tokenize cleanly and cannot bypass [MCP_MUTATING_VERBS].
 */
private fun tokenizeMcpToolName(rawName: String): List<String> {
    val tokens = mutableListOf<String>()
    val current = StringBuilder()
    fun flush() {
        if (current.isNotEmpty()) {
            tokens += current.toString().lowercase()
            current.clear()
        }
    }
    for (i in rawName.indices) {
        val c = rawName[i]
        if (c == '_' || c == '-' || c == '.' || c.isWhitespace()) {
            flush()
            continue
        }
        if (current.isNotEmpty() && c.isUpperCase()) {
            val prev = rawName[i - 1]
            val nextIsLower = i + 1 < rawName.length && rawName[i + 1].isLowerCase()
            if (prev.isLowerCase() || prev.isDigit() || (prev.isUpperCase() && nextIsLower)) {
                flush()
            }
        }
        current.append(c)
    }
    flush()
    return tokens
}

/**
 * Classifies whether an MCP tool is read-only:
 * - `destructiveHint == true` => always write-like.
 * - Explicit `readOnlyHint == true` => read-only; explicit `readOnlyHint == false` => write-like.
 * - When `readOnlyHint` is absent, falls back to deterministic read-only name heuristics (only when
 *   the tool name contains no mutating verb tokens, including camelCase boundaries).
 */
fun isReadOnlyMcpTool(toolName: String, annotations: JsonObject): Boolean {
    if ((annotations["destructiveHint"] as? JsonPrimitive)?.booleanOrNull == true) return false
    val explicitReadOnly = (annotations["readOnlyHint"] as? JsonPrimitive)?.booleanOrNull
    if (explicitReadOnly != null) return explicitReadOnly
    val raw = toolName.trim().substringAfterLast('/').substringAfterLast(':')
    if (raw.isEmpty()) return false
    val tokens = tokenizeMcpToolName(raw)
    if (tokens.isEmpty() || tokens.any { it in MCP_MUTATING_VERBS }) return false
    val clean = raw.lowercase()
    return MCP_READ_ONLY_SUFFIXES.any { clean.endsWith(it) } ||
        MCP_READ_ONLY_PREFIXES.any { clean.startsWith(it) } ||
        clean in setOf("read", "get", "list", "search", "status", "inspect", "capabilities", "health", "ping")
}

sealed interface McpArgNormalization {
    data class Valid(val args: JsonObject) : McpArgNormalization
    data class Invalid(val message: String) : McpArgNormalization
}

/**
 * Coerces LLM-emitted JSON arguments to match an MCP tool's JSON Schema before forwarding over the wire:
 * - Strips `null` optional fields (unless schema explicitly accepts `null`) so strict Zod validators don't reject them.
 * - Coerces whole-number floats (`10.0`) or integer strings (`"10"`) to exact JSON integers for `"type": "integer"` fields.
 * - Validates numeric types & `minimum`/`maximum` bounds client-side so schema errors fail cleanly before execution.
 */
fun normalizeMcpToolArguments(
    args: JsonObject,
    inputSchema: JsonObject,
): McpArgNormalization {
    val properties = inputSchema["properties"] as? JsonObject ?: return McpArgNormalization.Valid(args)
    val requiredSet = (inputSchema["required"] as? JsonArray)
        ?.mapNotNull { it.stringOrNull() }
        ?.toSet()
        .orEmpty()
    val out = linkedMapOf<String, JsonElement>()

    for ((key, rawValue) in args) {
        val propSchema = properties[key] as? JsonObject
        if (propSchema == null) {
            if (rawValue !is JsonNull) out[key] = rawValue
            continue
        }
        val expectedTypes = schemaTypesOf(propSchema)
        val allowsNull = "null" in expectedTypes
        if (rawValue is JsonNull) {
            if (allowsNull) {
                out[key] = JsonNull
            } else if (key in requiredSet) {
                return McpArgNormalization.Invalid("Required parameter '$key' cannot be null")
            }
            continue
        }
        val coerced = when {
            "integer" in expectedTypes -> coerceIntegerArg(key, rawValue, propSchema)
            "number" in expectedTypes -> coerceNumberArg(key, rawValue, propSchema)
            "boolean" in expectedTypes -> coerceBooleanArg(key, rawValue)
            "object" in expectedTypes && rawValue is JsonObject -> {
                when (val nested = normalizeMcpToolArguments(rawValue, propSchema)) {
                    is McpArgNormalization.Invalid -> return McpArgNormalization.Invalid("$key.${nested.message}")
                    is McpArgNormalization.Valid -> McpOutcome.Success(nested.args)
                }
            }
            else -> McpOutcome.Success(rawValue)
        }
        when (coerced) {
            is McpOutcome.Failure -> return McpArgNormalization.Invalid(coerced.error.detail ?: "Invalid argument '$key'")
            is McpOutcome.Success -> out[key] = coerced.value
        }
    }
    return McpArgNormalization.Valid(JsonObject(out))
}

private fun schemaTypesOf(schema: JsonObject): Set<String> {
    val types = mutableSetOf<String>()
    when (val t = schema["type"]) {
        is JsonPrimitive -> t.contentOrNull?.lowercase()?.let(types::add)
        is JsonArray -> t.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.lowercase() }.forEach(types::add)
        else -> Unit
    }
    for (unionKey in listOf("anyOf", "oneOf")) {
        (schema[unionKey] as? JsonArray)?.forEach { branch ->
            (branch as? JsonObject)?.let { types += schemaTypesOf(it) }
        }
    }
    return types
}

private fun coerceIntegerArg(key: String, raw: JsonElement, schema: JsonObject): McpOutcome<JsonElement> {
    val prim = raw as? JsonPrimitive
        ?: return McpOutcome.Failure(McpError.InvalidRequest("Parameter '$key' must be an integer"))
    val longVal: Long = prim.longOrNull
        ?: prim.doubleOrNull?.takeIf { it.isFinite() && floor(it) == it }?.toLong()
        ?: prim.contentOrNull?.trim()?.let { str ->
            str.toLongOrNull() ?: str.toDoubleOrNull()?.takeIf { it.isFinite() && floor(it) == it }?.toLong()
        }
        ?: return McpOutcome.Failure(McpError.InvalidRequest("Parameter '$key' must be a whole integer (got $raw)"))
    val min = (schema["minimum"] as? JsonPrimitive)?.longOrNull
    val max = (schema["maximum"] as? JsonPrimitive)?.longOrNull
    if (min != null && longVal < min) {
        return McpOutcome.Failure(McpError.InvalidRequest("Parameter '$key' must be >= $min (got $longVal)"))
    }
    if (max != null && longVal > max) {
        return McpOutcome.Failure(McpError.InvalidRequest("Parameter '$key' must be <= $max (got $longVal)"))
    }
    return McpOutcome.Success(JsonPrimitive(longVal))
}

private fun coerceNumberArg(key: String, raw: JsonElement, schema: JsonObject): McpOutcome<JsonElement> {
    val prim = raw as? JsonPrimitive
        ?: return McpOutcome.Failure(McpError.InvalidRequest("Parameter '$key' must be a number"))
    val dblVal = prim.doubleOrNull ?: prim.contentOrNull?.trim()?.toDoubleOrNull()
        ?: return McpOutcome.Failure(McpError.InvalidRequest("Parameter '$key' must be a number (got $raw)"))
    if (!dblVal.isFinite()) {
        return McpOutcome.Failure(McpError.InvalidRequest("Parameter '$key' must be a finite number"))
    }
    val min = (schema["minimum"] as? JsonPrimitive)?.doubleOrNull
    val max = (schema["maximum"] as? JsonPrimitive)?.doubleOrNull
    if (min != null && dblVal < min) {
        return McpOutcome.Failure(McpError.InvalidRequest("Parameter '$key' must be >= $min (got $dblVal)"))
    }
    if (max != null && dblVal > max) {
        return McpOutcome.Failure(McpError.InvalidRequest("Parameter '$key' must be <= $max (got $dblVal)"))
    }
    return McpOutcome.Success(if (floor(dblVal) == dblVal && prim.longOrNull != null) JsonPrimitive(dblVal.toLong()) else JsonPrimitive(dblVal))
}

private fun coerceBooleanArg(key: String, raw: JsonElement): McpOutcome<JsonElement> {
    val prim = raw as? JsonPrimitive
        ?: return McpOutcome.Failure(McpError.InvalidRequest("Parameter '$key' must be a boolean"))
    val b = prim.booleanOrNull
        ?: when (prim.contentOrNull?.trim()?.lowercase()) {
            "true" -> true
            "false" -> false
            else -> null
        }
        ?: return McpOutcome.Failure(McpError.InvalidRequest("Parameter '$key' must be a boolean (got $raw)"))
    return McpOutcome.Success(JsonPrimitive(b))
}

/** Reads MCP `tools/list` and `tools/call` results, the same for every transport. */
object McpResults {
    fun tools(page: JsonObject): List<McpToolSpec> = (page["tools"] as? JsonArray).orEmpty().mapNotNull { el ->
        val t = el as? JsonObject ?: return@mapNotNull null
        val name = t["name"].stringOrNull()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
        McpToolSpec(
            name = name,
            description = t["description"].stringOrNull().orEmpty(),
            inputSchema = (t["inputSchema"] as? JsonObject) ?: JsonObject(emptyMap()),
            annotations = (t["annotations"] as? JsonObject) ?: JsonObject(emptyMap()),
        )
    }

    fun nextCursor(page: JsonObject): String? =
        page["nextCursor"].stringOrNull()?.takeIf { it.isNotBlank() }

    /** Formats non-text and `structuredContent` tool outputs safely. */
    fun callResult(obj: JsonObject?): McpCallResult {
        if (obj == null) return McpCallResult("")
        val isError = (obj["isError"] as? JsonPrimitive)?.booleanOrNull == true
        val structured = (obj["structuredContent"] as? JsonObject) ?: JsonObject(emptyMap())
        val parts = (obj["content"] as? JsonArray).orEmpty().mapNotNull { el ->
            val item = el as? JsonObject ?: return@mapNotNull null
            val typeElement = item["type"]
            if (typeElement == null) {
                item["text"].stringOrNull()
            } else {
                when (typeElement.stringOrNull()) {
                    "text" -> item["text"].stringOrNull()
                    "image" -> {
                        val mime = item["mimeType"].stringOrNull() ?: "image/*"
                        val bytes = item["data"].stringOrNull()?.length ?: 0
                        "[image content: $mime, $bytes base64 chars]"
                    }
                    "audio" -> {
                        val mime = item["mimeType"].stringOrNull() ?: "audio/*"
                        "[audio content: $mime]"
                    }
                    "resource" -> {
                        val r = item["resource"] as? JsonObject
                        val uri = r?.get("uri").stringOrNull() ?: "resource"
                        val txt = r?.get("text").stringOrNull()
                        if (!txt.isNullOrBlank()) "[$uri]\n$txt" else "[resource: $uri]"
                    }
                    "resource_link" -> {
                        val uri = item["uri"].stringOrNull() ?: ""
                        val name = item["name"].stringOrNull() ?: uri
                        "[resource_link: $name ($uri)]"
                    }
                    else -> item["text"].stringOrNull() ?: item.toString()
                }
            }
        }
        val contentText = parts.joinToString("\n").ifBlank { if (structured.isNotEmpty()) structured.toString() else "" }
        return McpCallResult(text = contentText, structured = structured, isError = isError)
    }
}
