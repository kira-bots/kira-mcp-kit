package dev.kira.mcp.core

import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class McpCoreTest {
    @Test
    fun toolDigestIsDeterministicAndSensitiveToSchemaChanges() {
        val a = McpToolSpec(
            name = "read_file",
            description = "Reads a file",
            inputSchema = buildJsonObject {
                put("type", "object")
                put("properties", buildJsonObject { put("path", buildJsonObject { put("type", "string") }) })
            },
        )
        val b = a.copy(description = "Reads a file (changed)")
        assertEquals(ToolDigest.compute(a), ToolDigest.compute(a.copy()))
        assertNotEquals(ToolDigest.compute(a), ToolDigest.compute(b))
    }

    @Test
    fun readOnlyClassificationRespectsHintsAndMutatingVerbs() {
        assertTrue(isReadOnlyMcpTool("t3_thread_read", buildJsonObject {}))
        assertFalse(isReadOnlyMcpTool("delete_file", buildJsonObject {}))
        assertFalse(isReadOnlyMcpTool("t3_thread_read", buildJsonObject { put("destructiveHint", true) }))
        assertTrue(isReadOnlyMcpTool("custom_op", buildJsonObject { put("readOnlyHint", true) }))
    }

    @Test
    fun normalizesIntegerStringAndDropsOptionalNulls() {
        val schema = buildJsonObject {
            put("type", "object")
            put("required", buildJsonArray { add(JsonPrimitive("limit")) })
            put(
                "properties",
                buildJsonObject {
                    put("limit", buildJsonObject { put("type", "integer"); put("minimum", 1); put("maximum", 50) })
                    put("cursor", buildJsonObject { put("type", "string") })
                },
            )
        }
        val res = normalizeMcpToolArguments(
            buildJsonObject {
                put("limit", "10")
                put("cursor", JsonNull)
            },
            schema,
        )
        val valid = assertIs<McpArgNormalization.Valid>(res)
        assertEquals(JsonPrimitive(10L), valid.args["limit"])
        assertFalse("cursor" in valid.args)
    }

    @Test
    fun pkceSessionGeneratesValidS256Challenge() {
        val session = McpPkce.createSession("http://127.0.0.1:4321/cb")
        assertEquals(64, session.verifier.length)
        assertEquals(32, session.state.length)
        assertTrue(session.challenge.isNotBlank())
        assertFalse('=' in session.challenge)
    }
}
