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
import kotlin.test.assertNull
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

    @Test
    fun camelCaseMutatingToolsAreNeverClassifiedAsReadOnly() {
        val empty = buildJsonObject {}
        val mutatingNames = listOf(
            "deleteUser_info",
            "dropTable_check",
            "createToken_status",
            "execCommand_logs",
            "writeFile_diff",
            "HTMLDelete_info",
            "v2Patch_summary",
            "mcp/server:deleteUser_info",
            "get_deleteUser",
        )
        for (name in mutatingNames) {
            assertFalse(isReadOnlyMcpTool(name, empty), "Expected $name to be classified as write-like")
            assertTrue(McpToolSpec(name, "", empty).isWriteLike, "Expected McpToolSpec($name).isWriteLike == true")
        }
        assertTrue(isReadOnlyMcpTool("t3_thread_read", empty))
        assertTrue(isReadOnlyMcpTool("get_user", empty))
        assertTrue(isReadOnlyMcpTool("server_status", empty))
    }

    @Test
    fun malformedMcpJsonDoesNotThrowInSchemaAndResultsHelpers() {
        // Malformed annotations in isReadOnlyMcpTool fall back safely without throwing.
        val malformedAnnotations = buildJsonObject {
            put("destructiveHint", buildJsonObject { put("nested", true) })
            put("readOnlyHint", buildJsonArray { add(JsonPrimitive(true)) })
        }
        assertTrue(isReadOnlyMcpTool("t3_thread_read", malformedAnnotations))
        assertFalse(isReadOnlyMcpTool("deleteUser_info", malformedAnnotations))

        // Malformed tools/list payloads never throw IllegalArgumentException.
        assertEquals(emptyList(), McpResults.tools(buildJsonObject { put("tools", JsonNull) }))
        assertEquals(emptyList(), McpResults.tools(buildJsonObject { put("tools", buildJsonObject {}) }))
        val mixedTools = McpResults.tools(
            buildJsonObject {
                put(
                    "tools",
                    buildJsonArray {
                        add(JsonNull)
                        add(JsonPrimitive("not-an-object"))
                        add(buildJsonObject { put("name", buildJsonObject {}) })
                        add(buildJsonObject { put("name", JsonPrimitive(42)) })
                        add(
                            buildJsonObject {
                                put("name", "valid_tool")
                                put("description", buildJsonArray {})
                                put("inputSchema", JsonPrimitive("bad"))
                                put("annotations", buildJsonArray {})
                            },
                        )
                    },
                )
            },
        )
        assertEquals(listOf("valid_tool"), mixedTools.map { it.name })
        assertEquals("", mixedTools.single().description)

        // Malformed nextCursor degrades to null.
        assertNull(McpResults.nextCursor(buildJsonObject { put("nextCursor", buildJsonArray {}) }))
        assertNull(McpResults.nextCursor(buildJsonObject { put("nextCursor", buildJsonObject {}) }))
        assertNull(McpResults.nextCursor(buildJsonObject { put("nextCursor", JsonPrimitive(123)) }))

        // Malformed callResult payloads never throw.
        val malformedResult = McpResults.callResult(
            buildJsonObject {
                put("isError", buildJsonObject {})
                put("content", buildJsonObject {})
                put("structuredContent", buildJsonArray {})
            },
        )
        assertFalse(malformedResult.isError)
        assertEquals("", malformedResult.text)

        val malformedContentItems = McpResults.callResult(
            buildJsonObject {
                put(
                    "content",
                    buildJsonArray {
                        add(JsonNull)
                        add(buildJsonObject { put("type", buildJsonObject {}); put("text", buildJsonArray {}) })
                        add(buildJsonObject { put("type", "image"); put("mimeType", buildJsonObject {}); put("data", buildJsonArray {}) })
                        add(buildJsonObject { put("type", "audio"); put("mimeType", buildJsonArray {}) })
                        add(
                            buildJsonObject {
                                put("type", "resource")
                                put("resource", buildJsonObject { put("uri", buildJsonArray {}); put("text", buildJsonObject {}) })
                            },
                        )
                        add(buildJsonObject { put("type", "resource_link"); put("uri", buildJsonObject {}); put("name", buildJsonArray {}) })
                    },
                )
            },
        )
        assertFalse(malformedContentItems.isError)
        assertTrue(malformedContentItems.text.isNotEmpty())

        // Malformed schema bounds and required entries in normalizeMcpToolArguments never throw.
        val malformedSchema = buildJsonObject {
            put("type", "object")
            put(
                "required",
                buildJsonArray {
                    add(JsonNull)
                    add(buildJsonObject {})
                    add(JsonPrimitive(123))
                    add(JsonPrimitive("limit"))
                },
            )
            put(
                "properties",
                buildJsonObject {
                    put(
                        "limit",
                        buildJsonObject {
                            put("type", "integer")
                            put("minimum", buildJsonObject {})
                            put("maximum", buildJsonArray {})
                        },
                    )
                    put(
                        "score",
                        buildJsonObject {
                            put("type", "number")
                            put("minimum", buildJsonArray {})
                            put("maximum", buildJsonObject {})
                        },
                    )
                },
            )
        }
        val normalized = normalizeMcpToolArguments(
            buildJsonObject {
                put("limit", "10")
                put("score", 1.5)
            },
            malformedSchema,
        )
        val valid = assertIs<McpArgNormalization.Valid>(normalized)
        assertEquals(JsonPrimitive(10L), valid.args["limit"])
    }
}
