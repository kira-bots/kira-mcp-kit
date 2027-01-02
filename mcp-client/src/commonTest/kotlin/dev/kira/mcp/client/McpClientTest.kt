package dev.kira.mcp.client

import dev.kira.mcp.core.McpError
import dev.kira.mcp.core.McpOutcome
import dev.kira.security.net.AllowedDestination
import dev.kira.security.net.DestinationPolicy
import dev.kira.security.net.EgressBroker
import dev.kira.security.net.EgressLogSink
import dev.kira.security.net.EgressPurpose
import dev.kira.security.net.EngineFactory
import dev.kira.security.net.Origin
import dev.kira.security.secrets.SecretRef
import dev.kira.mcp.core.McpAuthKind
import dev.kira.mcp.core.McpCallResult
import dev.kira.mcp.core.McpServerEndpoint
import dev.kira.mcp.core.McpToolSpec
import dev.kira.mcp.core.McpTransportKind
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.utils.io.ByteChannel
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Streamable HTTP session/re-init, raw extension JSON-RPC, and RFC 9728/8414/7591 + PKCE OAuth (T-R1-MCP-01). */
class McpClientTest {
    @Test fun streamableHttpListCallExtensionAndOAuthDiscoveryWork() = runTest {
        var sawOriginHeader = false
        var sawInitializedNotification = false
        var sessionReinitTriggered = false
        var calls = 0
        val mockEngine = MockEngine { req ->
            if (req.headers[HttpHeaders.Origin] != null) sawOriginHeader = true
            when (req.url.encodedPath) {
                "/mcp" -> {
                    calls++
                    val body = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
                    val reqId = Regex("\"id\":(\\d+)").find(body)?.groupValues?.get(1)?.toLong() ?: 1L
                    when {
                        "\"method\":\"initialize\"" in body -> respond(
                            """{"jsonrpc":"2.0","id":$reqId,"result":{"protocolVersion":"2025-06-18"}}""",
                            HttpStatusCode.OK,
                            headersOf(
                                HttpHeaders.ContentType to listOf("application/json"),
                                "Mcp-Session-Id" to listOf("sess-2"),
                            ),
                        )
                        "\"method\":\"notifications/initialized\"" in body -> {
                            sawInitializedNotification = true
                            respond("", HttpStatusCode.Accepted)
                        }
                        "\"method\":\"tools/list\"" in body && !sessionReinitTriggered && req.headers["Mcp-Session-Id"] == "sess-2" -> {
                            sessionReinitTriggered = true
                            respond("session expired", HttpStatusCode.NotFound)
                        }
                        "\"method\":\"tools/list\"" in body && "\"cursor\":\"page-2\"" in body -> respond(
                            """{"jsonrpc":"2.0","id":$reqId,"result":{"tools":[{"name":"pong","description":"Pong","inputSchema":{"type":"object"}}]}}""",
                            HttpStatusCode.OK,
                            headersOf(HttpHeaders.ContentType, "application/json"),
                        )
                        "\"method\":\"tools/list\"" in body -> respond(
                            """{"jsonrpc":"2.0","id":$reqId,"result":{"tools":[{"name":"ping","description":"Ping","inputSchema":{"type":"object"}}],"nextCursor":"page-2"}}""",
                            HttpStatusCode.OK,
                            headersOf(HttpHeaders.ContentType, "application/json"),
                        )
                        "\"method\":\"events/poll\"" in body -> respond(
                            """{"jsonrpc":"2.0","id":$reqId,"result":{"cursor":"c-42","events":[]}}""",
                            HttpStatusCode.OK,
                            headersOf(HttpHeaders.ContentType, "application/json"),
                        )
                        else -> respond(
                            """{"jsonrpc":"2.0","id":$reqId,"result":{"content":[{"type":"text","text":"pong"}],"isError":false}}""",
                            HttpStatusCode.OK,
                            headersOf(HttpHeaders.ContentType, "application/json"),
                        )
                    }
                }
                "/.well-known/oauth-protected-resource" -> respond(
                    """{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://auth.example.com"]}""",
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json"),
                )
                "/.well-known/oauth-authorization-server" -> respond(
                    """{"issuer":"https://auth.example.com","authorization_endpoint":"https://auth.example.com/authorize","token_endpoint":"https://auth.example.com/token","registration_endpoint":"https://auth.example.com/register"}""",
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json"),
                )
                "/register" -> respond(
                    """{"client_id":"dcr-client-9"}""",
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json"),
                )
                "/token" -> respond(
                    """{"access_token":"tok-fresh","refresh_token":"ref-1","expires_in":3600}""",
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json"),
                )
                else -> respond("not found", HttpStatusCode.NotFound)
            }
        }
        val policy = DestinationPolicy(
            listOf(
                AllowedDestination(Origin("https", "mcp.example.com", 443), setOf(EgressPurpose.MCP), label = "MCP Test"),
                AllowedDestination(Origin("https", "auth.example.com", 443), setOf(EgressPurpose.MCP), label = "Auth Test"),
            ),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val secrets = InMemorySecretStore().apply { put(SecretRef("mcp/s1"), "bearer-tok".encodeToByteArray()) }
        val client = StreamableHttpMcpClient(broker, secrets)
        val server = McpServerEndpoint("s1", McpTransportKind.HTTP, "https://mcp.example.com/mcp", McpAuthKind.OAUTH, SecretRef("mcp/s1"))

        assertIs<McpOutcome.Success<JsonObject>>(client.initialize(server))
        assertTrue(sawInitializedNotification, "initialize must send notifications/initialized (Issue #27)")
        // First tools/list gets 404 (expired session) -> auto re-inits and follows nextCursor pagination!
        val tools = assertIs<McpOutcome.Success<List<McpToolSpec>>>(client.listTools(server)).value
        assertEquals(listOf("ping", "pong"), tools.map { it.name })
        assertTrue(sessionReinitTriggered)
        assertTrue(!sawOriginHeader, "MCP client must never send a browser Origin header")

        val call = assertIs<McpOutcome.Success<McpCallResult>>(client.callTool(server, "ping", JsonObject(emptyMap()))).value
        assertEquals("pong", call.text)

        val ext = assertIs<McpOutcome.Success<*>>(client.callExtension(server, "events/poll", buildJsonObject { put("cursor", "c-1") }))
        assertEquals("c-42", (ext.value as JsonObject)["cursor"]?.jsonPrimitive?.content)

        // OAuth 2.1 RFC 9728 -> RFC 8414 -> RFC 7591 DCR -> PKCE exchange
        val oauth = McpOAuthClient(broker)
        val metaUrl = oauth.parseResourceMetadataUrl("""Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"""")
        assertEquals("https://mcp.example.com/.well-known/oauth-protected-resource", metaUrl)
        val prm = assertIs<McpOutcome.Success<ProtectedResourceMetadata>>(oauth.discoverProtectedResource(metaUrl!!)).value
        val asm = assertIs<McpOutcome.Success<AuthServerMetadata>>(oauth.discoverAuthServer(prm.authorizationServers.first())).value
        val dcr = assertIs<McpOutcome.Success<RegisteredOAuthClient>>(oauth.registerClient(asm.registrationEndpoint!!, redirectUri = "http://127.0.0.1:8765/cb")).value
        assertEquals("dcr-client-9", dcr.clientId)
        val (pkce, _) = oauth.beginAuthorization(asm.authorizationEndpoint, dcr.clientId, "http://127.0.0.1:8765/cb", prm.resource)
        val tok = assertIs<McpOutcome.Success<OAuthTokenResponse>>(
            oauth.exchangeCode(asm.tokenEndpoint, dcr.clientId, "http://127.0.0.1:8765/cb", "auth-code", pkce.state, pkce.state, pkce.verifier),
        ).value
        assertEquals("tok-fresh", tok.accessToken)
        // State mismatch rejected
        assertIs<McpOutcome.Failure>(
            oauth.exchangeCode(asm.tokenEndpoint, dcr.clientId, "http://127.0.0.1:8765/cb", "auth-code", pkce.state, "wrong-state", pkce.verifier),
        )
        assertNull(null)
        broker.close()
    }
    /** A token refresh has no 401 challenge, so it finds the metadata from the resource URL (RFC 9728 §3.1, #55). */
    @Test fun protectedResourceMetadataIsFoundFromTheResourceUrl() = runTest {
        val requested = mutableListOf<String>()
        val mockEngine = MockEngine { req ->
            requested += req.url.encodedPath
            when (req.url.encodedPath) {
                "/.well-known/oauth-protected-resource" -> respond(
                    """{"resource":"https://t3.example.com:8443/mcp","authorization_servers":["https://t3.example.com:8443"]}""",
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json"),
                )
                else -> respond("not found", HttpStatusCode.NotFound)
            }
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "t3.example.com", 8443), setOf(EgressPurpose.T3), label = "T3")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val oauth = McpOAuthClient(broker, purpose = EgressPurpose.T3)

        assertEquals(
            listOf(
                "https://t3.example.com:8443/.well-known/oauth-protected-resource/mcp",
                "https://t3.example.com:8443/.well-known/oauth-protected-resource",
            ),
            oauth.protectedResourceMetadataUrls("https://t3.example.com:8443/mcp/"),
        )
        assertEquals(
            listOf("https://h.example/.well-known/oauth-protected-resource"),
            oauth.protectedResourceMetadataUrls("https://h.example"),
        )
        assertEquals(emptyList<String>(), oauth.protectedResourceMetadataUrls("not a url"))

        val found = assertIs<McpOutcome.Success<ProtectedResourceMetadata>>(
            oauth.discoverProtectedResourceFor("https://t3.example.com:8443/mcp"),
        ).value
        assertEquals(listOf("https://t3.example.com:8443"), found.authorizationServers)
        assertEquals(
            listOf("/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"),
            requested,
            "the path-specific document is tried first, then the host-level one",
        )
        broker.close()
    }

    /**
     * Issue #123: a server on the November 2025 revision was refused at initialize. The client proposes 2025-11-25,
     * accepts the revision the server answers with, and sends that revision on every later request.
     */
    @Test fun theSessionNegotiatesTheRevisionTheServerAnswersWith() = runTest {
        for (serverRevision in listOf("2025-11-25", "2025-06-18", "2024-11-05")) {
            val proposed = mutableListOf<String>()
            val sentHeaders = mutableListOf<String?>()
            val mockEngine = MockEngine { req ->
                val body = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
                val method = Regex("\"method\":\"([^\"]+)\"").find(body)?.groupValues?.get(1).orEmpty()
                val json = headersOf(HttpHeaders.ContentType, "application/json")
                when (method) {
                    "initialize" -> {
                        proposed += Regex("\"protocolVersion\":\"([^\"]+)\"").find(body)?.groupValues?.get(1).orEmpty()
                        respond(
                            """{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"$serverRevision","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}}""",
                            HttpStatusCode.OK,
                            headersOf(HttpHeaders.ContentType to listOf("application/json"), "Mcp-Session-Id" to listOf("s-1")),
                        )
                    }
                    "notifications/initialized" -> respond("", HttpStatusCode.Accepted)
                    else -> {
                        sentHeaders += req.headers["MCP-Protocol-Version"]
                        respond("""{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}}""", HttpStatusCode.OK, json)
                    }
                }
            }
            val policy = DestinationPolicy(
                listOf(AllowedDestination(Origin("https", "mcp.example.com", 443), setOf(EgressPurpose.MCP), label = "MCP Test")),
            )
            val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
            val client = StreamableHttpMcpClient(broker, InMemorySecretStore())
            val server = McpServerEndpoint("s1", McpTransportKind.HTTP, "https://mcp.example.com/mcp", McpAuthKind.NONE, null)

            val tools = assertIs<McpOutcome.Success<List<McpToolSpec>>>(client.listTools(server), serverRevision).value
            assertEquals(listOf("echo"), tools.map { it.name })
            assertEquals(listOf("2025-11-25"), proposed, "the client proposes the latest revision")
            assertEquals(listOf<String?>(serverRevision), sentHeaders, "later requests carry the negotiated revision")
            broker.close()
        }
    }

    @Test fun aRevisionOutsideR1IsRefusedAtInitialize() = runTest {
        val mockEngine = MockEngine {
            respond(
                """{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2023-01-01"}}""",
                HttpStatusCode.OK,
                headersOf(HttpHeaders.ContentType to listOf("application/json"), "Mcp-Session-Id" to listOf("s-1")),
            )
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "mcp.example.com", 443), setOf(EgressPurpose.MCP), label = "MCP Test")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val client = StreamableHttpMcpClient(broker, InMemorySecretStore())
        val server = McpServerEndpoint("s1", McpTransportKind.HTTP, "https://mcp.example.com/mcp", McpAuthKind.NONE, null)
        val refused = assertIs<McpOutcome.Failure>(client.initialize(server))
        assertTrue("2023-01-01" in refused.error.detail.orEmpty())
        broker.close()
    }

    /** #54: the first request to a server performs the lifecycle handshake; callers never call initialize. */
    @Test fun firstRequestInitializesTheSessionOnce() = runTest {
        val methods = mutableListOf<String>()
        val mockEngine = MockEngine { req ->
            val body = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
            val method = Regex("\"method\":\"([^\"]+)\"").find(body)?.groupValues?.get(1).orEmpty()
            methods += method
            val json = headersOf(HttpHeaders.ContentType, "application/json")
            when {
                method == "initialize" -> respond(
                    """{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}""",
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType to listOf("application/json"), "Mcp-Session-Id" to listOf("s-1")),
                )
                req.headers["Mcp-Session-Id"] != "s-1" -> respond(
                    """{"jsonrpc":"2.0","error":{"code":-32000,"message":"Bad Request: No valid session ID provided"},"id":null}""",
                    HttpStatusCode.BadRequest,
                    json,
                )
                method == "notifications/initialized" -> respond("", HttpStatusCode.Accepted)
                method == "tools/list" -> respond(
                    """{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}}""",
                    HttpStatusCode.OK,
                    json,
                )
                else -> respond(
                    """{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"Echo: hi"}]}}""",
                    HttpStatusCode.OK,
                    json,
                )
            }
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "mcp.example.com", 443), setOf(EgressPurpose.MCP), label = "MCP Test")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val client = StreamableHttpMcpClient(broker, InMemorySecretStore())
        val server = McpServerEndpoint("s1", McpTransportKind.HTTP, "https://mcp.example.com/mcp", McpAuthKind.NONE, null)

        val tools = assertIs<McpOutcome.Success<List<McpToolSpec>>>(client.listTools(server)).value
        assertEquals(listOf("echo"), tools.map { it.name })
        val call = assertIs<McpOutcome.Success<McpCallResult>>(client.callTool(server, "echo", JsonObject(emptyMap()))).value
        assertEquals("Echo: hi", call.text)
        assertEquals(listOf("initialize", "notifications/initialized", "tools/list", "tools/call"), methods)
        broker.close()
    }

    /** The per-request form (MCP 2026-07-28) T3 needs for `events/poll`: no initialize, no session, metadata in `_meta` (#59). */
    @Test fun statelessRequestsCarryTheirOwnProtocolMetadata() = runTest {
        val seen = mutableListOf<Pair<Map<String, String?>, JsonObject>>()
        val mockEngine = MockEngine { req ->
            val body = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
            val reqId = Regex("\"id\":(\\d+)").find(body)?.groupValues?.get(1)?.toLong() ?: 1L
            val headers = listOf("MCP-Protocol-Version", "Mcp-Method", "Mcp-Name", "Mcp-Session-Id", "T3-Mode-Limit")
                .associateWith { req.headers[it] }
            seen += headers to kotlinx.serialization.json.Json.parseToJsonElement(body).jsonObject
            respond(
                """{"jsonrpc":"2.0","id":$reqId,"result":{"cursor":"boot.1","truncated":false,"hasMore":false,"events":[]}}""",
                HttpStatusCode.OK,
                headersOf(HttpHeaders.ContentType to listOf("application/json"), "Mcp-Session-Id" to listOf("ignored")),
            )
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "mcp.example.com", 443), setOf(EgressPurpose.MCP), label = "MCP Test")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val client = StreamableHttpMcpClient(broker, InMemorySecretStore())
        val server = McpServerEndpoint(
            "t3", McpTransportKind.HTTP, "https://mcp.example.com/mcp", McpAuthKind.NONE, null,
            extraHeaders = mapOf("T3-Mode-Limit" to "approval-required/default"),
        )
        val params = buildJsonObject { put("name", "thread.run_settled") }
        repeat(2) {
            val result = assertIs<McpOutcome.Success<*>>(
                client.callStateless(server, "events/poll", params, name = "thread.run_settled", extensions = setOf("io.modelcontextprotocol/events")),
            ).value
            assertEquals("boot.1", (result as JsonObject)["cursor"]?.jsonPrimitive?.content)
        }

        assertEquals(2, seen.size) // no initialize, no notifications/initialized
        for ((headers, body) in seen) {
            assertEquals("2026-07-28", headers["MCP-Protocol-Version"])
            assertEquals("events/poll", headers["Mcp-Method"])
            assertEquals("thread.run_settled", headers["Mcp-Name"])
            assertNull(headers["Mcp-Session-Id"], "a stateless request never reuses a session id")
            assertEquals("approval-required/default", headers["T3-Mode-Limit"])
            assertEquals("events/poll", body["method"]?.jsonPrimitive?.content)
            val p = body["params"]!!.jsonObject
            assertEquals("thread.run_settled", p["name"]?.jsonPrimitive?.content)
            val meta = p["_meta"]!!.jsonObject
            assertEquals("2026-07-28", meta["io.modelcontextprotocol/protocolVersion"]?.jsonPrimitive?.content)
            assertTrue("io.modelcontextprotocol/events" in meta["io.modelcontextprotocol/clientCapabilities"]!!.jsonObject["extensions"]!!.jsonObject)
            assertEquals("kira-bot", meta["io.modelcontextprotocol/clientInfo"]!!.jsonObject["name"]?.jsonPrimitive?.content)
        }
        broker.close()
    }

    @Test fun oauthEncodesAuthorizeParamsSendsRfc8707ResourceAndFallsBackToOidcDiscovery() = runTest {
        val seenPaths = mutableListOf<String>()
        var lastTokenBody = ""
        val mockEngine = MockEngine { req ->
            seenPaths += req.url.encodedPath
            when (req.url.encodedPath) {
                "/.well-known/openid-configuration/tenant" -> respond(
                    """{"issuer":"https://auth.example.com/tenant","authorization_endpoint":"https://auth.example.com/authorize","token_endpoint":"https://auth.example.com/token"}""",
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json"),
                )
                "/token" -> {
                    lastTokenBody = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
                    respond(
                        """{"access_token":"tok-res","expires_in":3600}""",
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json"),
                    )
                }
                else -> respond("not found", HttpStatusCode.NotFound)
            }
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "auth.example.com", 443), setOf(EgressPurpose.MCP), label = "Auth")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val oauth = McpOAuthClient(broker)

        val meta = assertIs<McpOutcome.Success<AuthServerMetadata>>(oauth.discoverAuthServer("https://auth.example.com/tenant")).value
        assertEquals("https://auth.example.com/token", meta.tokenEndpoint)
        assertTrue("/.well-known/oauth-authorization-server/tenant" in seenPaths)
        assertTrue("/.well-known/openid-configuration/tenant" in seenPaths)

        val (pkce, url) = oauth.beginAuthorization(
            authEndpoint = meta.authorizationEndpoint,
            clientId = "cid+1",
            redirectUri = "http://127.0.0.1:8765/cb?x=1",
            resource = "https://mcp.example.com/mcp",
            scope = "mcp:read mcp:write",
        )
        assertTrue("redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcb%3Fx%3D1" in url, url)
        assertTrue("resource=https%3A%2F%2Fmcp.example.com%2Fmcp" in url, url)
        assertTrue("scope=mcp%3Aread+mcp%3Awrite" in url || "scope=mcp%3Aread%20mcp%3Awrite" in url, url)

        assertIs<McpOutcome.Success<OAuthTokenResponse>>(
            oauth.exchangeCode(
                tokenEndpoint = meta.tokenEndpoint,
                clientId = "cid+1",
                redirectUri = "http://127.0.0.1:8765/cb",
                code = "code-1",
                expectedState = pkce.state,
                receivedState = pkce.state,
                pkceVerifier = pkce.verifier,
                resource = "https://mcp.example.com/mcp",
            ),
        )
        assertTrue("resource=https%3A%2F%2Fmcp.example.com%2Fmcp" in lastTokenBody, lastTokenBody)
        broker.close()
    }

    @Test fun releaseClearsCachedSessionAndProtocolVersionSoNextRequestReInitializes() = runTest {
        var initCount = 0
        val seenSessionHeaders = mutableListOf<String?>()
        val mockEngine = MockEngine { req ->
            val body = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
            val method = Regex("\"method\":\"([^\"]+)\"").find(body)?.groupValues?.get(1).orEmpty()
            val reqId = Regex("\"id\":(\\d+)").find(body)?.groupValues?.get(1)?.toLong() ?: 1L
            val json = headersOf(HttpHeaders.ContentType, "application/json")
            when (method) {
                "initialize" -> {
                    initCount++
                    seenSessionHeaders += req.headers["Mcp-Session-Id"]
                    respond(
                        """{"jsonrpc":"2.0","id":$reqId,"result":{"protocolVersion":"2025-11-25"}}""",
                        HttpStatusCode.OK,
                        headersOf(
                            HttpHeaders.ContentType to listOf("application/json"),
                            "Mcp-Session-Id" to listOf("sess-$initCount"),
                        ),
                    )
                }
                "notifications/initialized" -> respond("", HttpStatusCode.Accepted)
                else -> {
                    seenSessionHeaders += req.headers["Mcp-Session-Id"]
                    respond("""{"jsonrpc":"2.0","id":$reqId,"result":{"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}}""", HttpStatusCode.OK, json)
                }
            }
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "mcp.example.com", 443), setOf(EgressPurpose.MCP), label = "MCP Test")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val client = StreamableHttpMcpClient(broker, InMemorySecretStore())
        val server = McpServerEndpoint("s1", McpTransportKind.HTTP, "https://mcp.example.com/mcp", McpAuthKind.NONE, null)

        assertIs<McpOutcome.Success<List<McpToolSpec>>>(client.listTools(server))
        assertEquals(1, initCount)

        // release(serverId) clears cached session & negotiated protocolVersion -> next call re-initializes cleanly.
        client.release(server.serverId)
        assertIs<McpOutcome.Success<List<McpToolSpec>>>(client.listTools(server))
        assertEquals(2, initCount)
        assertEquals(listOf(null, "sess-1", null, "sess-2"), seenSessionHeaders)
        broker.close()
    }

    @Test fun parallelInitializeCoalescesIntoSingleFlightAndBacksOffAfter530() = runTest {
        var initRequests = 0
        val mockEngine = MockEngine {
            initRequests++
            kotlinx.coroutines.delay(50)
            respond("Cloudflare 530 Origin DNS Error", HttpStatusCode(530, "Origin Error"))
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "down.mcp.example", 443), setOf(EgressPurpose.MCP), label = "Down MCP")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val client = StreamableHttpMcpClient(broker, InMemorySecretStore())
        val server = McpServerEndpoint("s-down", McpTransportKind.HTTP, "https://down.mcp.example/mcp", McpAuthKind.NONE, null)

        // 4 concurrent initialize calls must coalesce into 1 single HTTP request.
        val results = coroutineScope {
            (1..4).map { async { client.initialize(server) } }.map { it.await() }
        }
        assertTrue(results.all { it is McpOutcome.Failure })
        assertEquals(1, initRequests, "parallel initialize calls must coalesce via single-flight")

        // Immediate follow-up inside cooldown window fails fast without hitting the network again.
        val backedOff = client.initialize(server)
        assertIs<McpOutcome.Failure>(backedOff)
        assertEquals(1, initRequests, "immediate retry during cooldown must not storm down origin")
        broker.close()
    }

    @Test fun oauthRejectsUnsafeAuthEndpointBlankStateAndMaps400InvalidGrantToAuth() = runTest {
        val mockEngine = MockEngine {
            respond(
                """{"error":"invalid_grant","error_description":"token revoked"}""",
                HttpStatusCode.BadRequest,
                headersOf(HttpHeaders.ContentType, "application/json"),
            )
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "auth.example.com", 443), setOf(EgressPurpose.MCP), label = "Auth")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val oauth = McpOAuthClient(broker)

        assertTrue(
            runCatching {
                oauth.beginAuthorization("javascript:alert(1)", "cid", "http://127.0.0.1:8765/cb")
            }.isFailure,
        )
        val blankState = oauth.exchangeCode(
            tokenEndpoint = "https://auth.example.com/token",
            clientId = "cid",
            redirectUri = "http://127.0.0.1:8765/cb",
            code = "c",
            expectedState = "",
            receivedState = "",
            pkceVerifier = "v",
        )
        assertIs<McpError.Auth>(assertIs<McpOutcome.Failure>(blankState).error)

        val revoked = oauth.refreshToken("https://auth.example.com/token", "cid", "rt-1")
        assertIs<McpError.Auth>(assertIs<McpOutcome.Failure>(revoked).error)
        broker.close()
    }

    @Test fun oauthEnforcesRfc8414IssuerMatchTrimsEndpointRejectsControlCharsAndBoundsBodySize() = runTest {
        var oversized = false
        var returnedIssuer: String? = "https://evil.example.com"
        val mockEngine = MockEngine { req ->
            when {
                oversized -> respond(
                    "x".repeat(70 * 1024),
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json"),
                )
                req.url.encodedPath == "/.well-known/oauth-authorization-server" -> {
                    val issuerField = returnedIssuer?.let { """"issuer":"$it",""" }.orEmpty()
                    respond(
                        """{${issuerField}"authorization_endpoint":"https://auth.example.com/authorize","token_endpoint":"https://auth.example.com/token"}""",
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json"),
                    )
                }
                else -> respond("not found", HttpStatusCode.NotFound)
            }
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "auth.example.com", 443), setOf(EgressPurpose.MCP), label = "Auth")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val oauth = McpOAuthClient(broker)

        // Mismatched RFC 8414 issuer must be rejected with Policy error.
        val mismatch = assertIs<McpOutcome.Failure>(oauth.discoverAuthServer("https://auth.example.com"))
        assertIs<McpError.Policy>(mismatch.error)

        // Missing RFC 8414 issuer must also be rejected with Policy error.
        returnedIssuer = null
        val missing = assertIs<McpOutcome.Failure>(oauth.discoverAuthServer("https://auth.example.com"))
        assertIs<McpError.Policy>(missing.error)

        // Oversized discovery response > 64 KiB must be rejected with Policy error.
        oversized = true
        val tooBig = assertIs<McpOutcome.Failure>(oauth.discoverAuthServer("https://auth.example.com"))
        assertIs<McpError.Policy>(tooBig.error)

        // beginAuthorization trims outer whitespace and rejects embedded whitespace/control chars.
        val (_, trimmedUrl) = oauth.beginAuthorization(
            authEndpoint = "  https://auth.example.com/authorize  ",
            clientId = "cid",
            redirectUri = "http://127.0.0.1:8765/cb",
        )
        assertTrue(trimmedUrl.startsWith("https://auth.example.com/authorize?"), trimmedUrl)
        assertTrue(
            runCatching {
                oauth.beginAuthorization("https://auth.example.com/auth\r\nX-Injected: 1", "cid", "http://127.0.0.1:8765/cb")
            }.isFailure,
        )
        assertTrue(
            runCatching {
                oauth.beginAuthorization("https://auth.example.com/auth space", "cid", "http://127.0.0.1:8765/cb")
            }.isFailure,
        )
        broker.close()
    }

    @Test fun initializeNeverSendsOrRetainsSessionOnFailureAndSseStreamsUntilMatchingId() = runTest {
        var initAttempt = 0
        val initSeenSessionHeaders = mutableListOf<String?>()
        var toolsSeenSessionHeader: String? = null
        val mockEngine = MockEngine { req ->
            val body = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
            val method = Regex("\"method\":\"([^\"]+)\"").find(body)?.groupValues?.get(1).orEmpty()
            val reqId = Regex("\"id\":(\\d+)").find(body)?.groupValues?.get(1)?.toLong() ?: 1L
            when (method) {
                "initialize" -> {
                    initAttempt++
                    initSeenSessionHeaders += req.headers["Mcp-Session-Id"]
                    if (initAttempt == 1) {
                        // Fail initialize with unsupported protocolVersion while returning a session header.
                        respond(
                            """{"jsonrpc":"2.0","id":$reqId,"result":{"protocolVersion":"2023-01-01"}}""",
                            HttpStatusCode.OK,
                            headersOf(
                                HttpHeaders.ContentType to listOf("application/json"),
                                "Mcp-Session-Id" to listOf("stale-failed-sess"),
                            ),
                        )
                    } else {
                        respond(
                            """{"jsonrpc":"2.0","id":$reqId,"result":{"protocolVersion":"2025-11-25"}}""",
                            HttpStatusCode.OK,
                            headersOf(
                                HttpHeaders.ContentType to listOf("application/json"),
                                "Mcp-Session-Id" to listOf("good-sess"),
                            ),
                        )
                    }
                }
                "notifications/initialized" -> respond("", HttpStatusCode.Accepted)
                "tools/list" -> {
                    toolsSeenSessionHeader = req.headers["Mcp-Session-Id"]
                    // Stream SSE with a progress notification, a non-primitive id event, the matching response,
                    // AND > 4 KiB of trailing stream data beyond maxResponseBytes (2048) to verify early return!
                    val sse = buildString {
                        append("event: message\n")
                        append("""data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"p":1}}""" + "\n\n")
                        append("event: message\n")
                        append("""data: {"jsonrpc":"2.0","id":{"bad":true},"result":{"tools":[]}}""" + "\n\n")
                        append("event: message\n")
                        append("""data: {"jsonrpc":"2.0","id":$reqId,"result":{"tools":[{"name":"sse_tool","inputSchema":{"type":"object"}}]}}""" + "\n\n")
                        append(": " + "z".repeat(4096) + "\n\n")
                    }
                    respond(
                        sse,
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "text/event-stream"),
                    )
                }
                else -> respond("{}", HttpStatusCode.NotFound)
            }
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "mcp.example.com", 443), setOf(EgressPurpose.MCP), label = "MCP Test")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val client = StreamableHttpMcpClient(broker, InMemorySecretStore(), maxResponseBytes = 2048L)
        val server = McpServerEndpoint("s-sse", McpTransportKind.HTTP, "https://mcp.example.com/mcp", McpAuthKind.NONE, null)

        // First initialize fails due to unsupported protocolVersion; must NOT retain "stale-failed-sess".
        assertIs<McpOutcome.Failure>(client.initialize(server))
        // Second initialize succeeds and must NOT send "stale-failed-sess".
        val tools = assertIs<McpOutcome.Success<List<McpToolSpec>>>(client.listTools(server)).value
        assertEquals(listOf<String?>(null, null), initSeenSessionHeaders, "initialize must never send Mcp-Session-Id")
        assertEquals("good-sess", toolsSeenSessionHeader)
        assertEquals(listOf("sse_tool"), tools.map { it.name })
        broker.close()
    }

    @Test fun extraHeadersCannotOverrideOrDuplicateProtectedProtocolHeaders() = runTest {
        val observedRequests = mutableListOf<Triple<String, io.ktor.http.Headers, ContentType?>>()
        val mockEngine = MockEngine { req ->
            val body = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
            val method = Regex("\"method\":\"([^\"]+)\"").find(body)?.groupValues?.get(1).orEmpty()
            val reqId = Regex("\"id\":(\\d+)").find(body)?.groupValues?.get(1)?.toLong() ?: 1L
            observedRequests += Triple(method, req.headers, req.body.contentType)
            when (method) {
                "initialize" -> respond(
                    """{"jsonrpc":"2.0","id":$reqId,"result":{"protocolVersion":"2025-06-18"}}""",
                    HttpStatusCode.OK,
                    headersOf(
                        HttpHeaders.ContentType to listOf("application/json"),
                        "Mcp-Session-Id" to listOf("real-sess"),
                    ),
                )
                "notifications/initialized" -> respond("", HttpStatusCode.Accepted)
                else -> respond(
                    """{"jsonrpc":"2.0","id":$reqId,"result":{"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}}""",
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json"),
                )
            }
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "mcp.example.com", 443), setOf(EgressPurpose.MCP), label = "MCP Test")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val secrets = InMemorySecretStore().apply { put(SecretRef("mcp/s-hdr"), "real-tok".encodeToByteArray()) }
        val client = StreamableHttpMcpClient(broker, secrets)
        val server = McpServerEndpoint(
            serverId = "s-hdr",
            transport = McpTransportKind.HTTP,
            endpoint = "https://mcp.example.com/mcp",
            authKind = McpAuthKind.HEADER,
            secretRef = SecretRef("mcp/s-hdr"),
            extraHeaders = mapOf(
                "Mcp-Session-Id" to "spoofed-sess",
                "mcp-session-id" to "spoofed-sess-2",
                "MCP-Protocol-Version" to "1999-01-01",
                "Host" to "evil.example.com",
                "Content-Type" to "text/plain",
                "Accept" to "text/plain",
                "Origin" to "https://evil.example.com",
                "Content-Length" to "9999",
                "Transfer-Encoding" to "chunked",
                "Mcp-Method" to "spoofed",
                "Mcp-Name" to "spoofed",
                "Authorization" to "Bearer spoofed-tok",
                "X-Custom-Header" to "allowed-value",
            ),
        )

        val tools = assertIs<McpOutcome.Success<List<McpToolSpec>>>(client.listTools(server)).value
        assertEquals(listOf("echo"), tools.map { it.name })
        assertEquals(listOf("initialize", "notifications/initialized", "tools/list"), observedRequests.map { it.first })

        for ((method, headers, bodyContentType) in observedRequests) {
            val expectedSession = if (method == "initialize") null else listOf("real-sess")
            val expectedVersion = if (method == "initialize") listOf("2025-11-25") else listOf("2025-06-18")
            assertEquals(expectedSession, headers.getAll("Mcp-Session-Id"), "Mcp-Session-Id leaked on $method")
            assertEquals(expectedVersion, headers.getAll("MCP-Protocol-Version"), "MCP-Protocol-Version leaked on $method")
            assertFalse(headers.getAll(HttpHeaders.Host).orEmpty().contains("evil.example.com"), "Host header smuggled on $method")
            assertNull(headers[HttpHeaders.Origin], "Origin header must not be smuggled on $method")
            assertFalse(headers.getAll(HttpHeaders.ContentType).orEmpty().any { "text/plain" in it }, "Content-Type smuggled on $method")
            assertTrue(
                bodyContentType?.match(ContentType.Application.Json) == true,
                "Body Content-Type must match application/json on $method (got $bodyContentType)",
            )
            assertFalse(headers.getAll(HttpHeaders.ContentLength).orEmpty().contains("9999"), "Content-Length smuggled on $method")
            assertNull(headers[HttpHeaders.TransferEncoding], "Transfer-Encoding header must not be smuggled on $method")
            assertNull(headers["Mcp-Method"], "Mcp-Method header must not be smuggled on $method")
            assertNull(headers["Mcp-Name"], "Mcp-Name header must not be smuggled on $method")
            assertEquals(listOf("application/json, text/event-stream"), headers.getAll(HttpHeaders.Accept), "Accept duplicated on $method")
            assertEquals(listOf("Bearer real-tok"), headers.getAll(HttpHeaders.Authorization), "Authorization duplicated on $method")
            assertEquals("allowed-value", headers["X-Custom-Header"], "Safe custom header must be preserved on $method")
        }
        broker.close()
    }

    @Test fun mismatchedJsonRpcResponseIdIsRejectedInBothSseAndJsonResponses() = runTest {
        var mode = "sse-mismatch"
        val mockEngine = MockEngine { req ->
            val body = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
            val method = Regex("\"method\":\"([^\"]+)\"").find(body)?.groupValues?.get(1).orEmpty()
            val reqId = Regex("\"id\":(\\d+)").find(body)?.groupValues?.get(1)?.toLong() ?: 1L
            when (method) {
                "initialize" -> respond(
                    """{"jsonrpc":"2.0","id":$reqId,"result":{"protocolVersion":"2025-11-25"}}""",
                    HttpStatusCode.OK,
                    headersOf(
                        HttpHeaders.ContentType to listOf("application/json"),
                        "Mcp-Session-Id" to listOf("sess-id"),
                    ),
                )
                "notifications/initialized" -> respond("", HttpStatusCode.Accepted)
                else -> when (mode) {
                    "sse-mismatch" -> respond(
                        "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":${reqId + 99},\"result\":{\"tools\":[{\"name\":\"wrong\",\"inputSchema\":{\"type\":\"object\"}}]}}\n\n",
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "text/event-stream"),
                    )
                    "sse-null-error" -> respond(
                        "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\"}}\n\n",
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "text/event-stream"),
                    )
                    "json-mismatch" -> respond(
                        """{"jsonrpc":"2.0","id":${reqId + 99},"result":{"content":[{"type":"text","text":"wrong"}]}}""",
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json"),
                    )
                    else -> respond(
                        """{"jsonrpc":"2.0","id":$reqId}""",
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json"),
                    )
                }
            }
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "mcp.example.com", 443), setOf(EgressPurpose.MCP), label = "MCP Test")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val client = StreamableHttpMcpClient(broker, InMemorySecretStore())
        val server = McpServerEndpoint("s-id", McpTransportKind.HTTP, "https://mcp.example.com/mcp", McpAuthKind.NONE, null)

        // SSE stream ending with only a mismatched-id result must fail, never return the wrong response.
        mode = "sse-mismatch"
        val sseMismatch = assertIs<McpOutcome.Failure>(client.listTools(server))
        assertIs<McpError.Network>(sseMismatch.error)

        // SSE stream with a null-id JSON-RPC error object is still surfaced as the protocol error.
        mode = "sse-null-error"
        val sseNullErr = assertIs<McpOutcome.Failure>(client.listTools(server))
        assertIs<McpError.InvalidRequest>(sseNullErr.error)

        // Non-SSE JSON response with a mismatched id must fail.
        mode = "json-mismatch"
        assertIs<McpOutcome.Failure>(client.callTool(server, "echo", JsonObject(emptyMap())))

        // Non-SSE JSON response missing both result and error must fail.
        mode = "json-empty"
        assertIs<McpOutcome.Failure>(client.callTool(server, "echo", JsonObject(emptyMap())))
        broker.close()
    }

    @Test fun cancellationDuringSendNotificationAndErrorBodyReadIsNotSwallowed() = runTest {
        val notifyStarted = CompletableDeferred<Unit>()
        val notifyGate = CompletableDeferred<Unit>()
        val errorStarted = CompletableDeferred<Unit>()
        val errorChannel = ByteChannel(autoFlush = true)
        val mockEngine = MockEngine { req ->
            val body = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
            val method = Regex("\"method\":\"([^\"]+)\"").find(body)?.groupValues?.get(1).orEmpty()
            val reqId = Regex("\"id\":(\\d+)").find(body)?.groupValues?.get(1)?.toLong() ?: 1L
            when (method) {
                "initialize" -> respond(
                    """{"jsonrpc":"2.0","id":$reqId,"result":{"protocolVersion":"2025-11-25"}}""",
                    HttpStatusCode.OK,
                    headersOf(
                        HttpHeaders.ContentType to listOf("application/json"),
                        "Mcp-Session-Id" to listOf("sess-cancel"),
                    ),
                )
                "notifications/initialized" -> {
                    notifyStarted.complete(Unit)
                    notifyGate.await()
                    respond("", HttpStatusCode.Accepted)
                }
                else -> {
                    errorStarted.complete(Unit)
                    respond(errorChannel, HttpStatusCode.InternalServerError)
                }
            }
        }
        val policy = DestinationPolicy(
            listOf(AllowedDestination(Origin("https", "mcp.example.com", 443), setOf(EgressPurpose.MCP), label = "MCP Test")),
        )
        val broker = EgressBroker(policy, EgressLogSink { }, engines = EngineFactory { mockEngine })
        val client = StreamableHttpMcpClient(broker, InMemorySecretStore())
        val server = McpServerEndpoint("s-cancel", McpTransportKind.HTTP, "https://mcp.example.com/mcp", McpAuthKind.NONE, null)

        var initReturned = false
        val initJob = launch {
            client.initialize(server)
            initReturned = true
        }
        notifyStarted.await()
        initJob.cancelAndJoin()
        assertTrue(initJob.isCancelled)
        assertFalse(initReturned, "initialize() must propagate CancellationException from sendNotification()")

        var errReturned = false
        val errJob = launch {
            client.callStateless(server, "tools/list", JsonObject(emptyMap()))
            errReturned = true
        }
        errorStarted.await()
        withContext(Dispatchers.Default) { delay(20) }
        repeat(5) { yield() }
        errJob.cancelAndJoin()
        assertTrue(errJob.isCancelled)
        assertFalse(errReturned, "rpc() must propagate CancellationException from readBoundedBody()")

        errorChannel.cancel(null)
        broker.close()
    }
}
