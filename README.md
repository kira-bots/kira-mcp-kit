# kira-mcp-kit

Standalone Kotlin Multiplatform Model Context Protocol (MCP) client & schema toolkit extracted from `kira-bots/kirabot` (`Android`, `Desktop JVM`, `iOS`).

## Modules (`dev.kira.mcp`)

- `mcp-core`: Protocol models (`McpTransportKind`, `McpAuthKind`, `McpToolPolicyKind`, `McpToolSpec`, `McpCallResult`, `McpServerEndpoint`, `McpStdioSpec`, `McpClientPort`), RFC 8785 `ToolDigest`, read-only tool classifier (`isReadOnlyMcpTool`), JSON-Schema argument normalizer (`normalizeMcpToolArguments`), `McpResults`, and RFC 7636 `McpPkce`.
- `mcp-client`: `StreamableHttpMcpClient` (MCP `2025-11-25`..`2024-11-05` + stateless `2026-07-28` + SSE), `McpOAuthClient` (RFC 9728 / RFC 8414 discovery + RFC 7591 registration + PKCE exchange), and desktop `StdioMcpClient` / `StdioLauncher`.

Consumes `dev.kira.security:*:0.1.0` from `kira-bots/kira-security-kit`.
