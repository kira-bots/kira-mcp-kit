# Kira MCP Kit (`kira-bots/kira-mcp-kit`)

Cross-platform Kotlin Multiplatform **Model Context Protocol (MCP)** client and registry SDK supporting Streamable HTTP, SSE, and Desktop stdio transports with cryptographic tool-digest pinning for **Kira Bot**.

---

## 1. Role in the 9-Repository Ecosystem

| Module (Maven Coordinate) | Targets | Responsibility |
| :--- | :--- | :--- |
| `dev.kira.mcp:mcp-core` | Android, Desktop JVM, iOS | MCP server configs, `McpToolSpec`, SHA-256 tool schema digest computation & rug-pull detection, transport/auth abstractions |
| `dev.kira.mcp:mcp-client` | Android, Desktop JVM, iOS | Live MCP session manager, Streamable HTTP / SSE Ktor client, Desktop stdio process runner, tool discovery & bounded tool invocation |

Sibling repos: `kirabot`, `kira-daemon`, `kira-cdp`, `kira-browser-kit`, `kira-llm-kit`, `kira-security-kit`, `kira-agent-core`, `kira-ui-kit`.

---

## 2. Core Contracts & Extension Guide

1. **Tool-Digest Rug-Pull Protection (`mcp-core`):**
   - Computes a canonical digest over each discovered tool's name, description, and JSON Schema so mutated tool definitions on remote MCP servers are detected and flagged before execution.
2. **Taint-Safe Integration with Agent Core:**
   - All external MCP tool responses are tagged as untrusted (`tainted = true`) when surfaced to `kira-agent-core` / `kirabot`, ensuring subsequent consequential writes require explicit user/HITL approval.
3. **Egress-Routed Transports (`mcp-client`):**
   - Remote HTTP/SSE transports run over the host's injected Ktor client (`EgressBroker` in `kirabot`), inheriting SSRF protection and egress auditing automatically.
4. **Adding a New Transport / Extension Method:**
   - Implement transport wiring in `mcp-client`, add deterministic unit tests with Ktor `MockEngine`, push tag `vX.Y.Z`, and bump `kira-mcp-kit` in `kirabot/gradle/libs.versions.toml`.

---

## 3. Zero-macOS Linux CI & Publishing

- Built, tested, and iOS-klib cross-compiled exclusively on **`ubuntu-24.04`** (`.github/workflows/ci.yml`).
- Tagging `vX.Y.Z` publishes `mcp-core` and `mcp-client` to GitHub Packages (`https://maven.pkg.github.com/kira-bots/kira-mcp-kit`).
- Consumed by `kirabot` via `kira-mcp-kit = "0.1.0"` in `gradle/libs.versions.toml`.
