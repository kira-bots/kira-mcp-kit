package dev.kira.mcp.core

import dev.kira.security.net.NetError
import dev.kira.security.net.toNetError

/** Typed error hierarchy returned by MCP client and schema operations. */
sealed interface McpError {
    val detail: String?

    data class Auth(override val detail: String? = null) : McpError
    data class Quota(override val detail: String? = null) : McpError
    data class RateLimit(val retryAfterMillis: Long? = null, override val detail: String? = null) : McpError
    data class Network(override val detail: String? = null) : McpError
    data class InvalidRequest(override val detail: String? = null) : McpError
    data class Policy(override val detail: String? = null) : McpError
    data class ProviderUnavailable(override val detail: String? = null) : McpError
    data object Cancelled : McpError {
        override val detail: String? = null
    }
    data class Unknown(override val detail: String? = null) : McpError
}

/** Result container returned by [McpClientPort] and OAuth helpers. */
sealed interface McpOutcome<out T> {
    data class Success<T>(val value: T) : McpOutcome<T>
    data class Failure(val error: McpError) : McpOutcome<Nothing>
}

fun NetError.toMcpError(): McpError = when (this) {
    is NetError.Auth -> McpError.Auth(detail)
    is NetError.Quota -> McpError.Quota(detail)
    is NetError.RateLimit -> McpError.RateLimit(retryAfterMillis = retryAfterMillis, detail = detail)
    is NetError.Network -> McpError.Network(detail)
    is NetError.InvalidRequest -> McpError.InvalidRequest(detail)
    is NetError.Policy -> McpError.Policy(detail)
    is NetError.ProviderUnavailable -> McpError.ProviderUnavailable(detail)
    NetError.Cancelled -> McpError.Cancelled
    is NetError.Unknown -> McpError.Unknown(detail)
}

fun Throwable.toMcpError(): McpError = toNetError().toMcpError()
