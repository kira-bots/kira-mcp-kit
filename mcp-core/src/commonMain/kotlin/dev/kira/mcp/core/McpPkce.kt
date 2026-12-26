package dev.kira.mcp.core

import dev.kira.security.common.SecurityRandom
import dev.kira.security.crypto.Sha256
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.Random

/** OAuth 2.0 PKCE session parameters (RFC 7636 S256). */
data class McpPkceSession(
    val verifier: String,
    val challenge: String,
    val state: String,
    val callbackUrl: String,
)

/** Cryptographically secure PKCE verifier/challenge/state generator using [SecurityRandom]. */
object McpPkce {
    private const val URL_SAFE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    @OptIn(ExperimentalEncodingApi::class)
    fun createSession(callbackUrl: String, random: Random = SecurityRandom.random): McpPkceSession {
        val verifier = randomUrlSafe(64, random)
        val challenge = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)
            .encode(Sha256.digest(verifier.encodeToByteArray()))
        val state = randomUrlSafe(32, random)
        return McpPkceSession(
            verifier = verifier,
            challenge = challenge,
            state = state,
            callbackUrl = callbackUrl,
        )
    }

    private fun randomUrlSafe(length: Int, random: Random): String {
        val bytes = random.nextBytes(length)
        return buildString(length) {
            for (b in bytes) {
                append(URL_SAFE_CHARS[(b.toInt() and 0xFF) % URL_SAFE_CHARS.length])
            }
        }
    }
}
