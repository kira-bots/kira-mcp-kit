package dev.kira.mcp.client

import dev.kira.security.secrets.SecretRef
import dev.kira.security.secrets.SecretStore

internal class InMemorySecretStore : SecretStore {
    private val map = linkedMapOf<SecretRef, ByteArray>()

    override suspend fun put(ref: SecretRef, value: ByteArray) {
        map[ref] = value.copyOf()
    }

    override suspend fun get(ref: SecretRef): ByteArray? = map[ref]?.copyOf()

    override suspend fun delete(ref: SecretRef) {
        map.remove(ref)
    }

    override suspend fun list(prefix: String): List<SecretRef> =
        map.keys.filter { it.value.startsWith(prefix) }
}
