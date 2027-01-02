package dev.kira.mcp.client

import java.io.File

/**
 * Desktop-only stdio MCP child process launcher with strict environment scrubbing (T-R1-MCP-01, AT-MCP-03).
 * Never compiled into Android or iOS. Only minimal OS variables (`PATH`, `HOME`, `LANG`, `TERM`) plus
 * user-explicitly-entered variables are passed — inherited shell secrets (`OPENAI_API_KEY`, etc.) are stripped.
 */
object StdioLauncher {
    private val SAFE_INHERITED_VARS_UPPER = setOf(
        "PATH",
        "HOME",
        "USER",
        "LANG",
        "LC_ALL",
        "TERM",
        "TMPDIR",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "USERPROFILE",
        "TEMP",
        "TMP",
        "PATHEXT",
    )
    private val BLOCKED_EXPLICIT_PREFIXES = listOf("LD_", "DYLD_")
    private val BLOCKED_EXPLICIT_VARS = setOf(
        "BASH_ENV",
        "ENV",
        "IFS",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "GCONV_PATH",
    )

    fun buildScrubbedEnvironment(
        parentEnv: Map<String, String> = System.getenv(),
        explicitEnv: Map<String, String> = emptyMap(),
    ): Map<String, String> {
        val scrubbed = linkedMapOf<String, String>()
        for ((key, value) in parentEnv) {
            if (key.uppercase() in SAFE_INHERITED_VARS_UPPER) {
                scrubbed[key] = value
            }
        }
        for ((k, v) in explicitEnv) {
            val upper = k.uppercase()
            if (upper !in BLOCKED_EXPLICIT_VARS && BLOCKED_EXPLICIT_PREFIXES.none { upper.startsWith(it) }) {
                scrubbed[k] = v
            }
        }
        return scrubbed
    }

    fun prepareProcess(
        command: List<String>,
        workingDir: File,
        explicitEnv: Map<String, String> = emptyMap(),
    ): ProcessBuilder {
        require(command.isNotEmpty()) { "stdio command cannot be empty" }
        require(workingDir.exists() && workingDir.isDirectory) { "explicit working directory must exist: $workingDir" }
        return ProcessBuilder(command).apply {
            directory(workingDir)
            val env = environment()
            env.clear()
            env.putAll(buildScrubbedEnvironment(System.getenv(), explicitEnv))
        }
    }
}
