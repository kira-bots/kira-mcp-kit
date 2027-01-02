package dev.kira.mcp.client

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class StdioLauncherTest {
    @Test fun scrubsInheritedSecretsAndKeepsOnlySafePlusExplicitEnv() {
        val fakeParent = mapOf(
            "PATH" to "/usr/bin:/bin",
            "HOME" to "/Users/tester",
            "OPENAI_API_KEY" to "super-secret-should-not-leak",
            "AWS_SECRET_ACCESS_KEY" to "also-secret",
        )
        val env = StdioLauncher.buildScrubbedEnvironment(
            parentEnv = fakeParent,
            explicitEnv = mapOf(
                "MCP_WORKSPACE" to "/tmp/work",
                "LD_PRELOAD" to "/tmp/evil.so",
                "LD_DEBUG_OUTPUT" to "/tmp/debug.log",
                "ld_origin_path" to "/tmp/evil",
                "DYLD_INSERT_LIBRARIES" to "/tmp/evil.dylib",
                "DYLD_FALLBACK_LIBRARY_PATH" to "/tmp/libs",
                "dyld_print_to_file" to "/tmp/out",
            ),
        )
        assertEquals("/usr/bin:/bin", env["PATH"])
        assertEquals("/tmp/work", env["MCP_WORKSPACE"])
        assertFalse("OPENAI_API_KEY" in env)
        assertFalse("AWS_SECRET_ACCESS_KEY" in env)
        assertFalse("LD_PRELOAD" in env)
        assertFalse("LD_DEBUG_OUTPUT" in env)
        assertFalse("ld_origin_path" in env)
        assertFalse("DYLD_INSERT_LIBRARIES" in env)
        assertFalse("DYLD_FALLBACK_LIBRARY_PATH" in env)
        assertFalse("dyld_print_to_file" in env)
        assertTrue("HOME" in env)
    }

    @Test fun blocksInterpreterInjectionVarsAndPreservesWindowsEssentialEnvVars() {
        val fakeWindowsParent = mapOf(
            "Path" to "C:\\Windows\\System32",
            "SystemRoot" to "C:\\Windows",
            "WINDIR" to "C:\\Windows",
            "COMSPEC" to "C:\\Windows\\System32\\cmd.exe",
            "USERPROFILE" to "C:\\Users\\tester",
            "TEMP" to "C:\\Temp",
            "TMP" to "C:\\Temp",
            "PATHEXT" to ".COM;.EXE;.BAT;.CMD",
            "OPENAI_API_KEY" to "super-secret-should-not-leak",
        )
        val env = StdioLauncher.buildScrubbedEnvironment(
            parentEnv = fakeWindowsParent,
            explicitEnv = mapOf(
                "MCP_WORKSPACE" to "C:\\work",
                "BASH_ENV" to "/tmp/evil.sh",
                "bash_env" to "/tmp/evil2.sh",
                "IFS" to "/",
                "NODE_OPTIONS" to "--require=/tmp/evil.js",
                "node_options" to "--inspect",
                "PYTHONSTARTUP" to "/tmp/evil.py",
                "pythonstartup" to "/tmp/evil2.py",
            ),
        )
        assertEquals("C:\\Windows\\System32", env["Path"])
        assertEquals("C:\\Windows", env["SystemRoot"])
        assertEquals("C:\\Windows", env["WINDIR"])
        assertEquals("C:\\Windows\\System32\\cmd.exe", env["COMSPEC"])
        assertEquals("C:\\Users\\tester", env["USERPROFILE"])
        assertEquals("C:\\Temp", env["TEMP"])
        assertEquals("C:\\Temp", env["TMP"])
        assertEquals(".COM;.EXE;.BAT;.CMD", env["PATHEXT"])
        assertEquals("C:\\work", env["MCP_WORKSPACE"])
        assertFalse("OPENAI_API_KEY" in env)
        assertFalse("BASH_ENV" in env)
        assertFalse("bash_env" in env)
        assertFalse("IFS" in env)
        assertFalse("NODE_OPTIONS" in env)
        assertFalse("node_options" in env)
        assertFalse("PYTHONSTARTUP" in env)
        assertFalse("pythonstartup" in env)
    }
}
