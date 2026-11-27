package com.mrsobakin.clawbula

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class TomlTest {
    private val doc = """
        |# phone
        |[listen]
        |port = 0
        |
        |[pki]
        |kye = 1
        |
        |[[firewall.inbound]]
        |proto = "icmp"
        |[android]
        |excluded_apps = ["a"]
    """.trimMargin()

    @Test
    fun errorLines() {
        // Parse errors carrying explicit line numbers.
        assertEquals(6, errorLine("failed to load config: pki.kye: TOML parse error at line 6, column 1\n  |\n6 | kye = 1\n", doc))
        assertEquals(3, errorLine("failed to load config: TOML parse error at line 3, column 5\n", doc))
        // Errors without line numbers fall back to the matching table header or parent.
        assertEquals(10, errorLine("failed to load config: android: set either included_apps or excluded_apps, not both", doc))
        assertEquals(8, errorLine("firewall.inbound: port is required", doc))
        assertEquals(5, errorLine("pki.key: no such file", doc))
        assertNull(errorLine("psk: no pre-shared key configured", doc))
        assertNull(errorLine("Failed to load PKI from config: unable to read pki.key file x", doc))
        assertNull(errorLine("something else entirely", doc))
    }

    private fun spans(s: String) = tomlSpans(s).map { s.substring(it.start, it.end) to it.kind }

    @Test
    fun highlight() {
        assertEquals(
            listOf(
                "# c" to TomlToken.COMMENT,
                "[pki]" to TomlToken.HEADER,
                "ca" to TomlToken.KEY,
                "\"\"\"\n-----BEGIN X-----\n\"a\"\n\"\"\"" to TomlToken.STRING,
                "# after" to TomlToken.COMMENT,
                "[[firewall.inbound]]" to TomlToken.HEADER,
                "port" to TomlToken.KEY,
                "443" to TomlToken.LITERAL,
                "\"tcp#no\"" to TomlToken.KEY,
                "true" to TomlToken.LITERAL,
            ),
            spans("# c\n[pki]\nca = \"\"\"\n-----BEGIN X-----\n\"a\"\n\"\"\" # after\n[[firewall.inbound]]\nport = 443\n\"tcp#no\" = true\n"),
        )
        // Multiline arrays, inline tables, and literal strings with backslashes.
        assertEquals(
            listOf(
                "keys" to TomlToken.KEY,
                "'C:\\x'" to TomlToken.STRING,
                "\"b\"" to TomlToken.STRING,
                "t" to TomlToken.KEY,
                "a" to TomlToken.KEY,
                "1" to TomlToken.LITERAL,
                "next" to TomlToken.KEY,
                "\"x\\\"y\"" to TomlToken.STRING,
            ),
            spans("keys = [\n  'C:\\x',\n  \"b\",\n]\nt = { a = 1 }\nnext = \"x\\\"y\"\n"),
        )
        // Malformed input still produces spans without throwing.
        assertEquals(listOf("[tun" to TomlToken.HEADER, "a" to TomlToken.KEY, "\"open" to TomlToken.STRING), spans("[tun\na = \"open\n"))
    }
}
