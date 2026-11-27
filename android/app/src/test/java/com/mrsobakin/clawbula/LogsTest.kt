package com.mrsobakin.clawbula

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LogsTest {
    private val esc = "\u001B"

    @Test
    fun stripAnsi() {
        // Sample tracing-subscriber ANSI output.
        val colored = "${esc}[2m2026-09-29T05:02:01.123Z${esc}[0m ${esc}[32m INFO${esc}[0m ${esc}[1mhandshake${esc}[0m${esc}[2m:${esc}[0m peer=${esc}[3mlaptop${esc}[0m"
        assertEquals("2026-09-29T05:02:01.123Z  INFO handshake: peer=laptop", stripAnsi(colored))
        assertEquals("plain text, [not] an escape", stripAnsi("plain text, [not] an escape"))
        // OSC hyperlink (BEL and ST), CSI cursor movement, 2-byte escape, and control chars.
        assertEquals("link", stripAnsi("${esc}]8;;http://x\u0007link${esc}]8;;${esc}\\"))
        assertEquals("ab", stripAnsi("a${esc}[2Kb"))
        assertEquals("ab", stripAnsi("a${esc}Mb"))
        assertEquals("a\tb", stripAnsi("a\tb\u0000\r"))
    }

    @Test
    fun parseThreadtime() {
        val l = parseLogcatLine("09-29 05:02:01.123  1234  1250 I clawbula: tunnel up peer=laptop")!!
        assertEquals(LogLine("09-29 05:02:01.123", LogLevel.INFO, "clawbula", "tunnel up peer=laptop"), l)
        assertEquals("05:02:01.123", l.clock)
        assertEquals("09-29 05:02:01.123 I clawbula: tunnel up peer=laptop", l.toString())

        val w = parseLogcatLine("09-29 05:02:02.004 22001 22040 W ClawbulaApp: setLocalAddrs: x: y\n")!!
        assertEquals(LogLevel.WARN, w.level)
        assertEquals("ClawbulaApp", w.tag)
        assertEquals("setLocalAddrs: x: y", w.message)

        // ANSI escapes are stripped during parsing.
        val c = parseLogcatLine("09-29 05:02:03.000  1  2 E clawbula: ${esc}[31mERROR${esc}[0m boom")!!
        assertEquals(LogLevel.ERROR, c.level)
        assertEquals("ERROR boom", c.message)

        // Padded tags and empty messages.
        assertEquals("", parseLogcatLine("09-29 05:02:03.000  1  2 D clawbula :")!!.message)
        assertEquals(LogLevel.VERBOSE, parseLogcatLine("09-29 05:02:03.000  1  2 V clawbula   : x")!!.level)

        assertNull(parseLogcatLine("--------- beginning of main"))
        assertNull(parseLogcatLine(""))
        assertNull(parseLogcatLine("garbage"))
    }

    @Test
    fun filter() {
        val lines = listOf(
            LogLine("t", LogLevel.DEBUG, "clawbula", "punch to 1.2.3.4"),
            LogLine("t", LogLevel.INFO, "clawbula", "Handshake done peer=laptop"),
            LogLine("t", LogLevel.WARN, "ClawbulaApp", "setLocalAddrs failed"),
            LogLine("t", LogLevel.ERROR, "clawbula", "boom"),
        )
        assertEquals(lines, filterLogs(lines, LogLevel.VERBOSE, ""))
        assertEquals(lines.drop(2), filterLogs(lines, LogLevel.WARN, " "))
        assertEquals(listOf(lines[1]), filterLogs(lines, LogLevel.VERBOSE, "HANDSHAKE"))
        assertEquals(listOf(lines[2]), filterLogs(lines, LogLevel.VERBOSE, "clawbulaapp"))
        assertEquals(emptyList<LogLine>(), filterLogs(lines, LogLevel.ERROR, "punch"))
        assertEquals("t E clawbula: boom\n", formatLogs(lines.takeLast(1)))
        assertEquals("", formatLogs(emptyList()))
    }
}
