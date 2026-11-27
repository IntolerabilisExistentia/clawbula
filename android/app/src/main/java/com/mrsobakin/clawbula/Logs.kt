package com.mrsobakin.clawbula

/** Logcat priority levels ordered from lowest to highest severity. */
enum class LogLevel(val letter: Char) {
    VERBOSE('V'),
    DEBUG('D'),
    INFO('I'),
    WARN('W'),
    ERROR('E'),
    FATAL('F'),
    ;

    companion object {
        fun of(c: Char): LogLevel = entries.firstOrNull { it.letter == c } ?: INFO
    }
}

/** Parsed logcat entry; [time] is in `MM-DD HH:MM:SS.mmm` format. */
data class LogLine(val time: String, val level: LogLevel, val tag: String, val message: String) {
    val clock: String get() = time.substringAfter(' ').trim()

    override fun toString() = "$time ${level.letter} $tag: $message"
}

/** Logcat tags shown in the log viewer (native library and Android app). */
val LOG_TAGS = listOf("clawbula", "ClawbulaApp")

/** Matches ANSI CSI, OSC, and 2-byte escape sequences. */
private val ANSI = Regex("\u001B(?:\\[[0-?]*[ -/]*[@-~]|][^\u0007\u001B]*(?:\u0007|\u001B\\\\)?|[@-Z\\\\-_])")

/** Strips ANSI escape sequences and non-tab control characters from [s]. */
fun stripAnsi(s: String): String {
    if (s.none { it < ' ' && it != '\t' }) return s
    return s.replace(ANSI, "").filter { it >= ' ' || it == '\t' }
}

/** Matches `logcat -v threadtime` lines: date time pid tid level tag: message. */
private val THREADTIME = Regex("""^(\d\d-\d\d\s+\d\d:\d\d:\d\d\.\d+)\s+\d+\s+\d+\s+([VDIWEFA])\s+(.*?)\s*:(?: (.*))?$""")

/** Parses a single `logcat -v threadtime` line, returning null for headers or unparseable lines. */
fun parseLogcatLine(line: String): LogLine? {
    val m = THREADTIME.matchEntire(line.trimEnd('\r', '\n')) ?: return null
    val (time, level, tag, msg) = m.destructured
    return LogLine(time, LogLevel.of(level[0]), tag, stripAnsi(msg))
}

fun filterLogs(lines: List<LogLine>, min: LogLevel, query: String): List<LogLine> {
    val q = query.trim()
    return lines.filter { l ->
        l.level >= min && (q.isEmpty() || l.message.contains(q, ignoreCase = true) || l.tag.contains(q, ignoreCase = true))
    }
}

fun formatLogs(lines: List<LogLine>): String = lines.joinToString("\n", postfix = if (lines.isEmpty()) "" else "\n")
