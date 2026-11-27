package com.mrsobakin.clawbula

/**
 * Extracts a 1-based line number from a config error: either the explicit TOML parse position
 * (`at line N`) or the `[table]` header matching the error's key path (or its closest parent).
 */
fun errorLine(error: String, text: String): Int? {
    Regex("""at line (\d+)""").find(error)?.let { return it.groupValues[1].toIntOrNull() }
    val path = error.substringAfter("failed to load config: ").substringBefore(':').trim()
    if (!Regex("""[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*""").matches(path)) return null
    val lines = text.lines()
    var p = path
    while (p.isNotEmpty()) {
        val i = lines.indexOfFirst { l ->
            val t = l.trim()
            t == "[$p]" || t == "[[$p]]" || t.startsWith("[$p]") || t.startsWith("[[$p]]")
        }
        if (i >= 0) return i + 1
        p = if (p.contains('.')) p.substringBeforeLast('.') else ""
    }
    return null
}

enum class TomlToken { COMMENT, HEADER, KEY, STRING, LITERAL }

data class TomlSpan(val start: Int, val end: Int, val kind: TomlToken)

/**
 * Lenient TOML tokenizer for syntax highlighting (comments, headers, keys, single/multiline
 * strings, and literals). Tolerates malformed input without throwing.
 */
fun tomlSpans(text: String): List<TomlSpan> {
    val out = ArrayList<TomlSpan>()
    val n = text.length
    var i = 0
    // Track key/value boundary and bracket/brace nesting for multiline arrays and inline tables.
    var lineStart = true
    var inValue = false
    var depth = 0

    fun endOfLine(from: Int): Int = text.indexOf('\n', from).let { if (it < 0) n else it }

    fun stringEnd(from: Int): Int {
        val q = text[from]
        val triple = text.startsWith("$q$q$q", from)
        if (triple) {
            val close = "$q$q$q"
            var j = from + 3
            while (j < n) {
                if (q == '"' && text[j] == '\\') {
                    j += 2
                    continue
                }
                if (text.startsWith(close, j)) {
                    // Up to two trailing quotes before the closing triple-quote belong to the string content.
                    var e = j + 3
                    while (e < n && e < j + 5 && text[e] == q) e++
                    return e
                }
                j++
            }
            return n
        }
        var j = from + 1
        while (j < n && text[j] != '\n') {
            if (q == '"' && text[j] == '\\') {
                j += 2
                continue
            }
            if (text[j] == q) return j + 1
            j++
        }
        return j.coerceAtMost(n)
    }

    while (i < n) {
        val c = text[i]
        when {
            c == '\n' -> {
                if (depth <= 0) {
                    inValue = false
                    depth = 0
                }
                lineStart = true
                i++
            }
            c == ' ' || c == '\t' || c == '\r' -> i++
            c == '#' -> {
                val e = endOfLine(i)
                out += TomlSpan(i, e, TomlToken.COMMENT)
                i = e
            }
            c == '"' || c == '\'' -> {
                val e = stringEnd(i)
                // Quoted key at the start of a line.
                val kind = if (lineStart && !inValue) TomlToken.KEY else TomlToken.STRING
                out += TomlSpan(i, e, kind)
                i = e
                lineStart = false
            }
            lineStart && !inValue && c == '[' -> {
                var e = i
                while (e < n && text[e] != '\n' && text[e] != '#') e++
                val close = text.lastIndexOf(']', e - 1)
                val end = if (close >= i) close + 1 else e
                out += TomlSpan(i, end, TomlToken.HEADER)
                i = end
                lineStart = false
            }
            !inValue && c == '=' -> {
                inValue = true
                lineStart = false
                i++
            }
            !inValue -> {
                // Bare or dotted key up to '=' or a quote.
                var e = i
                while (e < n && text[e] != '=' && text[e] != '\n' && text[e] != '"' && text[e] != '\'' && text[e] != '#') e++
                var end = e
                while (end > i && text[end - 1].isWhitespace()) end--
                if (end > i) out += TomlSpan(i, end, TomlToken.KEY)
                i = e
                lineStart = false
            }
            c == '[' || c == '{' -> {
                depth++
                i++
            }
            c == ']' || c == '}' -> {
                depth--
                i++
            }
            c.isLetterOrDigit() || c == '-' || c == '+' -> {
                var e = i
                while (e < n && (text[e].isLetterOrDigit() || text[e] in "_.:+-")) e++
                // Treat `key =` inside an inline table as a key rather than a literal.
                var k = e
                while (k < n && (text[k] == ' ' || text[k] == '\t')) k++
                val kind = if (depth > 0 && k < n && text[k] == '=') TomlToken.KEY else TomlToken.LITERAL
                out += TomlSpan(i, e, kind)
                i = e
            }
            else -> i++
        }
    }
    return out
}
