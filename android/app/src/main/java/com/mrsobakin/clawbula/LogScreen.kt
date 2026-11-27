package com.mrsobakin.clawbula

import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconToggleButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SmallFloatingActionButton
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val MAX_LINES = 5000
private const val BACKLOG = 2000
private const val MAX_COPY = 256 * 1024

/** Streams `logcat -v threadtime` for [LOG_TAGS] on a background thread and posts batched lines to the main thread. */
private class LogcatReader(private val onLines: (List<LogLine>) -> Unit) {
    @Volatile
    private var process: Process? = null
    private val main = Handler(Looper.getMainLooper())

    fun start() {
        Thread({
            try {
                val args = listOf("logcat", "-v", "threadtime", "-T", BACKLOG.toString(), "-s") + LOG_TAGS.map { "$it:V" }
                val p = ProcessBuilder(args).redirectErrorStream(true).start()
                process = p
                val batch = ArrayList<LogLine>()
                var last = System.nanoTime()
                p.inputStream.bufferedReader().useLines { seq ->
                    for (raw in seq) {
                        parseLogcatLine(raw)?.let { batch += it }
                        val now = System.nanoTime()
                        // Flush at least every 200 ms, or immediately when no buffered input remains.
                        if (batch.isNotEmpty() && (now - last > 200_000_000 || !p.inputStream.hasData())) {
                            val out = ArrayList(batch)
                            batch.clear()
                            last = now
                            main.post { onLines(out) }
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w("ClawbulaApp", "logcat: $e")
            }
        }, "logcat").apply { isDaemon = true }.start()
    }

    private fun java.io.InputStream.hasData() = try {
        available() > 0
    } catch (e: Exception) {
        false
    }

    fun stop() {
        process?.destroy()
        process = null
    }
}

private fun shareLogs(context: Context, text: String) {
    val dir = File(context.cacheDir, "logs").apply { mkdirs() }
    val f = File(dir, "clawbula.log")
    f.writeText(text)
    val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", f)
    val send = Intent(Intent.ACTION_SEND)
        .setType("text/plain")
        .putExtra(Intent.EXTRA_STREAM, uri)
        .putExtra(Intent.EXTRA_SUBJECT, "Clawbula log")
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    context.startActivity(Intent.createChooser(send, null))
}

@Composable
private fun levelColor(l: LogLevel): Color {
    val cs = MaterialTheme.colorScheme
    return when (l) {
        LogLevel.VERBOSE -> cs.outline
        LogLevel.DEBUG -> cs.onSurfaceVariant
        LogLevel.INFO -> cs.onSurface
        LogLevel.WARN -> cs.tertiary
        LogLevel.ERROR, LogLevel.FATAL -> cs.error
    }
}

private fun levelName(l: LogLevel): Int = when (l) {
    LogLevel.VERBOSE -> R.string.level_all
    LogLevel.DEBUG -> R.string.level_debug
    LogLevel.INFO -> R.string.level_info
    LogLevel.WARN -> R.string.level_warn
    LogLevel.ERROR, LogLevel.FATAL -> R.string.level_error
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LogScreen(snackbar: SnackbarHostState, onBack: () -> Unit) {
    val context = LocalContext.current
    val res = LocalResources.current
    val scope = rememberCoroutineScope()
    var lines by remember { mutableStateOf(emptyList<LogLine>()) }
    var minLevel by rememberSaveable { mutableStateOf(LogLevel.VERBOSE) }
    var query by rememberSaveable { mutableStateOf("") }
    var searching by rememberSaveable { mutableStateOf(false) }
    var follow by rememberSaveable { mutableStateOf(true) }
    var levelMenu by remember { mutableStateOf(false) }
    var menu by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        val r = LogcatReader { new ->
            val all = lines + new
            lines = if (all.size > MAX_LINES) all.takeLast(MAX_LINES) else all
        }
        r.start()
        onDispose { r.stop() }
    }
    val shown = remember(lines, minLevel, query) { filterLogs(lines, minLevel, query) }
    val list = rememberLazyListState()
    LaunchedEffect(shown.size, follow) {
        if (follow && shown.isNotEmpty()) list.scrollToItem(shown.size - 1)
    }
    // Disable auto-follow when the user manually scrolls up.
    val stopFollowing = remember {
        object : NestedScrollConnection {
            override fun onPreScroll(available: Offset, source: NestedScrollSource): Offset {
                if (source == NestedScrollSource.UserInput && available.y > 0) follow = false
                return Offset.Zero
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back)) }
                },
                title = {
                    if (searching) {
                        TextField(
                            value = query,
                            onValueChange = { query = it },
                            placeholder = { Text(stringResource(R.string.search_logs)) },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                            colors = TextFieldDefaults.colors(
                                focusedContainerColor = Color.Transparent,
                                unfocusedContainerColor = Color.Transparent,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        Text(stringResource(R.string.logs))
                    }
                },
                actions = {
                    IconButton(onClick = {
                        if (searching) query = ""
                        searching = !searching
                    }) {
                        if (searching) {
                            Icon(Icons.Default.Close, stringResource(R.string.close))
                        } else {
                            Icon(Icons.Default.Search, stringResource(R.string.search_logs))
                        }
                    }
                    Box {
                        IconButton(onClick = { levelMenu = true }) {
                            ResIcon(
                                R.drawable.ic_filter,
                                stringResource(R.string.level_filter),
                                tint = if (minLevel > LogLevel.VERBOSE) MaterialTheme.colorScheme.primary else null,
                            )
                        }
                        DropdownMenu(expanded = levelMenu, onDismissRequest = { levelMenu = false }) {
                            LogLevel.entries.filter { it != LogLevel.FATAL }.forEach { l ->
                                DropdownMenuItem(
                                    text = { Text(stringResource(levelName(l))) },
                                    // The chosen level is checked; the others keep the icon's space.
                                    leadingIcon = {
                                        if (l == minLevel) Icon(Icons.Default.Check, null) else Spacer(Modifier.size(24.dp))
                                    },
                                    onClick = {
                                        minLevel = l
                                        levelMenu = false
                                    },
                                )
                            }
                        }
                    }
                    IconToggleButton(checked = follow, onCheckedChange = { follow = it }) {
                        ResIcon(
                            R.drawable.ic_follow,
                            stringResource(R.string.follow),
                            tint = if (follow) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Box {
                        IconButton(onClick = { menu = true }) { Icon(Icons.Default.MoreVert, stringResource(R.string.more)) }
                        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.copy)) },
                                leadingIcon = { ResIcon(R.drawable.ic_copy, null) },
                                onClick = {
                                    menu = false
                                    val text = formatLogs(shown).takeLast(MAX_COPY)
                                    copyText(context, "Clawbula log", text)
                                    scope.launch { snackbar.showSnackbar(res.getQuantityString(R.plurals.copied_lines, shown.size, shown.size)) }
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.share)) },
                                leadingIcon = { Icon(Icons.Default.Share, null) },
                                onClick = {
                                    menu = false
                                    val text = formatLogs(shown)
                                    scope.launch {
                                        try {
                                            withContext(Dispatchers.IO) { File(context.cacheDir, "logs").mkdirs() }
                                            shareLogs(context, text)
                                        } catch (e: Exception) {
                                            snackbar.showSnackbar(e.message ?: e.toString())
                                        }
                                    }
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.copy_debug_report)) },
                                leadingIcon = { ResIcon(R.drawable.ic_copy, null) },
                                onClick = {
                                    menu = false
                                    scope.launch { copyDebugReport(context) }
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.clear)) },
                                leadingIcon = { Icon(Icons.Default.Delete, null) },
                                onClick = {
                                    menu = false
                                    lines = emptyList()
                                    // Clears our own entries only (logd limits an app to its uid).
                                    scope.launch(Dispatchers.IO) {
                                        try {
                                            ProcessBuilder("logcat", "-c").start().waitFor()
                                        } catch (e: Exception) {
                                            Log.w("ClawbulaApp", "logcat -c: $e")
                                        }
                                    }
                                },
                            )
                        }
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
        floatingActionButton = {
            if (!follow) {
                SmallFloatingActionButton(onClick = { follow = true }) {
                    ResIcon(R.drawable.ic_follow, stringResource(R.string.follow))
                }
            }
        },
    ) { pad ->
        Box(
            Modifier
                .fillMaxSize()
                .padding(pad),
        ) {
            if (shown.isEmpty()) {
                Text(
                    stringResource(if (lines.isEmpty()) R.string.no_logs else R.string.no_matching_logs),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.align(Alignment.Center),
                )
            }
            val q = query.trim()
            val highlight = MaterialTheme.colorScheme.tertiaryContainer
            val dim = MaterialTheme.colorScheme.outline
            LazyColumn(
                state = list,
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                modifier = Modifier
                    .fillMaxSize()
                    .nestedScroll(stopFollowing),
            ) {
                items(shown) { l ->
                    val color = levelColor(l.level)
                    val text = remember(l, q, color) {
                        buildAnnotatedString {
                            withStyle(SpanStyle(color = dim)) { append(l.clock) }
                            append(' ')
                            withStyle(SpanStyle(color = color, fontWeight = FontWeight.Bold)) { append(l.level.letter) }
                            append(' ')
                            if (l.tag != "clawbula") withStyle(SpanStyle(color = dim)) { append("[app] ") }
                            val start = length
                            withStyle(SpanStyle(color = color)) { append(l.message) }
                            if (q.isNotEmpty()) {
                                var i = l.message.indexOf(q, ignoreCase = true)
                                while (i >= 0) {
                                    addStyle(SpanStyle(background = highlight), start + i, start + i + q.length)
                                    i = l.message.indexOf(q, i + q.length, ignoreCase = true)
                                }
                            }
                        }
                    }
                    Text(
                        text,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        lineHeight = 16.sp,
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(if (l.level >= LogLevel.ERROR) MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.25f) else Color.Transparent)
                            .padding(vertical = 1.dp),
                    )
                }
            }
        }
    }
}
