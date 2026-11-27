package com.mrsobakin.clawbula

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.DropdownMenu
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.foundation.layout.Box
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.input.TransformedText
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch

/** Applies TOML syntax highlighting ([tomlSpans]) and highlights [errorLine] if set. */
private class TomlHighlighter(private val cs: ColorScheme, private val errorLine: Int?) : VisualTransformation {
    override fun filter(text: AnnotatedString): TransformedText {
        val s = text.text
        val b = AnnotatedString.Builder(s)
        errorLine?.let { line ->
            var start = 0
            repeat(line - 1) {
                val nl = s.indexOf('\n', start)
                start = if (nl < 0) s.length else nl + 1
            }
            val end = s.indexOf('\n', start).let { if (it < 0) s.length else it }
            if (start < end) b.addStyle(SpanStyle(background = cs.errorContainer, color = cs.onErrorContainer), start, end)
        }
        for (span in tomlSpans(s)) {
            val style = when (span.kind) {
                TomlToken.COMMENT -> SpanStyle(color = cs.outline, fontStyle = FontStyle.Italic)
                TomlToken.HEADER -> SpanStyle(color = cs.primary, fontWeight = FontWeight.Bold)
                TomlToken.KEY -> SpanStyle(color = cs.primary)
                TomlToken.STRING -> SpanStyle(color = cs.tertiary)
                TomlToken.LITERAL -> SpanStyle(color = cs.secondary)
            }
            b.addStyle(style, span.start, span.end)
        }
        return TransformedText(b.toAnnotatedString(), OffsetMapping.Identity)
    }
}

/** Returns the character offset of 1-based [line] in [text]. */
private fun lineStart(text: String, line: Int): Int {
    var start = 0
    repeat(line - 1) {
        val nl = text.indexOf('\n', start)
        if (nl < 0) return text.length
        start = nl + 1
    }
    return start
}

/** Full-screen monospace TOML config editor with validation on save and import/paste/delete actions. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EditorScreen(model: AppModel, screen: Screen.Editor, snackbar: SnackbarHostState, onImport: () -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current
    val res = LocalResources.current
    val saved = model.config.value ?: ""
    val initial = remember(screen) { screen.draft ?: saved }
    var value by rememberSaveable(screen, stateSaver = TextFieldValue.Saver) { mutableStateOf(TextFieldValue(initial)) }
    var error by rememberSaveable(screen) { mutableStateOf(screen.error) }
    var busy by remember { mutableStateOf(false) }
    var confirmDiscard by remember { mutableStateOf(false) }
    var menu by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }
    val dirty = value.text != saved
    val scope = rememberCoroutineScope()
    val vScroll = rememberScrollState()
    val hScroll = rememberScrollState()
    val focus = remember { FocusRequester() }
    val density = LocalDensity.current
    val cs = MaterialTheme.colorScheme
    val lineHeight = 18.sp
    val style = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp, lineHeight = lineHeight, color = cs.onSurface)
    val errLine = error?.let { errorLine(it, value.text) }

    BackHandler { if (dirty) confirmDiscard = true else onClose() }

    fun goTo(line: Int) {
        value = value.copy(selection = TextRange(lineStart(value.text, line)))
        val px = with(density) { (lineHeight.toPx() * (line - 3)).toInt() }
        scope.launch {
            vScroll.animateScrollTo(px.coerceAtLeast(0))
            hScroll.scrollTo(0)
        }
        focus.requestFocus()
    }

    fun save() {
        busy = true
        val text = value.text
        scope.launch {
            val r = checkConfig(text)
            busy = false
            if (r is ConfigCheck.Invalid) {
                error = r.error
                errorLine(r.error, text)?.let(::goTo)
                return@launch
            }
            model.store(text, r)
            onClose()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = { if (dirty) confirmDiscard = true else onClose() }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back))
                    }
                },
                title = {
                    Column {
                        Text(stringResource(R.string.edit_config))
                        if (dirty) {
                            Text(stringResource(R.string.unsaved), style = MaterialTheme.typography.labelMedium, color = cs.onSurfaceVariant)
                        }
                    }
                },
                actions = {
                    SaveAction(busy, ::save)
                    Box {
                        IconButton(onClick = { menu = true }) { Icon(Icons.Default.MoreVert, stringResource(R.string.more)) }
                        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.import_file)) },
                                leadingIcon = { ResIcon(R.drawable.ic_folder, null) },
                                onClick = {
                                    menu = false
                                    onImport()
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.paste_config)) },
                                leadingIcon = { ResIcon(R.drawable.ic_paste, null) },
                                onClick = {
                                    menu = false
                                    val text = clipboardText(context)
                                    if (text.isNullOrBlank()) model.say(res.getString(R.string.clipboard_empty)) else model.draft(text)
                                },
                            )
                            if (saved.isNotEmpty()) {
                                HorizontalDivider()
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.delete_config)) },
                                    leadingIcon = { Icon(Icons.Default.Delete, null) },
                                    onClick = {
                                        menu = false
                                        confirmDelete = true
                                    },
                                )
                            }
                        }
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .consumeWindowInsets(pad)
                .imePadding(),
        ) {
            BoxWithConstraints(Modifier.weight(1f).fillMaxWidth()) {
                val minH = maxHeight
                val minW = maxWidth
                val lines = value.text.count { it == '\n' } + 1
                val digits = lines.toString().length
                val numbersW = with(density) { (13.sp.toPx() * 0.62f * digits).toDp() } + 2.dp
                // The gutter is numbersW plus its padding; the text takes the rest (at least).
                val textMinW = (minW - numbersW - 16.dp).coerceAtLeast(0.dp)
                Row(
                    Modifier
                        .fillMaxSize()
                        .verticalScroll(vScroll),
                ) {
                    Text(
                        (1..lines).joinToString("\n"),
                        style = style.copy(color = cs.outline, textAlign = TextAlign.End),
                        modifier = Modifier
                            .background(cs.surfaceContainerLow)
                            .defaultMinSize(minHeight = minH)
                            .padding(horizontal = 8.dp)
                            .width(numbersW),
                    )
                    Row(Modifier.horizontalScroll(hScroll)) {
                        BasicTextField(
                            value = value,
                            onValueChange = { value = it },
                            textStyle = style,
                            cursorBrush = SolidColor(cs.primary),
                            visualTransformation = TomlHighlighter(cs, errLine),
                            keyboardOptions = KeyboardOptions(
                                capitalization = KeyboardCapitalization.None,
                                autoCorrectEnabled = false,
                                keyboardType = KeyboardType.Ascii,
                            ),
                            modifier = Modifier
                                .defaultMinSize(minWidth = textMinW, minHeight = minH)
                                .padding(horizontal = 8.dp)
                                .focusRequester(focus),
                        )
                    }
                }
            }
            error?.let { e ->
                ErrorPanel(
                    error = e,
                    line = errLine,
                    onGoTo = { errLine?.let(::goTo) },
                    onDismiss = { error = null },
                )
            }
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            icon = { Icon(Icons.Default.Delete, null) },
            title = { Text(stringResource(R.string.delete_config)) },
            text = { Text(stringResource(R.string.delete_confirm)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmDelete = false
                    model.delete()
                    onClose()
                }) { Text(stringResource(R.string.delete)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) { Text(stringResource(android.R.string.cancel)) }
            },
        )
    }

    if (confirmDiscard) {
        AlertDialog(
            onDismissRequest = { confirmDiscard = false },
            title = { Text(stringResource(R.string.discard_title)) },
            text = { Text(stringResource(R.string.discard_text)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmDiscard = false
                    onClose()
                }) { Text(stringResource(R.string.discard)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDiscard = false }) { Text(stringResource(R.string.keep_editing)) }
            },
        )
    }
}

@Composable
private fun ErrorPanel(error: String, line: Int?, onGoTo: () -> Unit, onDismiss: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    Surface(color = cs.errorContainer, contentColor = cs.onErrorContainer, modifier = Modifier.fillMaxWidth()) {
        Column(
            Modifier
                .navigationBarsPadding()
                .padding(start = 16.dp, end = 4.dp, top = 4.dp, bottom = 8.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Warning, null, Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(
                    if (line != null) stringResource(R.string.error_at_line, line) else stringResource(R.string.config_invalid),
                    style = MaterialTheme.typography.titleSmall,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = onDismiss) { Icon(Icons.Default.Close, stringResource(R.string.close)) }
            }
            Text(
                error,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier
                    .heightIn(max = 160.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(end = 12.dp),
            )
            if (line != null) TextButton(onClick = onGoTo) { Text(stringResource(R.string.go_to_line)) }
        }
    }
}
