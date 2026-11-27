package com.mrsobakin.clawbula

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.os.Build
import android.util.LruCache
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.toMutableStateList
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.graphics.createBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val ICON_PX = 96

/** Lists all installed apps except this app (requires QUERY_ALL_PACKAGES on Android 11+). */
private fun installedApps(pm: PackageManager, self: String): List<AppEntry> {
    val infos = if (Build.VERSION.SDK_INT >= 33) {
        pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
    } else {
        @Suppress("DEPRECATION")
        pm.getInstalledApplications(0)
    }
    return infos.filter { it.packageName != self }.map { ai ->
        AppEntry(
            pkg = ai.packageName,
            label = ai.loadLabel(pm).toString(),
            system = ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == ApplicationInfo.FLAG_SYSTEM,
        )
    }
}

private fun loadIcon(pm: PackageManager, pkg: String): ImageBitmap? = try {
    val d = pm.getApplicationIcon(pkg)
    val b = createBitmap(ICON_PX, ICON_PX)
    d.setBounds(0, 0, ICON_PX, ICON_PX)
    d.draw(Canvas(b))
    b.asImageBitmap()
} catch (e: Exception) {
    null
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppsScreen(model: AppModel, snackbar: SnackbarHostState, onBack: () -> Unit) {
    val context = LocalContext.current
    val pm = context.packageManager
    val scope = rememberCoroutineScope()
    val config = model.config.value ?: ""
    // Fall back to SplitMode.ALL if the config has an invalid split-tunneling section (e.g. both lists set).
    val current = remember(config) {
        try {
            Result.success(SplitApps.fromJson(Clawbula.splitApps(config)))
        } catch (e: Exception) {
            Result.failure(e)
        }
    }
    var mode by rememberSaveable { mutableStateOf(current.getOrNull()?.mode ?: SplitMode.ALL) }
    val selected = rememberSaveable(saver = listSaver(save = { it.toList() }, restore = { it.toMutableStateList() })) {
        (current.getOrNull()?.apps ?: emptyList()).toMutableStateList()
    }
    var query by rememberSaveable { mutableStateOf("") }
    var showSystem by rememberSaveable { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    val apps by produceState<List<AppEntry>?>(null) {
        value = withContext(Dispatchers.IO) { installedApps(pm, context.packageName) }
    }
    val icons = remember { LruCache<String, ImageBitmap>(200) }
    LaunchedEffect(current) {
        current.exceptionOrNull()?.let { snackbar.showSnackbar(it.message ?: it.toString()) }
    }

    fun save() {
        busy = true
        val chosen = if (mode == SplitMode.ALL) emptyList() else selected.toList()
        scope.launch {
            val text = try {
                Clawbula.withSplitApps(config, mode.key, chosen.joinToString("\n"))
            } catch (e: Exception) {
                busy = false
                snackbar.showSnackbar(e.message ?: e.toString())
                return@launch
            }
            val r = checkConfig(text)
            busy = false
            if (r is ConfigCheck.Invalid) {
                // Unrelated config error: open the editor so the user can fix it.
                model.screen = Screen.Editor(draft = text, error = r.error)
                return@launch
            }
            model.store(text, r)
            onBack()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back)) }
                },
                title = { Text(stringResource(R.string.split_tunneling)) },
                actions = {
                    SaveAction(busy, ::save)
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad),
        ) {
            SingleChoiceSegmentedButtonRow(
                Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp),
            ) {
                val modes = listOf(
                    SplitMode.ALL to R.string.split_all,
                    SplitMode.INCLUDE to R.string.split_include,
                    SplitMode.EXCLUDE to R.string.split_exclude,
                )
                modes.forEachIndexed { i, (m, label) ->
                    SegmentedButton(
                        selected = mode == m,
                        onClick = { mode = m },
                        shape = SegmentedButtonDefaults.itemShape(i, modes.size),
                        label = { Text(stringResource(label), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    )
                }
            }
            Text(
                stringResource(
                    when (mode) {
                        SplitMode.ALL -> R.string.split_all_help
                        SplitMode.INCLUDE -> R.string.split_include_help
                        SplitMode.EXCLUDE -> R.string.split_exclude_help
                    },
                ) + " " + stringResource(R.string.split_apply_help),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp),
            )
            if (mode == SplitMode.ALL) return@Column
            Row(
                Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    placeholder = { Text(stringResource(R.string.search_apps)) },
                    leadingIcon = { Icon(Icons.Default.Search, null) },
                    trailingIcon = {
                        if (query.isNotEmpty()) {
                            IconButton(onClick = { query = "" }) { Icon(Icons.Default.Close, stringResource(R.string.close)) }
                        }
                    },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
            }
            Row(
                Modifier.padding(horizontal = 16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilterChip(
                    selected = showSystem,
                    onClick = { showSystem = !showSystem },
                    label = { Text(stringResource(R.string.show_system_apps)) },
                )
                Text(
                    pluralStringResource(R.plurals.selected_count, selected.size, selected.size),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            val all = apps
            if (all == null) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
                return@Column
            }
            val sel = selected.toSet()
            val shown = remember(all, query, showSystem, sel) { filterApps(withMissing(all, sel), query, showSystem, sel) }
            LazyColumn(Modifier.fillMaxSize()) {
                items(shown, key = { it.pkg }) { app ->
                    val on = app.pkg in sel
                    val toggle = { if (on) selected.remove(app.pkg) else selected.add(app.pkg) }
                    ListItem(
                        modifier = Modifier.clickable { toggle() },
                        leadingContent = {
                            val icon by produceState(icons.get(app.pkg), app.pkg) {
                                if (value == null && app.installed) {
                                    value = withContext(Dispatchers.IO) { loadIcon(pm, app.pkg) }?.also { icons.put(app.pkg, it) }
                                }
                            }
                            Box(Modifier.size(40.dp), contentAlignment = Alignment.Center) {
                                icon?.let { Image(it, null, Modifier.size(40.dp)) }
                                    ?: ResIcon(R.drawable.ic_apps, null, tint = MaterialTheme.colorScheme.outline)
                            }
                        },
                        headlineContent = { Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        supportingContent = {
                            Text(
                                if (app.installed) app.pkg else stringResource(R.string.not_installed, app.pkg),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        },
                        trailingContent = { Checkbox(checked = on, onCheckedChange = { toggle() }) },
                    )
                }
            }
        }
    }
}
