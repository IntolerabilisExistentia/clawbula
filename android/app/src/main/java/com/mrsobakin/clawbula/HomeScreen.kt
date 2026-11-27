package com.mrsobakin.clawbula

import android.os.SystemClock
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.math.hypot

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    model: AppModel,
    snackbar: SnackbarHostState,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onImport: () -> Unit,
) {
    val context = LocalContext.current
    val res = LocalResources.current
    val status by VpnState.status.collectAsStateWithLifecycle()
    val config by model.config.collectAsStateWithLifecycle()
    val check by model.check.collectAsStateWithLifecycle()
    val node by rememberNodeStatus()
    val paste = {
        val text = clipboardText(context)
        if (text.isNullOrBlank()) model.say(res.getString(R.string.clipboard_empty)) else model.offer(text)
    }

    val snap = remember { ClawSnap() }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.app_name)) },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (config == null) {
                WelcomeCard(onImport = onImport, onPaste = paste)
            } else {
                StatusCard(status, node, check, snap, onConnect, onDisconnect)
                if (status.running) {
                    PeersCard(node, onPeer = { model.screen = Screen.Peer(it) }, onNode = { model.screen = Screen.Node })
                }
                SettingsCard(
                    check = check,
                    status = status,
                    onEdit = { model.screen = Screen.Editor() },
                    onApps = { model.screen = Screen.Apps },
                    onLogs = { model.screen = Screen.Logs },
                )
            }
            Spacer(Modifier.size(8.dp))
        }
    }
    SnapOverlay(snap)
}

@Composable
private fun WelcomeCard(onImport: () -> Unit, onPaste: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            ResIcon(R.drawable.ic_notification, null, Modifier.size(48.dp), MaterialTheme.colorScheme.primary)
            Text(stringResource(R.string.welcome_title), style = MaterialTheme.typography.headlineSmall)
            Text(stringResource(R.string.welcome_text), style = MaterialTheme.typography.bodyMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(onClick = onImport) {
                    ResIcon(R.drawable.ic_folder, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(stringResource(R.string.import_file))
                }
                OutlinedButton(onClick = onPaste) {
                    ResIcon(R.drawable.ic_paste, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(stringResource(R.string.paste))
                }
            }
        }
    }
}

private val HeroTopPadding = 4.dp

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun StatusCard(
    status: VpnState.Status,
    node: NodeStatus?,
    check: ConfigCheck,
    snap: ClawSnap,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
) {
    val context = LocalContext.current
    val res = LocalResources.current
    val cs = MaterialTheme.colorScheme
    val health = if (status.running && node != null) health(node, status.online) else null
    val connected = status.connected(node)
    // Use error styling for blocking problems; CERT_EXPIRING is only shown as a warning.
    val broken = health?.problem.let { it != null && it != Problem.CERT_EXPIRING } ||
        (status.phase == VpnState.Phase.STOPPED && status.error)
    // Connected primaryContainer color expands radially from the claw fingertips via drawBehind.
    val container by animateColorAsState(
        when {
            broken -> cs.errorContainer
            status.active -> cs.secondaryContainer
            else -> cs.surfaceContainerHigh
        },
        label = "container",
    )
    val content by animateColorAsState(
        when {
            broken -> cs.onErrorContainer
            connected -> cs.onPrimaryContainer
            status.active -> cs.onSecondaryContainer
            else -> cs.onSurface
        },
        label = "content",
    )
    val lit = connected && !broken
    val spread by steadyFloat(if (lit) 1f else 0f, upSeconds = 0.42f, downSeconds = 0.4f)
    var now by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
    LaunchedEffect(status.running, status.since) {
        while (status.running) {
            now = SystemClock.elapsedRealtime()
            delay(1000)
        }
    }
    val tun = status.tun ?: (check as? ConfigCheck.Valid)?.tun

    Card(
        Modifier
            .fillMaxWidth()
            .animateContentSize(),
        colors = CardDefaults.cardColors(containerColor = container, contentColor = content),
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .drawBehind {
                    if (spread <= 0f) return@drawBehind
                    val center = Offset(size.width / 2, (HeroTopPadding + ConnectStageSize / 2).toPx())
                    val from = center + Offset(PinchOffset.x.toPx(), PinchOffset.y.toPx())
                    val reach = hypot(from.x, size.height - from.y)
                    val eased = 1f - (1f - spread) * (1f - spread)
                    drawCircle(cs.primaryContainer, reach * eased, from)
                }
                .padding(start = 24.dp, end = 24.dp, top = HeroTopPadding, bottom = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            ConnectButton(status, connected, snap, onConnect, onDisconnect)
            Text(
                stringResource(
                    when {
                        connected -> R.string.connected
                        status.active -> R.string.connecting
                        else -> R.string.disconnected
                    },
                ),
                style = MaterialTheme.typography.headlineSmall,
            )
            if (health != null) {
                problemText(res, health)?.let { problem ->
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Default.Warning, null, Modifier.size(20.dp))
                        Text(problem, style = MaterialTheme.typography.titleMedium)
                    }
                }
                Text(peersText(res, health), style = MaterialTheme.typography.bodyLarge)
            }
            if (status.running) {
                Text(
                    stringResource(R.string.uptime, formatUptime(now - status.since)),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            if (tun != null) {
                if (tun.name.isNotEmpty()) Text(tun.name, style = MaterialTheme.typography.titleMedium)
                tun.addresses.forEach { a ->
                    Text(
                        a.toString(),
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodyLarge,
                        modifier = Modifier.clickable {
                            copyText(context, "address", a.address)
                        },
                    )
                }
            }
            status.message?.let { msg ->
                val isError = status.error
                Text(
                    msg,
                    style = MaterialTheme.typography.bodyMedium,
                    // The error colors are the card's already when it is broken.
                    color = if (isError && !broken) cs.error else Color.Unspecified,
                    fontWeight = if (isError) FontWeight.Medium else null,
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
}

/**
 * Where the rest of the app is, each thing with what is done to it: the
 * config (its editor imports, pastes and deletes), split tunneling, the
 * system's always-on settings, the logs (and the debug report).
 * Only a config that checks out is saved, so the config is just there to
 * edit; it says what is wrong only if it stopped checking out (an app
 * update can do that).
 */
@Composable
private fun SettingsCard(
    check: ConfigCheck,
    status: VpnState.Status,
    onEdit: () -> Unit,
    onApps: () -> Unit,
    onLogs: () -> Unit,
) {
    val context = LocalContext.current
    val cs = MaterialTheme.colorScheme
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(vertical = 8.dp)) {
            val transparent = ListItemDefaults.colors(containerColor = Color.Transparent)
            val invalid = check as? ConfigCheck.Invalid
            ListItem(
                colors = transparent,
                modifier = Modifier.clickable(onClick = onEdit),
                leadingContent = {
                    if (invalid != null) Icon(Icons.Default.Warning, null, tint = cs.error) else Icon(Icons.Default.Edit, null)
                },
                headlineContent = { Text(stringResource(if (invalid != null) R.string.config_invalid else R.string.edit_config)) },
                supportingContent = invalid?.let { c ->
                    {
                        Text(c.error, maxLines = 4, overflow = TextOverflow.Ellipsis, fontFamily = FontFamily.Monospace, color = cs.error)
                    }
                },
            )
            val tun = (check as? ConfigCheck.Valid)?.tun
            // Nothing to say while the config is still being checked.
            val split = when {
                invalid != null -> stringResource(R.string.split_unknown)
                tun == null -> null
                tun.includedApps.isNotEmpty() -> stringResource(R.string.split_include_summary, tun.includedApps.size)
                tun.excludedApps.isNotEmpty() -> stringResource(R.string.split_exclude_summary, tun.excludedApps.size)
                else -> stringResource(R.string.split_all_summary)
            }
            ListItem(
                colors = transparent,
                modifier = Modifier.clickable(onClick = onApps),
                leadingContent = { ResIcon(R.drawable.ic_apps, null) },
                headlineContent = { Text(stringResource(R.string.split_tunneling)) },
                supportingContent = split?.let { { Text(it) } },
            )
            // The service knows these only while it runs.
            val always = listOfNotNull(
                stringResource(R.string.always_on).takeIf { status.alwaysOn },
                stringResource(R.string.lockdown).takeIf { status.lockdown },
            ).joinToString(" · ")
            ListItem(
                colors = transparent,
                modifier = Modifier.clickable { openVpnSettings(context) },
                leadingContent = { Icon(Icons.Default.Lock, null) },
                headlineContent = { Text(stringResource(R.string.vpn_settings)) },
                supportingContent = if (status.active) {
                    { Text(always.ifEmpty { stringResource(R.string.always_on_off) }) }
                } else {
                    null
                },
            )
            ListItem(
                colors = transparent,
                modifier = Modifier.clickable(onClick = onLogs),
                leadingContent = { ResIcon(R.drawable.ic_logs, null) },
                headlineContent = { Text(stringResource(R.string.logs)) },
            )
        }
    }
}
