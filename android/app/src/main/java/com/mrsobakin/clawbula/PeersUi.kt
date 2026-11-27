package com.mrsobakin.clawbula

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private const val REFRESH_MS = 1000L

/** Polls [VpnState.node] every second while the VPN is running and the lifecycle is RESUMED. */
@Composable
fun rememberNodeStatus(): State<NodeStatus?> {
    val vpn by VpnState.status.collectAsStateWithLifecycle()
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(vpn.running) {
        if (!vpn.running) return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                VpnState.poll()
                delay(REFRESH_MS)
            }
        }
    }
    return VpnState.node.collectAsStateWithLifecycle()
}

private val transparent @Composable get() = ListItemDefaults.colors(containerColor = Color.Transparent)

@Composable
fun PeersCard(st: NodeStatus?, onPeer: (String) -> Unit, onNode: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    val peers = st?.peers ?: emptyList()
    val s = summarize(peers)
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(vertical = 16.dp)) {
            Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.peers), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                Text(
                    if (s.total == 0) {
                        stringResource(R.string.no_peers)
                    } else {
                        stringResource(
                            R.string.peer_summary,
                            s.total,
                            pluralStringResource(R.plurals.peers_direct, s.direct, s.direct),
                            pluralStringResource(R.plurals.peers_relayed, s.relayed, s.relayed),
                        )
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = cs.onSurfaceVariant,
                )
            }
            if (st != null) {
                ListItem(
                    colors = transparent,
                    modifier = Modifier.clickable(onClick = onNode),
                    headlineContent = { Text(stringResource(R.string.this_node, st.name)) },
                    supportingContent = {
                        Text(
                            stringResource(R.string.node_line, st.networkId, formatBytes(st.rxBytes), formatBytes(st.txBytes)),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                    trailingContent = { Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null) },
                )
            }
            peers.forEach { p -> PeerRow(st!!, p) { onPeer(p.name) } }
            st?.handshakes?.forEach { h ->
                ListItem(
                    colors = transparent,
                    leadingContent = { CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp) },
                    headlineContent = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(h.vpnAddr, fontFamily = FontFamily.Monospace)
                            if (h.vpnAddr in st.lighthouses) {
                                Spacer(Modifier.size(8.dp))
                                Text(stringResource(R.string.lighthouse), style = MaterialTheme.typography.labelMedium, color = cs.secondary)
                            }
                        }
                    },
                    supportingContent = {
                        Text(
                            stringResource(R.string.handshaking, pluralStringResource(R.plurals.attempts, h.attempts, h.attempts), formatShort(st.now - h.started)),
                            color = cs.onSurfaceVariant,
                        )
                    },
                )
            }
        }
    }
}

@Composable
private fun pathLabel(p: Peer): Pair<String, Color> {
    val cs = MaterialTheme.colorScheme
    return when {
        p.onLink -> stringResource(R.string.path_lan) to cs.primary
        p.direct -> stringResource(R.string.direct) to cs.primary
        p.relay != null -> stringResource(R.string.relayed) to cs.tertiary
        else -> stringResource(R.string.no_path) to cs.error
    }
}

@Composable
private fun rates(rx: Long, tx: Long): String = stringResource(R.string.node_transfer, formatRate(rx), formatRate(tx))

@Composable
private fun PeerRow(st: NodeStatus, p: Peer, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    val (label, color) = pathLabel(p)
    ListItem(
        colors = transparent,
        modifier = Modifier.clickable(onClick = onClick),
        leadingContent = {
            Box(
                Modifier
                    .size(12.dp)
                    .background(color, CircleShape),
            )
        },
        headlineContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(p.name.ifEmpty { "?" }, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                if (p.lighthouse) {
                    Spacer(Modifier.size(8.dp))
                    Text(stringResource(R.string.lighthouse), style = MaterialTheme.typography.labelMedium, color = cs.secondary)
                }
            }
        },
        supportingContent = {
            Column {
                Text(p.vpnAddrs.joinToString(", "), fontFamily = FontFamily.Monospace, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    p.remote ?: p.relay?.let { stringResource(R.string.via, st.peerByAddr(it)?.name ?: it) } ?: stringResource(R.string.no_path),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = if (p.remote != null) FontFamily.Monospace else FontFamily.Default,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    p.lastRx?.let { stringResource(R.string.peer_seen, formatAgo(st.now, it), formatBytes(p.rxBytes), formatBytes(p.txBytes)) }
                        ?: stringResource(R.string.peer_line, formatAgo(st.now, p.latestHandshake), formatBytes(p.rxBytes), formatBytes(p.txBytes)),
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        },
        trailingContent = {
            Column(horizontalAlignment = Alignment.End) {
                Text(label, style = MaterialTheme.typography.labelLarge, color = color)
                if (p.rxRate > 0 || p.txRate > 0) {
                    Text("↓ " + formatRate(p.rxRate), style = MaterialTheme.typography.bodySmall)
                    Text("↑ " + formatRate(p.txRate), style = MaterialTheme.typography.bodySmall)
                }
            }
        },
    )
}

/** A titled card of label/value rows. */
@Composable
private fun InfoCard(title: String, content: @Composable () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(vertical = 12.dp)) {
            Text(
                title,
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            )
            content()
        }
    }
}

/** One label/value row; [copy] puts the value on the clipboard on a tap. */
@Composable
private fun InfoRow(label: String, value: String, mono: Boolean = false, copy: Boolean = false) {
    val context = LocalContext.current
    ListItem(
        colors = transparent,
        modifier = if (copy) Modifier.clickable { copyText(context, label, value) } else Modifier,
        overlineContent = { Text(label) },
        headlineContent = {
            Text(value, fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default)
        },
    )
}

/** `1.21 MiB in 900 packets`. */
@Composable
private fun bytesPackets(bytes: Long, packets: Long): String =
    pluralStringResource(R.plurals.bytes_packets, packets.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), formatBytes(bytes), packets)

/** `Mar 3, 2027 (in 152 d)`, or the time since it expired. */
@Composable
private fun expiry(now: Long, notAfter: Long): String {
    val date = java.text.DateFormat.getDateInstance(java.text.DateFormat.MEDIUM).format(java.util.Date(notAfter))
    return if (notAfter > now) {
        stringResource(R.string.expires_in, date, formatShort(notAfter - now))
    } else {
        stringResource(R.string.expired_ago, date, formatShort(now - notAfter))
    }
}

/** A sub-screen with a back arrow, scrolling [content]. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DetailScaffold(
    title: String,
    onBack: () -> Unit,
    actions: @Composable () -> Unit = {},
    content: @Composable () -> Unit,
) {
    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back)) }
                },
                title = { Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                actions = { actions() },
            )
        },
    ) { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            content()
            Spacer(Modifier.size(8.dp))
        }
    }
}

@Composable
private fun NotRunning(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodyLarge,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
        modifier = Modifier
            .fillMaxWidth()
            .padding(32.dp),
    )
}

/** Everything the node knows about one peer, refreshed every second. */
@Composable
fun PeerScreen(name: String, onBack: () -> Unit) {
    val st by rememberNodeStatus()
    val p = st?.peers?.firstOrNull { it.name == name }
    DetailScaffold(name, onBack, actions = { CopyReport() }) {
        val s = st
        if (s == null || p == null) {
            NotRunning(stringResource(if (s == null) R.string.vpn_not_running else R.string.peer_gone))
            return@DetailScaffold
        }
        val now = s.now
        InfoCard(stringResource(R.string.connection)) {
            if (p.remote != null) {
                InfoRow(stringResource(R.string.endpoint), "${p.remote} (${p.path})", mono = true, copy = true)
            } else {
                InfoRow(stringResource(R.string.relayed_via), p.relay?.let(s::describe) ?: stringResource(R.string.no_path))
            }
            InfoRow(stringResource(R.string.latest_handshake), formatAgo(now, p.latestHandshake))
            p.lastRx?.let { InfoRow(stringResource(R.string.last_received), formatAgo(now, it)) }
            p.lastTx?.let { InfoRow(stringResource(R.string.last_sent), formatAgo(now, it)) }
            p.upSince?.let { InfoRow(stringResource(R.string.up_for), formatShort(now - it)) }
            InfoRow(
                stringResource(R.string.started_by),
                stringResource(if (p.initiator) R.string.started_by_us else R.string.started_by_peer),
            )
            // Always there (two around a rekey), so the rows below stay put.
            InfoRow(stringResource(R.string.sessions), p.sessions.toString())
            if (p.fallbackPsk) InfoRow(stringResource(R.string.psk), stringResource(R.string.psk_fallback))
        }
        InfoCard(stringResource(R.string.transfer)) {
            InfoRow(stringResource(R.string.received), bytesPackets(p.rxBytes, p.rxPackets))
            InfoRow(stringResource(R.string.sent), bytesPackets(p.txBytes, p.txPackets))
            InfoRow(stringResource(R.string.rate), rates(p.rxRate, p.txRate))
        }
        if (p.relayingFor.isNotEmpty()) {
            InfoCard(stringResource(R.string.relaying_for)) {
                p.relayingFor.forEach { a -> InfoRow(stringResource(R.string.peer), s.describe(a)) }
            }
        }
        InfoCard(stringResource(R.string.certificate)) {
            InfoRow(stringResource(R.string.vpn_addresses), p.vpnAddrs.joinToString("\n"), mono = true, copy = true)
            if (p.lighthouse) InfoRow(stringResource(R.string.role), stringResource(R.string.lighthouse))
            if (p.groups.isNotEmpty()) InfoRow(stringResource(R.string.groups), p.groups.joinToString(", "))
            p.ca?.let { InfoRow(stringResource(R.string.ca), it) }
            InfoRow(stringResource(R.string.expires), expiry(now, p.certNotAfter))
            InfoRow(stringResource(R.string.fingerprint), p.fingerprint, mono = true, copy = true)
        }
    }
}

/** Copies the debug report ([debugReport]): this screen and more, with the log. */
@Composable
private fun CopyReport() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    IconButton(onClick = { scope.launch { copyDebugReport(context) } }) {
        ResIcon(R.drawable.ic_copy, stringResource(R.string.copy_debug_report))
    }
}

/**
 * The node itself: identity, lighthouses, the networks under the VPN, the
 * VPN interface, counters and handshakes.
 */
@Composable
fun NodeScreen(onBack: () -> Unit) {
    val st by rememberNodeStatus()
    val vpn by VpnState.status.collectAsStateWithLifecycle()
    DetailScaffold(st?.name ?: stringResource(R.string.node), onBack, actions = { CopyReport() }) {
        val s = st
        if (s == null) {
            NotRunning(stringResource(R.string.vpn_not_running))
            return@DetailScaffold
        }
        InfoCard(stringResource(R.string.node)) {
            InfoRow(stringResource(R.string.vpn_addresses), s.networks.joinToString("\n"), mono = true, copy = true)
            InfoRow(stringResource(R.string.network_id), s.networkId, mono = true, copy = true)
            if (s.amLighthouse) InfoRow(stringResource(R.string.role), stringResource(R.string.lighthouse))
            if (s.groups.isNotEmpty()) InfoRow(stringResource(R.string.groups), s.groups.joinToString(", "))
            if (s.unsafeNetworks.isNotEmpty()) {
                InfoRow(stringResource(R.string.unsafe_networks), s.unsafeNetworks.joinToString("\n"), mono = true)
            }
            if (s.lighthouses.isNotEmpty()) {
                val down = stringResource(R.string.lighthouse_down)
                InfoRow(
                    stringResource(R.string.lighthouses),
                    s.lighthouses.joinToString("\n") { a -> s.peerByAddr(a)?.let { "${it.name} ($a)" } ?: "$a ($down)" },
                )
            }
            s.knownHosts?.let { InfoRow(stringResource(R.string.known_hosts), it.toString()) }
            InfoRow(stringResource(R.string.up_for), formatShort(s.now - s.started))
            InfoRow(stringResource(R.string.transfer), stringResource(R.string.node_transfer, formatBytes(s.rxBytes), formatBytes(s.txBytes)))
            InfoRow(stringResource(R.string.rate), rates(s.rxRate, s.txRate))
            InfoRow(stringResource(R.string.expires), expiry(s.now, s.certNotAfter))
            InfoRow(stringResource(R.string.fingerprint), s.fingerprint, mono = true, copy = true)
            InfoRow(stringResource(R.string.version), s.version)
        }
        InfoCard(stringResource(R.string.underlay)) {
            if (vpn.underlay.isEmpty()) {
                InfoRow(stringResource(R.string.networks), stringResource(R.string.problem_no_network))
            } else {
                InfoRow(stringResource(R.string.networks), vpn.underlay.joinToString("\n"), mono = true)
            }
            if (s.listen.isNotEmpty()) InfoRow(stringResource(R.string.listening), s.listen.joinToString("\n"), mono = true)
        }
        vpn.tun?.let { tun ->
            InfoCard(stringResource(R.string.vpn_interface)) {
                InfoRow(stringResource(R.string.routes), tun.routes.joinToString("\n"), mono = true)
                InfoRow(stringResource(R.string.mtu), tun.mtu.toString())
                InfoRow(
                    stringResource(R.string.dns),
                    if (tun.dns.isEmpty()) stringResource(R.string.dns_network) else tun.dns.joinToString("\n"),
                    mono = tun.dns.isNotEmpty(),
                )
                if (tun.searchDomains.isNotEmpty()) {
                    InfoRow(stringResource(R.string.search_domains), tun.searchDomains.joinToString("\n"), mono = true)
                }
                s.dns?.let { InfoRow(stringResource(R.string.dns_server), it, mono = true, copy = true) }
                InfoRow(
                    stringResource(R.string.split_tunneling),
                    when {
                        tun.includedApps.isNotEmpty() -> stringResource(R.string.split_include_summary, tun.includedApps.size)
                        tun.excludedApps.isNotEmpty() -> stringResource(R.string.split_exclude_summary, tun.excludedApps.size)
                        else -> stringResource(R.string.split_all_summary)
                    },
                )
                if (vpn.alwaysOn) {
                    InfoRow(
                        stringResource(R.string.always_on),
                        stringResource(if (vpn.lockdown) R.string.lockdown else R.string.lockdown_off),
                    )
                }
            }
        }
        InfoCard(stringResource(R.string.counters)) {
            s.stats.forEach { (k, v) ->
                ListItem(
                    colors = transparent,
                    headlineContent = { Text(k.replace('_', ' '), style = MaterialTheme.typography.bodyMedium) },
                    trailingContent = { Text(v.toString(), fontFamily = FontFamily.Monospace) },
                )
            }
        }
        // At the end: they come and go, and nothing after them can jump.
        if (s.handshakes.isNotEmpty()) {
            InfoCard(stringResource(R.string.handshakes_in_progress)) {
                s.handshakes.forEach { h ->
                    InfoRow(
                        h.vpnAddr,
                        stringResource(R.string.handshaking, pluralStringResource(R.plurals.attempts, h.attempts, h.attempts), formatShort(s.now - h.started)),
                    )
                }
            }
        }
    }
}
