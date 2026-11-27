package com.mrsobakin.clawbula

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.Resources
import android.provider.Settings
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp

fun copyText(context: Context, label: String, text: String) {
    val cm = context.getSystemService(ClipboardManager::class.java)
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
}

fun clipboardText(context: Context): String? {
    val cm = context.getSystemService(ClipboardManager::class.java)
    val clip = cm.primaryClip ?: return null
    if (clip.itemCount == 0) return null
    return clip.getItemAt(0).coerceToText(context)?.toString()
}

@Composable
fun ResIcon(id: Int, contentDescription: String?, modifier: Modifier = Modifier, tint: Color? = null) {
    if (tint != null) {
        Icon(painterResource(id), contentDescription, modifier, tint)
    } else {
        Icon(painterResource(id), contentDescription, modifier)
    }
}

@Composable
fun SaveAction(busy: Boolean, onSave: () -> Unit) {
    if (busy) {
        Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
            CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 2.dp)
        }
    } else {
        IconButton(onClick = onSave) { Icon(Icons.Default.Check, stringResource(R.string.save)) }
    }
}

/** Returns a localized problem message, or null. When [short] is true (Quick Settings tile), uses concise text and omits [Problem.CERT_EXPIRING]. */
fun problemText(res: Resources, h: NodeHealth, short: Boolean = false): String? = when (h.problem) {
    null -> null
    Problem.CERT_EXPIRED -> res.getString(if (short) R.string.problem_cert_expired_short else R.string.problem_cert_expired)
    Problem.NO_NETWORK -> res.getString(R.string.problem_no_network)
    Problem.NO_LIGHTHOUSE -> res.getString(if (short) R.string.problem_no_lighthouse_short else R.string.problem_no_lighthouse)
    Problem.CERT_EXPIRING -> if (short) null else res.getString(R.string.problem_cert_expiring, formatShort(h.certLeft))
}

fun peersText(res: Resources, h: NodeHealth): String = when {
    h.peers.total == 0 -> res.getString(if (h.connecting > 0) R.string.peers_connecting else R.string.peers_none)
    h.peers.relayed == 0 -> res.getQuantityString(R.plurals.peers_count, h.peers.total, h.peers.total)
    else -> res.getString(
        R.string.peers_and_relayed,
        res.getQuantityString(R.plurals.peers_count, h.peers.total, h.peers.total),
        res.getQuantityString(R.plurals.peers_relayed, h.peers.relayed, h.peers.relayed),
    )
}

fun healthText(res: Resources, h: NodeHealth, short: Boolean = false): String =
    problemText(res, h, short) ?: peersText(res, h)

fun openVpnSettings(context: Context) {
    try {
        context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    } catch (e: Exception) {
        // Ignore if the device lacks the system VPN settings screen.
    }
}
