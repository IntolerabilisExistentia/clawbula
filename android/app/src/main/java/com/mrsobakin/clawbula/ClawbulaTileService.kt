package com.mrsobakin.clawbula

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Quick Settings tile for toggling the VPN and showing peer/error status.
 * Opens [MainActivity] when no config exists or VPN permission has not been granted.
 */
class ClawbulaTileService : TileService() {
    private companion object {
        const val POLL_MS = 2000L
    }

    private var scope: CoroutineScope? = null

    override fun onStartListening() {
        super.onStartListening()
        scope?.cancel()
        scope = MainScope().also { s ->
            s.launch { VpnState.status.collect { refresh() } }
            s.launch { VpnState.node.collect { refresh() } }
            s.launch {
                while (true) {
                    VpnState.poll()
                    delay(POLL_MS)
                }
            }
        }
    }

    override fun onStopListening() {
        scope?.cancel()
        scope = null
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        val st = VpnState.status.value
        if (st.active) {
            sendVpnAction(this, ClawbulaVpnService.ACTION_STOP)
            return
        }
        if (!ConfigStore(this).hasConfig() || VpnService.prepare(this) != null) {
            openApp(connect = true)
            return
        }
        try {
            startVpnService(this)
            VpnState.update(this, st.copy(phase = VpnState.Phase.STARTING, message = null))
        } catch (e: Exception) {
            // Android 12+ may block starting a foreground service from a Quick Settings tile.
            Log.w("ClawbulaApp", "tile: cannot start the service: $e")
            openApp(connect = true)
        }
    }

    private fun refresh() {
        val tile = qsTile ?: return
        val st = VpnState.status.value
        tile.state = if (st.active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= 29) tile.subtitle = tileSubtitle(st)
        tile.updateTile()
    }

    /** Short subtitle (tile truncates around ~15 chars): prioritizes errors over peer counts. */
    private fun tileSubtitle(st: VpnState.Status): String = when (st.phase) {
        VpnState.Phase.STARTING -> getString(R.string.connecting)
        VpnState.Phase.STOPPED -> when {
            !ConfigStore(this).hasConfig() -> getString(R.string.tile_no_config)
            st.error -> getString(R.string.tile_failed)
            else -> getString(R.string.tile_off)
        }
        VpnState.Phase.RUNNING -> when (val node = VpnState.node.value) {
            null -> if (st.online) getString(R.string.connecting) else getString(R.string.problem_no_network)
            else -> healthText(resources, health(node, st.online), short = true)
        }
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openApp(connect: Boolean) {
        val i = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            .putExtra(MainActivity.EXTRA_CONNECT, connect)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(
                PendingIntent.getActivity(this, 2, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT),
            )
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(i)
        }
    }
}
