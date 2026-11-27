package com.mrsobakin.clawbula

import android.content.ComponentName
import android.content.Context
import android.os.SystemClock
import android.service.quicksettings.TileService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Process-wide VPN state shared between [ClawbulaVpnService], UI screens, and [ClawbulaTileService]. */
object VpnState {
    enum class Phase { STOPPED, STARTING, RUNNING }

    data class Status(
        val phase: Phase = Phase.STOPPED,
        val tun: TunConfig? = null,
        /** Last stop/failure reason or reload result. */
        val message: String? = null,
        /** True when [message] represents a start or reload failure. */
        val error: Boolean = false,
        /** `SystemClock.elapsedRealtime()` timestamp when the node started. */
        val since: Long = 0L,
        /** System always-on and lockdown ("Block connections without VPN") flags (API 29+). */
        val alwaysOn: Boolean = false,
        val lockdown: Boolean = false,
        /** True when at least one non-VPN underlay network is available. */
        val online: Boolean = true,
        /** Active underlay networks formatted as `Transport: addr/prefix`. */
        val underlay: List<String> = emptyList(),
    ) {
        val running get() = phase == Phase.RUNNING
        val active get() = phase != Phase.STOPPED

        /** True when running and the latest polled [node] reports a reachable peer. */
        fun connected(node: NodeStatus?) = running && node?.connected == true
    }

    private val state = MutableStateFlow(Status())
    val status: StateFlow<Status> = state.asStateFlow()

    /** Active native node handle, or 0 when stopped. */
    @Volatile
    var handle = 0L
        internal set

    fun update(context: Context, s: Status) {
        state.value = s
        if (!s.running) nodeState.value = null
        try {
            TileService.requestListeningState(context, ComponentName(context, ClawbulaTileService::class.java))
        } catch (e: Exception) {
            // Tile may not be added or system may reject the request; the tile refreshes on visibility.
        }
    }

    private val nodeState = MutableStateFlow<NodeStatus?>(null)

    /** Latest polled [NodeStatus], or null when stopped or not yet polled. */
    val node: StateFlow<NodeStatus?> = nodeState.asStateFlow()

    private val pollLock = Mutex()
    private var polledAt = 0L

    /** Minimum interval between native status polls so rate deltas stay meaningful. */
    private const val MIN_POLL_MS = 500L

    /** Fetches node status from native code and computes byte rates since the previous snapshot. */
    suspend fun poll(): NodeStatus? = pollLock.withLock {
        val h = handle
        val prev = nodeState.value
        val t = SystemClock.elapsedRealtime()
        if (h != 0L && prev != null && t - polledAt < MIN_POLL_MS) return@withLock prev
        val st = if (h == 0L) {
            null
        } else {
            withContext(Dispatchers.IO) {
                try {
                    NodeStatus.fromJson(Clawbula.status(h)).withRates(prev)
                } catch (e: Exception) {
                    // Stale handle if the node stopped concurrently.
                    null
                }
            }
        }
        polledAt = t
        // Guard against the node stopping while Clawbula.status() was in flight.
        nodeState.value = if (handle == h) st else null
        st
    }
}
