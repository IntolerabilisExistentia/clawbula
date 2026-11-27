package com.mrsobakin.clawbula

import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.widget.Toast
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

private const val REPORT_LOG_LINES = 400
private const val REPORT_LOG_CHARS = 200 * 1024

/**
 * Builds a plain-text diagnostic report (app/OS version, VPN state, node status JSON,
 * and recent logs). Excludes the config file so private keys are never included.
 */
suspend fun debugReport(context: Context): String = withContext(Dispatchers.IO) {
    val st = VpnState.status.value
    val out = StringBuilder()
    val version = try {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName
    } catch (e: Exception) {
        null
    }
    out.appendLine("Clawbula ${version ?: "?"} on Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), ${Build.MANUFACTURER} ${Build.MODEL}")
    out.appendLine("state: ${st.phase.name.lowercase()}" + if (st.running) ", up ${formatUptime(SystemClock.elapsedRealtime() - st.since)}" else "")
    st.message?.let { out.appendLine((if (st.error) "error: " else "message: ") + it) }
    out.appendLine("always-on: ${st.alwaysOn}, blocking without VPN: ${st.lockdown}")
    if (st.running) out.appendLine("underlay: " + st.underlay.ifEmpty { listOf("no network") }.joinToString("; "))
    st.tun?.let { tun ->
        out.appendLine("interface: addresses ${tun.addresses}, routes ${tun.routes}, mtu ${tun.mtu}")
        out.appendLine("dns: ${tun.dns.ifEmpty { "the network's" }}, search domains ${tun.searchDomains}")
        out.appendLine("apps: included ${tun.includedApps}, excluded ${tun.excludedApps}")
    }
    val h = VpnState.handle
    if (h != 0L) {
        val json = try {
            JSONObject(Clawbula.status(h)).toString(2)
        } catch (e: Exception) {
            "unavailable: ${e.message}"
        }
        out.appendLine().appendLine("--- status ---").appendLine(json)
    }
    val logs = try {
        val args = listOf("logcat", "-d", "-v", "threadtime", "-t", REPORT_LOG_LINES.toString(), "-s") + LOG_TAGS.map { "$it:V" }
        val p = ProcessBuilder(args).redirectErrorStream(true).start()
        p.inputStream.bufferedReader().readLines().mapNotNull(::parseLogcatLine)
    } catch (e: Exception) {
        emptyList()
    }
    out.appendLine().appendLine("--- log, last ${logs.size} lines ---").append(formatLogs(logs).takeLast(REPORT_LOG_CHARS))
    out.toString()
}

/** Copies [debugReport] to the clipboard and shows a toast on API < 33 (which lacks system clipboard confirmation). */
suspend fun copyDebugReport(context: Context) {
    copyText(context, "Clawbula debug report", debugReport(context))
    if (Build.VERSION.SDK_INT < 33) Toast.makeText(context, R.string.debug_report_copied, Toast.LENGTH_SHORT).show()
}
