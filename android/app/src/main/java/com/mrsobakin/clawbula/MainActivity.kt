package com.mrsobakin.clawbula

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember

class MainActivity : ComponentActivity() {
    companion object {
        /** Intent extra set by [ClawbulaTileService] to auto-connect after opening the app. */
        const val EXTRA_CONNECT = "com.mrsobakin.clawbula.CONNECT"
    }

    private val model: AppModel by viewModels()

    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == RESULT_OK) {
            start()
        } else {
            model.say(getString(R.string.no_permission))
        }
    }

    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    private val openDocument = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) model.import(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setContent {
            ClawbulaTheme {
                AppRoot(
                    model = model,
                    onConnect = ::connect,
                    onDisconnect = { sendVpnAction(this, ClawbulaVpnService.ACTION_STOP) },
                    onImport = { openDocument.launch(arrayOf("*/*")) },
                )
            }
        }
        if (savedInstanceState == null) handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        model.sync()
    }

    private fun handleIntent(intent: Intent?) {
        if (intent?.getBooleanExtra(EXTRA_CONNECT, false) == true) {
            intent.removeExtra(EXTRA_CONNECT)
            if (!VpnState.status.value.active) connect()
        }
    }

    private fun connect() {
        if (!model.store.hasConfig()) {
            model.say(getString(R.string.no_config))
            return
        }
        (model.check.value as? ConfigCheck.Invalid)?.let {
            model.say(getString(R.string.invalid, it.error.lineSequence().first()))
            return
        }
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val consent = try {
            VpnService.prepare(this)
        } catch (e: Exception) {
            model.say(e.message ?: e.toString())
            return
        }
        if (consent != null) vpnConsent.launch(consent) else start()
    }

    private fun start() {
        if (VpnState.handle == 0L) VpnState.update(this, VpnState.Status(phase = VpnState.Phase.STARTING))
        try {
            startVpnService(this)
        } catch (e: Exception) {
            VpnState.update(this, VpnState.Status(message = e.message ?: e.toString(), error = true))
        }
    }
}

@Composable
private fun AppRoot(model: AppModel, onConnect: () -> Unit, onDisconnect: () -> Unit, onImport: () -> Unit) {
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(Unit) {
        model.snackbar.collect { snackbar.showSnackbar(it) }
    }
    val back = { model.screen = Screen.Home }
    BackHandler(enabled = model.screen !is Screen.Home && model.screen !is Screen.Editor) { back() }
    AnimatedContent(
        targetState = model.screen,
        transitionSpec = { fadeIn() togetherWith fadeOut() },
        label = "screen",
    ) { screen ->
        when (screen) {
            Screen.Home -> HomeScreen(model, snackbar, onConnect, onDisconnect, onImport)
            is Screen.Editor -> EditorScreen(model, screen, snackbar, onImport, onClose = back)
            Screen.Logs -> LogScreen(snackbar, onBack = back)
            Screen.Apps -> AppsScreen(model, snackbar, onBack = back)
            is Screen.Peer -> PeerScreen(screen.name, onBack = back)
            Screen.Node -> NodeScreen(onBack = back)
        }
    }
}
