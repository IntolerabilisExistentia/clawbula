package com.mrsobakin.clawbula

import android.app.Application
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

sealed interface ConfigCheck {
    data object None : ConfigCheck
    data object Checking : ConfigCheck
    data class Valid(val tun: TunConfig) : ConfigCheck
    data class Invalid(val error: String) : ConfigCheck
}

sealed interface Screen {
    data object Home : Screen
    data class Editor(val draft: String? = null, val error: String? = null) : Screen
    data object Logs : Screen
    data object Apps : Screen
    data class Peer(val name: String) : Screen
    data object Node : Screen
}

suspend fun checkConfig(text: String): ConfigCheck = withContext(Dispatchers.IO) {
    try {
        ConfigCheck.Valid(TunConfig.fromJson(Clawbula.tunSettings(text)))
    } catch (e: Exception) {
        ConfigCheck.Invalid(e.message ?: e.toString())
    }
}

class AppModel(app: Application) : AndroidViewModel(app) {
    val store = ConfigStore(app)

    var screen by mutableStateOf<Screen>(Screen.Home)

    private val configState = MutableStateFlow(store.config())
    val config: StateFlow<String?> = configState.asStateFlow()

    private val checkState = MutableStateFlow<ConfigCheck>(ConfigCheck.None)
    val check: StateFlow<ConfigCheck> = checkState.asStateFlow()

    private val messages = Channel<String>(Channel.BUFFERED)
    val snackbar = messages.receiveAsFlow()

    init {
        recheck()
    }

    fun say(msg: String) {
        messages.trySend(msg)
    }

    private fun str(id: Int, vararg args: Any) = getApplication<Application>().getString(id, *args)

    fun sync() {
        val text = store.config()
        if (text == configState.value) return
        configState.value = text
        recheck()
    }

    fun recheck() {
        val text = configState.value
        if (text == null) {
            checkState.value = ConfigCheck.None
            return
        }
        checkState.value = ConfigCheck.Checking
        viewModelScope.launch { checkState.value = checkConfig(text) }
    }

    /** Persists a validated config and triggers a reload if the VPN service is active. */
    fun store(text: String, result: ConfigCheck) {
        try {
            store.save(text)
        } catch (e: Exception) {
            say(str(R.string.save_failed, e.message ?: e.toString()))
            return
        }
        configState.value = text
        checkState.value = result
        if (VpnState.status.value.active) {
            sendVpnAction(getApplication(), ClawbulaVpnService.ACTION_RELOAD)
            say(str(R.string.saved_applying))
        } else {
            say(str(R.string.saved))
        }
    }

    /** Validates imported/pasted config text; saves on success or opens it as an unsaved draft on error. */
    fun offer(text: String) {
        viewModelScope.launch {
            when (val r = checkConfig(text)) {
                is ConfigCheck.Valid -> store(text, r)
                is ConfigCheck.Invalid -> screen = Screen.Editor(draft = text, error = r.error)
                else -> Unit
            }
        }
    }

    fun draft(text: String) {
        screen = Screen.Editor(draft = text)
    }

    fun import(uri: Uri) {
        viewModelScope.launch {
            val text = try {
                withContext(Dispatchers.IO) { store.read(uri) }
            } catch (e: Exception) {
                say(str(R.string.import_failed, e.message ?: e.toString()))
                return@launch
            }
            if (screen is Screen.Editor) draft(text) else offer(text)
        }
    }

    fun delete() {
        if (VpnState.status.value.active) sendVpnAction(getApplication(), ClawbulaVpnService.ACTION_STOP)
        store.clear()
        configState.value = null
        checkState.value = ConfigCheck.None
        say(str(R.string.deleted))
    }
}
