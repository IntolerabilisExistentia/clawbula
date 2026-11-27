package com.mrsobakin.clawbula

import android.content.Context
import android.net.Uri
import java.io.File
import java.io.IOException

/** Persists the single inline TOML config at `files/clawbula/config.toml` in app-private storage. */
class ConfigStore(context: Context) {
    private val resolver = context.contentResolver
    private val dir = File(context.filesDir, "clawbula").apply { mkdirs() }
    private val configFile = File(dir, "config.toml")

    fun hasConfig() = configFile.isFile

    fun config(): String? = if (configFile.isFile) configFile.readText() else null

    /** Atomically replaces the config via a temp file rename. */
    fun save(text: String) {
        val tmp = File(dir, configFile.name + ".tmp")
        tmp.writeText(text)
        if (!tmp.renameTo(configFile)) throw IOException("cannot write ${configFile.name}")
    }

    /** Reads a UTF-8 document up to [MAX_SIZE] bytes, stripping any UTF-8 BOM. */
    fun read(uri: Uri): String {
        val input = resolver.openInputStream(uri) ?: throw IOException("cannot open $uri")
        val bytes = input.use {
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (out.size() <= MAX_SIZE) {
                val r = it.read(buf)
                if (r < 0) break
                out.write(buf, 0, r)
            }
            out.toByteArray()
        }
        if (bytes.size > MAX_SIZE) throw IOException("file is larger than ${MAX_SIZE / 1024} KiB")
        return bytes.toString(Charsets.UTF_8).removePrefix(Char(0xFEFF).toString())
    }

    /** Deletes the config and any leftover temp file. */
    fun clear() {
        dir.listFiles()?.forEach { it.delete() }
    }

    companion object {
        const val MAX_SIZE = 1024 * 1024
    }
}
