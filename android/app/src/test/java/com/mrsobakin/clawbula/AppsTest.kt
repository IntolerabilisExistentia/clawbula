package com.mrsobakin.clawbula

import org.junit.Assert.assertEquals
import org.junit.Test

class AppsTest {
    private val firefox = AppEntry("org.mozilla.firefox", "Firefox", system = false)
    private val termux = AppEntry("com.termux", "Termux", system = false)
    private val chrome = AppEntry("com.android.chrome", "chrome", system = true)
    private val settings = AppEntry("com.android.settings", "Settings", system = true)
    private val apps = listOf(termux, settings, firefox, chrome)

    private fun pkgs(l: List<AppEntry>) = l.map { it.pkg }

    @Test
    fun hidesSystemAppsUnlessSelected() {
        assertEquals(listOf("org.mozilla.firefox", "com.termux"), pkgs(filterApps(apps, "", false, emptySet())))
        assertEquals(
            listOf("com.android.chrome", "org.mozilla.firefox", "com.android.settings", "com.termux"),
            pkgs(filterApps(apps, "", true, emptySet())),
        )
        // A selected system app stays visible, and selected apps come first.
        assertEquals(
            listOf("com.android.settings", "com.termux", "org.mozilla.firefox"),
            pkgs(filterApps(apps, "", false, setOf("com.android.settings", "com.termux"))),
        )
    }

    @Test
    fun search() {
        assertEquals(listOf("org.mozilla.firefox"), pkgs(filterApps(apps, "FIRE", false, emptySet())))
        assertEquals(listOf("org.mozilla.firefox"), pkgs(filterApps(apps, " mozilla ", false, emptySet())))
        assertEquals(listOf("com.android.chrome", "com.android.settings"), pkgs(filterApps(apps, "android", true, emptySet())))
        assertEquals(emptyList<String>(), pkgs(filterApps(apps, "android", false, emptySet())))
    }

    @Test
    fun missingSelectedApps() {
        val all = withMissing(apps, listOf("com.gone", "com.termux", "com.gone"))
        assertEquals(5, all.size)
        assertEquals(AppEntry("com.gone", "com.gone", system = false, installed = false), all.last())
        assertEquals(
            listOf("com.gone", "com.termux", "org.mozilla.firefox"),
            pkgs(filterApps(all, "", false, setOf("com.gone", "com.termux"))),
        )
    }
}
