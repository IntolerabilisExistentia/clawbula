package com.mrsobakin.clawbula

data class AppEntry(
    val pkg: String,
    val label: String,
    val system: Boolean,
    /** False when the package is in the config but currently uninstalled. */
    val installed: Boolean = true,
)

/** Appends placeholder entries for selected packages that are not installed so users can remove them. */
fun withMissing(installed: List<AppEntry>, selected: Collection<String>): List<AppEntry> {
    val known = installed.mapTo(HashSet()) { it.pkg }
    return installed + selected.filter { it !in known }.distinct().map { AppEntry(it, it, system = false, installed = false) }
}

/** Filters apps by [query] and [showSystem] (always keeping selected apps), sorted with selected entries first. */
fun filterApps(apps: List<AppEntry>, query: String, showSystem: Boolean, selected: Set<String>): List<AppEntry> {
    val q = query.trim()
    return apps
        .filter { a ->
            (showSystem || !a.system || a.pkg in selected) &&
                (q.isEmpty() || a.label.contains(q, ignoreCase = true) || a.pkg.contains(q, ignoreCase = true))
        }
        .sortedWith(
            compareBy<AppEntry> { it.pkg !in selected }
                .thenBy(String.CASE_INSENSITIVE_ORDER) { it.label }
                .thenBy { it.pkg },
        )
}
