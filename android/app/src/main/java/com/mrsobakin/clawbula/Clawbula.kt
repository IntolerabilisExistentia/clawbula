package com.mrsobakin.clawbula


/**
 * JNI bindings for `libclawbula.so` (`crates/jni`).
 *
 * Methods throw [IllegalStateException] on failure. Valid native handles are always non-zero.
 * `config` parameters take raw TOML text.
 */
object Clawbula {
    init {
        System.loadLibrary("clawbula")
    }

    /**
     * Starts a node on an established VpnService TUN fd. Native code takes ownership of [tunFd]
     * and closes it on [stop] or if startup fails. Every UDP socket is passed to
     * [ClawbulaVpnService.protectSocket] before sending traffic; returning false fails socket
     * creation (and aborts startup). [service] may be null to skip protection callbacks.
     */
    @JvmStatic external fun start(config: String, tunFd: Int, service: ClawbulaVpnService?): Long

    /**
     * Builds a new node from [config] reusing the existing TUN fd and UDP sockets (tunnels
     * re-handshake). Returns false if the config requires a full restart (e.g. listen address
     * or routine count changed), or throws on invalid config; in both cases the running node
     * remains unchanged.
     */
    @JvmStatic external fun reload(handle: Long, config: String): Boolean

    @JvmStatic external fun udpFds(handle: Long): IntArray

    /**
     * Replaces advertised underlay addresses (comma-separated IPs; null or empty re-reads
     * interfaces via `getifaddrs`), optionally reopens UDP sockets when [newSockets] is true,
     * then sends a lighthouse update and punches all tunnels.
     */
    @JvmStatic external fun setLocalAddrs(handle: Long, addrs: String?, newSockets: Boolean)

    /**
     * Blocks for the next non-overlay DNS query intercepted from the TUN (see [TunConfig.dnsIntercept]).
     * Returns an 8-byte big-endian query ID followed by the raw DNS packet, or null when the node
     * stops or DNS interception is inactive.
     */
    @JvmStatic external fun dnsQuery(handle: Long): ByteArray?

    /** Delivers the DNS response for query [id] returned by [dnsQuery], or null on failure. */
    @JvmStatic external fun dnsAnswer(handle: Long, id: Long, answer: ByteArray?)

    /** Triggers a lighthouse update and hole-punching on all tunnels. */
    @JvmStatic external fun rebind(handle: Long)

    /** Returns node and peer status JSON (same schema as `clawbula status`; see [NodeStatus.fromJson]), or `"null"` for a stale handle. */
    @JvmStatic external fun status(handle: Long): String

    /** Stops the node, closes the TUN fd, and invalidates [handle]. */
    @JvmStatic external fun stop(handle: Long)

    /** Validates [config] like `clawbula --test`; returns null if valid or the error message. */
    @JvmStatic external fun validate(config: String): String?

    /** Returns VpnService.Builder settings as JSON (see [TunConfig.fromJson]). */
    @JvmStatic external fun tunSettings(config: String): String

    /** Returns the `[android]` split-tunneling config as JSON (see [SplitApps.fromJson]). */
    @JvmStatic external fun splitApps(config: String): String

    /**
     * Updates the `[android]` split-tunneling lists in [config] using `toml_edit` to preserve
     * comments and formatting. [mode] is `"all"`, `"include"`, or `"exclude"`; [apps] is
     * newline-separated package names. Does not validate the resulting config.
     */
    @JvmStatic external fun withSplitApps(config: String, mode: String, apps: String): String
}
