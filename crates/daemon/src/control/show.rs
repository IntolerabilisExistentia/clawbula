//! Human-readable formatting for `clawbula status` JSON responses.

use std::fmt::Write;

use serde_json::Value;

#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    pub color: bool,
    pub stats: bool,
}

struct Out {
    s: String,
    color: bool,
}

impl Out {
    fn head(&mut self, what: &str, name: &str) {
        let sep = if name.is_empty() { "" } else { " " };
        if self.color {
            let _ = writeln!(self.s, "\x1b[1;32m{what}\x1b[0m:{sep}\x1b[1m{name}\x1b[0m");
        } else {
            let _ = writeln!(self.s, "{what}:{sep}{name}");
        }
    }

    fn line(&mut self, label: &str, value: impl std::fmt::Display) {
        if self.color {
            let _ = writeln!(self.s, "  \x1b[1m{label}\x1b[0m: {value}");
        } else {
            let _ = writeln!(self.s, "  {label}: {value}");
        }
    }
}

fn str_of(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn list(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Formats `ms` using at most the two largest non-zero units (e.g. `1 hour, 2 minutes`).
pub fn duration(ms: u64) -> String {
    let secs = ms / 1000;
    if secs == 0 {
        return "less than a second".into();
    }
    let units = [
        (86_400, "day"),
        (3_600, "hour"),
        (60, "minute"),
        (1, "second"),
    ];
    let mut parts = Vec::new();
    let mut rest = secs;
    for (size, name) in units {
        let n = rest / size;
        rest %= size;
        if n > 0 {
            parts.push(format!("{n} {name}{}", if n == 1 { "" } else { "s" }));
        } else if !parts.is_empty() {
            break;
        }
        if parts.len() == 2 {
            break;
        }
    }
    parts.join(", ")
}

/// Formats a byte count using binary units (e.g. `1.21 MiB`).
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.2} {}", UNITS[u])
    }
}

fn ago(now: u64, t: &Value) -> Option<String> {
    let t = t.as_u64()?;
    Some(format!("{} ago", duration(now.saturating_sub(t))))
}

fn expiry(now: u64, not_after: u64) -> String {
    if not_after <= now {
        format!("EXPIRED {} ago", duration(now - not_after))
    } else {
        format!("in {}", duration(not_after - now))
    }
}

/// Renders a single status JSON object as human-readable text.
pub fn render(st: &Value, opts: Options) -> String {
    let mut o = Out {
        s: String::new(),
        color: opts.color,
    };
    if let Some(e) = st.get("error") {
        let _ = writeln!(o.s, "error: {}", str_of(e));
        return o.s;
    }
    let now = st["now"].as_u64().unwrap_or(0);
    let peers = st["peers"].as_array().cloned().unwrap_or_default();
    // Map a peer VPN address to "name (addr)" when known.
    let name_of = |addr: &str| -> String {
        peers
            .iter()
            .find(|p| list(&p["vpn_addrs"]).iter().any(|a| a == addr))
            .map(|p| format!("{} ({addr})", str_of(&p["name"])))
            .unwrap_or_else(|| addr.to_string())
    };

    o.head("node", str_of(&st["name"]));
    if let Some(d) = st["device"].as_str() {
        o.line("device", d);
    }
    o.line("networks", list(&st["networks"]).join(", "));
    let unsafe_nets = list(&st["unsafe_networks"]);
    if !unsafe_nets.is_empty() {
        o.line("unsafe networks", unsafe_nets.join(", "));
    }
    o.line("network id", str_of(&st["network_id"]));
    let listen = list(&st["listen"]);
    if !listen.is_empty() {
        o.line("listening", listen.join(", "));
    }
    if st["am_lighthouse"].as_bool() == Some(true) {
        o.line("role", "lighthouse");
    }
    let lhs: Vec<String> = list(&st["lighthouses"])
        .iter()
        .map(|a| name_of(a))
        .collect();
    if !lhs.is_empty() {
        o.line("lighthouses", lhs.join(", "));
    }
    if let Some(n) = st["known_hosts"].as_u64() {
        o.line("known hosts", n);
    }
    if let Some(d) = st["dns"].as_str() {
        o.line("dns", d);
    }
    if let Some(t) = st["started"].as_u64() {
        o.line("up", duration(now.saturating_sub(t)));
    }
    if let Some(t) = st["cert_not_after"].as_u64() {
        o.line("certificate expires", expiry(now, t));
    }

    for p in &peers {
        let _ = writeln!(o.s);
        o.head("peer", str_of(&p["name"]));
        o.line("vpn", list(&p["vpn_addrs"]).join(", "));
        if p["lighthouse"].as_bool() == Some(true) {
            o.line("role", "lighthouse");
        }
        match (p["remote"].as_str(), p["relay"].as_str()) {
            (Some(r), _) => o.line("endpoint", format!("{r} ({})", str_of(&p["path"]))),
            (None, Some(r)) => o.line("relayed via", name_of(r)),
            (None, None) => o.line("endpoint", "none"),
        }
        if let Some(a) = ago(now, &p["latest_handshake"]) {
            o.line("latest handshake", a);
        }
        o.line(
            "transfer",
            format!(
                "{} received, {} sent",
                bytes(p["rx_bytes"].as_u64().unwrap_or(0)),
                bytes(p["tx_bytes"].as_u64().unwrap_or(0))
            ),
        );
        if let Some(a) = ago(now, &p["last_rx"]) {
            o.line("last received", a);
        }
        if let Some(t) = p["up_since"].as_u64() {
            o.line("up", duration(now.saturating_sub(t)));
        }
        let carried: Vec<String> = list(&p["relaying_for"])
            .iter()
            .map(|a| name_of(a))
            .collect();
        if !carried.is_empty() {
            o.line("relaying for", carried.join(", "));
        }
        let groups = list(&p["groups"]);
        if !groups.is_empty() {
            o.line("groups", groups.join(", "));
        }
        if let Some(t) = p["cert_not_after"].as_u64()
            && t.saturating_sub(now) < 30 * 86_400_000
        {
            o.line("certificate expires", expiry(now, t));
        }
        if p["fallback_psk"].as_bool() == Some(true) {
            o.line("pre-shared key", "the fallback (second) key");
        }
    }

    let handshakes = st["handshakes"].as_array().cloned().unwrap_or_default();
    let pending: Vec<&Value> = handshakes
        .iter()
        .filter(|h| h["rekey"].as_bool() != Some(true))
        .collect();
    if !pending.is_empty() {
        let _ = writeln!(o.s);
        o.head("handshakes in progress", &pending.len().to_string());
        for h in pending {
            let since = h["started"].as_u64().unwrap_or(now);
            o.line(
                str_of(&h["vpn_addr"]),
                format!(
                    "{} attempts, for {}",
                    h["attempts"].as_u64().unwrap_or(0),
                    duration(now.saturating_sub(since))
                ),
            );
        }
    }

    if opts.stats
        && let Some(stats) = st["stats"].as_object()
    {
        let _ = writeln!(o.s);
        o.head("counters", "");
        for (k, v) in stats {
            o.line(k, v);
        }
    }
    o.s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units() {
        assert_eq!(duration(500), "less than a second");
        assert_eq!(duration(1_000), "1 second");
        assert_eq!(duration(61_000), "1 minute, 1 second");
        assert_eq!(duration(3_600_000), "1 hour");
        assert_eq!(duration(3_660_000 + 5_000), "1 hour, 1 minute");
        assert_eq!(duration(2 * 86_400_000 + 7_200_000), "2 days, 2 hours");
        assert_eq!(duration(86_400_000 + 60_000), "1 day");
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(1024), "1.00 KiB");
        assert_eq!(bytes(1_268_777), "1.21 MiB");
    }

    #[test]
    fn renders_a_status() {
        let now = 1_760_000_000_000u64;
        let st = serde_json::json!({
            "now": now,
            "name": "laptop",
            "device": "clawbula1",
            "networks": ["10.100.0.2/24"],
            "unsafe_networks": [],
            "network_id": "1a2b3c4d",
            "listen": ["0.0.0.0:4242"],
            "am_lighthouse": false,
            "lighthouses": ["10.100.0.1"],
            "known_hosts": null,
            "dns": null,
            "started": now - 7_380_000,
            "cert_not_after": now + 400 * 86_400_000,
            "peers": [
                {
                    "name": "lh", "vpn_addrs": ["10.100.0.1"], "lighthouse": true,
                    "remote": "203.0.113.10:443", "relay": null, "path": "public",
                    "relaying_for": [], "groups": [],
                    "latest_handshake": now - 72_000, "up_since": now - 600_000,
                    "last_rx": now - 3_000, "rx_bytes": 1_268_777, "tx_bytes": 348_672,
                    "cert_not_after": now + 400 * 86_400_000, "fallback_psk": false
                },
                {
                    "name": "nas", "vpn_addrs": ["10.100.0.5"], "lighthouse": false,
                    "remote": null, "relay": "10.100.0.1", "path": "relay",
                    "relaying_for": [], "groups": ["home"],
                    "latest_handshake": now - 5_000, "up_since": null, "last_rx": null,
                    "rx_bytes": 0, "tx_bytes": 96,
                    "cert_not_after": now + 86_400_000, "fallback_psk": true
                }
            ],
            "handshakes": [
                {"vpn_addr": "10.100.0.9", "started": now - 4_000, "attempts": 3, "rekey": false},
                {"vpn_addr": "10.100.0.1", "started": now - 1_000, "attempts": 1, "rekey": true}
            ],
            "stats": {"handshakes_completed": 4}
        });
        let text = render(&st, Options::default());
        let want = "\
node: laptop
  device: clawbula1
  networks: 10.100.0.2/24
  network id: 1a2b3c4d
  listening: 0.0.0.0:4242
  lighthouses: lh (10.100.0.1)
  up: 2 hours, 3 minutes
  certificate expires: in 400 days

peer: lh
  vpn: 10.100.0.1
  role: lighthouse
  endpoint: 203.0.113.10:443 (public)
  latest handshake: 1 minute, 12 seconds ago
  transfer: 1.21 MiB received, 340.50 KiB sent
  last received: 3 seconds ago
  up: 10 minutes

peer: nas
  vpn: 10.100.0.5
  relayed via: lh (10.100.0.1)
  latest handshake: 5 seconds ago
  transfer: 0 B received, 96 B sent
  groups: home
  certificate expires: in 1 day
  pre-shared key: the fallback (second) key

handshakes in progress: 1
  10.100.0.9: 3 attempts, for 4 seconds
";
        assert_eq!(text, want);
        let with_stats = render(
            &st,
            Options {
                stats: true,
                ..Options::default()
            },
        );
        assert!(with_stats.ends_with("\ncounters:\n  handshakes_completed: 4\n"));
        assert!(
            render(
                &st,
                Options {
                    color: true,
                    stats: false
                }
            )
            .contains("\x1b[1;32mpeer\x1b[0m")
        );
        assert_eq!(
            render(&serde_json::json!({"error": "nope"}), Options::default()),
            "error: nope\n"
        );
    }
}
