//! Node settings derived from [`Config`]: driver configuration ([`TunSettings`],
//! [`ListenSettings`]) and runtime data/control knobs ([`RuntimeSettings`],
//! [`HandshakeConfig`]).

use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;

use super::routes::{Route, RouteError, check_mtu, parse_routes, parse_unsafe_routes};
use crate::config::Config;
use crate::obfs::Junk;
use crate::overlay::Overlay;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunSettings {
    /// Run without a TUN device (lighthouse/relay only).
    pub disabled: bool,
    /// Device name; `None` lets the kernel pick one.
    pub name: Option<String>,
    pub mtu: u32,
    pub tx_queue_len: u32,
    /// Certificate VPN networks assigned to the device.
    pub networks: Vec<IpNet>,
    /// In-overlay routes with custom MTUs (`tun.routes`).
    pub routes: Vec<Route>,
    /// External routes forwarded through overlay gateways (`tun.unsafe_routes`).
    pub unsafe_routes: Vec<Route>,
    /// Worker thread count and number of TUN queues.
    pub routines: usize,
    /// Routing table ID where the driver installs routes.
    pub route_table: u32,
    /// Priority of the first of the two policy routing rules.
    pub rule_priority: u32,
}

impl TunSettings {
    /// Builds TUN settings from `cfg`, validating `tun.routes` against `networks`
    /// and excluding `overlay` from `tun.unsafe_routes`.
    pub fn from_config(
        cfg: &Config,
        networks: &[IpNet],
        overlay: &Overlay,
    ) -> Result<TunSettings, RouteError> {
        let t = &cfg.tun;
        check_mtu(t.mtu)?;
        let s = TunSettings {
            disabled: t.disabled,
            name: t.dev.clone().filter(|n| !n.is_empty()),
            mtu: t.mtu,
            tx_queue_len: t.tx_queue,
            networks: networks.to_vec(),
            routes: parse_routes(&t.routes, networks)?,
            unsafe_routes: parse_unsafe_routes(&t.unsafe_routes, overlay)?,
            routines: cfg.routines,
            route_table: t.route_table,
            rule_priority: t.rule_priority,
        };
        s.check_ipv6_mtu()?;
        Ok(s)
    }

    /// Rejects IPv6 MTUs below 1280 upfront so reloads fail cleanly before
    /// Linux disables IPv6 on the TUN device and leaks traffic via main.
    fn check_ipv6_mtu(&self) -> Result<(), RouteError> {
        const IPV6_MIN_MTU: u32 = 1280;
        let routes = self.all_routes();
        let v6_networks = self.networks.iter().any(|n| n.addr().is_ipv6());
        let v6_routes: Vec<&Route> = routes.iter().filter(|r| r.cidr.addr().is_ipv6()).collect();
        if self.disabled || (!v6_networks && v6_routes.is_empty()) {
            return Ok(());
        }
        let device = routes.iter().map(|r| r.mtu).fold(self.mtu, u32::max);
        if device < IPV6_MIN_MTU || (v6_networks && self.mtu < IPV6_MIN_MTU) {
            return Err(RouteError(format!(
                "tun.mtu: must be at least {IPV6_MIN_MTU} with IPv6 on the tun device, got {}",
                self.mtu
            )));
        }
        let effective = |r: &Route| if r.mtu == 0 { self.mtu } else { r.mtu };
        if let Some(r) = v6_routes.iter().find(|r| effective(r) < IPV6_MIN_MTU) {
            return Err(RouteError(format!(
                "{}: the mtu of an IPv6 route must be at least {IPV6_MIN_MTU}, got {}",
                r.cidr,
                effective(r)
            )));
        }
        Ok(())
    }

    /// In the order they are programmed.
    pub fn all_routes(&self) -> Vec<Route> {
        let mut v = self.routes.clone();
        v.extend(self.unsafe_routes.iter().cloned());
        v
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenSettings {
    pub host: IpAddr,
    /// 0 picks an ephemeral port (report it back with `Node::set_listen_port`).
    pub port: u16,
    /// At least 1.
    pub batch: usize,
    /// 0 leaves the system default.
    pub read_buffer: usize,
    /// 0 leaves the system default.
    pub write_buffer: usize,
    pub so_mark: u32,
    pub udp_offloads: bool,
    /// Also the number of sockets to bind (`SO_REUSEPORT` when more than one).
    pub routines: usize,
}

impl ListenSettings {
    pub fn from_config(cfg: &Config) -> ListenSettings {
        let l = &cfg.listen;
        ListenSettings {
            host: l.host.to_canonical(),
            port: l.port,
            batch: l.batch.max(1),
            read_buffer: l.read_buffer,
            write_buffer: l.write_buffer,
            so_mark: l.so_mark,
            udp_offloads: l.udp_offloads,
            routines: cfg.routines,
        }
    }
}

/// Linear backoff step between handshake retries (attempt `n` waits `n * HANDSHAKE_TRY_INTERVAL`).
pub const HANDSHAKE_TRY_INTERVAL: Duration = Duration::from_millis(100);
/// Default retry count; gives a 5.7 s total handshake timeout with `tunnel::MIN_ROUND`.
pub const HANDSHAKE_RETRIES: u8 = 10;

// Ensure a handshake attempt expires before the earliest passive keepalive.
const _: () = assert!(
    super::tunnel::Timing::new(HANDSHAKE_TRY_INTERVAL, HANDSHAKE_RETRIES)
        .timeout()
        .as_millis()
        < super::tunnel::KEEPALIVE_EARLIEST.as_millis()
);
/// Maximum relayed packets per second allowed per peer when acting as a relay.
pub const RELAY_MAX_PPS: u64 = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeConfig {
    pub try_interval: Duration,
    pub retries: u8,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        HandshakeConfig {
            try_interval: HANDSHAKE_TRY_INTERVAL,
            retries: HANDSHAKE_RETRIES,
        }
    }
}

impl HandshakeConfig {
    pub fn timeout(&self) -> Duration {
        super::tunnel::Timing::new(self.try_interval, self.retries).timeout()
    }
}

/// Hot-reloaded settings read on the data path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSettings {
    pub drop_local_broadcast: bool,
    pub drop_multicast: bool,
    /// Lighthouses forward for peers and do not run path-promotion probes.
    pub am_lighthouse: bool,
    /// Answer certificate requests (`lighthouse.am_lighthouse || listen.public`).
    pub public: bool,
    /// Configured lighthouses used as relays (empty on a lighthouse itself).
    pub relays: Vec<IpAddr>,
    /// Per-peer relay packet rate limit ([`RELAY_MAX_PPS`]; lowered in tests).
    pub relay_pps: u64,
    pub junk: Junk,
    /// Minimum spacing between time-based rekey attempts (longer than handshake
    /// timeout so a failed attempt finishes first).
    pub rekey_retry: Duration,
    #[cfg(test)]
    pub no_rounds: bool,
    #[cfg(test)]
    pub leads: Option<bool>,
}

impl RuntimeSettings {
    pub fn from_config(cfg: &Config) -> RuntimeSettings {
        let am_lighthouse = cfg.lighthouse.am_lighthouse;
        RuntimeSettings {
            drop_local_broadcast: cfg.tun.drop_local_broadcast,
            drop_multicast: cfg.tun.drop_multicast,
            am_lighthouse,
            public: cfg.lighthouse.am_lighthouse || cfg.listen.public,
            relays: if am_lighthouse {
                Vec::new()
            } else {
                cfg.lighthouse.hosts.clone()
            },
            relay_pps: RELAY_MAX_PPS,
            junk: Junk {
                count: cfg.obfuscation.junk_count,
                size: (
                    cfg.obfuscation.junk_size[0] as usize,
                    cfg.obfuscation.junk_size[1] as usize,
                ),
            },
            // Exceed the handshake timeout so the previous attempt has finished.
            rekey_retry: HandshakeConfig::default().timeout() + Duration::from_secs(1),
            #[cfg(test)]
            no_rounds: false,
            #[cfg(test)]
            leads: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(toml: &str) -> Config {
        Config::from_toml_str(toml).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn handshake_timeout() {
        let h = HandshakeConfig::default();
        assert_eq!(h.timeout(), Duration::from_millis(5700));
        let h = HandshakeConfig {
            try_interval: Duration::from_millis(100),
            retries: 4,
        };
        assert_eq!(h.timeout(), Duration::from_millis(250 + 250 + 300 + 400));
    }

    #[test]
    fn tun_and_listen() {
        let c = cfg(r#"
routines = 2

[tun]
dev = "clawbula1"
mtu = 1400
tx_queue = 100
unsafe_routes = [{ route = "192.168.5.0/24", via = "10.0.0.9", mtu = 1200, metric = 5 }]

[listen]
host = "::"
port = 31443
read_buffer = 1048576
"#);
        let nets = vec!["10.0.0.1/24".parse().unwrap()];
        let t = TunSettings::from_config(&c, &nets, &Overlay::new(nets.clone())).unwrap();
        assert_eq!(t.name.as_deref(), Some("clawbula1"));
        assert_eq!(t.mtu, 1400);
        assert_eq!(t.tx_queue_len, 100);
        assert_eq!(t.routines, 2);
        assert_eq!(t.unsafe_routes.len(), 1);
        assert_eq!(t.all_routes().len(), 1);
        assert!(!t.disabled);
        let l = ListenSettings::from_config(&c);
        assert_eq!(l.host, "::".parse::<IpAddr>().unwrap());
        assert_eq!(l.port, 31443);
        assert_eq!(l.batch, 64);
        assert_eq!(l.read_buffer, 1048576);
        assert_eq!(l.routines, 2);
        let d = TunSettings::from_config(&cfg(""), &nets, &Overlay::EMPTY).unwrap();
        assert_eq!(d.name, None);
        assert_eq!(d.mtu, 1300);
        assert_eq!(d.tx_queue_len, 500);
        let v6 = vec![
            "10.0.0.1/24".parse().unwrap(),
            "fd00::1/64".parse().unwrap(),
        ];
        let t = |toml: &str, n: &[IpNet]| {
            TunSettings::from_config(&cfg(toml), n, &Overlay::new(n.to_vec()))
        };
        assert!(t("[tun]\nmtu = 1280", &v6).is_ok());
        let e = t("[tun]\nmtu = 1200", &v6).unwrap_err().0;
        assert_eq!(
            e,
            "tun.mtu: must be at least 1280 with IPv6 on the tun device, got 1200"
        );
        assert!(t("[tun]\nmtu = 1200", &nets).is_ok(), "IPv4 only");
        let route6 = "[[tun.unsafe_routes]]\nroute = \"::/0\"\nvia = \"10.0.0.9\"\n";
        let e = t(&format!("[tun]\nmtu = 1200\n{route6}"), &nets)
            .unwrap_err()
            .0;
        assert!(e.contains("at least 1280"), "{e}");
        assert!(t(&format!("[tun]\nmtu = 1200\n{route6}mtu = 1400\n"), &nets).is_ok());
        let e = t(&format!("{route6}mtu = 1000\n"), &v6).unwrap_err().0;
        assert_eq!(
            e,
            "::/0: the mtu of an IPv6 route must be at least 1280, got 1000"
        );
        let e = t(
            "[tun]\nroutes = [{ mtu = 1000, route = \"fd00::/80\" }]",
            &v6,
        )
        .unwrap_err()
        .0;
        assert!(e.contains("fd00::/80"), "{e}");
        let l = ListenSettings::from_config(&cfg("[listen]\nhost = \"::ffff:1.2.3.4\""));
        assert_eq!(l.host, "1.2.3.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn runtime_and_conn_manager() {
        let r = RuntimeSettings::from_config(&cfg(
            "[lighthouse]\nhosts = [\"10.0.0.1\"]\n[static_host_map]\n\"10.0.0.1\" = [\"1.1.1.1:1\"]\n",
        ));
        assert!(!r.am_lighthouse && r.relays == ["10.0.0.1".parse::<IpAddr>().unwrap()]);
        let r = RuntimeSettings::from_config(&cfg("[lighthouse]\nam_lighthouse = true\n"));
        assert!(
            r.am_lighthouse && r.relays.is_empty(),
            "lighthouses use no relays"
        );
        let r = RuntimeSettings::from_config(&cfg(
            "[obfuscation]\njunk_count = 3\njunk_size = [10, 20]\n",
        ));
        assert_eq!((r.junk.count, r.junk.size), (3, (10, 20)));
        assert!(Config::from_toml_str("[obfuscation]\njunk_size = [20, 10]\n").is_err());
        assert!(Config::from_toml_str("[obfuscation]\njunk_count = 100\n").is_err());
    }
}
