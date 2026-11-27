//! Per-peer isolation levels configured via `[[isolation]]`.
//!
//! Each node enforces its own rules locally (lighthouses forward handshakes
//! uniformly), so a peer pair effectively gets the lower of the two levels:
//! - `None`: no tunnel; message 1 is ignored and none is initiated.
//! - `Relay`: lighthouse-relayed tunnels only; no direct candidates are sent,
//!   direct message 1 and direct data packets are dropped so the peer never
//!   learns this node's underlay address.
//! - `Direct`: unrestricted.
//!
//! Certificate requests are answered regardless of isolation level.

use crate::cert::Certificate;
use crate::config::{IsolationRule, Level};

/// Ordered isolation rules; first match wins, defaulting to `Direct`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Isolation {
    rules: Vec<IsolationRule>,
}

impl Isolation {
    pub fn new(rules: &[IsolationRule]) -> Isolation {
        Isolation {
            rules: rules.to_vec(),
        }
    }

    pub fn level(&self, cert: &Certificate) -> Level {
        self.rules
            .iter()
            .find(|r| matches(r, cert))
            .map_or(Level::Direct, |r| r.level)
    }

    /// Returns the most restrictive level across all configured rules, used
    /// before a peer's certificate is known so we never expose more than allowed.
    pub fn lowest(&self) -> Level {
        self.rules
            .iter()
            .map(|r| r.level)
            .fold(Level::Direct, Level::min)
    }
}

/// Matches a rule using firewall semantics: host by name and all rule groups
/// present in the certificate (`"any"` is a wildcard).
fn matches(r: &IsolationRule, cert: &Certificate) -> bool {
    let host = r
        .host
        .as_deref()
        .is_none_or(|h| h == "any" || h == cert.name());
    let groups = r
        .groups
        .iter()
        .all(|g| g == "any" || cert.groups().contains(g));
    host && groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn rules(toml: &str) -> Isolation {
        Isolation::new(&Config::from_toml_str(toml).unwrap().isolation)
    }

    #[test]
    fn first_match_decides() {
        use crate::cert::test_helpers::{new_test_ca, new_test_cert};
        let ca = new_test_ca(0, u64::MAX / 2, &[], &[], &[]);
        let net = ["10.0.0.9/24".parse().unwrap()];
        let cert = |name: &str, groups: &[&str]| {
            new_test_cert(&ca, name, 0, u64::MAX / 4, &net, &[], groups).cert
        };
        let i = rules(
            r#"
[[isolation]]
host = "nas"
level = "direct"
[[isolation]]
groups = ["guest"]
level = "relay"
[[isolation]]
groups = ["guest", "kid"]
level = "none"
[[isolation]]
host = "printer"
level = "none"
"#,
        );
        assert_eq!(i.level(&cert("laptop", &[])), Level::Direct);
        assert_eq!(i.level(&cert("phone", &["guest"])), Level::Relay);
        assert_eq!(
            i.level(&cert("tab", &["guest", "kid"])),
            Level::Relay,
            "the first match"
        );
        assert_eq!(i.level(&cert("nas", &["guest"])), Level::Direct);
        assert_eq!(i.level(&cert("printer", &[])), Level::None);
        assert!(Config::from_toml_str("[[isolation]]\nlevel = \"some\"\n").is_err());
    }
}
