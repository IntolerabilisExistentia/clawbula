//! Peer isolation policy (`[[isolation]]`).
//!
//! Each node chooses an isolation level for a peer independently, so the
//! effective level between a pair is the lower of the two.

/// Traffic isolation level for a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "lowercase")
)]
pub enum Level {
    /// Reject all traffic and handshakes.
    None,
    /// Allow traffic only through relays; never disclose local addresses.
    Relay,
    /// Allow direct and relayed traffic over the best permitted path.
    Direct,
}

/// Returns whether packets (including handshakes) from a peer at `level` are
/// accepted when received `relayed` or directly.
pub fn takes(level: Level, relayed: bool) -> bool {
    match level {
        Level::None => false,
        Level::Relay => relayed,
        Level::Direct => true,
    }
}

/// Returns whether address candidates are exchanged with a peer at `level`
/// (in handshakes and punch requests).
pub fn shares_candidates(level: Level) -> bool {
    level == Level::Direct
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        assert!(!takes(Level::None, true));
        assert!(!takes(Level::Relay, false) && takes(Level::Relay, true));
        assert!(takes(Level::Direct, false) && takes(Level::Direct, true));
        assert!(!shares_candidates(Level::Relay) && shares_candidates(Level::Direct));
    }
}
