//! Responder-side replay protection for handshake message 1 (WireGuard-style):
//! - Freshness: timestamp within `MAX_CLOCK_SKEW` of the local wall clock,
//!   bounding replays across restarts.
//! - Monotonicity: keyed by initiator static public key (preserved across
//!   certificate renewal) so older rounds and duplicates are rejected.

use std::collections::HashMap;
use std::time::Duration;

use super::MAX_CLOCK_SKEW;
use crate::crypto::dh::PublicKey;

/// Maximum tracked peer keys; evicts expired entries first, then oldest accepted.
pub const MAX_REPLAY_ENTRIES: usize = 65536;

#[derive(Debug, Clone, Copy)]
struct Entry {
    /// Timestamp of the last accepted message 1 (Unix nanoseconds).
    last: u64,
    /// Certificate expiry (Unix seconds); entry can be purged afterwards.
    expires: u64,
    /// Acceptance sequence number for LRU-like eviction.
    seq: u64,
}

/// Last accepted message 1 timestamp per initiator static public key.
#[derive(Debug, Default, Clone)]
pub struct ReplayTable {
    map: HashMap<PublicKey, Entry>,
    seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stale {
    /// Timestamp exceeds [`MAX_CLOCK_SKEW`]; carries formatted offset description.
    Skewed(String),
    /// Timestamp is older than the latest accepted message 1 for this key.
    Replayed,
}

impl ReplayTable {
    /// Checks message 1 timestamp `time` against `now_nanos` and the table.
    /// Returns `Ok(true)` for a copy of the latest accepted timestamp
    /// ([`message1`](super::tunnel::message1)), or `Ok(false)` for a strictly
    /// newer timestamp.
    pub fn judge(&self, key: &PublicKey, time: u64, now_nanos: u64) -> Result<bool, Stale> {
        let off = time.abs_diff(now_nanos);
        if off > MAX_CLOCK_SKEW.as_nanos() as u64 {
            let dir = if time < now_nanos {
                "behind"
            } else {
                "ahead of"
            };
            let off = crate::logging::Dur(Duration::from_nanos(off));
            return Err(Stale::Skewed(format!("its clock is {off} {dir} ours")));
        }
        clawbula_machines::node::replay(self.last(key), time).ok_or(Stale::Replayed)
    }

    #[cfg(test)]
    pub fn is_newer(&self, key: &PublicKey, time: u64) -> bool {
        self.map.get(key).is_none_or(|e| time > e.last)
    }

    pub fn last(&self, key: &PublicKey) -> Option<u64> {
        self.map.get(key).map(|e| e.last)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Records an accepted message 1. When the table is full, expired entries
    /// are purged first, then the least recently accepted one is evicted.
    pub fn accept(&mut self, key: &PublicKey, time: u64, expires: u64, now_secs: u64) {
        self.seq += 1;
        let seq = self.seq;
        if let Some(e) = self.map.get_mut(key) {
            e.last = e.last.max(time);
            e.expires = e.expires.max(expires);
            e.seq = seq;
            return;
        }
        if self.map.len() >= MAX_REPLAY_ENTRIES {
            self.purge(now_secs);
        }
        if self.map.len() >= MAX_REPLAY_ENTRIES
            && let Some(k) = self.map.iter().min_by_key(|(_, e)| e.seq).map(|(k, _)| *k)
        {
            self.map.remove(&k);
        }
        self.map.insert(
            *key,
            Entry {
                last: time,
                expires,
                seq,
            },
        );
    }

    pub fn purge(&mut self, now_secs: u64) {
        self.map.retain(|_, e| e.expires > now_secs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_table_is_strictly_monotonic_and_bounded() {
        let mut t = ReplayTable::default();
        let k = [1; 32];
        assert!(t.is_newer(&k, 5));
        t.accept(&k, 5, 100, 0);
        assert!(!t.is_newer(&k, 5));
        assert!(!t.is_newer(&k, 4));
        assert!(t.is_newer(&k, 6));
        t.accept(&k, 3, 100, 0);
        assert_eq!(t.last(&k), Some(5));
        assert!(t.is_newer(&[2; 32], 1));
        t.purge(100);
        assert!(t.is_empty());
        let key = |i: u64| {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&i.to_le_bytes());
            k
        };
        for i in 0..MAX_REPLAY_ENTRIES as u64 + 10 {
            t.accept(&key(i), 1, 1000, 0);
        }
        assert_eq!(t.len(), MAX_REPLAY_ENTRIES);
        assert!(t.is_newer(&key(0), 1));
        assert!(!t.is_newer(&key(MAX_REPLAY_ENTRIES as u64), 1));
    }
}
