//! Verified peer certificate cache keyed by VPN address.
//!
//! Supplies the peer's static public key for IK handshakes and retains the full
//! certificate for identity checks. Certificates come from completed handshakes
//! (proven) or certificate-request replies (offered; only accepted for unknown
//! or doubted entries).
//!
//! When a handshake attempt gives up, [`KeyCache::doubt`] marks the key as
//! doubted rather than evicting it (unless a newer key was learned during the
//! attempt). Subsequent attempts send both message 1 and a certificate request
//! until a handshake proves the key or a reply confirms/replaces it, avoiding
//! an extra round trip under packet loss and keeping non-public peers reachable.

use std::collections::HashMap;
use std::net::IpAddr;

use super::conn_state::Peer;
use crate::crypto::dh::{PublicKey, key_from_slice};
use crate::time::Instant;

/// Maximum cached addresses; evicts an arbitrary entry when full
/// (~1 KiB per parsed certificate, ~16 MiB upper bound).
pub const MAX_KEYS: usize = 16384;

#[derive(Debug, Clone)]
struct Entry {
    cert: Peer,
    key: PublicKey,
    learned: Instant,
    /// Set when an attempt using this key timed out without confirmation.
    doubted: bool,
}

#[derive(Debug, Default, Clone)]
pub struct KeyCache {
    map: HashMap<IpAddr, Entry>,
}

impl KeyCache {
    /// Returns the static public key for `vpn` if present and unexpired.
    pub fn get(&self, vpn: IpAddr, now_secs: u64) -> Option<PublicKey> {
        self.cert(vpn, now_secs).map(|_| self.map[&vpn].key)
    }

    pub fn doubted(&self, vpn: IpAddr) -> bool {
        self.map.get(&vpn).is_some_and(|e| e.doubted)
    }

    /// Returns the cached certificate for `vpn` if present and unexpired.
    pub fn cert(&self, vpn: IpAddr, now_secs: u64) -> Option<&Peer> {
        self.map
            .get(&vpn)
            .map(|e| &e.cert)
            .filter(|c| c.certificate.not_after() > now_secs)
    }

    /// Records a certificate proven by a handshake for all of its addresses.
    pub fn proven(&mut self, cert: &Peer, now: Instant) {
        self.insert(cert, now, true);
    }

    /// Records a certificate from a cert-request reply for unknown or doubted
    /// addresses and clears doubt. Returns true if any address got a new key.
    pub fn offered(&mut self, cert: &Peer, now: Instant) -> bool {
        self.insert(cert, now, false)
    }

    fn insert(&mut self, cert: &Peer, now: Instant, proven: bool) -> bool {
        let Some(key) = key_from_slice(cert.certificate.public_key()) else {
            return false;
        };
        let mut new = false;
        for vpn in cert.certificate.networks().iter().map(|n| n.addr()) {
            let entry = Entry {
                cert: cert.clone(),
                key,
                learned: now,
                doubted: false,
            };
            match self.map.get_mut(&vpn) {
                // Same key: refresh with the newer certificate and clear doubt.
                Some(e) if e.key == key => *e = entry,
                Some(e) if proven || e.doubted => {
                    *e = entry;
                    new = true;
                }
                Some(_) => {}
                None => {
                    if self.map.len() >= MAX_KEYS
                        && let Some(a) = self.map.keys().next().copied()
                    {
                        self.map.remove(&a);
                    }
                    self.map.insert(vpn, entry);
                    new = true;
                }
            }
        }
        new
    }

    /// Copies missing entries from a previous node's cache on reload.
    pub fn inherit(&mut self, old: &KeyCache) {
        for (vpn, e) in &old.map {
            self.map.entry(*vpn).or_insert_with(|| e.clone());
        }
    }

    /// Marks the key for `vpn` as doubted if it was learned at or before `started`.
    pub fn doubt(&mut self, vpn: IpAddr, started: Instant) {
        if let Some(e) = self.map.get_mut(&vpn).filter(|e| e.learned <= started) {
            e.doubted = true;
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::test_helpers::{new_test_ca, new_test_cert};
    use std::sync::Arc;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn cert(nets: &[&str], not_after: u64) -> Peer {
        let ca = new_test_ca(0, u64::MAX / 2, &[], &[], &[]);
        let nets: Vec<_> = nets.iter().map(|n| n.parse().unwrap()).collect();
        let h = new_test_cert(&ca, "h", 0, not_after, &nets, &[], &[]);
        let mut pool = crate::cert::CaPool::new();
        pool.add_ca(ca.cert.clone(), 1).unwrap();
        Arc::new(pool.verify_certificate(1, h.cert).unwrap())
    }

    fn key(c: &Peer) -> PublicKey {
        c.certificate.public_key().try_into().unwrap()
    }

    #[test]
    fn sources_and_precedence() {
        let t0 = Instant::now();
        let mut c = KeyCache::default();
        let (a, b) = (ip("10.0.0.1"), ip("10.0.0.2"));
        let (c1, c2, c3) = (
            cert(&["10.0.0.1/24"], 100),
            cert(&["10.0.0.1/24"], 200),
            cert(&["10.0.0.1/24", "10.0.0.2/24"], 300),
        );
        assert!(c.offered(&c1, t0));
        assert_eq!(c.get(a, 50), Some(key(&c1)));
        assert_eq!(c.cert(a, 50).unwrap().fingerprint, c1.fingerprint);
        assert_eq!(c.get(a, 100), None, "expired");
        assert!(!c.offered(&c2, t0));
        assert_eq!(c.get(a, 50), Some(key(&c1)));
        c.proven(&c3, t0);
        assert_eq!(c.get(a, 250), Some(key(&c3)));
        assert_eq!(c.get(b, 250), Some(key(&c3)));
        let mut n = KeyCache::default();
        n.inherit(&c);
        assert_eq!(n.get(a, 50), Some(key(&c3)));
        assert_eq!(n.get(b, 50), Some(key(&c3)));
    }

    #[test]
    fn a_doubted_key_is_kept_until_settled() {
        let t0 = Instant::now();
        let mut c = KeyCache::default();
        let a = ip("10.0.0.1");
        let (c1, c2) = (cert(&["10.0.0.1/24"], 100), cert(&["10.0.0.1/24"], 100));
        c.proven(&c1, t0);
        c.doubt(a, t0);
        assert!(c.doubted(a));
        assert_eq!(c.get(a, 50), Some(key(&c1)), "kept");
        assert!(!c.offered(&c1, t0));
        assert!(!c.doubted(a));
        assert!(!c.offered(&c2, t0));
        assert_eq!(c.get(a, 50), Some(key(&c1)));
        c.doubt(a, t0);
        assert!(c.offered(&c2, t0));
        assert_eq!(c.get(a, 50), Some(key(&c2)));
        assert!(!c.doubted(a));
        assert!(!c.offered(&c1, t0));
        c.doubt(a, t0);
        c.proven(&c2, t0);
        assert!(!c.doubted(a));
        c.doubt(a, t0 - std::time::Duration::from_secs(1));
        assert!(!c.doubted(a));
        c.doubt(ip("10.0.0.9"), t0);
        assert!(!c.doubted(ip("10.0.0.9")));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn bounded() {
        let t0 = Instant::now();
        let mut c = KeyCache::default();
        let one = cert(&["10.0.0.1/8"], 100);
        let entry = Entry {
            cert: one.clone(),
            key: key(&one),
            learned: t0,
            doubted: false,
        };
        for i in 0..MAX_KEYS as u32 {
            c.map.insert(IpAddr::from(i.to_be_bytes()), entry.clone());
        }
        assert!(c.offered(&cert(&["10.200.0.1/8"], 100), t0));
        assert_eq!(c.len(), MAX_KEYS);
        assert!(c.get(ip("10.200.0.1"), 50).is_some());
    }
}
