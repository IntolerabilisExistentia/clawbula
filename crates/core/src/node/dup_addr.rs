//! Duplicate overlay address detection and lighthouse address protection.
//!
//! When two certificates with different public keys claim the same overlay
//! address, the conflict is logged and counted without altering routing.
//! Sessions are compared by public key so rekeys with the same key are ignored.
//!
//! Lighthouse addresses are additionally protected: a handshake from another
//! key claiming a lighthouse address held by a live session is refused
//! ([`holds_address`]). A rekeyed lighthouse can take over once its old
//! session is dead or expired.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use super::hostmap::Tables;
use super::relay::Via;
use super::session::Session;
use super::{Control, Node, inc};
use crate::cert::CachedCertificate;
use crate::lighthouse::Lighthouse;
use crate::time::Instant;

/// Minimum interval between duplicate-address warnings for the same address.
pub const DUPLICATE_ADDR_WARN_INTERVAL: Duration = Duration::from_secs(60);

/// Maximum addresses tracked for warning rate-limiting; beyond this limit,
/// warnings for new addresses are suppressed until older entries expire
/// (counters are still incremented).
const MAX_TRACKED: usize = 1024;

#[derive(Debug, Default)]
pub(crate) struct DupAddrWarnings {
    last: HashMap<IpAddr, Instant>,
}

impl DupAddrWarnings {
    fn allow(&mut self, addr: IpAddr, now: Instant) -> bool {
        let fresh = |t: &Instant| now.saturating_duration_since(*t) < DUPLICATE_ADDR_WARN_INTERVAL;
        if self.last.get(&addr).is_some_and(fresh) {
            return false;
        }
        if self.last.len() >= MAX_TRACKED && !self.last.contains_key(&addr) {
            self.last.retain(|_, t| fresh(t));
            if self.last.len() >= MAX_TRACKED {
                return false;
            }
        }
        self.last.insert(addr, now);
        true
    }
}

/// Returns true if `h` is confirmed, unexpired, and not dead, so another key
/// cannot claim its lighthouse address.
fn holds_address(h: &Session, now: Instant) -> bool {
    h.usable() && !h.expired(now) && !h.timers.is_dead(now)
}

impl Node {
    /// Returns true (and logs/counts) if `peer` claims a lighthouse address
    /// already held by a live session with a different public key.
    pub(crate) fn lighthouse_impostor(
        &self,
        ctl: &mut Control,
        peer: &CachedCertificate,
        vpn_addrs: &[IpAddr],
        from: Via<'_>,
        now: Instant,
    ) -> bool {
        let key = peer.certificate.public_key();
        let Some((addr, held)) =
            self.lighthouse_held_by_other_key(&ctl.lighthouse, key, vpn_addrs, now)
        else {
            return false;
        };
        self.refuse_lighthouse_impostor(
            &mut ctl.lh_impostor_warnings,
            peer,
            addr,
            &held,
            from,
            now,
        );
        true
    }

    /// Finds any configured lighthouse address in `vpn_addrs` currently held
    /// ([`holds_address`]) by a session with a different public key.
    /// Acquires the hostmap read lock.
    fn lighthouse_held_by_other_key(
        &self,
        lighthouse: &Lighthouse,
        key: &[u8],
        vpn_addrs: &[IpAddr],
        now: Instant,
    ) -> Option<(IpAddr, Arc<Session>)> {
        if !lighthouse.is_any_lighthouse_addr(vpn_addrs) {
            return None;
        }
        let t = self.hostmap.read();
        vpn_addrs
            .iter()
            .copied()
            .filter(|a| lighthouse.is_lighthouse_addr(*a))
            .find_map(|addr| {
                t.host_list(addr)
                    .into_iter()
                    .find(|h| {
                        h.cs.peer_cert.certificate.public_key() != key && holds_address(h, now)
                    })
                    .map(|h| (addr, h))
            })
    }

    fn refuse_lighthouse_impostor(
        &self,
        warnings: &mut DupAddrWarnings,
        peer: &CachedCertificate,
        addr: IpAddr,
        held: &Session,
        from: Via<'_>,
        now: Instant,
    ) {
        inc(&self.stats.lighthouse_impostors_refused);
        if !warnings.allow(addr, now) {
            return;
        }
        let o = &held.cs.peer_cert;
        tracing::warn!(
            vpn_addr = %addr,
            %from,
            cert_name = peer.certificate.name(),
            fingerprint = %peer.fingerprint,
            lighthouse = %held.peer(),
            lighthouse_fingerprint = %o.fingerprint,
            "handshake refused: a certificate with another key claims the address of a lighthouse we have a live tunnel with"
        );
    }

    /// Counts and rate-limit logs every overlay address of `hi` that is also
    /// held by an unexpired session with a different public key.
    pub(crate) fn check_duplicate_addrs(
        &self,
        ctl: &mut Control,
        t: &Tables,
        hi: &Session,
        now: Instant,
    ) {
        let cert = &hi.cs.peer_cert;
        let key = cert.certificate.public_key();
        for &addr in &hi.vpn_addrs {
            let Some(other) = t
                .host_list(addr)
                .into_iter()
                .find(|h| !h.expired(now) && h.cs.peer_cert.certificate.public_key() != key)
            else {
                continue;
            };
            inc(&self.stats.duplicate_vpn_addrs);
            if !ctl.dup_addr_warnings.allow(addr, now) {
                continue;
            }
            let o = &other.cs.peer_cert;
            tracing::warn!(
                vpn_addr = %addr,
                cert_name = cert.certificate.name(),
                fingerprint = %cert.fingerprint,
                other_cert_name = o.certificate.name(),
                other_fingerprint = %o.fingerprint,
                "two certificates with different keys claim the same overlay address"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_per_address() {
        let mut w = DupAddrWarnings::default();
        let t0 = Instant::now();
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(w.allow(a, t0));
        assert!(!w.allow(a, t0 + Duration::from_secs(59)));
        assert!(w.allow(b, t0 + Duration::from_secs(1)));
        assert!(w.allow(a, t0 + DUPLICATE_ADDR_WARN_INTERVAL));
    }

    #[test]
    fn bounded() {
        let mut w = DupAddrWarnings::default();
        let t0 = Instant::now();
        for i in 0..MAX_TRACKED as u32 {
            assert!(w.allow(IpAddr::from(i.to_be_bytes()), t0));
        }
        let extra: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(!w.allow(extra, t0));
        assert!(w.allow(extra, t0 + DUPLICATE_ADDR_WARN_INTERVAL));
        assert!(w.last.len() <= MAX_TRACKED);
    }
}
