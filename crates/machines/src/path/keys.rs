//! Path classification and ranking keys.
//!
//! Paths are ranked by [`Class`] first, then IPv6 over IPv4. Because only the
//! leader initiates upward moves (`route`), the leader's local classification
//! determines the pair's active path.

use core::net::{IpAddr, SocketAddr};

use ipnet::IpNet;

use crate::types::Types;

use super::*;

/// Path quality tier ordered from worst to best.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Class {
    Relay = 0,
    Public = 1,
    Private = 2,
    OnLink = 3,
}

impl Class {
    pub fn byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(b: u8) -> Option<Class> {
        Some(match b {
            0 => Class::Relay,
            1 => Class::Public,
            2 => Class::Private,
            3 => Class::OnLink,
            _ => return None,
        })
    }
}

impl core::fmt::Display for Class {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Class::Relay => "relay",
            Class::Public => "public",
            Class::Private => "private",
            Class::OnLink => "on-link",
        })
    }
}

/// Path ranking key: `(Class, is_ipv6)`. Higher is better; `None` (no path)
/// sorts below all keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key(pub Class, pub bool);

/// Ranking key for relayed paths (below every direct path).
pub const RELAY_KEY: Key = Key(Class::Relay, false);

/// Returns whether `ip` is usable as a path candidate (excludes loopback,
/// link-local, multicast, broadcast, and unspecified addresses).
pub fn usable_candidate(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            !(a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_unspecified())
        }
        IpAddr::V6(a) => {
            !(a.is_loopback()
                || a.is_unicast_link_local()
                || a.is_multicast()
                || a.is_unspecified())
        }
    }
}

/// Returns whether `addr` is canonical IPv6 (IPv4-mapped addresses return false).
pub fn is_v6(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_ipv6()
}

/// Classifies a direct peer address: `OnLink` if contained in `local_nets`,
/// `Private` if non-global (RFC 1918, CGNAT `100.64.0.0/10`, IPv6 ULA),
/// otherwise `Public`.
pub fn class_of(addr: SocketAddr, local_nets: &[IpNet]) -> Class {
    let ip = addr.ip().to_canonical();
    if local_nets.iter().any(|n| n.contains(&ip)) {
        Class::OnLink
    } else if !is_global(ip) {
        Class::Private
    } else {
        Class::Public
    }
}

/// Returns whether `ip` is globally routable (excludes RFC 1918, `100.64/10`, and ULA).
pub(crate) fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(a) => (a.segments()[0] & 0xfe00) != 0xfc00,
    }
}

impl<T: Types> PeerPath<T> {
    pub(super) fn key_of(&self, r: Remote<T::Addr>, v: &impl View<T>) -> Option<Key> {
        match r {
            Remote::None => None,
            Remote::Relay => Some(RELAY_KEY),
            Remote::Direct(a) => Some(Key(v.class(a), v.v6(a))),
        }
    }

    pub fn key(&self, v: &impl View<T>) -> Option<Key> {
        self.key_of(self.route.remote, v)
    }

    pub fn class(&self, v: &impl View<T>) -> Option<Class> {
        self.key(v).map(|k| k.0)
    }
}
