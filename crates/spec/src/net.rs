//! Underlay network model: addresses, NAT routers, and packet delivery.
//!
//! Models two members (`A`, `B`) and a public hub. Each member is either on the
//! public internet (LAN 0) or on one of [`LANS`] private LANs behind a NAT
//! router. Members on the same LAN reach each other's private addresses
//! directly; routers do not hairpin.
//!
//! NAT routers map outbound flows to public addresses: cone routers allocate
//! one mapping per member, while symmetric and loose routers allocate one per
//! (member, destination). Cone and symmetric routers filter inbound packets by
//! previously contacted destinations.
//!
//! Public members may also have a second address (multi-homed), crossed routing
//! between addresses, or silent rehoming ([`Net::rehome`]) where outbound
//! traffic switches to the second address without notifying the member.

use crate::{A, B, Set, bit};

/// Underlay address (IP:port) in `0..32`; `0` means no address.
pub type Addr = u8;

pub const NO_ADDR: Addr = 0;
pub const HUB: Addr = 1;
/// Off-path injector address used to race copies of member packets.
pub const INJECTOR: Addr = 30;
/// Number of private LANs, each behind its own NAT router.
pub const LANS: usize = 3;
/// Maximum NAT mapping slots per router.
pub const MAPS: usize = 6;

/// Member's primary public address (`2` or `3`).
pub const fn public(m: usize) -> Addr {
    2 + m as Addr
}

/// Member's private address on `lan` (`1..=LANS`): `4..=9`.
pub const fn private(m: usize, lan: u8) -> Addr {
    4 + 2 * (lan - 1) + m as Addr
}

/// Member's secondary public address (`28` or `29`).
pub const fn public2(m: usize) -> Addr {
    28 + m as Addr
}

/// Mapped public address for slot `j` on `lan`'s router (`10..=27`).
pub const fn mapped(lan: u8, j: usize) -> Addr {
    10 + MAPS as Addr * (lan - 1) + j as Addr
}

pub fn lan_of_private(a: Addr) -> Option<u8> {
    (4..=9).contains(&a).then(|| (a - 4) / 2 + 1)
}

/// Returns `(lan, slot)` for a NAT-mapped address.
pub fn mapping_of(a: Addr) -> Option<(u8, usize)> {
    (10..10 + (LANS * MAPS) as Addr).contains(&a).then(|| {
        (
            (a - 10) / MAPS as Addr + 1,
            ((a - 10) % MAPS as Addr) as usize,
        )
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Nat {
    /// One mapping per member; filters inbound traffic to contacted destinations.
    Cone,
    /// One mapping per (member, destination); filters inbound to that destination.
    Symmetric,
    /// One mapping per (member, destination); allows inbound traffic from any source.
    Loose,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Mapping {
    /// Owning member index, or `None` if free.
    pub inside: Option<u8>,
    /// Target destination for symmetric/loose NAT, or `NO_ADDR` for cone NAT.
    pub dst: Addr,
    /// Bitset of remote addresses permitted inbound through this mapping.
    pub allowed: Set,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Router {
    pub nat: Nat,
    pub maps: [Mapping; MAPS],
}

impl Router {
    pub fn new(nat: Nat) -> Router {
        Router {
            nat,
            maps: [Mapping::default(); MAPS],
        }
    }
}

/// Delivery target for a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    Hub,
    Member(usize),
}

/// Underlay topology and dynamic routing/NAT state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Net {
    /// Each member's LAN (`0` = public internet).
    pub lan: [u8; 2],
    pub routers: [Router; LANS],
    /// Whether a public member has a second public address.
    pub multi: [bool; 2],
    /// Whether outbound traffic silently switched to the second address.
    pub rehomed: [bool; 2],
    /// Whether routes to the peer's two public addresses use crossed source addresses.
    pub crossed: [bool; 2],
    /// Whether inbound non-hub packets are dropped by a firewall (one-way outbound paths).
    pub deaf: [bool; 2],
}

impl Net {
    pub fn local(&self, m: usize) -> Addr {
        match self.lan[m] {
            0 => public(m),
            l => private(m, l),
        }
    }

    pub fn local2(&self, m: usize) -> Addr {
        if self.lan[m] == 0 && self.multi[m] {
            public2(m)
        } else {
            crate::net::NO_ADDR
        }
    }

    /// Switches member `m` to send exclusively from its second address.
    pub fn rehome(&mut self, m: usize) {
        self.rehomed[m] = true;
    }

    /// Computes the external source address for a datagram from `m` to `dst`,
    /// creating or updating a NAT mapping if needed. Returns `None` on hairpin
    /// or router table exhaustion.
    pub fn egress(&mut self, m: usize, dst: Addr) -> Option<Addr> {
        let lan = self.lan[m];
        if lan == 0 {
            let to_second = dst == public2(1 - m);
            let second = self.multi[m] && (self.rehomed[m] || to_second != self.crossed[m]);
            return Some(if second { public2(m) } else { public(m) });
        }
        if lan_of_private(dst) == Some(lan) {
            return Some(private(m, lan));
        }
        if mapping_of(dst).is_some_and(|(l, _)| l == lan) {
            return None;
        }
        let r = &mut self.routers[lan as usize - 1];
        let key = match r.nat {
            Nat::Cone => crate::net::NO_ADDR,
            Nat::Symmetric | Nat::Loose => dst,
        };
        let j = match r
            .maps
            .iter()
            .position(|x| x.inside == Some(m as u8) && x.dst == key)
        {
            Some(j) => j,
            None => {
                let j = r.maps.iter().position(|x| x.inside.is_none())?;
                r.maps[j] = Mapping {
                    inside: Some(m as u8),
                    dst: key,
                    allowed: 0,
                };
                j
            }
        };
        r.maps[j].allowed |= bit(dst);
        Some(mapped(lan, j))
    }

    /// Returns the recipient of a datagram from `src` to `dst`, if delivered.
    pub fn ingress(&self, src: Addr, dst: Addr) -> Option<Reach> {
        if dst == HUB {
            return Some(Reach::Hub);
        }
        if dst == INJECTOR {
            return None;
        }
        let r = self.ingress_open(src, dst);
        match r {
            Some(Reach::Member(m)) if self.deaf[m] && src != HUB => None,
            r => r,
        }
    }

    fn ingress_open(&self, src: Addr, dst: Addr) -> Option<Reach> {
        for m in [A, B] {
            if self.lan[m] == 0 && (dst == public(m) || (self.multi[m] && dst == public2(m))) {
                return Some(Reach::Member(m));
            }
            if self.lan[m] != 0
                && dst == private(m, self.lan[m])
                && lan_of_private(src) == Some(self.lan[m])
            {
                return Some(Reach::Member(m));
            }
        }
        // Skip NAT lookup if neither member is behind a router.
        if self.lan == [0, 0] {
            return None;
        }
        let (lan, j) = mapping_of(dst)?;
        let router = &self.routers[lan as usize - 1];
        let x = router.maps[j];
        let lets_in = x.allowed & bit(src) != 0 || router.nat == Nat::Loose;
        match x.inside {
            Some(m) if self.lan[m as usize] == lan && lets_in => Some(Reach::Member(m as usize)),
            _ => None,
        }
    }

    /// Moves member `m` to LAN `to`, clearing its old NAT mappings.
    pub fn moved(&mut self, m: usize, to: u8) {
        let from = self.lan[m];
        if from != 0 {
            for x in &mut self.routers[from as usize - 1].maps {
                if x.inside == Some(m as u8) {
                    *x = Mapping::default();
                }
            }
        }
        self.lan[m] = to;
    }

    /// Expires all NAT mappings and inbound filters except those to the hub.
    pub fn forget_holes(&mut self) {
        for r in &mut self.routers {
            for x in &mut r.maps {
                if x.dst != HUB && x.dst != NO_ADDR {
                    *x = Mapping::default();
                }
                x.allowed &= bit(HUB);
            }
        }
    }

    /// Returns whether a packet from `m` to `a` reaches the peer.
    pub fn reaches(&self, m: usize, a: Addr) -> bool {
        let mut n = *self;
        n.egress(m, a)
            .is_some_and(|src| n.ingress(src, a) == Some(Reach::Member(1 - m)))
    }

    /// Returns whether `m -> a` works symmetrically: `m`'s packet reaches the
    /// peer and the peer's reply returns to `m` from exact source `a`.
    pub fn works(&self, m: usize, a: Addr) -> bool {
        let mut n = *self;
        let Some(src) = n.egress(m, a) else {
            return false;
        };
        if n.ingress(src, a) != Some(Reach::Member(1 - m)) {
            return false;
        }
        let Some(back) = n.egress(1 - m, src) else {
            return false;
        };
        back == a && n.ingress(back, src) == Some(Reach::Member(m))
    }

    /// Returns the source address [`Net::egress`] would choose for `m -> dst`
    /// without mutating router tables.
    pub fn face(&self, m: usize, dst: Addr) -> Option<Addr> {
        let lan = self.lan[m];
        if lan == 0 {
            let to_second = dst == public2(1 - m);
            let second = self.multi[m] && (self.rehomed[m] || to_second != self.crossed[m]);
            return Some(if second { public2(m) } else { public(m) });
        }
        if lan_of_private(dst) == Some(lan) {
            return Some(private(m, lan));
        }
        if mapping_of(dst).is_some_and(|(l, _)| l == lan) {
            return None;
        }
        let r = &self.routers[usize::from(lan) - 1];
        let key = match r.nat {
            Nat::Cone => NO_ADDR,
            Nat::Symmetric | Nat::Loose => dst,
        };
        let (mut found, mut free) = (None, None);
        let mut j = MAPS;
        while j > 0 {
            j -= 1;
            let x = r.maps[j];
            if x.inside == Some(m as u8) && x.dst == key {
                found = Some(j);
            }
            if x.inside.is_none() {
                free = Some(j);
            }
        }
        found.or(free).map(|j| mapped(lan, j))
    }

    /// Computes the `(reaches, works)` address bitsets for `m` directly from
    /// the router mappings (proved equivalent to [`Net::reaches`] and
    /// [`Net::works`] in `recovery::proofs::reach_sets`).
    pub fn reach_sets(&self, m: usize) -> (Set, Set) {
        let p = 1 - m;
        let (mut reaches, mut works) = (0, 0);
        let mut take = |a: Addr, r: bool, w: bool| {
            if r && !self.deaf[p] {
                reaches |= bit(a);
                if w && !self.deaf[m] {
                    works |= bit(a);
                }
            }
        };
        let lan = self.lan[p];
        if lan == 0 {
            let mut public_one = |a: Addr| {
                let src = self.face(m, a);
                let back = src.and_then(|src| self.face(p, src));
                take(a, src.is_some(), back == Some(a));
            };
            public_one(public(p));
            if self.multi[p] {
                public_one(public2(p));
            }
            return (reaches, works);
        }
        let on_link = self.lan[m] == lan;
        take(private(p, lan), on_link, true);
        let r = &self.routers[usize::from(lan) - 1];
        let mut j = 0;
        while j < MAPS {
            let x = r.maps[j];
            if x.inside == Some(p as u8) && !on_link {
                let a = mapped(lan, j);
                if let Some(src) = self.face(m, a) {
                    let lets_in = x.allowed & bit(src) != 0 || r.nat == Nat::Loose;
                    let key = if r.nat == Nat::Cone { NO_ADDR } else { src };
                    take(a, lets_in, x.dst == key);
                }
            }
            j += 1;
        }
        (reaches, works)
    }

    pub fn on_link(&self, m: usize, a: Addr) -> bool {
        self.lan[m] != 0 && lan_of_private(a) == Some(self.lan[m])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reach_sets_agree() {
        let mut z = 1u64;
        let mut r = |k: u64| {
            z = z
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (z >> 33) % k
        };
        let kinds = [Nat::Cone, Nat::Symmetric, Nat::Loose];
        let mut checked = 0;
        for _ in 0..20_000 {
            let mut net = Net {
                lan: [r(4) as u8, r(4) as u8],
                routers: [0, 1, 2].map(|_| Router::new(kinds[r(3) as usize])),
                multi: [r(3) == 0, r(3) == 0],
                rehomed: [r(4) == 0, r(4) == 0],
                crossed: [r(4) == 0, r(4) == 0],
                deaf: [r(6) == 0, r(6) == 0],
            };
            for _ in 0..r(12) {
                let _ = net.egress(r(2) as usize, r(32) as Addr);
                if r(8) == 0 {
                    net.forget_holes();
                }
            }
            for m in [A, B] {
                let (re, wo) = net.reach_sets(m);
                for a in 0..32 {
                    assert_eq!(
                        net.reaches(m, a),
                        re & bit(a) != 0,
                        "reaches {m} {a} {net:?}"
                    );
                    assert_eq!(net.works(m, a), wo & bit(a) != 0, "works {m} {a} {net:?}");
                    checked += 1;
                }
            }
        }
        assert!(checked > 0);
    }
}
