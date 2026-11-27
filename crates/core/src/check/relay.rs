//! Relay invariant checker for two endpoints (sides 0 and 1) and a relay.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

use super::path::SIDES;
use crate::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Violation {
    /// An endpoint accepted a relayed packet from an untrusted relay or with a
    /// sender stamp that did not match the inner packet's origin.
    Authenticity { side: usize, stamp: IpAddr },
    /// The relay stamped an address other than the hop peer, forwarded without
    /// a path to `dest`, or dialed an address outside its certificate networks.
    ForeignEffect { what: &'static str, addr: IpAddr },
    /// Forwarded more than `2 * budget` packets for a sender in 1s (allowing
    /// boundary overlap of two windows), or sent two notices within `gap`.
    Traffic { sender: IpAddr },
    /// A relayed packet was not delivered in a quiescent state even though
    /// both hops were working.
    Delivery { packet: u32 },
    /// In a quiescent state, an endpoint was owed an unreachable notice, or
    /// still used the relay after hearing a fresh notice.
    Unreachability { side: usize },
}

impl Violation {
    pub fn property(&self) -> &'static str {
        match self {
            Violation::Authenticity { .. } => "authenticity",
            Violation::ForeignEffect { .. } => "no foreign effects",
            Violation::Traffic { .. } => "bounded traffic",
            Violation::Delivery { .. } => "delivery",
            Violation::Unreachability { .. } => "unreachability",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct End {
    /// True if the relay dropped a packet without sending a notice while the
    /// notice rate-limit gate was open.
    owed: bool,
    heard: Option<Instant>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Sender {
    forwards: VecDeque<Instant>,
    noticed: Option<Instant>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RelayCheck {
    ends: [End; 2],
    senders: BTreeMap<IpAddr, Sender>,
    expected: BTreeSet<u32>,
    delivered: BTreeSet<u32>,
    pub violation: Option<Violation>,
}

impl RelayCheck {
    fn violate(&mut self, v: Violation) {
        self.violation.get_or_insert(v);
    }

    fn sender(&mut self, a: IpAddr) -> &mut Sender {
        self.senders.entry(a).or_default()
    }

    /// `budget` is the maximum forwards allowed per sender per 1-second window.
    pub fn forwarded(
        &mut self,
        now: Instant,
        sender: IpAddr,
        stamp: IpAddr,
        dest: IpAddr,
        reached: bool,
        budget: u32,
    ) {
        if stamp != sender {
            self.violate(Violation::ForeignEffect {
                what: "stamp",
                addr: stamp,
            });
        }
        if !reached {
            self.violate(Violation::ForeignEffect {
                what: "forward without a path",
                addr: dest,
            });
        }
        let s = self.sender(sender);
        expire(&mut s.forwards, now);
        s.forwards.push_back(now);
        let n = s.forwards.len() as u32;
        if n > 2 * budget {
            self.violate(Violation::Traffic { sender });
        }
    }

    /// `in_networks` is true if `dest` falls within the relay's certificate networks.
    pub fn connect(&mut self, dest: IpAddr, in_networks: bool) {
        if !in_networks {
            self.violate(Violation::ForeignEffect {
                what: "handshake",
                addr: dest,
            });
        }
    }

    /// Records an unforwardable packet from `sender`. `gap` is the minimum
    /// interval between consecutive unreachable notices to the same sender.
    pub fn unforwardable(
        &mut self,
        now: Instant,
        sender: IpAddr,
        side: Option<usize>,
        noticed: bool,
        gap: Duration,
    ) {
        let s = self.sender(sender);
        let open = s.noticed.is_none_or(|t| now >= t + gap);
        if noticed {
            s.noticed = Some(now);
            if !open {
                self.violate(Violation::Traffic { sender });
            }
        } else if open && let Some(x) = side {
            self.ends[x].owed = true;
        }
    }

    /// Prunes expired facts so equivalent histories hash equally in model checking.
    pub fn tick(&mut self, now: Instant, gap: Duration, hold: Duration) {
        for s in self.senders.values_mut() {
            expire(&mut s.forwards, now);
            if s.noticed.is_some_and(|t| now >= t + gap) {
                s.noticed = None;
            }
        }
        self.senders
            .retain(|_, s| !s.forwards.is_empty() || s.noticed.is_some());
        for e in &mut self.ends {
            if e.heard.is_some_and(|t| now >= t + hold) {
                e.heard = None;
            }
        }
    }

    pub fn notice_heard(&mut self, now: Instant, x: usize) {
        let e = &mut self.ends[x];
        e.heard = Some(now);
        e.owed = false;
    }

    /// Clears prior unreachable notices after a handshake succeeds through the relay.
    pub fn reaches_again(&mut self) {
        for e in &mut self.ends {
            e.heard = None;
        }
    }

    /// Verifies that a relayed packet arrived via a trusted relay (`ours`) and
    /// its relay `stamp` matches the inner packet's `origin`.
    pub fn accepted(&mut self, x: usize, ours: bool, stamp: IpAddr, origin: IpAddr) {
        if !ours || stamp != origin {
            self.violate(Violation::Authenticity { side: x, stamp });
        }
    }

    /// Records a sent packet; when `judged` is true (both hops healthy, no
    /// disturbance), delivery is required.
    pub fn sent(&mut self, id: u32, judged: bool) {
        if judged {
            self.expected.insert(id);
        }
    }

    pub fn delivered(&mut self, id: u32) {
        self.delivered.insert(id);
    }

    pub fn delivery(&mut self) {
        if let Some(&packet) = self.expected.iter().find(|p| !self.delivered.contains(p)) {
            self.violate(Violation::Delivery { packet });
        }
    }

    /// Quiescent check: no judged endpoint is owed a notice, and none continues
    /// using the relay within `hold` after hearing a notice.
    pub fn unreachability(
        &mut self,
        now: Instant,
        hold: Duration,
        on_relay: [bool; 2],
        judged: [bool; 2],
    ) {
        for x in SIDES {
            let e = &self.ends[x];
            let fresh = e.heard.is_some_and(|t| now < t + hold);
            if judged[x] && (e.owed || (fresh && on_relay[x])) {
                self.violate(Violation::Unreachability { side: x });
                return;
            }
        }
    }
}

/// Drops the forwards older than a second.
fn expire(forwards: &mut std::collections::VecDeque<Instant>, now: Instant) {
    while forwards
        .front()
        .is_some_and(|t| *t + Duration::from_secs(1) <= now)
    {
        forwards.pop_front();
    }
}
