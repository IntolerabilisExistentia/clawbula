//! Stateless lighthouse relay forwarding. Every lighthouse forwards, and each
//! node's configured lighthouses act as its relays.
//!
//! A relay hop is a normal tunnel session carrying an end-to-end session packet
//! prefixed with the peer's 16-byte overlay address (IPv4-mapped for IPv4):
//!
//! ```text
//! A -> R: | hop idx | hop ctr | enc(0x04 | B (16) | inner session packet) | hop tag |
//! R -> B: | hop idx | hop ctr | enc(0x04 | A (16) | inner session packet) | hop tag |
//! ```
//!
//! On ingress the address names the destination; the relay overwrites it with
//! the authenticated sender address from the incoming session and re-encrypts
//! in place for the destination hop, keeping no per-pair state.
//!
//! Forwarding rules ([`forward`], [`accept`], [`pick`]) are pure functions
//! model-checked by `crates/model`. [`super::HEADROOM`] and [`super::TAILROOM`]
//! reserve space for the fixed-size hop header, prefix, and tag so every hop
//! operates in place.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::Guard;

use super::hostmap::HostMap;
use super::path::Snapshot;
use super::send::Msg;
use super::session::Session;
use super::worker::{GenCache, HostCache};
use super::{Control, Node, Transmit, inc};
use crate::codec::{decode_relay_control, encode_relay_control};
use crate::crypto::TAG_LEN;
use crate::obfs::FRESH_FLOW_AFTER;
use crate::time::{Instant, Now};
use crate::wire::{self, HEADER_LEN, Inner};

/// Backoff duration after a relay reports a destination unreachable.
pub const HOLD: Duration = Duration::from_secs(5);
pub const NOTICE_GAP: Duration = Duration::from_millis(250);
pub const CONNECTS_PER_SEC: usize = 4;
pub const MAX_CONNECT_QUEUE: usize = 64;

/// Fault-injection mutants used by `crates/model`; always false in production.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mutant {
    StampDestination,
    NoNetworkCheck,
    ForwardWithoutPath,
    NoBudget,
    NoNotice,
    NoNoticeGate,
    AnyRelay,
    NoStampCheck,
    NoHold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reach {
    Missing,
    /// Session exists but has no direct remote.
    NoPath,
    Direct,
}

pub trait ForwardView {
    fn am_relay(&self) -> bool;
    fn is_me(&self, addr: IpAddr) -> bool;
    fn in_networks(&self, addr: IpAddr) -> bool;
    fn reach(&self, addr: IpAddr) -> Reach;
    /// Consumes one packet from the sender's relay budget; returns false if exhausted.
    fn budget(&self) -> bool;
    fn mutant(&self, _m: Mutant) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Forward {
    Send {
        stamp: IpAddr,
    },
    Drop(&'static str),
    /// Drop and notify sender; if `connect` is true, initiate a handshake to the destination.
    Unreachable {
        connect: bool,
    },
}

/// Evaluates relay forwarding rules for a packet from `sender` to `dest`.
#[inline]
pub fn forward(v: &impl ForwardView, sender: &[IpAddr], dest: IpAddr) -> Forward {
    if !v.am_relay() {
        return Forward::Drop("not a relay");
    }
    if (!v.in_networks(dest) && !v.mutant(Mutant::NoNetworkCheck))
        || v.is_me(dest)
        || sender.contains(&dest)
    {
        return Forward::Drop("not a destination");
    }
    match v.reach(dest) {
        Reach::Direct => {}
        Reach::NoPath if v.mutant(Mutant::ForwardWithoutPath) => {}
        Reach::NoPath => return Forward::Unreachable { connect: false },
        Reach::Missing => return Forward::Unreachable { connect: true },
    }
    if !v.budget() && !v.mutant(Mutant::NoBudget) {
        return Forward::Drop("over the sender's budget");
    }
    let stamp = if v.mutant(Mutant::StampDestination) {
        dest
    } else {
        sender[0]
    };
    Forward::Send { stamp }
}

/// Returns whether to emit an unreachable notice (gated per sender).
#[inline]
pub fn notice(gate_open: bool, m: impl Fn(Mutant) -> bool) -> bool {
    !m(Mutant::NoNotice) && (gate_open || m(Mutant::NoNoticeGate))
}

/// Evaluates receiver-side acceptance of a relayed packet after inner AEAD
/// authentication, verifying the relay is trusted and its stamped sender matches.
#[inline]
pub fn accept(
    own: bool,
    ours_for_peer: bool,
    stamp: IpAddr,
    peer_addrs: &[IpAddr],
    m: impl Fn(Mutant) -> bool,
) -> bool {
    (own || ours_for_peer || m(Mutant::AnyRelay))
        && (peer_addrs.contains(&stamp) || m(Mutant::NoStampCheck))
}

/// Selects the first usable relay in `relays` that is not held back at `now`.
#[inline]
pub fn pick(
    relays: &[IpAddr],
    held_until: impl Fn(IpAddr) -> Option<Instant>,
    now: Instant,
    mut usable: impl FnMut(IpAddr) -> bool,
    m: impl Fn(Mutant) -> bool,
) -> Option<IpAddr> {
    let held = |r: IpAddr| !m(Mutant::NoHold) && held_until(r).is_some_and(|t| now < t);
    relays.iter().copied().find(|&r| !held(r) && usable(r))
}

/// Packet origin: underlay source address plus optional relay hop metadata.
#[derive(Clone, Copy)]
pub(crate) struct Via<'a> {
    /// Sender address for direct packets, or relay underlay address for relayed packets.
    pub addr: SocketAddr,
    pub relay: Option<Relayed<'a>>,
}

#[derive(Clone, Copy)]
pub(crate) struct Relayed<'a> {
    pub hop: &'a Arc<Session>,
    /// Sender VPN address stamped by the relay.
    pub stamp: IpAddr,
    /// True if the relay is one of our configured lighthouses.
    pub own: bool,
}

impl<'a> Via<'a> {
    #[inline]
    pub fn direct(addr: SocketAddr) -> Via<'a> {
        Via { addr, relay: None }
    }

    #[inline]
    pub fn is_relayed(&self) -> bool {
        self.relay.is_some()
    }

    #[inline]
    pub fn direct_addr(&self) -> Option<SocketAddr> {
        if self.is_relayed() {
            None
        } else {
            Some(self.addr)
        }
    }

    /// Returns true if a direct packet, or a relayed packet from an accepted
    /// relay whose stamp matches `peer_addrs`.
    #[inline]
    pub fn accepts(&self, peer_addrs: &[IpAddr], peer_relays: &[IpAddr]) -> bool {
        match self.relay {
            None => true,
            Some(r) => accept(
                r.own,
                r.hop.vpn_addrs.iter().any(|a| peer_relays.contains(a)),
                r.stamp,
                peer_addrs,
                |_| false,
            ),
        }
    }
}

impl std::fmt::Display for Via<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.relay {
            None => write!(f, "{}", self.addr),
            Some(r) => write!(f, "{} (relayed by {})", self.addr, r.hop.vpn_addrs[0]),
        }
    }
}

impl std::fmt::Debug for Via<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Generation-cached relay hop lookups for the data path.
#[derive(Default)]
pub(crate) struct RelayCache {
    pub via: GenCache<IpAddr>,
}

impl RelayCache {
    #[inline]
    pub fn hop(&mut self, hm: &HostMap, relay: IpAddr, now: Instant) -> Option<Hop> {
        let s = self
            .via
            .get_or(hm, relay, |_| true, || hm.by_vpn_addr(relay))?;
        hop(s, now)
    }
}

pub(crate) type Hop = Guard<Arc<Snapshot>>;

#[inline]
fn hop(s: &Session, now: Instant) -> Option<Hop> {
    let snap = s.path.load();
    snap.hop(now).is_some().then_some(snap)
}

struct NodeForward<'a> {
    node: &'a Node,
    sender: &'a Session,
    dest: Option<&'a Snapshot>,
    now: Now,
}

impl ForwardView for NodeForward<'_> {
    #[inline]
    fn am_relay(&self) -> bool {
        self.node.settings.load().am_lighthouse
    }
    #[inline]
    fn is_me(&self, addr: IpAddr) -> bool {
        self.node.pki.load().state.is_vpn_addr(addr)
    }
    #[inline]
    fn in_networks(&self, addr: IpAddr) -> bool {
        self.node.pki.load().state.in_vpn_networks(addr)
    }
    #[inline]
    fn reach(&self, _addr: IpAddr) -> Reach {
        match self.dest {
            Some(d) if d.hop(self.now.mono).is_some() => Reach::Direct,
            Some(d) if d.sending(self.now.mono).is_some() => Reach::NoPath,
            _ => Reach::Missing,
        }
    }
    #[inline]
    fn budget(&self) -> bool {
        let limit = self.node.settings.load().relay_pps;
        self.sender.relay.take(self.now.mono, limit)
    }
}

impl Node {
    /// Writes the relay prefix before the inner packet at `buf[RELAY_HEAD..]`
    /// and seals it on `via_hi`. Returns `(wire_len, is_fresh_flow)`.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn prepare_send_via(
        &self,
        now: Now,
        via: &Snapshot,
        via_hi: &Session,
        other: IpAddr,
        buf: &mut [u8],
        inner_len: usize,
        to_remote: Option<u64>,
    ) -> Option<(usize, bool)> {
        if via_hi.expired(now.mono) {
            tracing::trace!(relay = %via_hi.peer(), "relay session expired, dropping a relayed packet");
            return None;
        }
        let head = RELAY_HEAD;
        if buf.len() < head + inner_len + TAG_LEN {
            tracing::error!(
                cap = buf.len(),
                payload_len = inner_len,
                "send buffer not large enough for a relay hop"
            );
            return None;
        }
        let c = match via_hi.cs.next_message_counter() {
            Ok(c) => c,
            Err(c) => {
                self.drop_exhausted(
                    via_hi,
                    c,
                    "Dropping outbound relay packets, tunnel message counter is exhausted",
                );
                return None;
            }
        };
        wire::put_relay_prefix(&mut buf[HEADER_LEN..], other);
        let fresh = match to_remote {
            Some(epoch) => via_hi
                .timers
                .on_send_flow(now.mono, true, FRESH_FLOW_AFTER, epoch),
            None => {
                via_hi.timers.on_send(now.mono, true);
                false
            }
        };
        if via_hi.rekey_due(now.mono) {
            self.request_rekey(now, via_hi);
        }
        via_hi.tx_mark(c);
        match via_hi.cs.seal(
            via_hi.remote_index,
            c,
            via_hi.ack(),
            via.clock(),
            buf,
            head - HEADER_LEN + inner_len,
        ) {
            Ok(n) => {
                via_hi.traffic.on_tx(n);
                Some((n, fresh))
            }
            Err(e) => {
                tracing::error!(relay = %via_hi.peer(), error = %e, "failed to encrypt a relay hop");
                None
            }
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_via_in_place(
        &self,
        now: Now,
        via: &Snapshot,
        via_hi: &Session,
        other: IpAddr,
        buf: &mut [u8],
        inner_len: usize,
        out: &mut dyn Transmit,
    ) -> bool {
        let dst = via.remote();
        let epoch = dst.map(|_| out.epoch());
        let Some((n, fresh)) =
            self.prepare_send_via(now, via, via_hi, other, buf, inner_len, epoch)
        else {
            return false;
        };
        match dst {
            Some(dst) => {
                if fresh {
                    self.fresh_flow_junk(&via_hi.timers, dst, out);
                }
                out.send_udp(dst, &buf[..n]);
                true
            }
            None => {
                tracing::trace!(relay = %via_hi.peer(), "relay tunnel has no remote, dropping a relayed packet");
                false
            }
        }
    }

    /// Control-plane helper that copies `inner` into a relay buffer and sends it
    /// to `other` through `via_hi`.
    pub(crate) fn send_via(
        &self,
        now: Now,
        via: &Snapshot,
        via_hi: &Session,
        other: IpAddr,
        inner: &[u8],
        out: &mut dyn Transmit,
    ) {
        let head = RELAY_HEAD;
        let mut buf = vec![0u8; head + inner.len() + TAG_LEN];
        buf[head..head + inner.len()].copy_from_slice(inner);
        self.send_via_in_place(now, via, via_hi, other, &mut buf, inner.len(), out);
    }

    pub(crate) fn relay_hop(&self, relay: IpAddr, now: Instant) -> Option<Hop> {
        let s = self.hostmap.by_vpn_addr(relay)?;
        hop(&s, now)
    }

    /// Returns the first non-held relay hop currently usable for `hi`'s peer.
    pub(crate) fn find_relay(&self, hi: &Session, now: Instant) -> Option<Hop> {
        let ours = hi.relay_state.load();
        let mut found = None;
        pick(
            ours.relays(),
            |r| ours.held_until(r),
            now,
            |r| {
                found = self.relay_hop(r, now);
                found.is_some()
            },
            |_| false,
        );
        found
    }

    /// Handles a decrypted `RelayForward` on `hi`: returns `Some((sender, start, len))`
    /// to unwrap locally if we are the destination, or forwards it in place if we
    /// are a lighthouse relay.
    pub(crate) fn relay_forward(
        &self,
        cache: &mut HostCache,
        now: Now,
        hi: &Arc<Session>,
        buf: &mut [u8],
        plain_len: usize,
        out: &mut dyn Transmit,
    ) -> Option<(IpAddr, usize, usize)> {
        let plain = &buf[HEADER_LEN..HEADER_LEN + plain_len];
        let prefix = wire::RELAY_PREFIX;
        let Some(addr) = wire::get_relay_prefix(plain) else {
            inc(&self.stats.rx_invalid);
            return None;
        };
        if plain_len < prefix + wire::INDEX_LEN {
            inc(&self.stats.rx_invalid);
            return None;
        }
        let inner_len = plain_len - prefix;
        if !self.settings.load().am_lighthouse {
            return Some((addr, HEADER_LEN + prefix, inner_len));
        }
        let dest = cache.by_vpn(&self.hostmap, addr).map(|d| d.path.load());
        let v = NodeForward {
            node: self,
            sender: hi,
            dest: dest.as_deref().map(|d| &**d),
            now,
        };
        let decision = forward(&v, &hi.vpn_addrs, addr);
        #[cfg(test)]
        if let Forward::Send { stamp } = decision {
            crate::wiretap::relay(crate::wiretap::RelayObs::Forwarded {
                sender: hi.vpn_addrs[0],
                stamp,
                dest: addr,
                direct: dest.as_ref().is_some_and(|d| d.remote().is_some()),
            });
        }
        match decision {
            Forward::Send { stamp } => {
                let dest = dest.expect("reached");
                let to = dest.hop(now.mono).expect("reached");
                if self.send_via_in_place(now, &dest, to, stamp, buf, inner_len, out) {
                    inc(&self.stats.relay_forwarded);
                    hi.relay.saw(now.mono, addr);
                }
            }
            Forward::Drop(why) => {
                inc(&self.stats.relay_drops);
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping relay packets", peer = %hi.peer(), to = %addr, why);
            }
            Forward::Unreachable { connect } => {
                inc(&self.stats.relay_drops);
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping relay packets: no direct session with the destination", peer = %hi.peer(), to = %addr);
                if connect {
                    self.queue_relay_connect(now, addr);
                }
                let gate = hi.relay.notice_due(now.mono, NOTICE_GAP);
                let noticed = notice(gate, |_| false);
                #[cfg(test)]
                crate::wiretap::relay(crate::wiretap::RelayObs::Unforwardable {
                    sender: hi.vpn_addrs[0],
                    noticed,
                });
                if noticed {
                    self.send_unreachable(now, hi, addr, out);
                }
            }
        }
        None
    }

    #[cold]
    fn send_unreachable(&self, now: Now, hi: &Session, dest: IpAddr, out: &mut dyn Transmit) {
        let payload = encode_relay_control(dest);
        let msg = Msg::new(Inner::RelayControl, &payload);
        let mut buf = vec![0u8; msg.buf_len()];
        self.send_to(now, hi, &hi.path.load(), None, msg, &mut buf, out);
        inc(&self.stats.relay_notices);
    }

    /// Canonical relay identifier for `hop`: the configured lighthouse address
    /// in `hop.vpn_addrs` if any, else `hop.vpn_addrs[0]`. Prevents dual-stack
    /// lighthouses from appearing under two addresses in `RelayState`.
    pub(crate) fn relay_id(&self, hop: &Session) -> IpAddr {
        let relays = &self.settings.load().relays;
        hop.vpn_addrs
            .iter()
            .copied()
            .find(|a| relays.contains(a))
            .unwrap_or(hop.vpn_addrs[0])
    }

    /// Handles a relay unreachable notice from `hi`: if `hi` is one of the
    /// relays used for the destination peer, holds it back for [`HOLD`] and
    /// notifies that peer's path machine.
    pub(crate) fn handle_control_msg(
        &self,
        ctl: &mut Control,
        now: Now,
        hi: &Arc<Session>,
        payload: &[u8],
        out: &mut dyn Transmit,
    ) {
        let Some(dest) = decode_relay_control(payload) else {
            tracing::debug!(peer = %hi.peer(), len = payload.len(), "dropping a relay control message that names no address");
            return;
        };
        let relay = self.relay_id(hi);
        #[cfg(test)]
        crate::wiretap::relay(crate::wiretap::RelayObs::NoticeHeard { relay, dest });
        let Some(peer) = self.hostmap.by_vpn_addr(dest) else {
            return;
        };
        if !peer.relay_state.hold(relay, now.mono + HOLD) {
            return;
        }
        tracing::debug!(%relay, peer = %peer.peer(), "the relay cannot reach the peer now; holding it back");
        self.path_event(
            Some(&mut *ctl),
            now,
            &peer,
            out,
            super::path::Event::RelayDown,
        );
    }

    /// Queues a rate-limited handshake to `host` on the timer thread (either a
    /// missing relay destination or a missing relay hop).
    pub(crate) fn queue_relay_connect(&self, now: Now, host: IpAddr) {
        let mut q = self.relay_connect_queue.lock();
        if q.len() >= MAX_CONNECT_QUEUE || q.contains(&host) {
            return;
        }
        q.push(host);
        drop(q);
        self.wake_at(now.mono);
    }

    /// Starts queued relay handshakes at up to [`CONNECTS_PER_SEC`] per second.
    pub(crate) fn relay_connect_tick(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let queued = std::mem::take(&mut *self.relay_connect_queue.lock());
        let mut later = Vec::new();
        for host in queued {
            ctl.relay_connects
                .retain(|t| now.mono < *t + Duration::from_secs(1));
            if ctl.relay_connects.len() >= CONNECTS_PER_SEC {
                later.push(host);
                continue;
            }
            if self
                .hostmap
                .by_vpn_addr(host)
                .is_some_and(|h| !h.expired(now.mono))
                || ctl.tunnels.attempting(host)
            {
                continue;
            }
            ctl.relay_connects.push(now.mono);
            tracing::debug!(%host, "relay: making a tunnel");
            #[cfg(test)]
            crate::wiretap::relay(crate::wiretap::RelayObs::Connect { host });
            self.start_handshake(ctl, now, host, out, |_| {});
        }
        if !later.is_empty() {
            let mut q = self.relay_connect_queue.lock();
            for h in later {
                if !q.contains(&h) {
                    q.push(h);
                }
            }
            drop(q);
            if let Some(t) = ctl.relay_connects.first() {
                self.wake_at(*t + Duration::from_secs(1));
            }
        }
    }

    /// Configured lighthouses usable as relays for `vpn_addrs` (excluding the peer itself).
    pub(crate) fn relays_for(&self, vpn_addrs: &[IpAddr]) -> Vec<IpAddr> {
        let mut v = self.settings.load().relays.clone();
        v.retain(|r| !vpn_addrs.contains(r));
        v
    }

    /// Refreshes `hi`'s advertised relays; if `connect` is true, queues
    /// handshakes to any relay without an active session.
    pub(crate) fn relay_refresh(&self, now: Now, hi: &Session, connect: bool) {
        hi.relay_state
            .set_advertised(&self.relays_for(&hi.vpn_addrs));
        if !connect {
            return;
        }
        for r in hi.relay_state.relay_addrs() {
            if self
                .hostmap
                .by_vpn_addr(r)
                .is_none_or(|h| h.expired(now.mono))
            {
                self.queue_relay_connect(now, r);
            }
        }
    }
}

/// Byte offset of the inner session packet inside a relayed datagram.
pub(crate) const RELAY_HEAD: usize = HEADER_LEN + wire::RELAY_PREFIX;

#[cfg(test)]
mod tests {
    use super::*;

    struct V {
        relay: bool,
        reach: Reach,
        budget: bool,
    }

    impl ForwardView for V {
        fn am_relay(&self) -> bool {
            self.relay
        }
        fn is_me(&self, a: IpAddr) -> bool {
            a == ip("10.0.0.50")
        }
        fn in_networks(&self, a: IpAddr) -> bool {
            matches!(a, IpAddr::V4(v) if v.octets()[0] == 10)
        }
        fn reach(&self, _a: IpAddr) -> Reach {
            self.reach
        }
        fn budget(&self) -> bool {
            self.budget
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_relays_rules() {
        let ok = V {
            relay: true,
            reach: Reach::Direct,
            budget: true,
        };
        let (a, b) = (ip("10.0.0.1"), ip("10.0.0.2"));
        assert_eq!(forward(&ok, &[a], b), Forward::Send { stamp: a });
        let not = V { relay: false, ..ok };
        assert!(matches!(forward(&not, &[a], b), Forward::Drop(_)));
        for d in [ip("192.168.1.1"), ip("10.0.0.50"), a] {
            assert!(matches!(forward(&ok, &[a], d), Forward::Drop(_)), "{d}");
        }
        let missing = V {
            reach: Reach::Missing,
            ..ok
        };
        assert_eq!(
            forward(&missing, &[a], b),
            Forward::Unreachable { connect: true }
        );
        let relayed = V {
            reach: Reach::NoPath,
            ..ok
        };
        assert_eq!(
            forward(&relayed, &[a], b),
            Forward::Unreachable { connect: false }
        );
        let spent = V {
            budget: false,
            ..ok
        };
        assert!(matches!(forward(&spent, &[a], b), Forward::Drop(_)));
    }

    #[test]
    fn the_ends_rules() {
        let (a, x) = (ip("10.0.0.1"), ip("10.0.0.66"));
        let none = |_| false;
        assert!(accept(true, false, a, &[a], none));
        assert!(accept(false, true, a, &[a], none));
        assert!(!accept(false, false, a, &[a], none), "not our relay");
        assert!(
            !accept(true, false, x, &[a], none),
            "stamped as someone else"
        );
        let (r1, r2) = (ip("10.0.0.50"), ip("10.0.0.51"));
        let t = Instant::now();
        let held = |r: IpAddr| (r == r1).then_some(t + HOLD);
        assert_eq!(pick(&[r1, r2], held, t, |_| true, none), Some(r2));
        assert_eq!(pick(&[r1, r2], held, t + HOLD, |_| true, none), Some(r1));
        assert_eq!(pick(&[r1, r2], held, t, |r| r == r1, none), None);
    }
}
