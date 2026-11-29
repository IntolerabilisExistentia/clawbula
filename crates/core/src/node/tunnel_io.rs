//! Node integration for the session state machine ([`super::tunnel`]):
//! feeds events under `control`, implements [`View`], and executes actions.
//!
//! Each peer's machine is keyed by its primary VPN address, or by the dialed
//! target address until message 2 reveals its certificate.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use clawbula_machines::node::{Direct, round_direct};
use parking_lot::RwLock;

#[cfg(test)]
use super::HostSummary;
use super::conn_state::{REHANDSHAKE_AFTER_MESSAGES, REJECT_AFTER};
use super::handshake_mgr::{Hello, Pending, PendingIndexes, Round};
use super::keys::KeyCache;
use super::once::{Once, PerSession};
use super::path::role_preference;
use super::peer::{NodeTypes, PeerEntry};
use super::peer_io::Decided;
use super::session::{PeerTimers, Session};
use super::settings::HandshakeConfig;
use super::timer_wheel::TimerWheel;
use super::tunnel::{
    self, Action, Built, CHECK_INTERVAL, End, Event, Order, Scope, Timing, Tunnel, View,
};
use super::{Control, Node, PkiSnapshot, Transmit, events, inc};
use crate::config::Level;
use crate::handshake::{Initiator, Pad, cert_request};
use crate::logging::List;
use crate::time::{Instant, Now};

pub(crate) type Machine = Tunnel<NodeTypes>;

/// Per-peer machines keyed by primary VPN address (or dialed address while
/// connecting; see [`Node::tunnel_key`]).
pub(crate) struct Tunnels {
    /// Mutated only through [`Tunnels::entry`] and [`Tunnels::remove`].
    pub map: HashMap<IpAddr, Arc<PeerEntry>>,
    /// Mirror of `map` allowing the data path to join running attempts without
    /// taking `control` ([`Node::join_attempt`]).
    shared: Arc<RwLock<HashMap<IpAddr, Arc<PeerEntry>>>>,
    pub timer: TimerWheel<IpAddr>,
    timing: Timing,
}

impl Tunnels {
    pub fn new(cfg: HandshakeConfig) -> Tunnels {
        let timing = Timing::new(cfg.try_interval, cfg.retries);
        Tunnels {
            map: HashMap::new(),
            shared: Default::default(),
            timer: TimerWheel::new(
                Duration::from_millis(50),
                cfg.timeout() + CHECK_INTERVAL.mul_f64(1.0 + tunnel::CHECK_JITTER),
            ),
            timing,
        }
    }

    pub(crate) fn shared(&self) -> Arc<RwLock<HashMap<IpAddr, Arc<PeerEntry>>>> {
        self.shared.clone()
    }

    pub fn entry(&mut self, key: IpAddr) -> Arc<PeerEntry> {
        let timing = self.timing;
        let shared = &self.shared;
        self.map
            .entry(key)
            .or_insert_with(|| {
                let e = PeerEntry::new(timing);
                shared.write().insert(key, e.clone());
                e
            })
            .clone()
    }

    pub fn remove(&mut self, key: IpAddr, entry: &Arc<PeerEntry>) {
        if self.map.get(&key).is_some_and(|e| Arc::ptr_eq(e, entry)) {
            self.map.remove(&key);
            self.shared.write().remove(&key);
        }
    }

    pub fn with<T>(&self, vpn: IpAddr, f: impl FnOnce(&mut Machine) -> T) -> Option<T> {
        Some(self.map.get(&vpn)?.with(|st| f(&mut st.peer.tunnel)))
    }

    pub fn attempting(&self, vpn: IpAddr) -> bool {
        self.with(vpn, |m| m.attempting()) == Some(true)
    }

    pub fn pending<T>(&self, vpn: IpAddr, f: impl FnOnce(&mut Pending) -> T) -> Option<T> {
        self.with(vpn, |m| m.attempt_payload().map(f)).flatten()
    }

    pub fn answers(&self, node: &Node, now: Now, vpn: IpAddr, theirs: Order) -> bool {
        self.with(vpn, |m| {
            m.answers(theirs, &TunnelView::new(node, now, None))
        }) != Some(false)
    }

    /// Returns the unconfirmed responder session waiting for its first packet, if any.
    pub fn answered(&self, vpn: IpAddr) -> Option<Arc<Session>> {
        self.with(vpn, |m| m.answered().cloned()).flatten()
    }
}

/// Memoized [`View`] of session and timer state for one session-machine step ([`super::once`]).
pub(crate) struct TunnelView<'a> {
    node: &'a Node,
    now: Now,
    timers: Option<Arc<PeerTimers>>,
    last_rx: PerSession<Option<Instant>>,
    counter: PerSession<u64>,
    invalid: PerSession<Option<&'static str>>,
    dead_since: Once<Option<Instant>>,
    keepalive_since: Once<Option<Instant>>,
    last_tx: Once<Option<Instant>>,
    last_peer_rx: Once<Option<Instant>>,
}

impl<'a> TunnelView<'a> {
    pub(crate) fn new(node: &'a Node, now: Now, timers: Option<Arc<PeerTimers>>) -> TunnelView<'a> {
        TunnelView {
            node,
            now,
            timers,
            last_rx: PerSession::new(),
            counter: PerSession::new(),
            invalid: PerSession::new(),
            dead_since: Once::new(),
            keepalive_since: Once::new(),
            last_tx: Once::new(),
            last_peer_rx: Once::new(),
        }
    }

    fn counter(&self, s: &Session) -> u64 {
        self.counter.get(s.local_index, || s.cs.message_counter())
    }

    pub(crate) fn declared_dead(&self) -> bool {
        self.timers.as_ref().is_some_and(|t| t.declared_dead())
    }

    /// Returns the dead-peer arming timestamp observed during this step, if any,
    /// so [`Action::Dead`] only disarms that exact arming.
    pub(crate) fn judged_dead(&self) -> Option<Instant> {
        self.dead_since.asked().flatten()
    }
}

impl View<NodeTypes> for TunnelView<'_> {
    fn index(&self, s: &Arc<Session>) -> u32 {
        s.local_index
    }
    fn initiator(&self, s: &Arc<Session>) -> bool {
        s.cs.initiator
    }
    fn created(&self, s: &Arc<Session>) -> Instant {
        s.created
    }
    fn last_rx(&self, s: &Arc<Session>) -> Option<Instant> {
        self.last_rx.get(s.local_index, || s.last_rx())
    }
    fn expires(&self, s: &Arc<Session>) -> Option<Instant> {
        s.reject_at()
    }
    fn spent(&self, s: &Arc<Session>) -> bool {
        self.counter(s) >= REJECT_AFTER
    }
    fn invalid(&self, s: &Arc<Session>) -> Option<&'static str> {
        let (node, now) = (self.node, self.now);
        self.invalid
            .get(s.local_index, || node.is_invalid_certificate(now, s))
    }
    fn counter_rekey(&self, s: &Arc<Session>) -> bool {
        self.counter(s) >= REHANDSHAKE_AFTER_MESSAGES
    }
    fn dead_since(&self) -> Option<Instant> {
        let t = self.timers.as_ref();
        self.dead_since.get(|| t?.dead_since())
    }
    fn keepalive_since(&self) -> Option<Instant> {
        let t = self.timers.as_ref();
        self.keepalive_since.get(|| t?.keepalive_since())
    }
    fn last_tx(&self) -> Option<Instant> {
        let t = self.timers.as_ref();
        self.last_tx.get(|| t?.last_tx())
    }
    fn last_peer_rx(&self) -> Option<Instant> {
        let t = self.timers.as_ref();
        self.last_peer_rx.get(|| t?.last_rx())
    }
}

/// Builds a handshake round ([`Action::Build`]): message 1 if the peer's static
/// key is cached, a certificate request if unknown, or both if doubted.
struct RoundBuilder<'a> {
    node: &'a Node,
    now: Now,
    vpn: IpAddr,
    pki: Arc<PkiSnapshot>,
    pending: &'a PendingIndexes,
    keys: &'a KeyCache,
    lighthouse: &'a crate::lighthouse::Lighthouse,
}

impl RoundBuilder<'_> {
    /// Builds a certificate request whose derived reply ID is unused and not `taken`.
    fn ask(
        &mut self,
        psk: &crate::crypto::Psk,
        taken: Option<u32>,
        tries: u8,
    ) -> Option<(Box<cert_request::Pending>, Vec<u8>)> {
        for _ in 0..32 {
            let (lo, hi) = crate::obfs::msg1_lens_for_try(0, tries);
            let len = crate::random::in_range(lo, hi);
            let (req, msg) = cert_request::request(psk, self.vpn, self.now.unix_secs(), len);
            if Some(req.id) != taken && self.node.index_free(self.pending, req.id) {
                #[cfg(test)]
                crate::wiretap::record(crate::wiretap::Sent::CertRequest, &msg);
                return Some((Box::new(req), msg));
            }
        }
        None
    }

    fn cert_request(&mut self, psk: &crate::crypto::Psk, tries: u8) -> Option<Built<NodeTypes>> {
        let (req, msg) = self.ask(psk, None, tries)?;
        Some(Built {
            index: req.id,
            order: None,
            payload: Round {
                hello: Hello::CertRequest(req),
                stage0: msg,
                ask: None,
            },
        })
    }

    fn build(&mut self, tries: u8, msg1_tries: u8) -> Option<Built<NodeTypes>> {
        let pki = self.pki.clone();
        let psk = pki.credential.psks.for_attempt(u32::from(tries).max(1));
        let Some(rs) = self.keys.get(self.vpn, self.now.unix_secs()) else {
            return self.cert_request(psk, tries);
        };
        let level = self.node.peer_level(self.keys, self.vpn, self.now);
        if level == Level::None {
            return None;
        }
        let index = self.node.allocate_index(self.pending)?;
        let time = self.node.next_handshake_time(self.now);
        let cred = &pki.credential;
        let cands = if clawbula_machines::isolation::shares_candidates(level) {
            self.lighthouse.own_candidates()
        } else {
            Vec::new()
        };
        let peer_msg2_min = self.keys.peer_msg2_min(self.vpn, self.now.unix_secs());
        let (init, msg) = match Initiator::new(
            cred,
            psk,
            &rs,
            index,
            (
                time,
                role_preference(
                    self.node.settings.load().am_lighthouse,
                    self.lighthouse.is_static_host(self.vpn),
                ),
            ),
            &cands,
            Pad::Retry {
                tries: msg1_tries,
                floor: peer_msg2_min,
            },
        ) {
            Ok(x) => x,
            Err(e) => {
                tracing::error!(peer = %self.vpn, error = %e, "failed to build handshake message 1");
                return None;
            }
        };
        #[cfg(test)]
        crate::wiretap::record(crate::wiretap::Sent::Msg1, &msg);
        // If the cached key is doubted, attach a parallel cert request so a
        // rekeyed peer can reply with its new key.
        let ask = if self.keys.doubted(self.vpn) {
            self.ask(psk, Some(index), tries)
        } else {
            None
        };
        let order = Order {
            time,
            initiator: *cred.keys.public(),
        };
        Some(Built {
            index,
            order: Some(order),
            payload: Round {
                hello: Hello::Msg1 {
                    init: Box::new(init),
                    my_cert: pki.cert.clone(),
                },
                stage0: msg,
                ask,
            },
        })
    }
}

fn unlist(by_index: &mut PendingIndexes, index: u32, key: IpAddr) {
    if by_index.get(&index) == Some(&key) {
        by_index.remove(&index);
    }
}

impl Node {
    /// Resolves `vpn` to its peer's primary VPN address if any session holds it.
    pub(crate) fn tunnel_key(&self, vpn: IpAddr) -> IpAddr {
        self.hostmap
            .read()
            .host_list(vpn)
            .first()
            .map_or(vpn, |h| h.vpn_addrs[0])
    }

    pub(crate) fn tunnel_event(
        &self,
        ctl: &mut Control,
        now: Now,
        key: IpAddr,
        ev: Event<NodeTypes>,
        out: &mut dyn Transmit,
    ) -> Option<Pending> {
        let entry = ctl.tunnels.entry(key);
        self.peer_event(
            Some(ctl),
            now,
            key,
            &entry,
            None,
            super::peer::Event::Tunnel(ev),
            out,
        )
    }

    /// Executes one session-machine action using `d` and the dead-peer arming
    /// timestamp `dead` observed during the step ([`TunnelView::judged_dead`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn tunnel_action(
        &self,
        ctl: &mut Control,
        now: Now,
        key: IpAddr,
        d: &Decided,
        a: Action<NodeTypes>,
        dead: Option<Instant>,
        gone: &mut Option<Arc<Session>>,
        out: &mut dyn Transmit,
    ) -> Option<Pending> {
        #[cfg(test)]
        {
            use crate::wiretap::{SessionObs, session};
            let id = |hi: &Session| {
                if hi.cs.initiator {
                    (hi.local_index, hi.remote_index)
                } else {
                    (hi.remote_index, hi.local_index)
                }
            };
            match &a {
                Action::Installed(hi) => {
                    let expires = hi
                        .reject_at()
                        .unwrap_or(now.mono + std::time::Duration::from_secs(1 << 30));
                    let initiator = hi.cs.initiator;
                    session(
                        key,
                        SessionObs::Installed {
                            s: id(hi),
                            expires,
                            initiator,
                        },
                    );
                }
                Action::Removed { s, why } => session(
                    key,
                    SessionObs::Removed {
                        s: id(s),
                        evicted: *why == tunnel::Why::Evicted,
                    },
                ),
                Action::Primary(p) => session(
                    key,
                    SessionObs::Primary {
                        s: p.as_deref().map(id),
                    },
                ),
                Action::Rekeying { why } => session(key, SessionObs::Rekeying { why: *why }),
                _ => {}
            }
        }
        match a {
            Action::Build { tries } => {
                let has_key = ctl.hs.keys.get(key, now.unix_secs()).is_some();
                let msg1_tries = if has_key {
                    ctl.tunnels
                        .with(key, |m| {
                            let p = m.attempt_payload()?;
                            p.msg1_tries = p.msg1_tries.saturating_add(1);
                            Some(p.msg1_tries)
                        })
                        .flatten()
                        .unwrap_or(1)
                } else {
                    0
                };
                let round = RoundBuilder {
                    node: self,
                    now,
                    vpn: key,
                    pki: self.pki.load_full(),
                    pending: &ctl.hs.by_index,
                    keys: &ctl.hs.keys,
                    lighthouse: &ctl.lighthouse,
                }
                .build(tries, msg1_tries);
                return self.tunnel_event(ctl, now, key, Event::Built { tries, round }, out);
            }
            Action::Send {
                round,
                tries,
                scope,
            } => {
                let snap = d.snapshot().map(|s| &**s);
                self.send_round(ctl, now, key, snap, round, tries, scope, out);
            }
            Action::Opened(index) => {
                ctl.hs.by_index.insert(index, key);
                // Replace any previous companion cert-request index in `by_index`.
                let swap = ctl.tunnels.with(key, |m| {
                    let ask = m.attempt()?.round.as_ref()?.payload.ask.as_ref();
                    let id = ask.map(|(req, _)| req.id);
                    let old = std::mem::replace(&mut m.attempt_payload()?.asked, id);
                    Some((old, id))
                });
                if let Some(Some((old, id))) = swap {
                    if let Some(old) = old {
                        unlist(&mut ctl.hs.by_index, old, key);
                    }
                    if let Some(id) = id {
                        ctl.hs.by_index.insert(id, key);
                    }
                }
            }
            Action::Shut(index) => unlist(&mut ctl.hs.by_index, index, key),
            Action::Rekeying { why } => {
                inc(&self.stats.rekeys_started);
                match self.hostmap.by_vpn_addr(key) {
                    Some(hi) => tracing::debug!(
                        peer = %hi.peer(),
                        age = %crate::logging::Dur(now.mono.saturating_duration_since(hi.created)),
                        reason = %why,
                        "rekeying"
                    ),
                    None => tracing::debug!(peer = %key, reason = %why, "rekeying"),
                }
            }
            Action::Done { payload, on, end } => {
                if let Some(id) = payload.asked {
                    unlist(&mut ctl.hs.by_index, id, key);
                }
                match end {
                    End::GaveUp {
                        tries,
                        after,
                        rekey,
                    } => {
                        inc(&self.stats.handshakes_timed_out);
                        let started = now.mono.checked_sub(after).unwrap_or(now.mono);
                        ctl.hs.keys.doubt(key, started);
                        if !payload.packet_store.is_empty() {
                            tracing::trace!(peer = %key, count = payload.packet_store.len(), "dropping the queued packets");
                        }
                        let addrs = ctl
                            .hs
                            .keys
                            .cert(key, now.unix_secs())
                            .map(|c| {
                                c.certificate
                                    .networks()
                                    .iter()
                                    .map(|n| n.addr())
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_else(|| vec![key]);
                        let lighthouse = ctl.lighthouse.is_any_lighthouse_addr(&addrs);
                        if lighthouse && self.heard_nothing_since(started) {
                            self.deaf.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                        events::log_unreachable(
                            &mut ctl.unreachable,
                            events::TimedOut {
                                vpn: key,
                                lighthouse,
                                tried: &payload.last_remotes,
                                relays: payload.last_relays.len(),
                                attempts: u32::from(tries),
                                after,
                                rekey,
                            },
                        );
                    }
                    End::Elsewhere => return Some(payload),
                    End::Completed | End::Superseded => {
                        if let Some(hi) = on
                            && !payload.packet_store.is_empty()
                        {
                            tracing::trace!(peer = %hi.peer(), count = payload.packet_store.len(), "sending the queued packets");
                            let snap = d.snap(&hi);
                            self.flush_cached_packets(now, &hi, &snap, payload.packet_store, out);
                        }
                    }
                }
            }
            Action::Installed(hi) => self.hostmap.write().install(hi),
            Action::Removed { s, why } => {
                inc(&self.stats.tunnels_closed);
                let primary = self
                    .hostmap
                    .by_vpn_addr(s.vpn_addrs[0])
                    .is_some_and(|p| Arc::ptr_eq(&p, &s));
                if why == tunnel::Why::Expired {
                    inc(&self.stats.sessions_expired);
                    tracing::debug!(peer = %s.peer(), local_index = s.local_index, primary, "session expired");
                } else {
                    tracing::debug!(peer = %s.peer(), local_index = s.local_index, primary, reason = %why, "session removed");
                }
                self.hostmap.write().remove(&s);
                *gone = Some(s);
            }
            // The data path sends via the peer's `Snapshot`; hostmap maps VPN
            // addresses to the peer and stays in sync under `control`.
            Action::Primary(p) => match p {
                Some(hi) => {
                    self.hostmap.write().set_primary(&hi);
                    tracing::debug!(peer = %hi.peer(), local_index = hi.local_index, "sending on this session");
                }
                None => {
                    let ours: Vec<Arc<Session>> = ctl
                        .tunnels
                        .with(key, |m| m.sessions().cloned().collect())
                        .unwrap_or_default();
                    let mut addrs = vec![key];
                    if let Some(g) = gone.as_ref() {
                        addrs.extend(g.vpn_addrs.iter().copied());
                    }
                    for s in &ours {
                        addrs.extend(s.vpn_addrs.iter().copied());
                    }
                    self.hostmap.write().clear_primary(&addrs, |h| {
                        h.vpn_addrs[0] == key || ours.iter().any(|s| std::ptr::eq(&**s, h))
                    });
                }
            },
            // Carried by the peer's `Snapshot` (`PeerState`).
            Action::Top(_) => {}
            Action::Test(hi) => {
                let mut buf = vec![0u8; 128];
                self.send_test_request(now, &hi, &d.snap(&hi), &mut buf, out);
            }
            Action::Keepalive(hi) => {
                tracing::trace!(peer = %hi.peer(), "sending a keepalive");
                let mut buf = vec![0u8; 128];
                self.send_keepalive(now, &hi, &d.snap(&hi), d.heard, &mut buf, out);
            }
            Action::Dead { disarm } => {
                let timers = ctl
                    .tunnels
                    .map
                    .get(&key)
                    .and_then(|e| e.with(|st| st.shared.as_ref().map(|s| s.timers.clone())));
                if let Some(t) = timers {
                    if disarm {
                        // Only disarm the exact arming this step judged, preserving
                        // any newer arming from concurrent traffic.
                        debug_assert!(dead.is_some(), "the timer fired unread");
                        if let Some(armed) = dead {
                            t.disarm(armed);
                        }
                        match t.last_rx() {
                            Some(silent) => {
                                tracing::debug!(peer = %key, silent_for = %crate::logging::Dur(now.mono.saturating_duration_since(silent)), "peer did not answer")
                            }
                            None => tracing::debug!(peer = %key, "peer did not answer"),
                        }
                    }
                    t.mark_dead(now.mono);
                }
            }
            Action::Down { why } => {
                // Drop shared state and path machine with the last session so the
                // next session starts clean.
                if let Some(e) = ctl.tunnels.map.get(&key) {
                    e.with(|st| {
                        st.shared = None;
                        st.peer.path = None;
                    });
                }
                let hi = gone.take()?;
                hi.timers.reset_dead();
                let last = self.hostmap.read().host_list(hi.vpn_addrs[0]).is_empty();
                if last {
                    self.log_tunnel_down(ctl, now, &hi, why);
                    ctl.lighthouse.delete_vpn_addrs(&hi.vpn_addrs);
                }
            }
        }
        None
    }

    /// Sends retry round `tries` (message 1 and/or cert request) to candidate
    /// direct addresses and through every connected lighthouse relay.
    #[allow(clippy::too_many_arguments)]
    fn send_round(
        &self,
        ctl: &mut Control,
        now: Now,
        vpn: IpAddr,
        snap: Option<&super::path::Snapshot>,
        round: u32,
        tries: u8,
        scope: Scope,
        out: &mut dyn Transmit,
    ) {
        let lighthouse = &mut ctl.lighthouse;
        let Some(Some((stage0, remotes))) = ctl.tunnels.with(vpn, |m| {
            let r = m.round(round)?;
            let mut stage0 = vec![r.stage0.clone()];
            stage0.extend(r.ask.as_ref().map(|(_, msg)| msg.clone()));
            let p = m.attempt_payload()?;
            let remotes = p
                .remotes
                .get_or_insert_with(|| lighthouse.query_cache(&[vpn]))
                .clone();
            Some((stage0, remotes))
        }) else {
            return;
        };
        let primary = snap.and_then(|s| s.primary.as_ref());
        let level = self.sending_level(&ctl.hs.keys, vpn, now);
        let remote = snap.and_then(|s| s.remote());
        let remote_addrs = match round_direct(level, scope, primary.is_some(), remote) {
            Direct::Nowhere => Vec::new(),
            Direct::To(r) => vec![r],
            Direct::Known { remembered } => {
                let mut a = remotes.copy_addrs();
                if let (true, Some(hi)) = (remembered, primary) {
                    let mine = hi.with_path(|m| m.remembered()).unwrap_or_default();
                    a.extend(mine.into_iter().flatten());
                    super::path::sort_addrs(&mut a);
                }
                a
            }
        };
        let n = tries;
        let hint = ctl.tunnels.pending(vpn, |p| {
            p.last_remotes = remote_addrs.clone();
            let hint = n as i64 >= super::handshake_mgr::PSK_HINT_AFTER
                && !p.hinted
                && !remote_addrs.is_empty();
            p.hinted |= hint;
            hint
        });
        if hint == Some(true) {
            crate::rate_limited!(
                INFO,
                now.mono,
                vpn,
                "no answer to handshakes yet; if the peer is up, check that it uses the same pre-shared keys (compare the network ids), that it speaks our protocol version, that its overlay address is the one we have for it, and that both clocks are right (a peer drops a handshake stamped more than 5 minutes from its own clock)",
                peer = %vpn,
                attempts = n,
                network_id = %self.network_id()
            );
        }
        let settings = self.settings.load();
        for addr in &remote_addrs {
            settings.junk.send(|d| out.send_udp(*addr, d));
            for msg in &stage0 {
                out.send_udp(*addr, msg);
            }
        }
        tracing::debug!(peer = %vpn, attempt = n, to = %List(&remote_addrs), rekey = scope == Scope::Remote, "handshake sent");
        let relays = self.relays_for(&remotes.vpn_addrs());
        let prior = ctl
            .tunnels
            .pending(vpn, |p| {
                std::mem::replace(&mut p.last_relays, relays.clone())
            })
            .unwrap_or_default();
        if !relays.is_empty() {
            if relays != prior {
                tracing::debug!(peer = %vpn, relays = %List(&relays), "trying relays");
            }
            if let Some(hi) = primary {
                hi.relay_state.set_advertised(&relays);
            }
            for &relay in &relays {
                if relay == vpn || self.pki.load().state.is_vpn_addr(relay) {
                    continue;
                }
                match self.relay_hop(relay, now.mono) {
                    Some(via) => {
                        let via_hi = via.hop(now.mono).expect("a hop");
                        for msg in &stage0 {
                            self.send_via(now, &via, via_hi, vpn, msg, out);
                        }
                    }
                    None => self.queue_relay_connect(now, relay),
                }
            }
        }
    }

    pub(crate) fn tunnels_tick(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        ctl.tunnels.timer.advance(now.mono);
        let mut due = Vec::new();
        while let Some(k) = ctl.tunnels.timer.purge() {
            if !due.contains(&k) {
                due.push(k);
            }
        }
        for k in due {
            if ctl
                .tunnels
                .with(k, |m| m.next_wake())
                .flatten()
                .is_some_and(|w| w <= now.mono)
            {
                self.tunnel_event(ctl, now, k, Event::Tick, out);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_summaries(
        &self,
        ctl: &Control,
        only: Option<IpAddr>,
    ) -> Vec<HostSummary> {
        ctl.tunnels
            .map
            .iter()
            .filter(|(k, _)| only.is_none_or(|o| o == **k))
            .filter_map(|(k, e)| {
                e.with(|st| {
                    let m = &st.peer.tunnel;
                    m.attempting().then(|| {
                        let remotes = m.attempt().and_then(|a| a.payload.remotes.as_ref());
                        (m.open_round(), remotes.map(|r| r.copy_addrs()))
                    })
                })
                .map(|(round, addrs)| (*k, round, addrs))
            })
            .map(|(k, round, addrs)| HostSummary {
                vpn_addrs: vec![k],
                local_index: round.unwrap_or(0),
                remote_index: 0,
                remote_addrs: addrs.unwrap_or_default(),
                cert: None,
                message_counter: 0,
                current_remote: None,
                current_relays_to_me: Vec::new(),
                current_relays_through_me: Vec::new(),
                psk_id: None,
            })
            .collect()
    }
}
