//! Peer state-machine event dispatch and action execution.
//!
//! Events are stepped under the peer lock and their actions run after the lock
//! is released, paired with the [`Decided`] snapshot captured at each event.
//! Session-machine actions require the control mutex (handshake tables,
//! lighthouses), whereas path-machine actions do not, so the data path can
//! dispatch path events without taking `control`. If a data-path event ever
//! produced a tunnel action, `peer_step` falls back to acquiring `control`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use clawbula_machines::node::Probed;

use super::handshake_mgr::Pending;
use super::path::{self, Candidates, Class, Mutant, Snapshot};
use super::path_io::{NodeRandom, NodeView};
use super::peer::{Action, Event, NodeTypes, PeerEntry, PeerState, View};
use super::session::Session;
use super::tunnel;
use super::tunnel_io::TunnelView;
use super::{Control, Node, Transmit};
use crate::time::{Instant, Now};

/// Combined view of node state for a peer's session and path machines.
pub(crate) struct PeerView<'a> {
    pub tunnel: TunnelView<'a>,
    pub path: Option<NodeView<'a>>,
}

impl PeerView<'_> {
    fn path(&self) -> &NodeView<'_> {
        self.path
            .as_ref()
            .expect("the path asks only while there is a session")
    }
}

impl tunnel::View<NodeTypes> for PeerView<'_> {
    fn index(&self, s: &Arc<Session>) -> u32 {
        self.tunnel.index(s)
    }
    fn initiator(&self, s: &Arc<Session>) -> bool {
        self.tunnel.initiator(s)
    }
    fn created(&self, s: &Arc<Session>) -> Instant {
        self.tunnel.created(s)
    }
    fn last_rx(&self, s: &Arc<Session>) -> Option<Instant> {
        tunnel::View::last_rx(&self.tunnel, s)
    }
    fn expires(&self, s: &Arc<Session>) -> Option<Instant> {
        self.tunnel.expires(s)
    }
    fn spent(&self, s: &Arc<Session>) -> bool {
        self.tunnel.spent(s)
    }
    fn invalid(&self, s: &Arc<Session>) -> Option<&'static str> {
        self.tunnel.invalid(s)
    }
    fn counter_rekey(&self, s: &Arc<Session>) -> bool {
        self.tunnel.counter_rekey(s)
    }
    fn dead_since(&self) -> Option<Instant> {
        tunnel::View::dead_since(&self.tunnel)
    }
    fn keepalive_since(&self) -> Option<Instant> {
        self.tunnel.keepalive_since()
    }
    fn last_tx(&self) -> Option<Instant> {
        tunnel::View::last_tx(&self.tunnel)
    }
    fn last_peer_rx(&self) -> Option<Instant> {
        self.tunnel.last_peer_rx()
    }
}

impl path::View<NodeTypes> for PeerView<'_> {
    fn hub(&self) -> bool {
        self.path().hub()
    }
    fn leads(&self) -> bool {
        self.path().leads()
    }
    fn class(&self, addr: SocketAddr) -> Class {
        self.path().class(addr)
    }
    fn v6(&self, addr: SocketAddr) -> bool {
        self.path().v6(addr)
    }
    fn usable(&self, addr: SocketAddr) -> bool {
        self.path().usable(addr)
    }
    fn candidates(&self) -> path::Addrs {
        self.path().candidates()
    }
    fn allowed(&self, addr: SocketAddr) -> bool {
        self.path().allowed(addr)
    }
    fn relay(&self) -> bool {
        self.path().relay()
    }
    fn dead_since(&self) -> Option<Instant> {
        path::View::dead_since(self.path())
    }
    fn last_peer_data(&self) -> Option<Instant> {
        self.path().last_peer_data()
    }
    fn last_tx(&self) -> Option<Instant> {
        path::View::last_tx(self.path())
    }
    fn last_rx(&self) -> Option<Instant> {
        path::View::last_rx(self.path())
    }
    fn mutant(&self, m: Mutant) -> bool {
        path::View::mutant(self.path(), m)
    }
}

impl View<NodeTypes> for PeerView<'_> {
    fn handshake_from(&self, s: &Arc<Session>) -> Option<SocketAddr> {
        s.from
    }
    fn handshake_cands(&self, s: &Arc<Session>) -> Candidates {
        s.cands
    }
    fn declared_dead(&self) -> bool {
        self.tunnel.declared_dead()
    }
}

/// Post-event state captured under the peer lock and passed to action handlers
/// after unlock so actions do not re-read live peer state.
pub(crate) struct Decided {
    snap: Option<Arc<Snapshot>>,
    pub heard: bool,
    pub peer_has: bool,
}

impl Decided {
    pub(crate) fn snap(&self, hi: &Session) -> Arc<Snapshot> {
        debug_assert!(self.snap.is_some(), "a session of a peer without one");
        self.snap.clone().unwrap_or_else(|| hi.path.current())
    }

    pub(crate) fn snapshot(&self) -> Option<&Arc<Snapshot>> {
        self.snap.as_ref()
    }
}

/// Accumulates events processed within a single peer-lock acquisition
/// ([`Node::peer_step`]). Only the final snapshot is published on unlock.
pub(crate) struct Step<'a, 'n> {
    st: &'a mut PeerState,
    v: &'a PeerView<'n>,
    /// Target session for the step, or any active session of the peer.
    hi: Option<&'a Session>,
    now: Instant,
    #[cfg(debug_assertions)]
    key: IpAddr,
    acts: Vec<(Action<NodeTypes>, usize)>,
    decided: Vec<Decided>,
}

impl Step<'_, '_> {
    pub(crate) fn event(&mut self, ev: Event<NodeTypes>) {
        let mut acts = Vec::new();
        #[cfg(debug_assertions)]
        let path_only = matches!(ev, Event::Path(_));
        let c = &mut clawbula_machines::types::Now(self.now);
        self.st
            .peer
            .handle(c, ev, self.v, &mut NodeRandom, &mut acts);
        self.st.note(&acts);
        // Session-machine invariants are only checked when the session machine
        // actually ran; path-only events may observe expired timers until the next tick.
        #[cfg(debug_assertions)]
        if (!path_only || acts.iter().any(|a| matches!(a, Action::Tunnel(_))))
            && let Err(e) = self
                .st
                .peer
                .tunnel
                .check_invariants(&clawbula_machines::types::Now(self.now), self.v)
        {
            panic!("session machine of {}: {e}", self.key);
        }
        let snap = self.st.snapshot();
        let heard = match (&snap, &self.st.shared) {
            (Some(s), Some(sh)) => sh.path.move_heard(s),
            _ => true,
        };
        let peer_has = self.hi.is_some_and(Session::usable);
        let i = self.decided.len();
        self.decided.push(Decided {
            snap,
            heard,
            peer_has,
        });
        self.acts.extend(acts.into_iter().map(|a| (a, i)));
    }

    /// Returns metadata for the in-flight probe matching `token`, if any.
    pub(crate) fn probed(&self, token: &path::Token) -> Option<Probed<SocketAddr>> {
        let p = self.st.peer.path.as_ref()?.sent(token)?;
        Some(Probed {
            to: p.to,
            challenge: p.challenge,
        })
    }

    pub(crate) fn snapshot(&mut self) -> Option<Arc<Snapshot>> {
        self.st.snapshot()
    }
}

impl Node {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peer_event(
        &self,
        ctl: Option<&mut Control>,
        now: Now,
        key: IpAddr,
        entry: &Arc<PeerEntry>,
        hi: Option<&Session>,
        ev: Event<NodeTypes>,
        out: &mut dyn Transmit,
    ) -> Option<Pending> {
        // Extract a session carried by the event when it is not yet installed.
        let brought = match (hi, &ev) {
            (
                None,
                Event::Tunnel(
                    tunnel::Event::Answered(s)
                    | tunnel::Event::Install(s)
                    | tunnel::Event::Completed {
                        answer: tunnel::Answer::Peer(s),
                        ..
                    },
                ),
            ) => Some(s.clone()),
            _ => None,
        };
        let hi = hi.or(brought.as_deref());
        self.peer_step(ctl, now, key, entry, hi, out, |s| s.event(ev))
            .1
    }

    /// Runs `f` under `entry`'s lock to feed one or more events, then executes
    /// the resulting actions after unlock. Returns `f`'s return value plus any
    /// [`Pending`] payload moved to another peer key ([`tunnel::End::Elsewhere`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peer_step<R>(
        &self,
        ctl: Option<&mut Control>,
        now: Now,
        key: IpAddr,
        entry: &Arc<PeerEntry>,
        hi: Option<&Session>,
        out: &mut dyn Transmit,
        f: impl FnOnce(&mut Step<'_, '_>) -> R,
    ) -> (R, Option<Pending>) {
        let (r, owned, acts, decided, wake, started, dead) = entry.with(|st| {
            let owned = match hi {
                Some(_) => None,
                None => st.peer.tunnel.sessions().next().cloned(),
            };
            let any = hi.or(owned.as_deref());
            let had_path = st.peer.path.is_some();
            let v = PeerView {
                tunnel: TunnelView::new(self, now, st.shared.as_ref().map(|s| s.timers.clone())),
                path: any.map(|h| NodeView::new(self, h, now.mono)),
            };
            let mut step = Step {
                st,
                v: &v,
                hi: any,
                now: now.mono,
                #[cfg(debug_assertions)]
                key,
                acts: Vec::new(),
                decided: Vec::new(),
            };
            let r = f(&mut step);
            let Step {
                st, acts, decided, ..
            } = step;
            let started = st
                .peer
                .path
                .as_ref()
                .filter(|_| !had_path)
                .map(|p| p.remote());
            let wake = st.peer.tunnel.next_wake();
            let dead = v.tunnel.judged_dead();
            drop(v);
            (r, owned, acts, decided, wake, started, dead)
        });
        let any = hi.or(owned.as_deref());
        #[cfg(test)]
        if let Some(remote) = started {
            crate::wiretap::path(key, crate::wiretap::PathObs::Start { remote });
        }
        #[cfg(not(test))]
        let _ = started;
        let tunnel = acts.iter().any(|(a, _)| matches!(a, Action::Tunnel(_)));
        let mut guard = None;
        let mut ctl = match ctl {
            Some(c) => Some(c),
            None if tunnel => {
                debug_assert!(
                    false,
                    "a data path event reached the session machine of {key}"
                );
                guard = Some(self.control.lock());
                guard.as_deref_mut()
            }
            None => None,
        };
        if let (Some(c), Some(w)) = (ctl.as_deref_mut(), wake) {
            c.tunnels.timer.advance(now.mono);
            c.tunnels
                .timer
                .add(key, w.saturating_duration_since(now.mono));
            self.wake_at(w.max(now.mono));
        }
        let mut elsewhere = None;
        let mut gone = None;
        let mut punches = Vec::new();
        let mut buf = Vec::new();
        for (a, i) in acts {
            let d = &decided[i];
            match a {
                Action::Tunnel(a) => {
                    let c = ctl.as_deref_mut().expect("the control mutex");
                    if let Some(p) = self.tunnel_action(c, now, key, d, a, dead, &mut gone, out) {
                        elsewhere = Some(p);
                    }
                }
                Action::Path(a) => {
                    if let Some(h) = any {
                        let c = ctl.is_some();
                        self.path_action(c, now, h, d, a, &mut punches, &mut buf, out);
                    }
                }
            }
        }
        if let Some(c) = ctl {
            if let Some(h) = any {
                for reason in punches {
                    self.request_punch(c, now, h.vpn_addrs[0], reason, out);
                }
            }
            if entry.with(|st| st.peer.tunnel.is_empty()) {
                c.tunnels.remove(key, entry);
            }
        }
        drop(guard);
        (r, elsewhere)
    }
}
