//! Per-peer state machine wrapper ([`PeerEntry`]) and shared session state.
//!
//! Lock order: `control` -> per-peer lock -> `hostmap` / remote lists.
//! Never hold two peer locks simultaneously. The data path only acquires a
//! peer lock for events permitted by [`super::path::Gates`] and reads all
//! other state from [`super::path::Snapshot`].

use std::sync::Arc;

use parking_lot::Mutex;

pub use clawbula_machines::peer::*;

use super::handshake_mgr::{Pending, Round};
use super::path::{Gates, PeerPath, Remote, Snapshot};
use super::session::{PeerShared, Session};
use super::tunnel::{self, Timing};

/// Concrete node types for `clawbula_machines`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct NodeTypes;

impl clawbula_machines::types::Types for NodeTypes {
    type Stamp = crate::time::Instant;
    type Elapsed = std::time::Duration;
    type Session = Arc<Session>;
    type Index = u32;
    type Order = tunnel::Order;
    type Round = Round;
    type Payload = Pending;
    type Timing = Timing;
    type Cert = &'static str;
    type Addr = std::net::SocketAddr;
    type Set = super::path::Addrs;
    type Cands = super::path::Candidates;
    type Token = super::path::Token;
    type Tag = super::path::Token;
    type Table = super::path::Paths;
    type Probes = super::path::ProbeList;
    type Limits = super::path::Limits;
    type Rtt = Option<std::time::Duration>;
}

pub(crate) type NodePeer = Peer<NodeTypes>;

/// Locked per-peer state: the state machine, shared state across active
/// sessions (created with the first session, cleared with the last), and
/// staged snapshot fields published on unlock.
pub(crate) struct PeerState {
    pub peer: NodePeer,
    pub shared: Option<PeerShared>,
    /// Last `Primary` session emitted by the session machine.
    primary: Option<Arc<Session>>,
    /// Last `Top` session `(local_index, seq)` emitted by the session machine.
    top: Option<(u32, u64)>,
    /// Snapshot built during the current lock acquisition, published on release.
    built: Option<Arc<Snapshot>>,
}

impl PeerState {
    /// Returns true if the peer has an unexpired primary session at `now`.
    pub(crate) fn sends(&self, now: crate::time::Instant) -> bool {
        self.primary.as_ref().is_some_and(|p| !p.expired(now))
    }

    /// Updates cached `primary` and `top` from session-machine actions.
    pub(crate) fn note(&mut self, acts: &[Action<NodeTypes>]) {
        for a in acts {
            match a {
                Action::Tunnel(tunnel::Action::Primary(p)) => self.primary = p.clone(),
                Action::Tunnel(tunnel::Action::Top(t)) => {
                    self.top = t.as_ref().map(|s| (s.local_index, s.seq));
                }
                _ => {}
            }
        }
    }

    /// Builds or reuses the snapshot reflecting the current machine state.
    /// Returns `None` while the peer has no active session.
    pub(crate) fn snapshot(&mut self) -> Option<Arc<Snapshot>> {
        let sh = self.shared.as_ref()?;
        let base = self.built.take().unwrap_or_else(|| sh.path.current());
        let gates = match &self.peer.path {
            Some(p) => p.gates(),
            None => Gates {
                remote: Remote::None,
                ..base.gates
            },
        };
        let s = base.next(gates, &self.primary, self.top);
        self.built = Some(s.clone());
        Some(s)
    }

    /// Publishes the final snapshot once per lock acquisition so the data path
    /// observes each multi-event step atomically.
    fn publish(&mut self) {
        if let Some(p) = &self.peer.path {
            debug_assert!(p.check_invariants().is_ok(), "{:?}", p.check_invariants());
        }
        if let Some(s) = self.snapshot() {
            let sh = self.shared.as_ref().expect("a snapshot has a peer");
            sh.path.publish(s);
        }
        self.built = None;
    }
}

/// Clear `primary` and publish an empty snapshot to break the `Arc` cycle
/// (`Snapshot -> Session -> SharedPath -> Snapshot`) when the peer is dropped.
impl Drop for PeerState {
    fn drop(&mut self) {
        self.primary = None;
        self.publish();
    }
}

pub struct PeerEntry {
    state: Mutex<PeerState>,
}

impl PeerEntry {
    pub(crate) fn new(timing: Timing) -> Arc<PeerEntry> {
        Arc::new(PeerEntry {
            state: Mutex::new(PeerState {
                peer: Peer::new(timing),
                shared: None,
                primary: None,
                top: None,
                built: None,
            }),
        })
    }

    /// Runs `f` under the peer lock and publishes the resulting snapshot on unlock.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut PeerState) -> R) -> R {
        let mut st = self.state.lock();
        let r = f(&mut st);
        st.publish();
        r
    }

    pub(crate) fn with_path<R>(&self, f: impl FnOnce(&mut PeerPath) -> R) -> Option<R> {
        self.with(|st| st.peer.path.as_mut().map(f))
    }
}
