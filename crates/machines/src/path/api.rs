//! Public interface for the path state machine: [`View`], [`Random`],
//! [`Event`], and [`Action`].

use core::net::SocketAddr;
use core::time::Duration;

use crate::types::Types;

use super::{Addrs, Cands, Class, Clock};

/// External state queried by [`PeerPath`](super::PeerPath).
pub trait View<T: Types> {
    /// True if this node is a hub (lighthouse or relay). Hubs never lead, do
    /// not run periodic discovery rounds (only after local network changes or
    /// path death), do not probe on network change, and do not fall back to
    /// relays.
    fn hub(&self) -> bool;
    /// True if this side leads path selection (`route`), determined by the
    /// smaller `(`[`role_preference`]`, static_key)` tuple (agreed on by both
    /// peers via the handshake).
    fn leads(&self) -> bool;
    /// Local quality class for a direct path to `addr`.
    fn class(&self, addr: T::Addr) -> Class;
    /// True if `addr` is canonical IPv6 (excluding IPv4-mapped addresses).
    fn v6(&self, addr: T::Addr) -> bool;
    /// True if `addr` is eligible as a path candidate ([`usable_candidate`](super::usable_candidate)).
    fn usable(&self, addr: T::Addr) -> bool;
    /// Known peer addresses beyond those received in handshakes and punch requests.
    fn candidates(&self) -> T::Set;
    fn allowed(&self, addr: T::Addr) -> bool;
    fn relay(&self) -> bool;
    /// Timestamp of the earliest unanswered outbound data packet.
    fn dead_since(&self) -> Option<T::Stamp>;
    /// Timestamp of the last received non-keepalive data packet from the peer.
    fn last_peer_data(&self) -> Option<T::Stamp>;
    fn last_tx(&self) -> Option<T::Stamp>;
    fn last_rx(&self) -> Option<T::Stamp>;
    /// Model-checking hook to enable known-bad rule mutations.
    fn mutant(&self, _m: Mutant) -> bool {
        false
    }
}

/// Preferred path-leadership role exchanged in the handshake.
///
/// The peer with the smaller `(RolePreference, static_key)` leads ([`View::leads`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RolePreference {
    Lead = 0,
    Either = 1,
    Follow = 2,
}

/// Reason for sending a punch request to the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum PunchReason {
    NetworkChange,
    IdleResume,
    Promotion,
    Recovery,
}

/// Computes this node's [`RolePreference`] for a peer.
///
/// Hubs always follow because they hold many tunnels on static addresses. A
/// non-hub with a static address configured for the peer prefers to lead so
/// path ranking uses its local view (which may see a private route the peer
/// only sees through NAT).
pub fn role_preference(hub: bool, static_host: bool) -> RolePreference {
    match (hub, static_host) {
        (true, _) => RolePreference::Follow,
        (false, true) => RolePreference::Lead,
        (false, false) => RolePreference::Either,
    }
}

/// Randomness source for probe tokens and timer jitter (deterministic in models).
pub trait Random<T: Types> {
    /// Generates a `(tag, wire_token)` pair for a probe attempt to `to`
    /// (`challenge` is true for remote liveness challenges).
    fn token(&mut self, to: T::Addr, challenge: bool) -> (T::Tag, T::Token);
    fn between(&mut self, lo: Duration, hi: Duration) -> Duration;
    fn jitter(&mut self, d: Duration, frac: f64) -> Duration;
}

/// Known-bad rule mutations used only by model-checker tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Mutant {
    /// Treat a probe reply as proving its source address even when it differs
    /// from the probed target.
    ReplyProvesSource,
    NoPunch,
    /// Allow the leader to follow peer packets that have not echoed its last move.
    NoEcho,
    /// Probe candidates disallowed by `View::allowed`.
    ProbeDenied,
    /// Subject the leader's roam follows to the upward-move rate limit.
    RoamWaits,
    /// Follow a reflection instead of staying on the current remote.
    FollowReflection,
}

// Candidates are stored inline so events avoid heap allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, repr(u8))]
pub enum Event<T: Types> {
    /// Newest authenticated roaming packet on the top (or newer) session that
    /// passed [`Gates`](super::Gates). `from` is `None` if relayed.
    Rx {
        from: Option<T::Addr>,
        clock: Clock,
    },
    Probe {
        from: Option<T::Addr>,
        token: T::Token,
    },
    Reply {
        from: Option<T::Addr>,
        token: T::Token,
    },
    /// A handshake created a session (`from` is `None` if relayed).
    /// `dead` is true if the peer had been declared dead with no answer since.
    Handshake {
        from: Option<T::Addr>,
        message2: bool,
        cands: T::Cands,
        dead: bool,
    },
    PunchRequest {
        cands: T::Cands,
    },
    NetworkChange,
    /// Local address candidates changed without an OS network-change event
    /// (e.g. a lighthouse observed a new reflexive address).
    OwnCandidates,
    /// First outbound packet after an idle period longer than [`IDLE_PUNCH_AFTER`](super::IDLE_PUNCH_AFTER).
    IdleResume,
    /// Periodic promotion check triggered by traffic ([`Gates::check_due`](super::Gates::check_due))
    /// or by acquiring the first sendable session.
    TrafficCheck,
    /// A relay reported the peer unreachable; if no other relay is available,
    /// the tunnel loses its path.
    RelayDown,
    Tick,
}

/// Actions emitted by [`PeerPath`](super::PeerPath).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Action<T: Types> {
    Probe {
        to: T::Addr,
        token: T::Token,
    },
    ProbeReply {
        to: T::Addr,
        token: T::Token,
    },
    /// Send a punch request carrying local candidates over both the session
    /// and a relay.
    Punch(PunchReason),
    /// No usable path remains; start a new handshake and mark the peer dead.
    Rehandshake,
    /// Send a keepalive to the active remote so the peer follows a local path
    /// move or learns our new source address after a network change.
    Keepalive,
    /// Direct remote is suspect; prepare relay connectivity for instant fallback.
    WantRelay,
    Wake,
    Note(Note<T>),
}

impl<T: Types<Set: Copy>> Copy for Action<T> {}
impl<T: Types<Set: Copy>> Copy for Note<T> {}

/// Per-step action list (bounded to 8 entries under Kani proofs; see [`List`](super::List)).
pub type Actions<T> = super::List<Action<T>, 8>;

/// Diagnostic events for logging and metrics.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Note<T: Types> {
    Probing {
        candidates: T::Set,
    },
    Moved {
        from: Remote<T::Addr>,
        to: Remote<T::Addr>,
        why: Why,
    },
    Challenging {
        remote: T::Addr,
    },
    /// A probe or reply arrived via relay or from a disallowed address.
    Ignored,
    /// A probe reply matched our token but arrived from a different address
    /// than the one probed.
    ReplyWrongAddr {
        from: T::Addr,
        probed: T::Addr,
    },
}

/// Cause of a remote path change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Why {
    Up,
    Death,
    Handshake,
    Roam,
}

/// Active send target for a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Remote<A = SocketAddr> {
    /// No usable path; a rehandshake is needed.
    None,
    Relay,
    Direct(A),
}

impl<A: Copy> Remote<A> {
    pub fn addr(self) -> Option<A> {
        match self {
            Remote::Direct(a) => Some(a),
            _ => None,
        }
    }
}

impl<A: core::fmt::Display> core::fmt::Display for Remote<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Remote::None => f.write_str("none"),
            Remote::Relay => f.write_str("relay"),
            Remote::Direct(a) => a.fmt(f),
        }
    }
}

/// Packed fixed-size array of up to [`MAX_CANDIDATES`](super::MAX_CANDIDATES)
/// peer candidates, kept inline so events stay `Copy` and allocation-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Candidates<A = SocketAddr>([Option<A>; super::MAX_CANDIDATES]);

impl<A> Default for Candidates<A> {
    fn default() -> Candidates<A> {
        Candidates([const { None }; super::MAX_CANDIDATES])
    }
}

impl<A: Copy> Candidates<A> {
    /// Copies up to [`MAX_CANDIDATES`](super::MAX_CANDIDATES) entries from `addrs`.
    pub fn new(addrs: &[A]) -> Candidates<A> {
        let mut c = Candidates::default();
        for (slot, a) in c.0.iter_mut().zip(addrs) {
            *slot = Some(*a);
        }
        c
    }

    /// Generates an arbitrary packed subset of `addrs` without loops (for Kani).
    #[cfg(all(kani, feature = "proofs"))]
    pub fn any(addrs: [A; 2]) -> Candidates<A> {
        let mut c = Candidates::default();
        let (first, second) = (kani::any(), kani::any());
        if first {
            c.0[0] = Some(addrs[0]);
        }
        if second {
            c.0[usize::from(first)] = Some(addrs[1]);
        }
        c
    }

    pub fn iter(&self) -> impl Iterator<Item = A> + '_ {
        self.0.iter().map_while(|a| *a)
    }

    pub fn is_empty(&self) -> bool {
        self.0[0].is_none()
    }
}

impl<A: super::Address> Cands<Addrs<A>> for Candidates<A> {
    fn set(&self) -> Addrs<A> {
        Addrs::of(self.iter())
    }
}
