//! Lock-free fast-path snapshot published by [`PeerPath`] for the data path.

use core::net::SocketAddr;

use crate::Instant;

use super::*;

/// Published snapshot of path state checked by the data path before acquiring
/// the [`PeerPath`] lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Gates<A = SocketAddr, S = Instant> {
    pub remote: Remote<A>,
    /// Local path clock (see `route`).
    pub clock: Clock,
    /// Last accepted peer clock and source remote.
    pub followed: Option<(Clock, Remote<A>)>,
    pub next_check: S,
}

impl<A: Copy + Eq, S> Gates<A, S> {
    /// Returns whether an authenticated roaming packet from `from` with path
    /// clock `peer` must be handed to the path machine ([`Event::Rx`]).
    ///
    /// Returns true when `roams` is set and either we have no remote, the peer
    /// has a new move counter, or the `(clock, source)` pair differs from the
    /// last accepted packet.
    #[inline]
    pub fn rx_needed(&self, from: Option<A>, roams: bool, peer: Clock) -> bool {
        let at = from.map_or(Remote::Relay, Remote::Direct);
        roams
            && (self.remote == Remote::None
                || peer.moves != self.clock.echo
                || self.followed != Some((peer, at)))
    }
}

impl<A> Gates<A, Instant> {
    /// Returns whether a periodic promotion check ([`Event::TrafficCheck`]) is
    /// due at `now`.
    #[inline]
    pub fn check_due(&self, now: Instant) -> bool {
        now >= self.next_check
    }
}
