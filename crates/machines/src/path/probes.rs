//! In-flight candidate probes ([`ProbeList`]), kept sorted by address with at
//! most one entry per address.

use core::net::SocketAddr;

use crate::Instant;
use crate::types::Types;

use super::{Address, Addrs, Items, List, Probes, Token};

/// In-flight probe state for a single candidate address (remote challenges are
/// tracked separately in [`Challenge`](super::Challenge)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Probe<A = SocketAddr> {
    /// Token sent on the most recent attempt.
    pub token: Token,
    pub to: A,
    pub tries: u8,
    pub sent_at: Instant,
    /// Scheduled time for the next retry, or timeout after the final attempt.
    pub next_at: Instant,
    /// True if the most recent attempt was sent after a local network change.
    pub after_move: bool,
    /// True if an incoming peer probe already reset this probe's retry count once.
    pub renewed: bool,
}

/// Sorted list of in-flight probes (capacity 2 under Kani proofs).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProbeList<A = SocketAddr>(List<Probe<A>, 2>);

impl<A> Default for ProbeList<A> {
    fn default() -> ProbeList<A> {
        ProbeList(List::new())
    }
}

impl<A: Address> ProbeList<A> {
    // Plain loop avoids iterator-adapter overhead in Kani/CBMC (see `list`).
    #[allow(clippy::manual_find)]
    fn get(&self, a: A) -> Option<Probe<A>> {
        for p in self.0.items() {
            if p.to == a {
                return Some(p);
            }
        }
        None
    }

    fn update(&mut self, a: A, f: impl FnOnce(&mut Probe<A>)) {
        for p in self.0.iter_mut() {
            if p.to == a {
                f(p);
                return;
            }
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Probe<A>> {
        self.0.iter()
    }

    #[cfg(test)]
    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Probe<A>> {
        self.0.iter_mut()
    }

    /// Inserts a probe in sorted address order (used by tests and proofs).
    pub fn put(&mut self, p: Probe<A>) {
        let i = match self.0.binary_search_by(|q| q.to.order(&p.to)) {
            Ok(i) | Err(i) => i,
        };
        self.0.insert(i, p);
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<A: Address, T: Types<Addr = A, Stamp = Instant, Set = Addrs<A>, Tag = Token, Token = Token>>
    Probes<T> for ProbeList<A>
{
    fn out(&self) -> Addrs<A> {
        Addrs::sorted(self.0.iter().map(|p| p.to).collect())
    }

    fn has(&self, a: A) -> bool {
        self.get(a).is_some()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn tries(&self, a: A) -> u8 {
        self.get(a).map_or(0, |p| p.tries)
    }

    fn after_move(&self, a: A) -> bool {
        self.get(a).is_some_and(|p| p.after_move)
    }

    fn renewed(&self, a: A) -> bool {
        self.get(a).is_some_and(|p| p.renewed)
    }

    fn sent_at(&self, a: A) -> Option<Instant> {
        self.get(a).map(|p| p.sent_at)
    }

    fn next_at(&self, a: A) -> Option<Instant> {
        self.get(a).map(|p| p.next_at)
    }

    fn start(&mut self, a: A, tag: Token, sent: Instant, next: Instant, after: bool) {
        self.0.retain(|p| p.to != a);
        self.put(Probe {
            token: tag,
            to: a,
            tries: 1,
            sent_at: sent,
            next_at: next,
            after_move: after,
            renewed: false,
        });
    }

    fn again(&mut self, a: A, tag: Token, sent: Instant, next: Instant, after: bool) {
        self.update(a, |p| {
            p.tries += 1;
            p.token = tag;
            p.sent_at = sent;
            p.next_at = next;
            p.after_move = after;
        });
    }

    fn renew(&mut self, a: A) {
        self.update(a, |p| {
            p.tries = 1;
            p.renewed = true;
        });
    }

    fn drop(&mut self, a: A) {
        self.0.retain(|p| p.to != a);
    }

    fn clear_after_move(&mut self) {
        for p in self.0.iter_mut() {
            p.after_move = false;
        }
    }

    fn find(&self, token: &Token) -> Option<A> {
        // Compare as u128 so Kani/CBMC avoids unrolling a 16-byte loop.
        let t = u128::from_ne_bytes(*token);
        for p in self.0.items() {
            if u128::from_ne_bytes(p.token) == t {
                return Some(p.to);
            }
        }
        None
    }

    fn find_bad(&self, bad: impl Fn(u8, Instant, Instant) -> bool) -> Option<A> {
        for p in self.0.iter() {
            if bad(p.tries, p.sent_at, p.next_at) {
                return Some(p.to);
            }
        }
        None
    }

    fn twice(&self) -> Option<A> {
        let mut last = None;
        for p in self.0.iter() {
            if last == Some(p.to) {
                return last;
            }
            last = Some(p.to);
        }
        None
    }
}
