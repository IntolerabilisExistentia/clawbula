//! Per-address path state table ([`Paths`]), kept sorted by [`Address::order`]
//! and bounded to [`MAX_PATHS`] on prune.

use core::net::SocketAddr;

use crate::Instant;
use crate::types::Types;

use super::{Address, Addrs, Items, List, MAX_PATHS, Table};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct PathInfo {
    /// Last successful probe proof; cleared when the remote changes.
    pub proven_at: Option<Instant>,
    /// Last time this address sent us a probe (makes it a reflexive candidate).
    pub reflexive_at: Option<Instant>,
    pub failures: u32,
    pub retry_at: Option<Instant>,
}

/// Sorted list backing [`Table`] (preferred over `BTreeMap` so Kani proofs can
/// replace it with a fixed-capacity array; see [`List`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Paths<A = SocketAddr>(List<(A, PathInfo), 2>);

impl<A> Default for Paths<A> {
    fn default() -> Paths<A> {
        Paths(List::new())
    }
}

impl<A: Address> Paths<A> {
    fn find(&self, a: &A) -> Result<usize, usize> {
        self.0.binary_search_by(|(k, _)| k.order(a))
    }

    pub fn get(&self, a: &A) -> Option<PathInfo> {
        for (b, p) in self.0.items() {
            if b == *a {
                return Some(p);
            }
        }
        None
    }

    // Mutates via linear scan rather than indexing through a search result (see `list`).
    fn update(&mut self, a: &A, f: impl FnOnce(&mut PathInfo)) {
        for (b, p) in self.0.iter_mut() {
            if b == a {
                f(p);
                return;
            }
        }
    }

    /// Runs `f` on `a`'s entry, inserting a default entry if missing.
    pub(super) fn with<R>(&mut self, a: A, f: impl FnOnce(&mut PathInfo) -> R) -> R {
        if let Err(i) = self.find(&a) {
            self.0.insert(i, (a, PathInfo::default()));
        }
        let mut r = None;
        self.update(&a, |p| r = Some(f(p)));
        r.expect("an entry")
    }

    #[cfg(test)]
    pub(super) fn contains_key(&self, a: &A) -> bool {
        self.find(a).is_ok()
    }

    /// Returns a mutable reference to `a`'s entry, inserting a default if missing.
    pub fn entry(&mut self, a: A) -> &mut PathInfo {
        let i = match self.find(&a) {
            Ok(i) => i,
            Err(i) => {
                self.0.insert(i, (a, PathInfo::default()));
                i
            }
        };
        &mut self.0[i].1
    }

    pub fn iter(&self) -> impl Iterator<Item = (&A, &PathInfo)> {
        self.0.iter().map(|(a, p)| (a, p))
    }

    fn values_mut(&mut self) -> impl Iterator<Item = &mut PathInfo> {
        self.0.iter_mut().map(|(_, p)| p)
    }

    fn those(&self, f: impl Fn(&PathInfo) -> bool) -> Addrs<A> {
        let mut those = List::new();
        for (a, p) in self.0.items() {
            if f(&p) {
                those.push(a);
            }
        }
        Addrs::sorted(those)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<A: Address, T: Types<Addr = A, Stamp = Instant, Set = Addrs<A>>> Table<T> for Paths<A> {
    fn proof(&self, a: A) -> Option<Instant> {
        self.get(&a).and_then(|p| p.proven_at)
    }

    fn prove(&mut self, a: A, at: Instant) {
        self.with(a, |p| p.proven_at = Some(at));
    }

    fn forget_proofs(&mut self, keep: Option<A>) {
        for (a, p) in self.0.iter_mut() {
            if keep != Some(*a) {
                p.proven_at = None;
            }
        }
    }

    fn proofs(&self) -> impl Iterator<Item = (A, Instant)> + '_ {
        self.0
            .items()
            .filter_map(|(a, p)| p.proven_at.map(|t| (a, t)))
    }

    fn reflexive(&self, a: A) -> Option<Instant> {
        self.get(&a).and_then(|p| p.reflexive_at)
    }

    fn reflect(&mut self, a: A, at: Instant) {
        self.with(a, |p| p.reflexive_at = Some(at));
    }

    fn unreflect(&mut self, a: A) {
        self.update(&a, |p| p.reflexive_at = None);
    }

    fn reflexives(&self) -> Addrs<A> {
        self.those(|p| p.reflexive_at.is_some())
    }

    fn failing(&self, a: A) -> bool {
        self.get(&a).is_some_and(|p| p.failures > 0)
    }

    fn any_failing(&self) -> bool {
        self.0.iter().any(|(_, p)| p.failures > 0)
    }

    fn fail(&mut self, a: A) -> u32 {
        self.with(a, |p| {
            p.failures = p.failures.saturating_add(1);
            p.failures
        })
    }

    fn fail_once(&mut self, a: A) {
        self.with(a, |p| p.failures = 1);
    }

    fn retry(&self, a: A) -> Option<Instant> {
        self.get(&a).and_then(|p| p.retry_at)
    }

    fn back_off(&mut self, a: A, at: Instant) {
        self.with(a, |p| p.retry_at = Some(at));
    }

    fn clear_failures(&mut self, a: Option<A>) {
        let clear = |p: &mut PathInfo| {
            p.failures = 0;
            p.retry_at = None;
        };
        match a {
            Some(a) => self.update(&a, clear),
            None => self.values_mut().for_each(clear),
        }
    }

    fn crowded(&self) -> bool {
        self.0.len() > MAX_PATHS
    }

    fn addrs(&self) -> Addrs<A> {
        self.those(|_| true)
    }

    fn remove(&mut self, a: A) {
        self.0.retain(|(b, _)| *b != a);
    }
}
