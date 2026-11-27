//! Sorted, deduplicated address set implementation ([`Addrs`]).

use core::cmp::Ordering;
use core::fmt::Debug;
use core::hash::Hash;
use core::net::SocketAddr;

use super::discovery::addr_order;
use super::{Items, List, Set};

/// Address type stored in [`Addrs`], [`Paths`](super::Paths), and
/// [`ProbeList`](super::ProbeList).
///
/// `order` must define a total order consistent with `Eq`.
pub trait Address: Copy + Eq + Hash + Debug {
    fn order(&self, o: &Self) -> Ordering;
}

impl Address for SocketAddr {
    fn order(&self, o: &SocketAddr) -> Ordering {
        addr_order(self, o)
    }
}

/// Deduplicated address list kept sorted by [`Address::order`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Addrs<A = SocketAddr>(List<A>);

impl<A> Default for Addrs<A> {
    fn default() -> Addrs<A> {
        Addrs(List::new())
    }
}

impl<A: Address> Addrs<A> {
    pub fn of(addrs: impl IntoIterator<Item = A>) -> Addrs<A> {
        let mut s = Addrs::default();
        for a in addrs {
            s.insert(a);
        }
        s
    }

    /// Wraps a list that is already sorted and deduplicated.
    pub(super) fn sorted(l: List<A>) -> Addrs<A> {
        Addrs(l)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn list(&self) -> &List<A> {
        &self.0
    }
}

impl<A: Address> Set<A> for Addrs<A> {
    fn contains(&self, a: A) -> bool {
        self.0.contains(&a)
    }

    fn insert(&mut self, a: A) {
        if let Err(i) = self.0.binary_search_by(|b| b.order(&a)) {
            self.0.insert(i, a);
        }
    }

    fn union(&mut self, o: &Addrs<A>) {
        for a in o.0.items() {
            self.insert(a);
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn iter(&self) -> impl Iterator<Item = A> + '_ {
        self.0.items()
    }

    fn best<K: Ord>(mut self, n: usize, key: impl Fn(A) -> K) -> Addrs<A> {
        if self.0.len() > n {
            let mut ranked = self.0.clone();
            ranked.sort_by_key(|a| core::cmp::Reverse(key(*a)));
            let kept: List<A> = ranked.into_iter().take(n).collect();
            self.0.retain(|a| kept.contains(a));
        }
        self
    }
}

impl<A: core::fmt::Display> core::fmt::Display for Addrs<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[")?;
        for (i, a) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            a.fmt(f)?;
        }
        f.write_str("]")
    }
}
