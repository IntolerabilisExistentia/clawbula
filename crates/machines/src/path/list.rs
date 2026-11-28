//! List container: `Vec<T>` normally, and a fixed-capacity array `Fixed`
//! under `#[cfg(all(kani, feature = "proofs"))]`.
//!
//! CBMC struggles with heap buffers indexed by symbolic offsets (two probes in
//! a `Vec` exceeded 25 GB) and with references returned from early-exit
//! searches (losing the concrete offset forces byte-by-byte reads across the
//! entire enclosing state struct). `Fixed` avoids both: `push`/`insert`
//! assert capacity, reads yield values via [`Items`], mutations scan all slots
//! directly, and indexed loops replace slice iterator adapters to keep
//! symbolic execution fast.
//!
//! `ROOM` is the fixed capacity used in proofs (ignored for `Vec`). The
//! default of 4 fits two candidates plus two addresses that probed us before
//! dedup in two-address proofs.

#[cfg(not(all(kani, feature = "proofs")))]
pub type List<T, const ROOM: usize = 4> = alloc::vec::Vec<T>;
#[cfg(all(kani, feature = "proofs"))]
pub type List<T, const ROOM: usize = 4> = Fixed<T, ROOM>;

#[cfg(all(kani, feature = "proofs"))]
pub use fixed::Fixed;

/// Iterates over a list's elements by value without creating slot references.
pub trait Items<T> {
    fn items(&self) -> impl Iterator<Item = T> + '_;
}

impl<T: Copy> Items<T> for alloc::vec::Vec<T> {
    fn items(&self) -> impl Iterator<Item = T> + '_ {
        self.iter().copied()
    }
}

#[cfg(all(kani, feature = "proofs"))]
mod fixed {
    use alloc::vec::Vec;
    use core::cmp::Ordering;

    /// Packed fixed-capacity array (`Some` elements contiguous from index 0).
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    pub struct Fixed<T, const N: usize>([Option<T>; N]);

    impl<T, const N: usize> Default for Fixed<T, N> {
        fn default() -> Fixed<T, N> {
            Fixed([const { None }; N])
        }
    }

    impl<T, const N: usize> Fixed<T, N> {
        pub fn new() -> Fixed<T, N> {
            Fixed::default()
        }

        pub fn len(&self) -> usize {
            let mut n = 0;
            while n < N && self.0[n].is_some() {
                n += 1;
            }
            n
        }

        pub fn is_empty(&self) -> bool {
            self.0[0].is_none()
        }

        pub fn push(&mut self, x: T) {
            assert!(self.0[N - 1].is_none(), "a list of a proof has room");
            for k in 0..N {
                if self.0[k].is_none() {
                    self.0[k] = Some(x);
                    return;
                }
            }
        }

        /// Inserts `x` at index `i`, shifting later elements right.
        /// Uses `mem::replace` over all slots because CBMC unrolls
        /// `rotate_right` and symbolic-start loops poorly.
        pub fn insert(&mut self, i: usize, x: T) {
            assert!(self.0[N - 1].is_none(), "a list of a proof has room");
            assert!(i <= self.len());
            let mut carry = Some(x);
            let mut k = 0;
            while k < N {
                if k >= i {
                    carry = core::mem::replace(&mut self.0[k], carry);
                }
                k += 1;
            }
        }

        pub fn clear(&mut self) {
            *self = Fixed::default();
        }

        pub fn iter(&self) -> Iter<'_, T, N> {
            Iter {
                slots: &self.0,
                next: 0,
            }
        }

        pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
            self.0.iter_mut().map_while(Option::as_mut)
        }

        pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
            self.retain_mut(|x| keep(x));
        }

        pub fn retain_mut(&mut self, mut keep: impl FnMut(&mut T) -> bool) {
            let mut n = 0;
            for i in 0..N {
                if let Some(mut x) = self.0[i].take()
                    && keep(&mut x)
                {
                    self.0[n] = Some(x);
                    n += 1;
                }
            }
        }

        /// Linear search with `slice::binary_search_by` semantics on a sorted list.
        pub fn binary_search_by(&self, mut f: impl FnMut(&T) -> Ordering) -> Result<usize, usize> {
            let mut i = 0;
            while i < N {
                let Some(x) = &self.0[i] else {
                    break;
                };
                match f(x) {
                    Ordering::Less => {}
                    Ordering::Equal => return Ok(i),
                    Ordering::Greater => return Err(i),
                }
                i += 1;
            }
            Err(i)
        }

        pub fn sort_unstable_by(&mut self, mut f: impl FnMut(&T, &T) -> Ordering) {
            self.sort_by_gt(|a, b| f(a, b).is_gt());
        }

        pub fn sort_by_key<K: Ord>(&mut self, mut f: impl FnMut(&T) -> K) {
            self.sort_by_gt(|a, b| f(a) > f(b));
        }

        /// Stable bubble sort (matches `sort_by_key`'s stability guarantee).
        /// Uses concrete `0..N` bounds and `Option::take` swaps so CBMC avoids
        /// symbolic slice indexing and `ptr::swap_nonoverlapping`.
        fn sort_by_gt(&mut self, mut gt: impl FnMut(&T, &T) -> bool) {
            for i in 0..N {
                for j in 0..N - 1 - i {
                    let swap = match (&self.0[j], &self.0[j + 1]) {
                        (Some(a), Some(b)) => gt(a, b),
                        _ => false,
                    };
                    if swap {
                        let a = self.0[j].take();
                        let b = self.0[j + 1].take();
                        self.0[j] = b;
                        self.0[j + 1] = a;
                    }
                }
            }
        }

        pub fn to_vec(&self) -> Vec<T>
        where
            T: Clone,
        {
            self.iter().cloned().collect()
        }
    }

    impl<T: PartialEq, const N: usize> Fixed<T, N> {
        pub fn contains(&self, x: &T) -> bool {
            let mut i = 0;
            while i < N {
                match &self.0[i] {
                    Some(y) if y == x => return true,
                    Some(_) => i += 1,
                    None => return false,
                }
            }
            false
        }

        pub fn dedup(&mut self) {
            let mut n = 0;
            for i in 0..N {
                if let Some(x) = self.0[i].take() {
                    let repeat = n > 0 && self.0[n - 1].as_ref() == Some(&x);
                    if !repeat {
                        self.0[n] = Some(x);
                        n += 1;
                    }
                }
            }
        }
    }

    /// Reference iterator indexing slots directly to avoid slice-iterator overhead in CBMC.
    pub struct Iter<'a, T, const N: usize> {
        slots: &'a [Option<T>; N],
        next: usize,
    }

    impl<'a, T, const N: usize> Iterator for Iter<'a, T, N> {
        type Item = &'a T;

        fn next(&mut self) -> Option<&'a T> {
            let i = self.next;
            self.next += 1;
            if i < N { self.slots[i].as_ref() } else { None }
        }
    }

    /// By-value iterator reading slots directly without constructing element references.
    pub struct Copies<'a, T, const N: usize> {
        slots: &'a [Option<T>; N],
        next: usize,
    }

    impl<T: Copy, const N: usize> Iterator for Copies<'_, T, N> {
        type Item = T;

        fn next(&mut self) -> Option<T> {
            let i = self.next;
            self.next += 1;
            if i < N { self.slots[i] } else { None }
        }
    }

    impl<T: Copy, const N: usize> super::Items<T> for Fixed<T, N> {
        fn items(&self) -> impl Iterator<Item = T> + '_ {
            Copies {
                slots: &self.0,
                next: 0,
            }
        }
    }

    impl<T, const N: usize> core::ops::Index<usize> for Fixed<T, N> {
        type Output = T;

        fn index(&self, i: usize) -> &T {
            self.0[i].as_ref().expect("an item")
        }
    }

    impl<T, const N: usize> core::ops::IndexMut<usize> for Fixed<T, N> {
        fn index_mut(&mut self, i: usize) -> &mut T {
            self.0[i].as_mut().expect("an item")
        }
    }

    impl<T, const N: usize> Extend<T> for Fixed<T, N> {
        fn extend<I: IntoIterator<Item = T>>(&mut self, items: I) {
            for x in items {
                self.push(x);
            }
        }
    }

    impl<'a, T: Copy + 'a, const N: usize> Extend<&'a T> for Fixed<T, N> {
        fn extend<I: IntoIterator<Item = &'a T>>(&mut self, items: I) {
            self.extend(items.into_iter().copied());
        }
    }

    impl<T, const N: usize> FromIterator<T> for Fixed<T, N> {
        fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Fixed<T, N> {
            let mut l = Fixed::new();
            l.extend(items);
            l
        }
    }

    impl<T, const N: usize> From<Vec<T>> for Fixed<T, N> {
        fn from(v: Vec<T>) -> Fixed<T, N> {
            v.into_iter().collect()
        }
    }

    impl<T, const N: usize> IntoIterator for Fixed<T, N> {
        type Item = T;
        type IntoIter =
            core::iter::MapWhile<core::array::IntoIter<Option<T>, N>, fn(Option<T>) -> Option<T>>;

        fn into_iter(self) -> Self::IntoIter {
            self.0
                .into_iter()
                .map_while(core::convert::identity as fn(_) -> _)
        }
    }
}
