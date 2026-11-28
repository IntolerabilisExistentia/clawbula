//! Fixed-capacity sliding-window rate limiters for path moves and punch requests.

use core::time::Duration;

use crate::Instant;

use super::{MAX_MOVES, MAX_PUNCHES};

/// Sliding-window timestamps for upward path moves and accepted punch requests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Limits {
    pub(super) moves: Recent<MAX_MOVES>,
    pub(super) punches: Recent<MAX_PUNCHES>,
}

impl Limits {
    /// Returns how many punch requests were accepted within [`super::PUNCH_WINDOW`] ending at `now`.
    pub fn punches_taken(&self, now: Instant) -> usize {
        self.punches
            .iter()
            .filter(|t| now < *t + super::PUNCH_WINDOW)
            .count()
    }
}

/// Packed fixed-capacity buffer of up to `N` timestamps (oldest first, no heap allocation).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Recent<const N: usize>([Option<Instant>; N]);

impl<const N: usize> Default for Recent<N> {
    fn default() -> Recent<N> {
        Recent([None; N])
    }
}

impl<const N: usize> Recent<N> {
    /// Drops entries older than or equal to `window` before `now`.
    pub(super) fn forget(&mut self, now: Instant, window: Duration) {
        let mut n = 0;
        for i in 0..N {
            if let Some(t) = self.0[i].take()
                && now < t + window
            {
                self.0[n] = Some(t);
                n += 1;
            }
        }
    }

    pub(super) fn is_full(&self) -> bool {
        self.0[N - 1].is_some()
    }

    pub(super) fn push(&mut self, t: Instant) {
        debug_assert!(!self.is_full(), "no room for another time");
        // Scan all slots directly rather than writing through a searched
        // reference (keeps Kani/CBMC formulas small; see `list`).
        #[allow(clippy::needless_range_loop)]
        for k in 0..N {
            if self.0[k].is_none() {
                self.0[k] = Some(t);
                return;
            }
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = Instant> + '_ {
        self.0.iter().map_while(|t| *t)
    }
}
