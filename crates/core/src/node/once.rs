//! Per-step memoization for state-machine views.
//!
//! Workers mutate atomic session and timer fields concurrently, while
//! state-machine steps assume a consistent view of the world. Memoizing the
//! first read ensures a step never observes two different values for the same query.

use std::cell::Cell;

pub(crate) struct Once<T: Copy>(Cell<Option<T>>);

impl<T: Copy> Once<T> {
    pub(crate) fn new() -> Once<T> {
        Once(Cell::new(None))
    }

    pub(crate) fn get(&self, f: impl FnOnce() -> T) -> T {
        if let Some(v) = self.0.get() {
            return v;
        }
        let v = f();
        self.0.set(Some(v));
        v
    }

    /// Returns the memoized value if the step queried it.
    pub(crate) fn asked(&self) -> Option<T> {
        self.0.get()
    }
}

/// Per-session memoization keyed by session index (at most four sessions are
/// inspected in a single step: machine slots plus the event's session).
pub(crate) struct PerSession<T: Copy>(Cell<[Option<(u32, T)>; 4]>);

impl<T: Copy> PerSession<T> {
    pub(crate) fn new() -> PerSession<T> {
        PerSession(Cell::new([None; 4]))
    }

    pub(crate) fn get(&self, index: u32, f: impl FnOnce() -> T) -> T {
        let mut all = self.0.get();
        if let Some(&(_, v)) = all.iter().flatten().find(|(i, _)| *i == index) {
            return v;
        }
        let v = f();
        match all.iter_mut().find(|e| e.is_none()) {
            Some(e) => *e = Some((index, v)),
            None => debug_assert!(false, "a step looked at more than four sessions"),
        }
        self.0.set(all);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_answer_stays() {
        let o = Once::new();
        assert_eq!(o.get(|| 1), 1);
        assert_eq!(o.get(|| 2), 1);
        let p = PerSession::new();
        assert_eq!(p.get(7, || 1), 1);
        assert_eq!(p.get(8, || 2), 2);
        assert_eq!(p.get(7, || 3), 1);
    }
}
