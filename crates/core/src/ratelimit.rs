//! Token buckets: [`Bucket`] for a single limit and [`Keyed`] for per-key
//! limits in a bounded table. Callers drop rate-limited messages rather than
//! queuing them; [`Full`] controls table-full behavior.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::time::Duration;

use crate::time::Instant;

/// Token bucket (`rate` tokens/sec, capped at `burst`). Compares and hashes
/// `f64` bit patterns so model checkers can hash states containing buckets.
#[derive(Debug, Clone, Copy)]
pub struct Bucket {
    tokens: f64,
    at: Instant,
}

impl PartialEq for Bucket {
    fn eq(&self, other: &Bucket) -> bool {
        self.tokens.to_bits() == other.tokens.to_bits() && self.at == other.at
    }
}

impl Eq for Bucket {}

impl Hash for Bucket {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.tokens.to_bits().hash(h);
        self.at.hash(h);
    }
}

impl Bucket {
    pub fn full(burst: f64, now: Instant) -> Bucket {
        Bucket {
            tokens: burst,
            at: now,
        }
    }

    pub fn refill(&mut self, now: Instant, rate: f64, burst: f64) {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + dt * rate).min(burst);
        self.at = self.at.max(now);
    }

    pub fn tokens(&self) -> f64 {
        self.tokens
    }

    #[cfg(kani)]
    pub(crate) fn from_parts(tokens: f64, at: Instant) -> Bucket {
        Bucket { tokens, at }
    }

    #[cfg(kani)]
    pub(crate) fn at(&self) -> Instant {
        self.at
    }

    pub fn take(&mut self) -> bool {
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn check(&mut self, now: Instant, rate: f64, burst: f64) -> bool {
        self.refill(now, rate, burst);
        self.take()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    /// Clears the entire table when full, resetting every key to a fresh burst.
    /// Cheap, but an attacker who controls keys can reset any bucket by sending
    /// `cap` distinct keys; use only for trusted/internal keys.
    Clear,
    /// Evicts fully refilled buckets at most once per `1 / rate` seconds and
    /// denies the new key if the table is still full. Safe for attacker-chosen
    /// keys as long as keeping `cap` buckets non-full exceeds `cap * rate`
    /// checks/sec.
    Deny,
}

/// Bounded map of up to `cap` per-key [`Bucket`]s. Compares and hashes by
/// settings and entries for model checking.
#[derive(Debug, Clone)]
pub struct Keyed<K> {
    rate: f64,
    burst: f64,
    cap: usize,
    full: Full,
    /// Earliest time the next eviction scan may run under [`Full::Deny`].
    rescan_at: Option<Instant>,
    buckets: HashMap<K, Bucket>,
}

impl<K: Hash + Eq + Copy> Keyed<K> {
    pub fn new(rate: f64, burst: f64, cap: usize, full: Full) -> Keyed<K> {
        Keyed {
            rate,
            burst,
            cap,
            full,
            rescan_at: None,
            buckets: HashMap::new(),
        }
    }

    pub fn check(&mut self, now: Instant, key: K) -> bool {
        if self.buckets.len() >= self.cap && !self.buckets.contains_key(&key) {
            match self.full {
                Full::Clear => self.buckets.clear(),
                Full::Deny => {
                    if self.rescan_at.is_none_or(|at| now >= at) {
                        let (rate, burst) = (self.rate, self.burst);
                        self.buckets.retain(|_, b| {
                            b.tokens + now.saturating_duration_since(b.at).as_secs_f64() * rate
                                < burst
                        });
                        self.rescan_at = Some(now + Duration::from_secs_f64(1.0 / rate));
                    }
                    if self.buckets.len() >= self.cap {
                        return false;
                    }
                }
            }
        }
        let (rate, burst) = (self.rate, self.burst);
        self.buckets
            .entry(key)
            .or_insert_with(|| Bucket::full(burst, now))
            .check(now, rate, burst)
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    pub fn cap(&self) -> usize {
        self.cap
    }
}

impl<K: Hash + Eq> PartialEq for Keyed<K> {
    fn eq(&self, other: &Keyed<K>) -> bool {
        self.rate.to_bits() == other.rate.to_bits()
            && self.burst.to_bits() == other.burst.to_bits()
            && self.cap == other.cap
            && self.full == other.full
            && self.rescan_at == other.rescan_at
            && self.buckets == other.buckets
    }
}

impl<K: Hash + Eq> Eq for Keyed<K> {}

impl<K: Hash + Eq + Ord> Hash for Keyed<K> {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.rate.to_bits().hash(h);
        self.burst.to_bits().hash(h);
        self.cap.hash(h);
        self.rescan_at.hash(h);
        let mut v: Vec<(&K, &Bucket)> = self.buckets.iter().collect();
        v.sort_by(|a, b| a.0.cmp(b.0));
        v.hash(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn bucket_burst_then_rate() {
        let t0 = Instant::now();
        let mut b = Bucket::full(5.0, t0);
        assert_eq!((0..10).filter(|_| b.check(t0, 10.0, 5.0)).count(), 5);
        let t1 = t0 + Duration::from_millis(300);
        assert_eq!((0..10).filter(|_| b.check(t1, 10.0, 5.0)).count(), 3);
        // An earlier time never refills nor moves the bucket back.
        assert!(!b.check(t0, 10.0, 5.0));
    }

    #[test]
    fn keys_are_independent() {
        let t0 = Instant::now();
        let mut k = Keyed::new(1.0, 2.0, 16, Full::Clear);
        assert!(k.check(t0, 1) && k.check(t0, 1));
        assert!(!k.check(t0, 1));
        assert!(k.check(t0, 2));
    }

    #[test]
    fn bucket_never_holds_more_than_its_burst() {
        let t0 = Instant::now();
        let mut b = Bucket::full(5.0, t0);
        let t1 = t0 + Duration::from_secs(10);
        assert_eq!((0..100).filter(|_| b.check(t1, 10.0, 5.0)).count(), 5);
    }

    #[test]
    fn bucket_ignores_time_going_back() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(1);
        let mut b = Bucket::full(5.0, t1);
        while b.check(t1, 1.0, 5.0) {}
        assert!(!b.check(t0, 1.0, 5.0));
        // One second after t1: one token, not two.
        let t2 = t1 + Duration::from_secs(1);
        assert_eq!((0..5).filter(|_| b.check(t2, 1.0, 5.0)).count(), 1);
    }

    #[test]
    fn bounded_table() {
        let t0 = Instant::now();
        let mut k = Keyed::new(1.0, 1.0, 3, Full::Clear);
        for key in 0..3 {
            assert!(k.check(t0, key));
        }
        assert!(!k.check(t0, 2), "a known key keeps its bucket");
        assert_eq!(k.len(), 3);
        assert!(k.check(t0, 3));
        assert_eq!(k.len(), 1);
        assert!(k.check(t0, 0), "forgotten keys start over");
    }

    #[test]
    fn deny_when_full() {
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);
        let mut k = Keyed::new(10.0, 2.0, 2, Full::Deny);
        assert!(k.check(ms(0), 0));
        assert!(k.check(ms(50), 1) && k.check(ms(50), 1));
        // Nothing refilled: refused, and the drained buckets stay.
        assert!(!k.check(ms(60), 2));
        assert_eq!(k.len(), 2);
        // Key 0 refilled at 100 ms, but no rescan before 160 ms.
        assert!(!k.check(ms(150), 2));
        assert!(k.check(ms(160), 2));
        assert_eq!(k.len(), 2);
        // Key 1 kept its drained bucket: 1.1 tokens refilled since.
        assert!(k.check(ms(160), 1));
        assert!(!k.check(ms(160), 1));
    }
}
