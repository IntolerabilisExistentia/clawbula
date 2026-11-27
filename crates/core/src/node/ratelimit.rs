//! Rate limiting for handshake message 1 (the only unauthenticated input that
//! incurs significant CPU work). Per-source buckets engage only when the global
//! bucket drops below half capacity so a single flooder cannot starve other
//! peers while NATed peers are unaffected under normal load.

use std::net::IpAddr;

use crate::ratelimit::{Bucket, Full, Keyed};
use crate::time::Instant;

/// Maximum message 1 packets processed per second globally.
pub const GLOBAL_RATE: f64 = 4000.0;
pub const GLOBAL_BURST: f64 = 1000.0;
/// Maximum message 1 packets per second per source IP while under pressure.
pub const PER_IP_RATE: f64 = 10.0;
pub const PER_IP_BURST: f64 = 20.0;
/// Maximum tracked source buckets; cleared when full.
pub const MAX_SOURCES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limited {
    Global,
    /// Per-source bucket exhausted while global bucket is under half capacity.
    Source,
}

#[derive(Debug)]
pub struct RateLimiter {
    rate: f64,
    burst: f64,
    global: Bucket,
    sources: Keyed<IpAddr>,
}

impl RateLimiter {
    pub fn new(now: Instant) -> RateLimiter {
        Self::with_rates(now, GLOBAL_RATE, GLOBAL_BURST, PER_IP_RATE, PER_IP_BURST)
    }

    pub fn with_rates(
        now: Instant,
        rate: f64,
        burst: f64,
        ip_rate: f64,
        ip_burst: f64,
    ) -> RateLimiter {
        RateLimiter {
            rate,
            burst,
            global: Bucket::full(burst, now),
            sources: Keyed::new(ip_rate, ip_burst, MAX_SOURCES, Full::Clear),
        }
    }

    pub fn check(&mut self, now: Instant, src: IpAddr) -> Result<(), Limited> {
        self.global.refill(now, self.rate, self.burst);
        if self.global.tokens() < self.burst / 2.0 && !self.sources.check(now, src) {
            return Err(Limited::Source);
        }
        if self.global.take() {
            Ok(())
        } else {
            Err(Limited::Global)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn global_cap_and_refill() {
        let t0 = Instant::now();
        let mut r = RateLimiter::with_rates(t0, 100.0, 10.0, 1000.0, 1000.0);
        let ok = (0..50)
            .filter(|_| r.check(t0, ip("1.1.1.1")).is_ok())
            .count();
        assert_eq!(ok, 10);
        let t1 = t0 + Duration::from_millis(100);
        let ok = (0..50)
            .filter(|_| r.check(t1, ip("1.1.1.1")).is_ok())
            .count();
        assert_eq!(ok, 10);
    }

    #[test]
    fn flooding_source_is_isolated() {
        let t0 = Instant::now();
        let mut r = RateLimiter::with_rates(t0, 100.0, 40.0, 5.0, 5.0);
        let (bad, good) = (ip("203.0.113.1"), ip("198.51.100.2"));
        let mut good_ok = 0;
        for ms in 0..2000u64 {
            let now = t0 + Duration::from_millis(ms);
            for _ in 0..10 {
                let _ = r.check(now, bad);
            }
            if ms % 250 == 0 && r.check(now, good).is_ok() {
                good_ok += 1;
            }
        }
        assert_eq!(good_ok, 8, "every legit message 1 got through");
    }

    #[test]
    fn no_per_source_limit_without_pressure() {
        let t0 = Instant::now();
        let mut r = RateLimiter::with_rates(t0, 1000.0, 1000.0, 1.0, 1.0);
        let nat = ip("100.64.0.1");
        assert!((0..400).all(|_| r.check(t0, nat).is_ok()));
    }
}
