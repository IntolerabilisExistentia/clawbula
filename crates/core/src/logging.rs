//! Logging helpers shared by the core and driver: compact `Display`
//! wrappers for log fields, and a sans-io rate limiter for repeating events.
//!
//! Levels: `error` = unrecoverable failure; `warn` = operator action needed
//! (rate-limited); `info` = lifecycle and state changes; `debug` = per
//! handshake, probe, or lighthouse message; `trace` = per packet.

use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Duration;

use parking_lot::Mutex;
use tracing::Level;

use crate::time::Instant;

/// Window over which repeated log lines are suppressed and counted.
pub const WINDOW: Duration = Duration::from_secs(60);
/// Maximum `(message, subject)` entries tracked; overflow subjects share one
/// fallback entry per message.
const MAX_ENTRIES: usize = 256;

struct Entry {
    since: Instant,
    repeated: u32,
    level: Level,
    subject: String,
}

/// Rate limiter backing [`rate_limited!`](crate::rate_limited).
pub struct LogLimiter {
    entries: Mutex<HashMap<(&'static str, u64), Entry>>,
}

static LIMITER: LazyLock<LogLimiter> = LazyLock::new(|| LogLimiter {
    entries: Mutex::new(HashMap::new()),
});

pub fn limiter() -> &'static LogLimiter {
    &LIMITER
}

/// Emits repeat summaries for expired rate-limit windows.
pub fn flush(now: Instant) {
    LIMITER.flush(now)
}

fn subject_hash(s: &(impl Hash + ?Sized)) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

impl LogLimiter {
    /// Returns `Some(repeats)` if this line should be logged now, or `None`
    /// if it was suppressed and counted.
    pub fn check<S: Hash + fmt::Display + ?Sized>(
        &self,
        msg: &'static str,
        subject: &S,
        level: Level,
        now: Instant,
    ) -> Option<u32> {
        let mut m = self.entries.lock();
        let mut key = (msg, subject_hash(subject));
        if !m.contains_key(&key) && m.len() >= MAX_ENTRIES {
            key.1 = 0;
        }
        match m.get_mut(&key) {
            Some(e) if now.saturating_duration_since(e.since) < WINDOW => {
                e.repeated = e.repeated.saturating_add(1);
                None
            }
            Some(e) => {
                let n = std::mem::take(&mut e.repeated);
                e.since = now;
                Some(n)
            }
            None => {
                let subject = if key.1 == 0 {
                    "(many)".to_string()
                } else {
                    subject.to_string()
                };
                m.insert(
                    key,
                    Entry {
                        since: now,
                        repeated: 0,
                        level,
                        subject,
                    },
                );
                Some(0)
            }
        }
    }

    pub fn flush(&self, now: Instant) {
        let mut done = Vec::new();
        {
            let mut m = self.entries.lock();
            if m.is_empty() {
                return;
            }
            m.retain(|(msg, _), e| {
                if now.saturating_duration_since(e.since) < WINDOW {
                    return true;
                }
                if e.repeated > 0 {
                    done.push((*msg, e.repeated, e.level, std::mem::take(&mut e.subject)));
                }
                false
            });
        }
        for (msg, n, level, subject) in done {
            macro_rules! summary {
                ($lvl:expr) => {
                    if subject.is_empty() {
                        tracing::event!($lvl, "{msg}: {n} more in the last minute")
                    } else {
                        tracing::event!($lvl, subject = %subject, "{msg}: {n} more in the last minute")
                    }
                };
            }
            match level {
                Level::ERROR => summary!(Level::ERROR),
                Level::WARN => summary!(Level::WARN),
                Level::INFO => summary!(Level::INFO),
                Level::DEBUG => summary!(Level::DEBUG),
                _ => summary!(Level::TRACE),
            }
        }
    }
}

/// Logs a repeating event at most once per [`WINDOW`](crate::logging::WINDOW)
/// per `(message, subject)`. Suppressed repeats are counted and reported on
/// the next emitted line or via [`flush`](crate::logging::flush).
///
/// Syntax: `rate_limited!(LEVEL, now, subject, "message", fields...)`.
/// Pass `""` when there is no subject.
#[macro_export]
macro_rules! rate_limited {
    ($lvl:ident, $now:expr, $subject:expr, $msg:literal $(, $($fields:tt)+)?) => {
        if ::tracing::enabled!(::tracing::Level::$lvl) {
            if let Some(n) = $crate::logging::limiter().check(
                $msg,
                &$subject,
                ::tracing::Level::$lvl,
                $now,
            ) {
                if n == 0 {
                    ::tracing::event!(::tracing::Level::$lvl, $($($fields)+ ,)? $msg);
                } else {
                    ::tracing::event!(::tracing::Level::$lvl, $($($fields)+ ,)? repeated = n, $msg);
                }
            }
        }
    };
}

#[derive(Clone, Copy)]
pub struct Peer<'a> {
    pub name: &'a str,
    pub addr: IpAddr,
}

impl fmt::Display for Peer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.name.is_empty() {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{} ({})", self.name, self.addr)
        }
    }
}

/// Formats a duration compactly (`850ms`, `1.2s`, `42s`, `3m12s`, `2h5m`).
#[derive(Clone, Copy)]
pub struct Dur(pub Duration);

impl fmt::Display for Dur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.0;
        let s = d.as_secs();
        if d < Duration::from_secs(1) {
            write!(f, "{}ms", d.as_millis())
        } else if d < Duration::from_secs(10) {
            write!(f, "{:.1}s", d.as_secs_f64())
        } else if s < 60 {
            write!(f, "{s}s")
        } else if s < 3600 {
            write!(f, "{}m{}s", s / 60, s % 60)
        } else {
            write!(f, "{}h{}m", s / 3600, s % 3600 / 60)
        }
    }
}

pub struct Opt<'a, T>(pub &'a Option<T>);

impl<T: fmt::Display> fmt::Display for Opt<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(v) => v.fmt(f),
            None => f.write_str("none"),
        }
    }
}

/// Formats up to `MAX_LIST` items separated by commas, appending `+N more`
/// if truncated or `none` if empty.
pub struct List<'a, T>(pub &'a [T]);

const MAX_LIST: usize = 4;

impl<T: fmt::Display> fmt::Display for List<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("none");
        }
        for (i, x) in self.0.iter().take(MAX_LIST).enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{x}")?;
        }
        if self.0.len() > MAX_LIST {
            write!(f, " +{} more", self.0.len() - MAX_LIST)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        let f = |ms: u64| Dur(Duration::from_millis(ms)).to_string();
        assert_eq!(f(850), "850ms");
        assert_eq!(f(1234), "1.2s");
        assert_eq!(f(42_000), "42s");
        assert_eq!(f(192_000), "3m12s");
        assert_eq!(f(7_500_000), "2h5m");
    }

    #[test]
    fn lists_and_peers() {
        assert_eq!(List::<u8>(&[]).to_string(), "none");
        assert_eq!(List(&[1, 2]).to_string(), "1, 2");
        assert_eq!(List(&[1, 2, 3, 4, 5, 6]).to_string(), "1, 2, 3, 4 +2 more");
        let p = Peer {
            name: "laptop",
            addr: "10.42.0.5".parse().unwrap(),
        };
        assert_eq!(p.to_string(), "laptop (10.42.0.5)");
    }

    #[test]
    fn limiter_counts_repeats() {
        let l = LogLimiter {
            entries: Mutex::new(HashMap::new()),
        };
        let t0 = Instant::now();
        assert_eq!(l.check("m", "a", Level::INFO, t0), Some(0));
        assert_eq!(l.check("m", "a", Level::INFO, t0), None);
        assert_eq!(l.check("m", "a", Level::INFO, t0 + WINDOW / 2), None);
        // Another subject or message has its own window.
        assert_eq!(l.check("m", "b", Level::INFO, t0), Some(0));
        assert_eq!(l.check("n", "a", Level::INFO, t0), Some(0));
        assert_eq!(l.check("m", "a", Level::INFO, t0 + WINDOW), Some(2));
        assert_eq!(l.check("m", "a", Level::INFO, t0 + WINDOW), None);
        // A flush after the window reports and forgets.
        l.flush(t0 + 2 * WINDOW);
        assert!(l.entries.lock().is_empty());
        assert_eq!(l.check("m", "a", Level::INFO, t0 + 2 * WINDOW), Some(0));
    }

    #[test]
    fn limiter_is_bounded() {
        let l = LogLimiter {
            entries: Mutex::new(HashMap::new()),
        };
        let t0 = Instant::now();
        for i in 0..MAX_ENTRIES + 10 {
            l.check("m", &i, Level::INFO, t0);
        }
        assert!(l.entries.lock().len() <= MAX_ENTRIES + 1);
    }
}
