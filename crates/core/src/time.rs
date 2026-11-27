//! Time as seen by the core. The driver samples both clocks once per batch
//! and passes the result in, which keeps the core deterministic in tests.

use std::time::Duration;

pub use clawbula_machines::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    /// Monotonic time, used for every timer and timeout.
    pub mono: Instant,
    /// Wall clock as nanoseconds since the unix epoch. Used for certificate
    /// validity and the handshake timestamp.
    pub unix_nanos: u64,
}

impl Now {
    /// Samples the real clocks. Drivers use this; tests build `Now` by hand.
    pub fn system() -> Now {
        let unix_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        Now {
            mono: Instant::now(),
            unix_nanos,
        }
    }

    pub fn unix_secs(&self) -> u64 {
        self.unix_nanos / 1_000_000_000
    }

    pub fn advance(&self, d: Duration) -> Now {
        Now {
            mono: self.mono + d,
            unix_nanos: self.unix_nanos + d.as_nanos() as u64,
        }
    }
}
