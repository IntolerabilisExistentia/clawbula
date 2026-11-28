//! Traffic obfuscation: padding, message length randomization, and junk
//! datagrams added by senders to hinder fingerprinting. Receivers ignore all
//! of these; wire-level masks for headers, ephemeral keys, and session
//! indices live in `wire` and `crypto`.

use std::time::Duration;

use crate::crypto::TAG_LEN;
use crate::random;
use crate::wire::{FRAME_LEN, HEADER_LEN, Inner, MSG1_MAX, MSG1_MIN, PROBE_TOKEN_LEN};

/// Upper bound for randomized message 1 lengths on odd attempts (longer
/// messages up to `wire::MSG1_MAX` are used when the certificate requires it or
/// on even handshake retries).
pub const MSG1_TARGET_MAX: usize = 1100;

/// Escalating length floors on even retries (`tries == 2, 4, 6+`). Odd tries
/// stay in `MSG1_MIN..=MSG1_TARGET_MAX` so low-MTU and IPv6-relayed paths
/// (where 1200 B + relay/IPv6/UDP headers exceeds 1280 B) keep working.
const MSG1_RETRY_FLOOR_2: usize = 750;
const MSG1_RETRY_CEILING_2: usize = 1150;
const MSG1_RETRY_FLOOR_4: usize = 1000;
const MSG1_RETRY_FLOOR_MAX: usize = 1150;
/// Maximum byte growth from a handshake cert (no pubkey) to a full DER cert:
/// `[0x81, 32, <32-byte pubkey>]` (34 B) plus at most 1 byte of SEQUENCE length.
const FULL_CERT_PUBKEY_OVERHEAD: usize = 35;
const _: () =
    assert!(MSG1_RETRY_FLOOR_MAX >= crate::wire::MSG2_BASE + crate::wire::MAX_HANDSHAKE_CERT);
const _: () = assert!(
    MSG1_RETRY_FLOOR_MAX
        >= crate::handshake::cert_request::REPLY_OVERHEAD
            + crate::wire::MAX_HANDSHAKE_CERT
            + FULL_CERT_PUBKEY_OVERHEAD
);
const _: () = assert!(MSG1_RETRY_FLOOR_MAX < MSG1_MAX);

/// Returns the `(min, max)` randomized wire length range for a message 1 or
/// certificate request that needs at least `min` bytes on attempt `tries`
/// (1-based). Even retries escalate the floor toward `wire::MSG1_MAX` so
/// small-cert initiators do not stall on anti-amplification (`ReplyTooLarge`)
/// against large-cert responders, while odd retries stay in the default range
/// so low-MTU and IPv6-relayed paths remain reachable.
pub fn msg1_lens_for_try(min: usize, tries: u8) -> (usize, usize) {
    let (floor, ceiling) = match tries {
        0 | 1 => (MSG1_MIN, MSG1_TARGET_MAX),
        n if n % 2 == 1 => (MSG1_MIN, MSG1_TARGET_MAX),
        2 => (MSG1_RETRY_FLOOR_2, MSG1_RETRY_CEILING_2),
        4 => (MSG1_RETRY_FLOOR_4, MSG1_MAX),
        _ => (MSG1_RETRY_FLOOR_MAX, MSG1_MAX),
    };
    let lo = floor.max(min).min(MSG1_MAX);
    (lo, ceiling.max(lo).min(MSG1_MAX))
}

/// Returns the `(min, max)` randomized wire length range for a first-attempt
/// message 1 or certificate request that needs at least `min` bytes.
pub fn msg1_lens(min: usize) -> (usize, usize) {
    msg1_lens_for_try(min, 1)
}

/// Padding ranges for small framed messages that would otherwise have fixed sizes.
const TEST_PAD: (usize, usize) = (16, 120);
const CONTROL_PAD: (usize, usize) = (0, 64);
/// Maximum padding added to any framed control message.
pub const MAX_PAD: usize = 120;
const _: () = assert!(TEST_PAD.1 <= MAX_PAD && CONTROL_PAD.1 <= MAX_PAD);

/// Maximum wire size for a session packet that may open a new UDP flow (such
/// as a path probe). Some mobile carriers block flows whose opening datagram
/// is large and high-entropy.
pub const FIRST_MAX_LEN: usize = 64;
const _: () = assert!(FIRST_MAX_LEN < MSG1_MIN);
const _: () = assert!(HEADER_LEN + FRAME_LEN + PROBE_TOKEN_LEN + TAG_LEN + 12 <= FIRST_MAX_LEN);

/// Padding range for a flow-opening framed message with a `body`-byte payload,
/// capped at [`FIRST_MAX_LEN`] on the wire.
const fn first_pad(body: usize) -> (usize, usize) {
    (0, FIRST_MAX_LEN - HEADER_LEN - FRAME_LEN - TAG_LEN - body)
}

/// Picks a random padding length for a framed message of `kind` with a
/// `body`-byte payload; set `first` if the packet may open a new UDP flow.
pub fn frame_pad(kind: Inner, first: bool, body: usize) -> usize {
    let (lo, hi) = if first {
        first_pad(body)
    } else if matches!(
        kind,
        Inner::RelayControl | Inner::Punch | Inner::CertLookup | Inner::CertFound
    ) {
        CONTROL_PAD
    } else {
        TEST_PAD
    };
    random::in_range(lo, hi)
}

/// Idle interval (both directions) after which the next packet likely opens a
/// fresh NAT flow (typical NAT UDP timeouts are ~30s).
pub const FRESH_FLOW_AFTER: Duration = Duration::from_secs(25);

/// Random junk datagrams (`[obfuscation]`) sent before message 1 and before
/// the first packet of a likely fresh flow, avoiding large high-entropy
/// flow-opening datagrams that some middleboxes drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Junk {
    pub count: u32,
    pub size: (usize, usize),
}

impl Junk {
    pub const MAX_COUNT: u32 = 16;
    /// Shorter than `MSG1_MIN` so receivers discard junk by length without
    /// attempting cryptographic verification.
    pub const MAX_SIZE: usize = MSG1_MIN - 1;

    #[cold]
    pub fn send(&self, mut send: impl FnMut(&[u8])) {
        for _ in 0..self.count {
            let mut junk = vec![0u8; random::in_range(self.size.0, self.size.1)];
            random::bytes(&mut junk);
            #[cfg(test)]
            crate::wiretap::record(crate::wiretap::Sent::Junk, &junk);
            send(&junk);
        }
    }
}

/// Zero padding appended after an encrypted IP packet (`obfuscation.pad_data`)
/// to obscure packet sizes. Receivers trim using the IP header length
/// (`packet::ip_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataPad {
    /// Inclusive padding byte range; `(0, 0)` disables padding.
    pub range: (usize, usize),
    /// Maximum padded IP packet length, clamped to the smallest configured
    /// device or route MTU.
    pub limit: usize,
}

impl DataPad {
    pub const MAX: usize = 1024;

    /// Picks padding bytes for a `len`-byte packet with `room` bytes available.
    #[inline]
    pub fn pick(&self, len: usize, room: usize) -> usize {
        if self.range.1 == 0 {
            return 0;
        }
        random::in_range(self.range.0, self.range.1)
            .min(self.limit.saturating_sub(len))
            .min(room)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_pad_stays_within_limit_and_room() {
        let off = DataPad {
            range: (0, 0),
            limit: 1400,
        };
        assert_eq!(off.pick(100, 1000), 0);
        let pad = DataPad {
            range: (10, 50),
            limit: 1400,
        };
        for _ in 0..100 {
            assert!((10..=50).contains(&pad.pick(100, 1000)));
            assert_eq!(pad.pick(1395, 1000), 5);
            assert_eq!(pad.pick(1400, 1000), 0);
            assert_eq!(pad.pick(1500, 1000), 0);
            assert_eq!(pad.pick(100, 7), 7);
        }
    }

    #[test]
    fn first_pad_fits_a_flows_first_datagram() {
        let fixed = HEADER_LEN + FRAME_LEN + TAG_LEN;
        assert_eq!(first_pad(0), (0, 29));
        assert_eq!(first_pad(PROBE_TOKEN_LEN), (0, 13));
        assert_eq!(fixed + PROBE_TOKEN_LEN + first_pad(PROBE_TOKEN_LEN).1, 64);
    }

    #[test]
    fn msg1_lens_escalates_on_retries() {
        assert_eq!(msg1_lens(0), (MSG1_MIN, MSG1_TARGET_MAX));
        for odd in [1, 3, 5, 7, 9] {
            assert_eq!(msg1_lens_for_try(0, odd), (MSG1_MIN, MSG1_TARGET_MAX));
        }
        let (lo2, hi2) = msg1_lens_for_try(0, 2);
        let (lo4, hi4) = msg1_lens_for_try(0, 4);
        let (lo6, hi6) = msg1_lens_for_try(0, 6);
        assert!(MSG1_MIN < lo2 && lo2 < lo4 && lo4 < lo6 && lo6 < MSG1_MAX);
        assert!(hi2 <= MSG1_MAX);
        assert_eq!((hi4, hi6), (MSG1_MAX, MSG1_MAX));
        assert_eq!(msg1_lens_for_try(0, 10), (lo6, MSG1_MAX));
        // A certificate needing more than the floor pushes `lo` up, clamped to MSG1_MAX.
        assert_eq!(msg1_lens_for_try(1180, 1), (1180, 1180));
        assert_eq!(msg1_lens_for_try(1180, 4), (1180, MSG1_MAX));
        assert_eq!(msg1_lens_for_try(MSG1_MAX + 50, 6), (MSG1_MAX, MSG1_MAX));
    }
}
