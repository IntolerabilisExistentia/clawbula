//! Binary encodings for encrypted inner payloads: [`HandshakePayload`],
//! underlay candidate lists ([`encode_cands`], shared by handshakes, punch
//! requests, and test replies), and relay control messages
//! ([`encode_relay_control`]). All decoders are bounds-checked and panic-free.

mod handshake;
mod relay;
#[cfg(test)]
mod tests;

pub use handshake::{HandshakePayload, PayloadError, cand_len, decode_cands, encode_cands};
pub use relay::{decode_relay_control, encode_relay_control};
