//! Handshake messages: building and reading message 1 and message 2 of the
//! `Noise_IKpsk0` handshake in clawbula's framing (see [`crate::wire`]), and
//! the certificate request that tells an initiator the responder's static
//! key ([`cert_request`]).
//!
//! ```text
//! message 1: e (32) | enc(s) + tag (48) | enc(payload) + tag | MAC (16)
//! message 2: initiator index (4) | e (32) | enc(payload) + tag
//! ```
//!
//! The payload is a [`HandshakePayload`] padded so that message 1 has a
//! random length in `MSG1_MIN..=obfs::MSG1_TARGET_MAX` on odd tries (escalating
//! toward `MSG1_MAX` on even retries for large-cert responders) and message 2 a
//! random length no larger than the message 1 it answers.
//!
//! Both payloads carry the sender's certificate without its public key (the
//! Noise static key). Certificates are opaque here: the caller verifies the
//! peer certificate (recombined with the static key) before using a result.
//!
//! Initiator: [`Initiator::new`], then [`Initiator::read_msg2`]. Responder:
//! [`read_msg1`], the caller's checks, then [`Msg1::respond`].

pub mod cert_request;
mod machine;

use std::fmt;

pub use crate::codec::HandshakePayload;
pub use crate::crypto::noise::StaticKeys;
pub use crate::crypto::{AeadKey, PskId, PskSet};
pub use machine::{Completed, Initiator, MESSAGE_INDEX, Msg1, Pad, read_msg1};

/// Everything needed to take part in a handshake: our certificate, static
/// keys and pre-shared keys.
#[derive(Clone)]
pub struct Credential {
    /// The certificate without its public key, which travels as the Noise static key.
    pub handshake_cert_bytes: Vec<u8>,
    pub keys: StaticKeys,
    pub psks: PskSet,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field(
                "handshake_cert_bytes",
                &hex::encode(&self.handshake_cert_bytes),
            )
            .field("keys", &self.keys)
            .field("psks", &self.psks)
            .finish_non_exhaustive()
    }
}

/// Handshake errors. None of them changes any state.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error("packet length {0} is not a valid handshake message")]
    BadLength(usize),
    #[error("no accepted pre-shared key opens the handshake")]
    NoMatchingPsk,
    #[error("message 2 is not for this handshake")]
    WrongIndex,
    #[error("reading handshake message: {0}")]
    NoiseRead(crate::crypto::noise::NoiseError),
    #[error("writing handshake message: {0}")]
    NoiseWrite(crate::crypto::noise::NoiseError),
    #[error("handshake payload: {0}")]
    Payload(#[from] crate::codec::PayloadError),
    #[error("our certificate is too large for a handshake message ({0} bytes)")]
    CertTooLarge(usize),
    #[error("message 2 would need {need} bytes, message 1 has {have}")]
    ReplyTooLarge { need: usize, have: usize },
}

#[cfg(test)]
mod tests;
