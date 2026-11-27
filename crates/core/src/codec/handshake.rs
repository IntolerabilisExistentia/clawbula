//! Plaintext payload layout for Noise handshake messages 1 and 2:
//!
//! ```text
//! message 1: | index (4) | role (1) | stamp (8) | cert_len (2) | cert (n) | cands | padding
//! message 2: | index (4) | role (1) | cert_len (2) | cert (n) | cands | padding
//! cands:     | count (1) | (4 | ip (4) | port (2)) or (6 | ip (16) | port (2)), count times
//! ```
//!
//! All integers are big-endian. `index` is the sender's local session index;
//! `stamp` is the initiator's Unix nanosecond timestamp (strictly increasing
//! per static key for replay protection, see `node::replay`); `role` is the
//! sender's [`RolePreference`] (`clawbula_machines::path::View::leads`);
//! `cert` is the handshake-encoded certificate (omitting the public key, which
//! comes from Noise); `cands` lists up to [`MAX_CANDS`] underlay addresses.
//! Trailing zero padding only adjusts datagram size. Protocol versioning is
//! mixed into the PSK-derived keys (`crypto::noise::VERSION`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::node::path::MAX_CANDIDATES as MAX_CANDS;
use crate::node::path::RolePreference;
use crate::wire::{HS_PAYLOAD_FIXED, HS_STAMP_LEN};

/// The encoded length of a candidate.
pub fn cand_len(a: &SocketAddr) -> usize {
    match a.ip().to_canonical() {
        IpAddr::V4(_) => 1 + 4 + 2,
        IpAddr::V6(_) => 1 + 16 + 2,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PayloadError {
    #[error("handshake payload is truncated")]
    Truncated,
    #[error("handshake payload carries index 0")]
    ZeroIndex,
    #[error("handshake payload carries no certificate")]
    NoCertificate,
    #[error("certificate too large for a handshake payload")]
    CertTooLarge,
    #[error("handshake payload carries a malformed candidate")]
    BadCandidate,
    #[error("handshake payload carries an unknown role preference")]
    BadRole,
}

/// A decoded handshake payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakePayload {
    pub index: u32,
    /// Message 1's stamp; `None` in message 2.
    pub time: Option<u64>,
    pub role: RolePreference,
    pub cert: Vec<u8>,
    pub cands: Vec<SocketAddr>,
}

impl HandshakePayload {
    pub fn msg1(
        index: u32,
        time: u64,
        role: RolePreference,
        cert: Vec<u8>,
        cands: Vec<SocketAddr>,
    ) -> HandshakePayload {
        HandshakePayload {
            index,
            time: Some(time),
            role,
            cert,
            cands,
        }
    }

    pub fn msg2(
        index: u32,
        role: RolePreference,
        cert: Vec<u8>,
        cands: Vec<SocketAddr>,
    ) -> HandshakePayload {
        HandshakePayload {
            index,
            time: None,
            role,
            cert,
            cands,
        }
    }

    pub fn encoded_len(&self) -> usize {
        HS_PAYLOAD_FIXED
            + self.time.map_or(0, |_| HS_STAMP_LEN)
            + self.cert.len()
            + self.cands.iter().map(cand_len).sum::<usize>()
    }

    /// Appends the encoding and `pad` zero bytes of padding to `out`.
    pub fn encode(&self, out: &mut Vec<u8>, pad: usize) -> Result<(), PayloadError> {
        let cert_len = u16::try_from(self.cert.len()).map_err(|_| PayloadError::CertTooLarge)?;
        out.reserve(self.encoded_len() + pad);
        out.extend_from_slice(&self.index.to_be_bytes());
        out.push(self.role as u8);
        if let Some(t) = self.time {
            out.extend_from_slice(&t.to_be_bytes());
        }
        out.extend_from_slice(&cert_len.to_be_bytes());
        out.extend_from_slice(&self.cert);
        encode_cands(out, &self.cands);
        out.resize(out.len() + pad, 0);
        Ok(())
    }

    /// Decodes a payload, message 1's if `stamped`; trailing bytes are
    /// padding.
    pub fn decode(b: &[u8], stamped: bool) -> Result<HandshakePayload, PayloadError> {
        let stamp = if stamped { HS_STAMP_LEN } else { 0 };
        let fixed = HS_PAYLOAD_FIXED + stamp;
        if b.len() < fixed {
            return Err(PayloadError::Truncated);
        }
        let index = u32::from_be_bytes(b[..4].try_into().expect("4 bytes"));
        if index == 0 {
            return Err(PayloadError::ZeroIndex);
        }
        let role = match b[4] {
            0 => RolePreference::Lead,
            1 => RolePreference::Either,
            2 => RolePreference::Follow,
            _ => return Err(PayloadError::BadRole),
        };
        let time = stamped.then(|| u64::from_be_bytes(b[5..13].try_into().expect("8 bytes")));
        let at = fixed - 1;
        let cert_len = u16::from_be_bytes([b[at - 2], b[at - 1]]) as usize;
        let cert = b.get(at..at + cert_len).ok_or(PayloadError::Truncated)?;
        if cert.is_empty() {
            return Err(PayloadError::NoCertificate);
        }
        let (cands, _) = decode_cands(&b[at + cert_len..])?;
        Ok(HandshakePayload {
            index,
            time,
            role,
            cert: cert.to_vec(),
            cands,
        })
    }
}

/// Appends a candidate list (`cands` in the module docs): the first
/// [`MAX_CANDS`] of `cands`. Also a punch request's body.
pub fn encode_cands(out: &mut Vec<u8>, cands: &[SocketAddr]) {
    let cands = &cands[..cands.len().min(MAX_CANDS)];
    out.push(cands.len() as u8);
    for a in cands {
        match a.ip().to_canonical() {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&a.port().to_be_bytes());
    }
}

/// Reads a candidate list; returns it and what follows.
pub fn decode_cands(b: &[u8]) -> Result<(Vec<SocketAddr>, &[u8]), PayloadError> {
    let (&count, mut rest) = b.split_first().ok_or(PayloadError::Truncated)?;
    if count as usize > MAX_CANDS {
        return Err(PayloadError::BadCandidate);
    }
    let mut cands = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let (&tag, r) = rest.split_first().ok_or(PayloadError::Truncated)?;
        let n = match tag {
            4 => 4,
            6 => 16,
            _ => return Err(PayloadError::BadCandidate),
        };
        let v = r.get(..n + 2).ok_or(PayloadError::Truncated)?;
        let ip = if n == 4 {
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&v[..4]).expect("4")))
        } else {
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&v[..16]).expect("16")))
        };
        let port = u16::from_be_bytes([v[n], v[n + 1]]);
        cands.push(SocketAddr::new(ip.to_canonical(), port));
        rest = &r[n + 2..];
    }
    Ok((cands, rest))
}
