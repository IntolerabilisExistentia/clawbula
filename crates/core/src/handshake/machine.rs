//! The two sides of a handshake.

use std::net::SocketAddr;

use super::{Credential, HandshakeError};
use crate::codec::{HandshakePayload, cand_len};
use crate::crypto::dh::PublicKey;
use crate::crypto::noise::{HandshakeState, NoiseError, SplitKeys};
use crate::crypto::{HpKey, Psk, PskId};
use crate::node::path::MAX_CANDIDATES as MAX_CANDS;
use crate::node::path::RolePreference;
use crate::wire::{self, INDEX_LEN, MSG1_BASE, MSG1_MAX, MSG2_BASE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pad {
    /// A random length in the valid range.
    Random,
    /// A random length for handshake attempt `tries` (1-based) with at least
    /// `floor` bytes, raising the length floor on retries so large-cert
    /// responders fit without stalling.
    Retry { tries: u8, floor: usize },
    /// This total datagram length, clamped to what is valid. For tests and vectors.
    Total(usize),
}

impl Pad {
    /// The datagram length, within `lo..=hi`.
    fn pick(self, (lo, hi): (usize, usize)) -> usize {
        match self {
            Pad::Random | Pad::Retry { .. } => crate::random::in_range(lo, hi),
            Pad::Total(n) => n.clamp(lo, hi),
        }
    }
}

#[derive(Debug)]
pub struct Completed {
    pub keys: SplitKeys,
    pub initiator: bool,
    /// The role preference we sent.
    pub role: RolePreference,
    pub peer: HandshakePayload,
    pub peer_static: PublicKey,
    pub local_index: u32,
    pub psk_id: PskId,
}

/// Handshake messages before the data plane's counters start.
pub const MESSAGE_INDEX: u64 = 2;

/// An initiator waiting for message 2.
pub struct Initiator {
    hs: HandshakeState,
    pub local_index: u32,
    pub psk_id: PskId,
    pub msg1_len: usize,
    role: RolePreference,
    /// Unmasks message 2's index, if the responder masked it: our own key.
    index_key: HpKey,
}

impl std::fmt::Debug for Initiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Initiator")
            .field("local_index", &self.local_index)
            .field("psk_id", &self.psk_id)
            .finish_non_exhaustive()
    }
}

fn payload_pad(total: usize, base: usize, cert: usize, cands: &[SocketAddr]) -> usize {
    total - base - cert - cands_len(cands)
}

fn cands_len(cands: &[SocketAddr]) -> usize {
    cands.iter().map(cand_len).sum()
}

impl Initiator {
    /// Builds message 1 for responder `rs` with timestamp `time`, `role`
    /// preference, and up to [`MAX_CANDS`] underlay candidates.
    pub fn new(
        cred: &Credential,
        psk: &Psk,
        rs: &PublicKey,
        local_index: u32,
        (time, role): (u64, RolePreference),
        cands: &[SocketAddr],
        pad: Pad,
    ) -> Result<(Initiator, Vec<u8>), HandshakeError> {
        Self::new_with(cred, psk, rs, local_index, (time, role), cands, pad, |_| {})
    }

    /// [`Initiator::new`] with a hook on the Noise state (fixed ephemeral
    /// keys for tests and vectors).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with(
        cred: &Credential,
        psk: &Psk,
        rs: &PublicKey,
        local_index: u32,
        (time, role): (u64, RolePreference),
        cands: &[SocketAddr],
        pad: Pad,
        tweak: impl FnOnce(&mut HandshakeState),
    ) -> Result<(Initiator, Vec<u8>), HandshakeError> {
        let cert = &cred.handshake_cert_bytes;
        if MSG1_BASE + cert.len() > MSG1_MAX {
            return Err(HandshakeError::CertTooLarge(cert.len()));
        }
        let cands = fit(
            &cands[..cands.len().min(MAX_CANDS)],
            MSG1_MAX - MSG1_BASE - cert.len(),
        );
        let min = MSG1_BASE + cert.len() + cands_len(cands);
        let range = match pad {
            Pad::Retry { tries, floor } => crate::obfs::msg1_lens_for_try(min.max(floor), tries),
            Pad::Random | Pad::Total(_) => crate::obfs::msg1_lens(min),
        };
        let total = pad.pick(range);
        let mut payload = Vec::with_capacity(total);
        HandshakePayload::msg1(local_index, time, role, cert.clone(), cands.to_vec()).encode(
            &mut payload,
            payload_pad(total, MSG1_BASE, cert.len(), cands),
        )?;
        let mut hs = HandshakeState::initiator(psk.keys(), &cred.keys, rs);
        tweak(&mut hs);
        let mut msg = Vec::with_capacity(total);
        hs.write_message(&mut msg, &payload)
            .map_err(HandshakeError::NoiseWrite)?;
        debug_assert_eq!(msg.len(), total);
        Ok((
            Initiator {
                hs,
                local_index,
                psk_id: psk.id(),
                msg1_len: total,
                role,
                index_key: wire::index_key(cred.keys.public()),
            },
            msg,
        ))
    }

    /// Reads message 2 (the whole datagram as it came, starting with our
    /// index, masked or not: `wire::mask_index`). Works on a copy, so a bad
    /// message 2 leaves the initiator ready for the genuine one.
    pub fn read_msg2(&self, packet: &[u8]) -> Result<Completed, HandshakeError> {
        if packet.len() < MSG2_BASE + 1 || packet.len() > self.msg1_len {
            return Err(HandshakeError::BadLength(packet.len()));
        }
        let index = Some(self.local_index);
        if wire::index(packet) != index && wire::unmasked_index(&self.index_key, packet) != index {
            return Err(HandshakeError::WrongIndex);
        }
        let mut hs = self.hs.clone();
        let mut plain = Vec::with_capacity(packet.len());
        let keys = hs
            .read_message(&mut plain, &packet[INDEX_LEN..])
            .map_err(HandshakeError::NoiseRead)?
            .expect("message 2 completes IK");
        let peer = HandshakePayload::decode(&plain, false)?;
        let peer_static = *hs.peer_static().expect("the initiator knows it");
        Ok(Completed {
            keys,
            initiator: true,
            role: self.role,
            peer,
            peer_static,
            local_index: self.local_index,
            psk_id: self.psk_id,
        })
    }
}

/// Decrypted message 1. Authenticates the initiator's static key, but callers
/// must still enforce replay protection on [`Msg1::stamp`].
pub struct Msg1 {
    hs: HandshakeState,
    payload: HandshakePayload,
    psk_id: PskId,
    len: usize,
}

impl std::fmt::Debug for Msg1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Msg1")
            .field("psk_id", &self.psk_id)
            .field("initiator_index", &self.payload.index)
            .finish_non_exhaustive()
    }
}

/// Tries each accepted PSK in `cred` (at most
/// [`MAX_PSKS`](crate::crypto::MAX_PSKS)) against `packet`. MAC mismatch skips
/// the key without performing any DH.
pub fn read_msg1(cred: &Credential, packet: &[u8]) -> Result<Msg1, HandshakeError> {
    if !wire::is_msg1_len(packet.len()) {
        return Err(HandshakeError::BadLength(packet.len()));
    }
    let mut plain = Vec::with_capacity(packet.len());
    for psk in cred.psks.accepted() {
        let mut hs = HandshakeState::responder(psk.keys(), &cred.keys);
        plain.clear();
        match hs.read_message(&mut plain, packet) {
            Ok(_) => {
                let payload = HandshakePayload::decode(&plain, true)?;
                return Ok(Msg1 {
                    hs,
                    payload,
                    psk_id: psk.id(),
                    len: packet.len(),
                });
            }
            Err(NoiseError::Mac) => {}
            Err(e) => return Err(HandshakeError::NoiseRead(e)),
        }
    }
    Err(HandshakeError::NoMatchingPsk)
}

impl Msg1 {
    /// The initiator's static key, proven by message 1.
    pub fn peer_static(&self) -> &PublicKey {
        self.hs.peer_static().expect("message 1 was read")
    }

    pub fn payload(&self) -> &HandshakePayload {
        &self.payload
    }

    /// The initiator's stamp.
    pub fn stamp(&self) -> u64 {
        self.payload.time.expect("message 1 is stamped")
    }

    /// The initiator's role preference.
    #[cfg(test)]
    pub fn role(&self) -> RolePreference {
        self.payload.role
    }

    #[cfg(test)]
    pub fn psk_id(&self) -> PskId {
        self.psk_id
    }

    /// The initiator's ephemeral key: the same in every copy of message 1,
    /// another in each new one.
    pub fn ephemeral(&self) -> &PublicKey {
        self.hs.peer_ephemeral().expect("message 1 was read")
    }

    /// Builds message 2, with our `role` preference and carrying our
    /// candidates `cands`, no longer than message 1: the candidates that do
    /// not fit are left out.
    pub fn respond(
        self,
        cred: &Credential,
        (local_index, role): (u32, RolePreference),
        cands: &[SocketAddr],
        pad: Pad,
    ) -> Result<(Vec<u8>, Completed), HandshakeError> {
        self.respond_with(cred, (local_index, role), cands, pad, |_| {})
    }

    pub(crate) fn respond_with(
        mut self,
        cred: &Credential,
        (local_index, role): (u32, RolePreference),
        cands: &[SocketAddr],
        pad: Pad,
        tweak: impl FnOnce(&mut HandshakeState),
    ) -> Result<(Vec<u8>, Completed), HandshakeError> {
        let cert = &cred.handshake_cert_bytes;
        let need = MSG2_BASE + cert.len();
        if need > self.len {
            return Err(HandshakeError::ReplyTooLarge {
                need,
                have: self.len,
            });
        }
        let cands = fit(&cands[..cands.len().min(MAX_CANDS)], self.len - need);
        let min = need + cands_len(cands);
        let total = pad.pick((min, self.len.max(min)));
        let mut payload = Vec::with_capacity(total);
        HandshakePayload::msg2(local_index, role, cert.clone(), cands.to_vec()).encode(
            &mut payload,
            payload_pad(total, MSG2_BASE, cert.len(), cands),
        )?;
        tweak(&mut self.hs);
        let mut msg = Vec::with_capacity(total);
        msg.extend_from_slice(&self.payload.index.to_be_bytes());
        let keys = self
            .hs
            .write_message(&mut msg, &payload)
            .map_err(HandshakeError::NoiseWrite)?
            .expect("message 2 completes IK");
        debug_assert_eq!(msg.len(), total);
        let peer_static = *self.peer_static();
        Ok((
            msg,
            Completed {
                keys,
                initiator: false,
                role,
                peer: self.payload,
                peer_static,
                local_index,
                psk_id: self.psk_id,
            },
        ))
    }
}

/// The first candidates that fit in `room` bytes.
fn fit(cands: &[SocketAddr], room: usize) -> &[SocketAddr] {
    let mut used = 0;
    let n = cands
        .iter()
        .take_while(|a| {
            used += cand_len(a);
            used <= room
        })
        .count();
    &cands[..n]
}
