//! A minimal Noise handshake: `Noise_IKpsk0_25519_AESGCM_SHA256` with an
//! empty prologue (`<- s` / `...` / `-> psk, e, es, s, ss` / `<- e, ee, se`).
//!
//! - The initiator knows the responder's static key beforehand, so message 1
//!   is authenticated by the initiator's static key (`ss`) and only the
//!   intended responder can read it. Cross-tested against `snow` in
//!   `noise_psk_tests.rs`.
//! - Messages go out unframed; the caller adds the headers.
//! - Ephemeral keys go on the wire masked ([`EphemeralMask`]), because a bare
//!   X25519 key is recognizable: about half of all 32-byte strings are not
//!   curve points. Noise itself hashes the unmasked key.
//! - Message 1 ends in a MAC ([`MAC_LEN`]) keyed by the network key and the
//!   responder's static key: IK's first AEAD comes after a DH, so the MAC is
//!   what lets a responder drop junk, other networks' messages and messages
//!   for an old static key of its own without any DH. It is framing, not
//!   Noise: the transcript does not hash it.
//! - A message that fails to read changes nothing: reading works on a copy
//!   that is committed only on success.
//! - `read_message`/`write_message` return the split keys as `SplitKeys`
//!   (`i2r`, `r2i`) whichever side calls.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use ring::{digest, hkdf, hmac};
use zeroize::Zeroizing;

use super::aead::{AeadKey, TAG_LEN};
use super::dh::{self, PUBLIC_LEN, PrivateKey, PublicKey};
use super::hp::{HP_KEY_LEN, HP_SAMPLE_LEN};
use super::psk::PSK_LEN;

pub const MAX_MSG_LEN: usize = 65535;
const HASH_LEN: usize = 32;
/// 2^64-1 is reserved.
const MAX_NONCE: u64 = u64::MAX - 1;
/// The MAC at the end of message 1.
pub const MAC_LEN: usize = 16;

/// Message 1 without payload: `e`, encrypted `s` with its tag, the payload
/// tag, the MAC.
pub const MSG1_OVERHEAD: usize = PUBLIC_LEN + PUBLIC_LEN + TAG_LEN + TAG_LEN + MAC_LEN;
/// Message 2 without payload: `e` and the payload tag.
pub const MSG2_OVERHEAD: usize = PUBLIC_LEN + TAG_LEN;

pub const PROTOCOL_NAME: &str = "Noise_IKpsk0_25519_AESGCM_SHA256";
pub const SUITE_NAME: &str = "25519_AESGCM_SHA256";

/// Protocol version mixed into every key derived from the network PSK
/// ([`PskKeys::new`]): the Noise `psk` token, ephemeral masks, and MAC keys.
/// Nodes on different versions cannot authenticate each other, preventing
/// silent incompatibilities without exposing a plaintext version field on the
/// wire or requiring version negotiation. Any breaking wire or rule change
/// bumps this string.
pub const VERSION: &[u8] = b"clawbula 1";

const HP_INFO_I2R: &[u8] = b"clawbula hp i2r";
const HP_INFO_R2I: &[u8] = b"clawbula hp r2i";
const MASK_INFO_MSG1: &[u8] = b"clawbula e mask 1";
const MASK_INFO_MSG2: &[u8] = b"clawbula e mask 2";
const MAC_INFO_MSG1: &[u8] = b"clawbula msg1 mac";
const MAC_INFO_CERT_REQUEST: &[u8] = b"clawbula cert request";
const MAC_INFO_CERT_REPLY: &[u8] = b"clawbula cert reply";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoiseError {
    #[error("noise: expected to read a message, not write one")]
    NotWriteTurn,
    #[error("noise: expected to write a message, not read one")]
    NotReadTurn,
    #[error("noise: no handshake messages left")]
    NoMessagesLeft,
    #[error("noise: message is too long")]
    MessageTooLong,
    #[error("noise: message is too short")]
    ShortMessage,
    #[error("noise: nonce exhausted, a new handshake is needed")]
    MaxNonce,
    #[error("noise: message 1 MAC does not match")]
    Mac,
    #[error("noise: decryption failed")]
    Decrypt,
    #[error("noise: dh: {0}")]
    Dh(super::CryptoError),
}

#[derive(Clone)]
struct SymmetricState {
    k: Option<Zeroizing<[u8; 32]>>,
    n: u64,
    ck: Zeroizing<[u8; HASH_LEN]>,
    h: [u8; HASH_LEN],
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&key);
    for p in parts {
        ctx.update(p);
    }
    ctx.sign().as_ref().try_into().expect("32-byte HMAC-SHA256")
}

fn hkdf2(ck: &[u8], ikm: &[u8]) -> ([u8; HASH_LEN], [u8; HASH_LEN]) {
    let temp = Zeroizing::new(hmac_sha256(ck, &[ikm]));
    let out1 = hmac_sha256(&temp[..], &[&[1]]);
    let out2 = hmac_sha256(&temp[..], &[&out1, &[2]]);
    (out1, out2)
}

fn hkdf3(ck: &[u8], ikm: &[u8]) -> ([u8; HASH_LEN], [u8; HASH_LEN], [u8; HASH_LEN]) {
    let temp = Zeroizing::new(hmac_sha256(ck, &[ikm]));
    let out1 = hmac_sha256(&temp[..], &[&[1]]);
    let out2 = hmac_sha256(&temp[..], &[&out1, &[2]]);
    let out3 = hmac_sha256(&temp[..], &[&out2, &[3]]);
    (out1, out2, out3)
}

/// Standard HKDF-SHA256 (RFC 5869) with an empty salt.
pub(crate) fn hkdf_sha256(ikm: &[u8], info: &[u8], out: &mut [u8]) {
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(ikm);
    let info = [info];
    prk.expand(&info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF output length is valid");
}

fn mix_hash(h: &mut [u8; HASH_LEN], data: &[u8]) {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(h);
    ctx.update(data);
    h.copy_from_slice(ctx.finish().as_ref());
}

impl SymmetricState {
    fn new(protocol_name: &[u8]) -> SymmetricState {
        let mut h = [0u8; HASH_LEN];
        if protocol_name.len() <= HASH_LEN {
            h[..protocol_name.len()].copy_from_slice(protocol_name);
        } else {
            h.copy_from_slice(digest::digest(&digest::SHA256, protocol_name).as_ref());
        }
        SymmetricState {
            k: None,
            n: 0,
            ck: Zeroizing::new(h),
            h,
        }
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, k) = hkdf2(&self.ck[..], ikm);
        self.ck = Zeroizing::new(ck);
        self.k = Some(Zeroizing::new(k));
        self.n = 0;
    }

    fn mix_hash(&mut self, data: &[u8]) {
        mix_hash(&mut self.h, data);
    }

    /// `MixKeyAndHash`, for the `psk` token.
    fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let (ck, temp_h, temp_k) = hkdf3(&self.ck[..], ikm);
        self.ck = Zeroizing::new(ck);
        self.mix_hash(&temp_h);
        self.k = Some(Zeroizing::new(temp_k));
        self.n = 0;
    }

    /// Appends `plaintext`, encrypted, to `out`.
    fn encrypt_and_hash(&mut self, out: &mut Vec<u8>, plaintext: &[u8]) -> Result<(), NoiseError> {
        let start = out.len();
        let k = self.k.as_ref().expect("psk0 sets a key before any payload");
        if self.n > MAX_NONCE {
            return Err(NoiseError::MaxNonce);
        }
        out.extend_from_slice(plaintext);
        let tag = AeadKey::new(k).seal_raw(self.n, &self.h, &mut out[start..]);
        out.extend_from_slice(&tag);
        self.n += 1;
        mix_hash(&mut self.h, &out[start..]);
        Ok(())
    }

    /// Decrypts `data` and appends the plaintext to `out`.
    fn decrypt_and_hash(&mut self, out: &mut Vec<u8>, data: &[u8]) -> Result<(), NoiseError> {
        let k = self.k.as_ref().expect("psk0 sets a key before any payload");
        if self.n > MAX_NONCE {
            return Err(NoiseError::MaxNonce);
        }
        let start = out.len();
        out.extend_from_slice(data);
        let res = AeadKey::new(k)
            .open_raw(self.n, &self.h, &mut out[start..])
            .map(|p| p.len());
        match res {
            Ok(len) => out.truncate(start + len),
            Err(_) => {
                out.truncate(start);
                return Err(NoiseError::Decrypt);
            }
        }
        self.n += 1;
        self.mix_hash(data);
        Ok(())
    }

    fn split(&self) -> SplitKeys {
        let (k1, k2) = hkdf2(&self.ck[..], &[]);
        let (k1, k2) = (Zeroizing::new(k1), Zeroizing::new(k2));
        let mut hp_i2r = [0u8; HP_KEY_LEN];
        let mut hp_r2i = [0u8; HP_KEY_LEN];
        hkdf_sha256(&self.ck[..], HP_INFO_I2R, &mut hp_i2r);
        hkdf_sha256(&self.ck[..], HP_INFO_R2I, &mut hp_r2i);
        SplitKeys {
            i2r: AeadKey::new(&k1),
            r2i: AeadKey::new(&k2),
            hp_i2r,
            hp_r2i,
        }
    }
}

/// Keys of the finished handshake, plus the header protection keys derived
/// from the final chaining key. Nonce counting is left to the caller.
pub struct SplitKeys {
    pub i2r: AeadKey,
    pub r2i: AeadKey,
    /// Header protection for initiator-to-responder packets.
    pub hp_i2r: [u8; HP_KEY_LEN],
    pub hp_r2i: [u8; HP_KEY_LEN],
}

impl std::fmt::Debug for SplitKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SplitKeys").finish_non_exhaustive()
    }
}

/// Masks the first 32 bytes (`e`) of a handshake message:
///
/// ```text
/// e on the wire = e XOR (AES-128(k, sample) || AES-128(k, sample XOR 1))
/// ```
///
/// `sample` is the 16 bytes after `e` (the start of the encrypted static key
/// in message 1, of the encrypted payload in message 2), which depend on `e`
/// through `MixKey`, so they never repeat. `k` is derived from the psk with a
/// per-message info string. Masking twice unmasks.
#[derive(Clone)]
pub struct EphemeralMask {
    msg1: Aes128,
    msg2: Aes128,
}

impl EphemeralMask {
    pub fn new(psk: &[u8; PSK_LEN]) -> EphemeralMask {
        let key = |info| {
            let mut k = Zeroizing::new([0u8; 16]);
            hkdf_sha256(&psk[..], info, &mut k[..]);
            Aes128::new((&*k).into())
        };
        EphemeralMask {
            msg1: key(MASK_INFO_MSG1),
            msg2: key(MASK_INFO_MSG2),
        }
    }

    /// XORs the mask into the `e` of `msg` (message 2 without its index).
    /// Messages shorter than [`MASK_MIN_LEN`] are left alone.
    pub fn apply(&self, second: bool, msg: &mut [u8]) {
        if msg.len() < MASK_MIN_LEN {
            return;
        }
        let (e, rest) = msg.split_at_mut(PUBLIC_LEN);
        let sample: [u8; HP_SAMPLE_LEN] = rest[..HP_SAMPLE_LEN].try_into().expect("16 bytes");
        let aes = if second { &self.msg2 } else { &self.msg1 };
        let mut blocks = [aes::Block::from(sample), aes::Block::from(sample)];
        blocks[1][HP_SAMPLE_LEN - 1] ^= 1;
        aes.encrypt_blocks(&mut blocks);
        for (b, m) in e.iter_mut().zip(blocks.iter().flatten()) {
            *b ^= m;
        }
    }
}

impl std::fmt::Debug for EphemeralMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralMask").finish_non_exhaustive()
    }
}

/// The shortest message [`EphemeralMask::apply`] masks: `e` and the sample.
pub const MASK_MIN_LEN: usize = PUBLIC_LEN + HP_SAMPLE_LEN;

fn mac_key(psk: &[u8; PSK_LEN], info: &[u8]) -> hmac::Key {
    let mut k = Zeroizing::new([0u8; HASH_LEN]);
    hkdf_sha256(&psk[..], info, &mut k[..]);
    hmac::Key::new(hmac::HMAC_SHA256, &k[..])
}

fn sign(key: &hmac::Key, parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut ctx = hmac::Context::with_key(key);
    for p in parts {
        ctx.update(p);
    }
    ctx.sign().as_ref().try_into().expect("32-byte HMAC-SHA256")
}

/// Keys derived from a single PSK under [`VERSION`]: the Noise `psk` token,
/// ephemeral key masks, and MAC keys for message 1 and certificate requests
/// (`handshake::cert_request`).
#[derive(Clone)]
pub struct PskKeys {
    psk: Zeroizing<[u8; PSK_LEN]>,
    mask: EphemeralMask,
    mac1: hmac::Key,
    cert_request: hmac::Key,
    cert_reply: hmac::Key,
}

impl PskKeys {
    pub fn new(psk: &[u8; PSK_LEN]) -> PskKeys {
        Self::of_version(psk, VERSION)
    }

    fn of_version(psk: &[u8; PSK_LEN], version: &[u8]) -> PskKeys {
        let mut key = Zeroizing::new([0u8; PSK_LEN]);
        hkdf_sha256(&psk[..], version, &mut key[..]);
        PskKeys {
            mask: EphemeralMask::new(&key),
            mac1: mac_key(&key, MAC_INFO_MSG1),
            cert_request: mac_key(&key, MAC_INFO_CERT_REQUEST),
            cert_reply: mac_key(&key, MAC_INFO_CERT_REPLY),
            psk: key,
        }
    }

    /// The key of the handshake's `psk` token. Tests only.
    #[cfg(test)]
    pub(crate) fn token(&self) -> &[u8; PSK_LEN] {
        &self.psk
    }

    pub fn mask(&self) -> &EphemeralMask {
        &self.mask
    }

    /// The MAC of message 1 `msg` (without its MAC) for the responder whose
    /// static key is `rs`.
    pub fn mac1(&self, rs: &[u8], msg: &[u8]) -> [u8; MAC_LEN] {
        sign(&self.mac1, &[rs, msg])[..MAC_LEN]
            .try_into()
            .expect("16 bytes")
    }

    /// HMAC-SHA256 of `parts` under the certificate request key.
    pub fn cert_request_mac(&self, parts: &[&[u8]]) -> [u8; HASH_LEN] {
        sign(&self.cert_request, parts)
    }

    /// HMAC-SHA256 of `parts` under the certificate reply key.
    pub fn cert_reply_secret(&self, parts: &[&[u8]]) -> Zeroizing<[u8; HASH_LEN]> {
        Zeroizing::new(sign(&self.cert_reply, parts))
    }
}

impl std::fmt::Debug for PskKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PskKeys").finish_non_exhaustive()
    }
}

/// Compares two byte strings in time that depends only on their lengths.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Our static key pair. The private key stays behind the box, so handshake
/// states share it without copies of the secret.
#[derive(Clone)]
pub struct StaticKeys {
    private: std::sync::Arc<PrivateKey>,
    public: PublicKey,
}

impl StaticKeys {
    pub fn new(private: PrivateKey) -> StaticKeys {
        let public = dh::public_key(&private);
        StaticKeys {
            private: std::sync::Arc::new(private),
            public,
        }
    }

    /// A key pair whose halves do not match: someone claiming `public`
    /// without its private key. Tests only.
    #[cfg(test)]
    pub fn forged(private: PrivateKey, public: PublicKey) -> StaticKeys {
        StaticKeys {
            private: std::sync::Arc::new(private),
            public,
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    pub(crate) fn private(&self) -> &[u8; 32] {
        &self.private
    }
}

impl std::fmt::Debug for StaticKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StaticKeys({})", hex::encode(self.public))
    }
}

/// Noise handshake state for one side of an IKpsk0 handshake.
#[derive(Clone)]
pub struct HandshakeState {
    ss: SymmetricState,
    s: StaticKeys,
    /// Our ephemeral key pair, once generated (the public key unmasked).
    e: Option<(std::sync::Arc<PrivateKey>, PublicKey)>,
    /// The peer's static key: the responder's from the start, the
    /// initiator's once message 1 was read.
    rs: Option<PublicKey>,
    /// The peer's ephemeral key, unmasked, once received.
    re: Option<PublicKey>,
    keys: PskKeys,
    initiator: bool,
    msg_idx: usize,
    #[cfg(test)]
    injected_ephemeral: Option<PrivateKey>,
}

impl std::fmt::Debug for HandshakeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeState")
            .field("initiator", &self.initiator)
            .field("msg_idx", &self.msg_idx)
            .finish_non_exhaustive()
    }
}

impl HandshakeState {
    /// The initiator's side of a handshake with the responder whose static
    /// key is `rs`.
    pub fn initiator(keys: &PskKeys, s: &StaticKeys, rs: &PublicKey) -> HandshakeState {
        Self::new(keys, s, Some(*rs))
    }

    /// The responder's side (the pre-message is its own static key).
    pub fn responder(keys: &PskKeys, s: &StaticKeys) -> HandshakeState {
        Self::new(keys, s, None)
    }

    fn new(keys: &PskKeys, s: &StaticKeys, rs: Option<PublicKey>) -> HandshakeState {
        let mut ss = SymmetricState::new(PROTOCOL_NAME.as_bytes());
        ss.mix_hash(&[]); // prologue
        ss.mix_hash(rs.as_ref().unwrap_or(&s.public)); // <- s
        ss.mix_key_and_hash(&keys.psk[..]); // psk
        HandshakeState {
            ss,
            s: s.clone(),
            e: None,
            rs,
            re: None,
            keys: keys.clone(),
            initiator: rs.is_some(),
            msg_idx: 0,
            #[cfg(test)]
            injected_ephemeral: None,
        }
    }

    /// Uses `private` as the next `e` instead of a fresh random key. Tests only.
    #[cfg(test)]
    pub fn inject_ephemeral(&mut self, private: PrivateKey) {
        self.injected_ephemeral = Some(private);
    }

    #[cfg(test)]
    pub fn message_index(&self) -> usize {
        self.msg_idx
    }

    /// The peer's static public key: the responder's for the initiator, the
    /// initiator's for the responder once message 1 was read.
    pub fn peer_static(&self) -> Option<&PublicKey> {
        self.rs.as_ref()
    }

    /// The peer's ephemeral public key (unmasked), once received.
    pub fn peer_ephemeral(&self) -> Option<&PublicKey> {
        self.re.as_ref()
    }

    /// Our ephemeral public key (unmasked), once generated.
    #[cfg(test)]
    pub fn local_ephemeral(&self) -> Option<&PublicKey> {
        self.e.as_ref().map(|(_, p)| p)
    }

    /// The handshake hash, a channel binding once the handshake is done.
    #[cfg(test)]
    pub fn channel_binding(&self) -> &[u8; 32] {
        &self.ss.h
    }

    /// `MixKey(DH(private, public))`.
    fn mix_dh(&mut self, private: &[u8; 32], public: &PublicKey) -> Result<(), NoiseError> {
        let k = dh::dh(private, public).map_err(NoiseError::Dh)?;
        self.ss.mix_key(&k[..]);
        Ok(())
    }

    /// Writes `e` unmasked; the caller masks it once the sample after it
    /// exists. Returns the private key for the DHs that follow.
    fn write_e(&mut self, out: &mut Vec<u8>) -> Result<std::sync::Arc<PrivateKey>, NoiseError> {
        #[cfg(test)]
        let injected = self.injected_ephemeral.take();
        #[cfg(not(test))]
        let injected = None;
        let private = match injected {
            Some(k) => k,
            None => dh::generate_private().map_err(NoiseError::Dh)?,
        };
        let public = dh::public_key(&private);
        let private = std::sync::Arc::new(private);
        self.e = Some((private.clone(), public));
        out.extend_from_slice(&public);
        self.ss.mix_hash(&public);
        self.ss.mix_key(&public);
        Ok(private)
    }

    /// Reads the masked `e` at the start of `msg` (at least [`MASK_MIN_LEN`]).
    fn read_e(&mut self, msg: &[u8]) -> PublicKey {
        let mut head = [0u8; MASK_MIN_LEN];
        head.copy_from_slice(&msg[..MASK_MIN_LEN]);
        self.keys.mask.apply(self.initiator, &mut head);
        let re: PublicKey = head[..PUBLIC_LEN].try_into().expect("32 bytes");
        self.re = Some(re);
        self.ss.mix_hash(&re);
        self.ss.mix_key(&re);
        re
    }

    /// Appends the next message carrying `payload` to `out`; returns the split
    /// keys if this message completes the handshake. On error `out` is restored.
    pub fn write_message(
        &mut self,
        out: &mut Vec<u8>,
        payload: &[u8],
    ) -> Result<Option<SplitKeys>, NoiseError> {
        let start = out.len();
        let mut next = self.clone();
        match next.write_inner(out, payload) {
            Ok(k) => {
                *self = next;
                Ok(k)
            }
            Err(e) => {
                out.truncate(start);
                Err(e)
            }
        }
    }

    fn write_inner(
        &mut self,
        out: &mut Vec<u8>,
        payload: &[u8],
    ) -> Result<Option<SplitKeys>, NoiseError> {
        if payload.len() > MAX_MSG_LEN {
            return Err(NoiseError::MessageTooLong);
        }
        let start = out.len();
        let s = self.s.clone();
        match (self.initiator, self.msg_idx, self.rs) {
            // -> psk, e, es, s, ss  (psk was mixed in at the start)
            (true, 0, Some(rs)) => {
                let e = self.write_e(out)?;
                self.mix_dh(&e, &rs)?;
                self.ss.encrypt_and_hash(out, &s.public)?;
                self.mix_dh(s.private(), &rs)?;
                self.ss.encrypt_and_hash(out, payload)?;
                self.keys.mask.apply(false, &mut out[start..]);
                let mac = self.keys.mac1(&rs, &out[start..]);
                out.extend_from_slice(&mac);
                self.msg_idx = 1;
                Ok(None)
            }
            // <- e, ee, se
            (false, 1, Some(rs)) => {
                let re = self.re.expect("message 1 was read");
                let e = self.write_e(out)?;
                self.mix_dh(&e, &re)?;
                self.mix_dh(&e, &rs)?;
                self.ss.encrypt_and_hash(out, payload)?;
                self.keys.mask.apply(true, &mut out[start..]);
                self.msg_idx = 2;
                Ok(Some(self.ss.split()))
            }
            (_, i, _) if i >= 2 => Err(NoiseError::NoMessagesLeft),
            _ => Err(NoiseError::NotWriteTurn),
        }
    }

    /// Processes a received message and appends its payload to `out`; returns
    /// the split keys if it completes the handshake. On error nothing changes.
    /// Message 1's MAC is checked before any DH.
    pub fn read_message(
        &mut self,
        out: &mut Vec<u8>,
        message: &[u8],
    ) -> Result<Option<SplitKeys>, NoiseError> {
        let start = out.len();
        let mut next = self.clone();
        match next.read_inner(out, message) {
            Ok(k) => {
                *self = next;
                Ok(k)
            }
            Err(e) => {
                out.truncate(start);
                Err(e)
            }
        }
    }

    fn read_inner(
        &mut self,
        out: &mut Vec<u8>,
        msg: &[u8],
    ) -> Result<Option<SplitKeys>, NoiseError> {
        match (self.initiator, self.msg_idx) {
            (false, 0) | (true, 1) => {}
            (_, i) if i >= 2 => return Err(NoiseError::NoMessagesLeft),
            _ => return Err(NoiseError::NotReadTurn),
        }
        let s = self.s.clone();
        if self.initiator {
            // <- e, ee, se
            if msg.len() < MSG2_OVERHEAD.max(MASK_MIN_LEN) {
                return Err(NoiseError::ShortMessage);
            }
            let re = self.read_e(msg);
            let (e, _) = self.e.clone().expect("message 1 was written");
            self.mix_dh(&e, &re)?;
            self.mix_dh(s.private(), &re)?;
            self.ss.decrypt_and_hash(out, &msg[PUBLIC_LEN..])?;
            self.msg_idx = 2;
            Ok(Some(self.ss.split()))
        } else {
            // -> psk, e, es, s, ss
            if msg.len() < MSG1_OVERHEAD {
                return Err(NoiseError::ShortMessage);
            }
            let (body, mac) = msg.split_at(msg.len() - MAC_LEN);
            if !constant_time_eq(&self.keys.mac1(&s.public, body), mac) {
                return Err(NoiseError::Mac);
            }
            let re = self.read_e(body);
            let (s_enc, payload) = body[PUBLIC_LEN..].split_at(PUBLIC_LEN + TAG_LEN);
            self.mix_dh(s.private(), &re)?;
            let mut rs = Vec::with_capacity(PUBLIC_LEN);
            self.ss.decrypt_and_hash(&mut rs, s_enc)?;
            let rs: PublicKey = rs.try_into().expect("32 bytes");
            self.mix_dh(s.private(), &rs)?;
            self.rs = Some(rs);
            self.ss.decrypt_and_hash(out, payload)?;
            self.msg_idx = 1;
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> StaticKeys {
        StaticKeys::new(dh::generate_private().unwrap())
    }

    fn pair(psk: &[u8; 32]) -> (HandshakeState, HandshakeState) {
        let (a, b) = (keys(), keys());
        let k = PskKeys::new(psk);
        let i = HandshakeState::initiator(&k, &a, b.public());
        let r = HandshakeState::responder(&k, &b);
        (i, r)
    }

    #[test]
    fn roundtrip_and_split() {
        let (mut i, mut r) = pair(&[5; 32]);
        let mut m1 = Vec::new();
        assert!(i.write_message(&mut m1, b"hello").unwrap().is_none());
        assert_eq!(m1.len(), MSG1_OVERHEAD + 5);
        let mut p = Vec::new();
        assert!(r.read_message(&mut p, &m1).unwrap().is_none());
        assert_eq!(p, b"hello");
        let mut m2 = Vec::new();
        let rk = r.write_message(&mut m2, b"world").unwrap().unwrap();
        assert_eq!(m2.len(), MSG2_OVERHEAD + 5);
        p.clear();
        let ik = i.read_message(&mut p, &m2).unwrap().unwrap();
        assert_eq!(p, b"world");
        assert_eq!(i.channel_binding(), r.channel_binding());
        assert_eq!(i.peer_static(), Some(r.s.public()));
        assert_eq!(r.peer_static(), Some(i.s.public()));
        assert_eq!(ik.hp_i2r, rk.hp_i2r);
        assert_eq!(ik.hp_r2i, rk.hp_r2i);
        assert_ne!(ik.hp_i2r, ik.hp_r2i);
        let tag = ik.i2r.seal(0, b"x", &mut []).unwrap();
        let mut t = tag;
        rk.i2r.open(0, b"x", &mut t).unwrap();
        let tag = rk.r2i.seal(0, b"y", &mut []).unwrap();
        let mut t = tag;
        ik.r2i.open(0, b"y", &mut t).unwrap();
        assert!(matches!(
            i.write_message(&mut Vec::new(), b""),
            Err(NoiseError::NoMessagesLeft)
        ));
    }

    #[test]
    fn ephemeral_masking() {
        let psk = [6; 32];
        let mask = PskKeys::new(&psk).mask().clone();
        let (mut i, mut r) = pair(&psk);
        let mut m1 = Vec::new();
        i.write_message(&mut m1, b"").unwrap();
        r.read_message(&mut Vec::new(), &m1).unwrap();
        let mut m2 = Vec::new();
        r.write_message(&mut m2, b"").unwrap().unwrap();
        i.read_message(&mut Vec::new(), &m2).unwrap().unwrap();
        let (ie, re) = (*i.local_ephemeral().unwrap(), *r.local_ephemeral().unwrap());
        assert_eq!(r.peer_ephemeral(), Some(&ie));
        assert_eq!(i.peer_ephemeral(), Some(&re));
        assert_ne!(m1[..32], ie);
        assert_ne!(m2[..32], re);
        let mut u1 = m1.clone();
        mask.apply(false, &mut u1);
        assert_eq!(u1[..32], ie);
        assert_eq!(u1[32..], m1[32..], "only e is masked");
        let mut u2 = m2.clone();
        mask.apply(true, &mut u2);
        assert_eq!(u2[..32], re);
        // The other message's key does not unmask.
        let mut wrong = m1.clone();
        mask.apply(true, &mut wrong);
        assert_ne!(wrong[..32], ie);

        // A real X25519 key never has bit 255 set, but the masked one does
        // about half the time; the same key masks differently per handshake.
        let eph = dh::generate_private().unwrap();
        let mut seen = [false; 2];
        let mut wires = std::collections::HashSet::new();
        for _ in 0..64 {
            let (mut i, _) = pair(&psk);
            i.inject_ephemeral(eph.clone());
            let mut m1 = Vec::new();
            i.write_message(&mut m1, b"").unwrap();
            assert_eq!(i.local_ephemeral().unwrap()[31] >> 7, 0);
            seen[(m1[31] >> 7) as usize] = true;
            wires.insert(m1[..32].to_vec());
        }
        assert_eq!(seen, [true, true]);
        assert_eq!(wires.len(), 64);
    }

    #[test]
    fn mask_is_an_involution() {
        let mask = EphemeralMask::new(&[9; 32]);
        let msg: Vec<u8> = (0..100u8).collect();
        for second in [false, true] {
            let mut m = msg.clone();
            mask.apply(second, &mut m);
            assert_ne!(m, msg);
            mask.apply(second, &mut m);
            assert_eq!(m, msg);
        }
        let mut short = msg[..MASK_MIN_LEN - 1].to_vec();
        mask.apply(false, &mut short);
        assert_eq!(short, msg[..MASK_MIN_LEN - 1]);
        let (mut a, mut b) = (msg.clone(), msg.clone());
        mask.apply(false, &mut a);
        EphemeralMask::new(&[8; 32]).apply(false, &mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn failed_reads_change_nothing() {
        let (mut i, mut r) = pair(&[7; 32]);
        let mut m1 = Vec::new();
        i.write_message(&mut m1, b"").unwrap();
        r.read_message(&mut Vec::new(), &m1).unwrap();
        let mut m2 = Vec::new();
        r.write_message(&mut m2, b"payload").unwrap();

        let mut bad_e = m2.clone();
        bad_e[..32].copy_from_slice(&[0u8; 32]);
        PskKeys::new(&[7; 32]).mask().apply(true, &mut bad_e); // low order point: DH fails
        let mut bad_ct = m2.clone();
        bad_ct[PUBLIC_LEN + 1] ^= 0x80;
        let mut bad_tag = m2.clone();
        *bad_tag.last_mut().unwrap() ^= 1;
        for bad in [&bad_e, &bad_ct, &bad_tag, &m2[..40].to_vec()] {
            let mut out = vec![1, 2, 3];
            assert!(i.read_message(&mut out, bad).is_err());
            assert_eq!(out, [1, 2, 3]);
            assert_eq!(i.message_index(), 1);
            assert!(i.peer_ephemeral().is_none());
        }
        let mut out = Vec::new();
        assert!(i.read_message(&mut out, &m2).unwrap().is_some());
        assert_eq!(out, b"payload");
    }

    #[test]
    fn message_1_mac_binds_key_and_responder() {
        let (mut i, _) = pair(&[4; 32]);
        let mut m1 = Vec::new();
        i.write_message(&mut m1, b"x").unwrap();
        let k = PskKeys::new(&[4; 32]);
        let mut r = HandshakeState::responder(&k, &keys());
        assert!(matches!(
            r.read_message(&mut Vec::new(), &m1),
            Err(NoiseError::Mac)
        ));
        let rs = *i.peer_static().unwrap();
        let n = m1.len() - MAC_LEN;
        assert_eq!(k.mac1(&rs, &m1[..n]), m1[n..]);
        assert_ne!(PskKeys::new(&[5; 32]).mac1(&rs, &m1[..n]), m1[n..]);
    }

    #[test]
    fn a_version_is_a_network() {
        let psk = [4; 32];
        let (ours, theirs) = (PskKeys::new(&psk), PskKeys::of_version(&psk, b"clawbula 2"));
        assert_ne!(ours.token(), theirs.token());
        let (i, r) = (keys(), keys());
        let mut hi = HandshakeState::initiator(&theirs, &i, r.public());
        let mut m1 = Vec::new();
        hi.write_message(&mut m1, b"payload").unwrap();
        let mut hr = HandshakeState::responder(&ours, &r);
        let mut got = Vec::new();
        assert_eq!(hr.read_message(&mut got, &m1).unwrap_err(), NoiseError::Mac);
        let n = m1.len() - MAC_LEN;
        let mac = ours.mac1(r.public().as_ref(), &m1[..n]);
        m1[n..].copy_from_slice(&mac);
        assert_eq!(
            hr.read_message(&mut got, &m1).unwrap_err(),
            NoiseError::Decrypt
        );
    }

    #[test]
    fn protocol_name() {
        assert_eq!(PROTOCOL_NAME, format!("Noise_IKpsk0_{SUITE_NAME}"));
    }
}
