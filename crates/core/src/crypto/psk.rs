//! Network pre-shared keys for the Noise `psk0` handshake modifier. A
//! [`PskSet`] holds the configured keys in order; the node initiates with
//! them in turn (see `node/handshake_mgr.rs`) and accepts all of them.
//!
//! Keys are never printed: `Debug` and logs show a [`PskId`], a hash of the
//! key, and the key bytes are zeroed on drop. The network id is printed at
//! startup so operators can compare nodes.

use std::fmt;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::digest;
use zeroize::{Zeroize, Zeroizing};

use super::noise::PskKeys;

pub const PSK_LEN: usize = 32;
/// Maximum keys allowed in `[psk]`: current key plus one rotation key.
pub const MAX_PSKS: usize = 2;

const ID_CONTEXT: &[u8] = b"clawbula psk id";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PskError {
    #[error("pre-shared key is not valid base64")]
    Base64,
    #[error("pre-shared key must be {PSK_LEN} bytes, got {0}")]
    Length(usize),
    #[error("at most {MAX_PSKS} pre-shared keys are allowed, got {0}")]
    TooMany(usize),
    #[error("pre-shared key {0} is listed twice")]
    Duplicate(PskId),
    #[error("no pre-shared key")]
    Empty,
    #[error("random number generator failed")]
    Rng,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PskId(pub [u8; 8]);

impl PskId {
    pub fn network_id(&self) -> String {
        hex::encode(&self.0[..4])
    }
}

impl fmt::Display for PskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for PskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PskId({self})")
    }
}

/// One pre-shared key with the keys derived from it ([`PskKeys`]). The bytes
/// are zeroed on drop.
#[derive(Clone)]
pub struct Psk {
    key: [u8; PSK_LEN],
    id: PskId,
    keys: Arc<PskKeys>,
}

impl Drop for Psk {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl PartialEq for Psk {
    fn eq(&self, other: &Psk) -> bool {
        // Compares the ids, which are a hash of the keys; no need for a
        // constant-time comparison of the secret itself.
        self.id == other.id
    }
}

impl Eq for Psk {}

impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Psk({})", self.id)
    }
}

impl Psk {
    pub fn new(key: [u8; PSK_LEN]) -> Psk {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(ID_CONTEXT);
        ctx.update(&key);
        let d = ctx.finish();
        let mut id = [0u8; 8];
        id.copy_from_slice(&d.as_ref()[..8]);
        Psk {
            keys: Arc::new(PskKeys::new(&key)),
            key,
            id: PskId(id),
        }
    }

    pub fn generate() -> Result<Psk, PskError> {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut key = Zeroizing::new([0u8; PSK_LEN]);
        SystemRandom::new()
            .fill(&mut key[..])
            .map_err(|_| PskError::Rng)?;
        Ok(Psk::new(*key))
    }

    /// Parses standard base64 (surrounding whitespace is ignored, so a
    /// key file may end with a newline).
    pub fn from_base64(s: &str) -> Result<Psk, PskError> {
        let raw = Zeroizing::new(
            STANDARD
                .decode(s.trim().as_bytes())
                .map_err(|_| PskError::Base64)?,
        );
        let key: [u8; PSK_LEN] = raw
            .as_slice()
            .try_into()
            .map_err(|_| PskError::Length(raw.len()))?;
        Ok(Psk::new(key))
    }

    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(self.key))
    }

    pub fn id(&self) -> PskId {
        self.id
    }

    #[cfg(test)]
    pub(crate) fn key(&self) -> &[u8; PSK_LEN] {
        &self.key
    }

    pub fn keys(&self) -> &PskKeys {
        &self.keys
    }
}

/// Non-empty set of configured PSKs, primary key first.
#[derive(Clone, PartialEq, Eq)]
pub struct PskSet(Arc<Vec<Psk>>);

impl fmt::Debug for PskSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PskSet")
            .field(&self.0.iter().map(|k| k.id).collect::<Vec<_>>())
            .finish()
    }
}

fn check_unique(keys: &[Psk]) -> Result<(), PskError> {
    for (i, k) in keys.iter().enumerate() {
        if keys[..i].iter().any(|o| o.id == k.id) {
            return Err(PskError::Duplicate(k.id));
        }
    }
    Ok(())
}

impl PskSet {
    /// Configured keys: 1 or 2, no duplicates. The first is the primary.
    pub fn configured(keys: Vec<Psk>) -> Result<PskSet, PskError> {
        if keys.is_empty() {
            return Err(PskError::Empty);
        }
        if keys.len() > MAX_PSKS {
            return Err(PskError::TooMany(keys.len()));
        }
        check_unique(&keys)?;
        Ok(PskSet(Arc::new(keys)))
    }

    pub fn primary(&self) -> &Psk {
        &self.0[0]
    }

    pub fn accepted(&self) -> &[Psk] {
        &self.0
    }

    pub fn accepted_ids(&self) -> Vec<PskId> {
        self.0.iter().map(|k| k.id).collect()
    }

    pub fn network_id(&self) -> String {
        self.primary().id.network_id()
    }

    /// Returns true if a tunnel established with `id` is still accepted.
    pub fn accepts(&self, id: Option<PskId>) -> bool {
        id.is_some_and(|id| self.0.iter().any(|k| k.id == id))
    }

    pub fn is_primary(&self, id: Option<PskId>) -> bool {
        Some(self.primary().id) == id
    }

    /// The key for handshake attempt `attempt` (1-based): the primary for
    /// the first [`FALLBACK_AFTER`] attempts, then alternating between the
    /// second key and the primary.
    pub fn for_attempt(&self, attempt: u32) -> &Psk {
        let keys = &self.0;
        if keys.len() < 2 || attempt <= FALLBACK_AFTER {
            return &keys[0];
        }
        &keys[((attempt - FALLBACK_AFTER) % 2) as usize]
    }
}

/// Unanswered attempts with the primary key before a handshake alternates
/// with the second key.
pub const FALLBACK_AFTER: u32 = 3;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_ids() {
        let k = Psk::generate().unwrap();
        let s = k.to_base64();
        assert_eq!(s.len(), 44);
        let back = Psk::from_base64(&format!("  {}\n", *s)).unwrap();
        assert_eq!(back.id(), k.id());
        assert_eq!(back.key(), k.key());
        assert_eq!(
            Psk::from_base64("AAAA").unwrap_err(),
            PskError::Length(3),
            "short key"
        );
        assert_eq!(
            Psk::from_base64("not base64!").unwrap_err(),
            PskError::Base64
        );
        // Debug never shows the key.
        let dbg = format!("{k:?} {:?}", PskSet::configured(vec![k.clone()]).unwrap());
        assert!(!dbg.contains(&*s));
        assert!(dbg.contains(&k.id().to_string()));
        // The id is a fixed function of the key.
        let zero = Psk::new([0; 32]);
        assert_eq!(zero.id(), Psk::new([0; 32]).id());
        assert_ne!(zero.id(), Psk::new([1; 32]).id());
        assert_eq!(zero.id().network_id().len(), 8);
        assert!(zero.id().to_string().starts_with(&zero.id().network_id()));
    }

    #[test]
    fn configured_rules() {
        let keys: Vec<Psk> = (0..3u8).map(|i| Psk::new([i; 32])).collect();
        assert_eq!(
            PskSet::configured(keys.clone()).unwrap_err(),
            PskError::TooMany(3)
        );
        assert_eq!(PskSet::configured(vec![]).unwrap_err(), PskError::Empty);
        let set = PskSet::configured(keys[..2].to_vec()).unwrap();
        assert_eq!(set.primary().id(), keys[0].id());
        assert!(set.is_primary(Some(keys[0].id())));
        assert!(!set.is_primary(Some(keys[1].id())));
        assert!(set.accepts(Some(keys[1].id())));
        assert!(!set.accepts(Some(keys[2].id())));
        assert!(!set.accepts(None));
        assert_eq!(
            PskSet::configured(vec![keys[1].clone(), keys[1].clone()]).unwrap_err(),
            PskError::Duplicate(keys[1].id())
        );
        // Fallback order: 3 times the first, then alternate.
        let order: Vec<PskId> = (1..=8).map(|a| set.for_attempt(a).id()).collect();
        let (a, b) = (keys[0].id(), keys[1].id());
        assert_eq!(order, [a, a, a, b, a, b, a, b]);
        let one = PskSet::configured(vec![keys[2].clone()]).unwrap();
        assert!((1..10).all(|a| one.for_attempt(a).id() == keys[2].id()));
    }
}
