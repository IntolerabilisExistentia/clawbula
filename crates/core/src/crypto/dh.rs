//! X25519 Diffie-Hellman for the Noise handshake: 32-byte keys, all-zero
//! shared secrets rejected. Private keys and shared secrets are zeroed on
//! drop.

use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use super::CryptoError;

pub const SHARED_LEN: usize = 32;
pub const PRIVATE_LEN: usize = 32;
/// Length of public keys (Noise's `DHLEN`).
pub const PUBLIC_LEN: usize = 32;

pub type PublicKey = [u8; PUBLIC_LEN];
pub type PrivateKey = Zeroizing<[u8; PRIVATE_LEN]>;

pub fn generate_private() -> Result<PrivateKey, CryptoError> {
    let mut k = Zeroizing::new([0u8; PRIVATE_LEN]);
    SystemRandom::new()
        .fill(&mut k[..])
        .map_err(|_| CryptoError::Rng)?;
    Ok(k)
}

pub fn public_key(private: &[u8; PRIVATE_LEN]) -> PublicKey {
    let sk = x25519_dalek::StaticSecret::from(*private);
    *x25519_dalek::PublicKey::from(&sk).as_bytes()
}

pub fn dh(
    private: &[u8; PRIVATE_LEN],
    public: &PublicKey,
) -> Result<Zeroizing<[u8; SHARED_LEN]>, CryptoError> {
    let sk = x25519_dalek::StaticSecret::from(*private);
    let shared = sk.diffie_hellman(&x25519_dalek::PublicKey::from(*public));
    if !shared.was_contributory() {
        // Low-order input point yields an all-zero shared secret.
        return Err(CryptoError::DhFailed);
    }
    Ok(Zeroizing::new(*shared.as_bytes()))
}

/// A 32-byte key from a slice, if it has that length.
pub fn key_from_slice(b: &[u8]) -> Option<[u8; 32]> {
    b.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dh_agrees() {
        let a = generate_private().unwrap();
        let b = generate_private().unwrap();
        let pa = public_key(&a);
        let pb = public_key(&b);
        assert_eq!(*dh(&a, &pb).unwrap(), *dh(&b, &pa).unwrap());
    }

    #[test]
    fn rejects_low_order_points() {
        let k = generate_private().unwrap();
        assert_eq!(dh(&k, &[0u8; 32]).unwrap_err(), CryptoError::DhFailed);
    }
}
