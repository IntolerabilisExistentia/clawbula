//! Passphrase-encrypted Ed25519 CA private keys (`CLAWBULA ED25519 ENCRYPTED PRIVATE KEY`).
//!
//! Binary payload layout:
//!
//! ```text
//! version (1 byte, = 1) | salt (16 bytes) | ChaCha20-Poly1305(Ed25519 key, 64 bytes) | tag (16 bytes)
//! ```
//!
//! - Key derivation: Argon2id with RFC 9106 second recommended parameters
//!   (64 MiB memory, 3 iterations, 4 lanes).
//! - Nonce: fixed all-zero nonce, safe because each encryption uses a fresh random
//!   16-byte salt and therefore a unique AEAD key.
//! - Associated data: the 17-byte header (`version || salt`), authenticating the
//!   format version and salt alongside the ciphertext.
//! - Versioning: `version` fixes the KDF, cipher, and parameters; parameter changes
//!   require bumping the version byte.

use anyhow::{Context, Result, anyhow, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use clawbula_core::cert::{ENCRYPTED_ED25519_PRIVATE_KEY_BANNER, pem_encode};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const HEADER_LEN: usize = 1 + SALT_LEN;
const KEY_LEN: usize = 64;
const TAG_LEN: usize = 16;

// Argon2id parameters from RFC 9106 section 4 (second recommended option).
const M_COST_KIB: u32 = 64 * 1024;
const T_COST: u32 = 3;
const P_COST: u32 = 4;

fn aead_key(passphrase: &[u8], salt: &[u8]) -> Result<LessSafeKey> {
    let params = Params::new(M_COST_KIB, T_COST, P_COST, Some(32))
        .map_err(|e| anyhow!("argon2 parameters: {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(|e| anyhow!("deriving the key from the passphrase: {e}"))?;
    let key = UnboundKey::new(&CHACHA20_POLY1305, &*key).expect("32-byte key");
    Ok(LessSafeKey::new(key))
}

/// Encrypts a 64-byte Ed25519 private key under `passphrase` and returns the PEM block.
pub fn encrypt(key: &[u8], passphrase: &[u8]) -> Result<Vec<u8>> {
    assert_eq!(key.len(), KEY_LEN);
    let mut body = Vec::with_capacity(HEADER_LEN + KEY_LEN + TAG_LEN);
    body.push(VERSION);
    body.resize(HEADER_LEN, 0);
    SystemRandom::new()
        .fill(&mut body[1..])
        .map_err(|_| anyhow!("no randomness for the salt"))?;
    let mut sealed = Zeroizing::new(key.to_vec());
    aead_key(passphrase, &body[1..])?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key([0; NONCE_LEN]),
            Aad::from(&body[..]),
            &mut *sealed,
        )
        .map_err(|_| anyhow!("encrypting the key"))?;
    body.extend_from_slice(&sealed);
    Ok(pem_encode(ENCRYPTED_ED25519_PRIVATE_KEY_BANNER, &body))
}

/// Decrypts the raw payload bytes of an encrypted key PEM block into a 64-byte Ed25519 key.
pub fn decrypt(body: &[u8], passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        body.first() == Some(&VERSION),
        "unknown encrypted key version (expected {VERSION})"
    );
    ensure!(
        body.len() == HEADER_LEN + KEY_LEN + TAG_LEN,
        "encrypted key has {} bytes (expected {})",
        body.len(),
        HEADER_LEN + KEY_LEN + TAG_LEN
    );
    let (header, sealed) = body.split_at(HEADER_LEN);
    let mut buf = Zeroizing::new(sealed.to_vec());
    aead_key(passphrase, &header[1..])?
        .open_in_place(
            Nonce::assume_unique_for_key([0; NONCE_LEN]),
            Aad::from(header),
            &mut buf,
        )
        .ok()
        .context("incorrect passphrase, or the file is damaged")?;
    buf.truncate(KEY_LEN);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clawbula_core::cert::pem_decode;

    fn body(pem: &[u8]) -> Vec<u8> {
        let block = pem_decode(pem).0.unwrap();
        assert_eq!(block.kind, ENCRYPTED_ED25519_PRIVATE_KEY_BANNER);
        block.bytes
    }

    #[test]
    fn round_trip_and_rejections() {
        let key: Vec<u8> = (0..64).collect();
        let b = body(&encrypt(&key, b"secret").unwrap());
        assert_eq!(*decrypt(&b, b"secret").unwrap(), key);
        assert!(decrypt(&b, b"Secret").is_err());
        for i in [1, HEADER_LEN, b.len() - 1] {
            let mut damaged = b.clone();
            damaged[i] ^= 1;
            assert!(decrypt(&damaged, b"secret").is_err(), "byte {i}");
        }
        let mut other = b.clone();
        other[0] = 2;
        assert!(decrypt(&other, b"secret").is_err());
        assert!(decrypt(&b[..b.len() - 1], b"secret").is_err());
        assert_ne!(b, body(&encrypt(&key, b"secret").unwrap()));
    }
}
