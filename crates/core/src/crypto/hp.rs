//! QUIC-style header protection for session packets: the 12-byte protected
//! header (`counter`, `ack`, and `clock`) is XORed with the first 12 bytes of
//! `AES-128(hp_key, sample)`, where `sample` is the first 16 bytes of
//! ciphertext after the header. Keys come from [`super::noise::SplitKeys`],
//! one per direction.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};

pub const HP_KEY_LEN: usize = 16;
pub const HP_SAMPLE_LEN: usize = 16;
/// Bytes masked: the header after the index.
pub const HP_MASK_LEN: usize = 12;

/// One direction's header protection key.
#[derive(Clone)]
pub struct HpKey(Aes128);

impl std::fmt::Debug for HpKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpKey").finish_non_exhaustive()
    }
}

impl HpKey {
    pub fn new(key: &[u8; HP_KEY_LEN]) -> HpKey {
        HpKey(Aes128::new(key.into()))
    }

    #[inline]
    pub fn mask(&self, sample: &[u8; HP_SAMPLE_LEN]) -> [u8; HP_MASK_LEN] {
        let mut block = aes::Block::from(*sample);
        self.0.encrypt_block(&mut block);
        let mut m = [0u8; HP_MASK_LEN];
        m.copy_from_slice(&block[..HP_MASK_LEN]);
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS-197 appendix C.1 (AES-128).
    #[test]
    fn aes128_known_answer() {
        let key: [u8; 16] = hex::decode("000102030405060708090a0b0c0d0e0f")
            .unwrap()
            .try_into()
            .unwrap();
        let pt: [u8; 16] = hex::decode("00112233445566778899aabbccddeeff")
            .unwrap()
            .try_into()
            .unwrap();
        let m = HpKey::new(&key).mask(&pt);
        assert_eq!(hex::encode(m), "69c4e0d86a7b0430d8cdb780");
    }
}
