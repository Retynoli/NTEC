use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use rand::RngCore;

/// Encryption key (32 bytes for ChaCha20)
/// ⚠️ WARNING: This hardcoded key is for **testing purposes only**.
/// In production, the key MUST be passed via environment variables
/// or a secure secrets management system.
const KEY: &[u8; 32] = b"01234567890123456789012345678901";

/// Generates a random IV (12 bytes) and returns encrypted data with the IV prepended.
pub fn encrypt(data: &[u8]) -> Vec<u8> {
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    let mut cipher = ChaCha20::new(KEY.into(), &iv.into());
    let mut encrypted = data.to_vec();
    cipher.apply_keystream(&mut encrypted);
    [iv.as_slice(), &encrypted].concat()
}

/// Corrupts data by inverting a random byte.
pub fn corrupt(data: &mut [u8]) {
    if !data.is_empty() {
        let idx = rand::thread_rng().next_u32() as usize % data.len();
        data[idx] ^= 0xFF;
    }
}
