use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use rand::RngCore;

/// Encryption key (32 bytes for ChaCha20)
/// ⚠️ WARNING: This hardcoded key is for **testing purposes only**.
/// In production, the key MUST be passed via environment variables
/// or a secure secrets management system.
const KEY: &[u8; 32] = b"01234567890123456789012345678901";

/// Generates a random IV (12 bytes) and returns encrypted data with the IV prepended.
pub fn encrypt(mut data: Vec<u8>) -> Vec<u8> {
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);

    let mut cipher = ChaCha20::new(KEY.into(), &iv.into());
    let mut output = Vec::with_capacity(12 + data.len());

    output.extend_from_slice(&iv);
    output.append(&mut data);

    cipher.apply_keystream(&mut output[12..]);

    output
}

/// Corrupts data by inverting a random byte.
pub fn corrupt(data: &mut [u8]) {
    if !data.is_empty() {
        let idx = rand::thread_rng().next_u32() as usize % data.len();
        data[idx] ^= 0xFF;
    }
}
