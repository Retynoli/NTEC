use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;

// The key must be **strictly identical** to the server-side key.
// In a real project, it's better to pass the key as env parameter,
// but for testing purposes we keep it static.
const KEY: &[u8; 32] = b"01234567890123456789012345678901";

/// Computes the SHA-256 hash of the provided data and returns it as a hex string.
#[wasm_bindgen]
pub fn compute_hash(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Decrypts data received from the server.
/// Expects the first 12 bytes to be the IV, and the rest to be the ciphertext.
/// Returns the decrypted byte array.
#[wasm_bindgen]
pub fn decrypt_data(data: &[u8]) -> Vec<u8> {
    if data.len() < 12 {
        return Vec::new();
    }
    let (iv, ciphertext) = data.split_at(12);
    let mut cipher = ChaCha20::new(KEY.into(), iv.into());
    let mut plaintext = ciphertext.to_vec();
    cipher.apply_keystream(&mut plaintext);
    plaintext
}
