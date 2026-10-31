//! WebAssembly client helpers for hashing and decrypting files returned by the
//! NTEC server.
//!
//! Encrypted responses contain an ephemeral X25519 public key, a 12-byte nonce,
//! and ChaCha20-Poly1305 authenticated ciphertext. The matching client private
//! key is used to derive the decryption key.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use x25519_dalek::{PublicKey, StaticSecret};

const PUBLIC_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = PUBLIC_KEY_LEN + NONCE_LEN;
const TAG_LEN: usize = 16;

/// Computes the SHA-256 hash of `data` and returns it as a lowercase hex string.
///
/// The returned string contains 64 hexadecimal characters.
#[wasm_bindgen]
pub fn compute_hash(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Decrypts an encrypted response using the client's X25519 private key.
///
/// `data` must use the server format: a 32-byte ephemeral public key, a
/// 12-byte nonce, and the authenticated ciphertext (including its 16-byte
/// authentication tag). The header is authenticated as additional data.
///
/// Returns the original plaintext on successful authentication. Returns a
/// JavaScript error if the key or message has an invalid length, the public key
/// is not contributory, key derivation or cipher initialization fails, or
/// authentication fails.
#[wasm_bindgen]
pub fn decrypt_data(data: &[u8], private_key: &[u8]) -> Result<Vec<u8>, JsValue> {
    if private_key.len() != 32 {
        return Err(JsValue::from_str("Private key must be 32 bytes"));
    }
    if data.len() < HEADER_LEN + TAG_LEN {
        return Err(JsValue::from_str("Encrypted data is too short"));
    }

    let private_key: [u8; 32] = private_key
        .try_into()
        .map_err(|_| JsValue::from_str("Private key must be 32 bytes"))?;

    let ephemeral_key: [u8; PUBLIC_KEY_LEN] = data[..PUBLIC_KEY_LEN]
        .try_into()
        .map_err(|_| JsValue::from_str("Invalid ephemeral public key"))?;

    let private_key = StaticSecret::from(private_key);
    let ephemeral_key = PublicKey::from(ephemeral_key);
    let shared_secret = private_key.diffie_hellman(&ephemeral_key);

    if !shared_secret.was_contributory() {
        return Err(JsValue::from_str("Invalid ephemeral public key"));
    }

    let mut key = [0u8; 32];

    Hkdf::<Sha256>::new(Some(b"NTEC encryption v1"), shared_secret.as_bytes())
        .expand(b"ChaCha20-Poly1305 key", &mut key)
        .map_err(|_| JsValue::from_str("Failed to derive decryption key"))?;

    ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| JsValue::from_str("Failed to initialize cipher"))?
        .decrypt(
            Nonce::from_slice(&data[PUBLIC_KEY_LEN..HEADER_LEN]),
            Payload {
                msg: &data[HEADER_LEN..],
                aad: &data[..HEADER_LEN],
            },
        )
        .map_err(|_| JsValue::from_str("Ciphertext authentication failed"))
}
