//! WebAssembly client helpers for hashing and decrypting files returned by the
//! NTEC server.
//!
//! Encrypted responses contain an ephemeral X25519 public key, a 12-byte nonce,
//! and ChaCha20-Poly1305 authenticated ciphertext. Client private keys remain
//! in WASM and are consumed by a single decryption attempt.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroizing;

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

/// A client keypair whose private key is kept in WASM and used once.
#[wasm_bindgen]
pub struct ClientKey {
    private_key: Option<EphemeralSecret>,
}

impl Default for ClientKey {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl ClientKey {
    /// Generates a fresh X25519 keypair using the browser's cryptographic RNG.
    #[wasm_bindgen(constructor)]
    pub fn new() -> ClientKey {
        ClientKey {
            private_key: Some(EphemeralSecret::random()),
        }
    }

    /// Returns the public half of this keypair.
    pub fn public_key(&self) -> Result<Vec<u8>, JsValue> {
        let private_key = self
            .private_key
            .as_ref()
            .ok_or_else(|| JsValue::from_str("Private key has already been used"))?;
        Ok(PublicKey::from(private_key).as_bytes().to_vec())
    }

    /// Decrypts one response and consumes the private key, even if decryption fails.
    ///
    /// `data` must use the server format: a 32-byte ephemeral public key, a
    /// 12-byte nonce, and the authenticated ciphertext (including its 16-byte
    /// authentication tag). The header is authenticated as additional data.
    pub fn decrypt_data(&mut self, data: &[u8]) -> Result<Vec<u8>, JsValue> {
        let private_key = self
            .private_key
            .take()
            .ok_or_else(|| JsValue::from_str("Private key has already been used"))?;
        decrypt_with_key(private_key, data)
    }
}

/// Decrypts an encrypted response using an owned client private key.
///
/// `data` must use the server format: a 32-byte ephemeral public key, a
/// 12-byte nonce, and the authenticated ciphertext (including its 16-byte
/// authentication tag). The header is authenticated as additional data.
///
/// The owned private key is dropped and zeroized on every return path.
fn decrypt_with_key(private_key: EphemeralSecret, data: &[u8]) -> Result<Vec<u8>, JsValue> {
    if data.len() < HEADER_LEN + TAG_LEN {
        return Err(JsValue::from_str("Encrypted data is too short"));
    }

    let ephemeral_key: [u8; PUBLIC_KEY_LEN] = data[..PUBLIC_KEY_LEN]
        .try_into()
        .map_err(|_| JsValue::from_str("Invalid ephemeral public key"))?;

    let ephemeral_key = PublicKey::from(ephemeral_key);
    let shared_secret = private_key.diffie_hellman(&ephemeral_key);

    if !shared_secret.was_contributory() {
        return Err(JsValue::from_str("Invalid ephemeral public key"));
    }

    let mut key = Zeroizing::new([0u8; 32]);

    Hkdf::<Sha256>::new(Some(b"NTEC encryption v1"), shared_secret.as_bytes())
        .expand(b"ChaCha20-Poly1305 key", &mut key[..])
        .map_err(|_| JsValue::from_str("Failed to derive decryption key"))?;

    let cipher = ChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| JsValue::from_str("Failed to initialize cipher"))?;

    cipher
        .decrypt(
            Nonce::from_slice(&data[PUBLIC_KEY_LEN..HEADER_LEN]),
            Payload {
                msg: &data[HEADER_LEN..],
                aad: &data[..HEADER_LEN],
            },
        )
        .map_err(|_| JsValue::from_str("Ciphertext authentication failed"))
}
