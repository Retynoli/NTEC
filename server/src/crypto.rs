//! Server-side encryption and ciphertext-corruption helpers.
//!
//! Encryption uses an ephemeral X25519 keypair to derive a shared secret,
//! HKDF-SHA-256 to derive a ChaCha20-Poly1305 key, and authenticates the
//! ephemeral public key and nonce as associated data.

use bytes::Bytes;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroizing;

const PUBLIC_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Encrypts `data` for the recipient using ephemeral X25519 and
/// ChaCha20-Poly1305 authenticated encryption.
///
/// The returned bytes are laid out as the 32-byte ephemeral public key,
/// 12-byte nonce, and authenticated ciphertext. The public key and nonce are
/// authenticated as additional data. Returns an error if the recipient key is
/// not contributory or key derivation, cipher initialization, or encryption fails.
pub fn encrypt(data: Bytes, recipient_key: [u8; PUBLIC_KEY_LEN]) -> Result<Bytes, &'static str> {
    let ephemeral_secret = EphemeralSecret::random();
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let recipient_public = PublicKey::from(recipient_key);
    let shared_secret = ephemeral_secret.diffie_hellman(&recipient_public);

    if !shared_secret.was_contributory() {
        return Err("Recipient public key is invalid");
    }

    let mut key = Zeroizing::new([0u8; 32]);

    Hkdf::<Sha256>::new(Some(b"NTEC encryption v1"), shared_secret.as_bytes())
        .expand(b"ChaCha20-Poly1305 key", &mut key[..])
        .map_err(|_| "Failed to derive encryption key")?;

    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);

    let mut output = Vec::with_capacity(PUBLIC_KEY_LEN + NONCE_LEN + data.len() + 16);
    output.extend_from_slice(ephemeral_public.as_bytes());
    output.extend_from_slice(&nonce);

    let cipher =
        ChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| "Failed to initialize cipher")?;

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: data.as_ref(),
                aad: &output,
            },
        )
        .map_err(|_| "Failed to encrypt data")?;
    output.extend_from_slice(&ciphertext);

    Ok(Bytes::from(output))
}

/// Inverts one randomly selected byte in `data`, if it is non-empty.
///
/// This is intended to produce unauthenticatable ciphertext for negative
/// testing; it does not guarantee that the modified byte is ciphertext rather
/// than header data.
pub fn corrupt(data: &mut [u8]) {
    if !data.is_empty() {
        let idx = rand::thread_rng().next_u32() as usize % data.len();
        data[idx] ^= 0xFF;
    }
}
