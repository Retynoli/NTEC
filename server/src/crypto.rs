use bytes::Bytes;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

const PUBLIC_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = PUBLIC_KEY_LEN + NONCE_LEN;

/// Encrypts data for the recipient using an ephemeral X25519 key and authenticated encryption.
pub fn encrypt(data: Bytes, recipient_key: [u8; PUBLIC_KEY_LEN]) -> Result<Bytes, &'static str> {
    let mut ephemeral_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut ephemeral_bytes);
    let ephemeral_secret = StaticSecret::from(ephemeral_bytes);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let recipient_public = PublicKey::from(recipient_key);
    let shared_secret = ephemeral_secret.diffie_hellman(&recipient_public);

    if !shared_secret.was_contributory() {
        return Err("Recipient public key is invalid");
    }

    let hkdf = Hkdf::<Sha256>::new(Some(b"NTEC encryption v1"), shared_secret.as_bytes());
    let mut key = [0u8; 32];
    hkdf.expand(b"ChaCha20-Poly1305 key", &mut key)
        .map_err(|_| "Failed to derive encryption key")?;

    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut output = Vec::with_capacity(HEADER_LEN + data.len() + 16);
    output.extend_from_slice(ephemeral_public.as_bytes());
    output.extend_from_slice(&nonce);

    let cipher =
        ChaCha20Poly1305::new_from_slice(&key).map_err(|_| "Failed to initialize cipher")?;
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

/// Corrupts data by inverting a random byte.
pub fn corrupt(data: &mut [u8]) {
    if !data.is_empty() {
        let idx = rand::thread_rng().next_u32() as usize % data.len();
        data[idx] ^= 0xFF;
    }
}
