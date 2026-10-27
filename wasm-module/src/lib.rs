use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce, Tag,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

const PUBLIC_KEY_LEN: usize = 32;
const NONCE_PREFIX_LEN: usize = 4;
const HEADER_LEN: usize = PUBLIC_KEY_LEN + NONCE_PREFIX_LEN;
const RECORD_HEADER_LEN: usize = 4;
const TAG_LEN: usize = 16;
const CHUNK_SIZE: usize = 64 * 1024;
const AAD_LEN: usize = HEADER_LEN + 8 + RECORD_HEADER_LEN;

/// Computes the SHA-256 hash of the provided data and returns it as a hex string.
#[wasm_bindgen]
pub fn compute_hash(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

#[wasm_bindgen]
pub struct Sha256State {
    hasher: Sha256,
}

#[wasm_bindgen]
impl Sha256State {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    pub fn finalize(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

/// A client-side one-time X25519 keypair. Its private key stays in WASM memory.
#[wasm_bindgen]
pub struct ClientKeyPair {
    private_key: StaticSecret,
    public_key: [u8; PUBLIC_KEY_LEN],
}

#[wasm_bindgen]
impl ClientKeyPair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<ClientKeyPair, JsValue> {
        let mut private_bytes = [0u8; 32];

        web_sys::window()
            .ok_or_else(|| JsValue::from_str("Browser window is unavailable"))?
            .crypto()
            .map_err(|_| JsValue::from_str("Web Crypto is unavailable"))?
            .get_random_values_with_u8_array(&mut private_bytes)
            .map_err(|_| JsValue::from_str("Web Crypto failed to generate a private key"))?;

        let private_key = StaticSecret::from(private_bytes);

        private_bytes.zeroize();

        let public_key = PublicKey::from(&private_key).to_bytes();

        Ok(Self {
            private_key,
            public_key,
        })
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.to_vec()
    }

    pub fn create_decryptor(&self, header: &[u8]) -> Result<StreamDecryptor, JsValue> {
        StreamDecryptor::from_secret(header, &self.private_key)
    }
}

/// Retains the per-stream key while authenticating and decrypting its chunks.
#[wasm_bindgen]
pub struct StreamDecryptor {
    header: [u8; HEADER_LEN],
    cipher: ChaCha20Poly1305,
}

#[wasm_bindgen]
impl StreamDecryptor {
    /// Decrypts one record. A zero-length record is the authenticated end marker.
    pub fn decrypt_chunk(&self, counter: u32, record: &[u8]) -> Result<Vec<u8>, JsValue> {
        if record.len() < RECORD_HEADER_LEN + TAG_LEN {
            return Err(JsValue::from_str("Truncated chunk record"));
        }

        let length_bytes: [u8; RECORD_HEADER_LEN] = record[..RECORD_HEADER_LEN]
            .try_into()
            .map_err(|_| JsValue::from_str("Invalid chunk length"))?;
        let length = u32::from_be_bytes(length_bytes) as usize;
        if length > CHUNK_SIZE || record.len() != RECORD_HEADER_LEN + length + TAG_LEN {
            return Err(JsValue::from_str("Invalid chunk record length"));
        }

        let counter = u64::from(counter).to_be_bytes();
        let mut nonce = [0u8; 12];
        nonce[..NONCE_PREFIX_LEN].copy_from_slice(&self.header[PUBLIC_KEY_LEN..]);
        nonce[NONCE_PREFIX_LEN..].copy_from_slice(&counter);

        let mut aad = [0u8; AAD_LEN];
        aad[..HEADER_LEN].copy_from_slice(&self.header);
        aad[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&counter);
        aad[HEADER_LEN + 8..].copy_from_slice(&length_bytes);

        let mut plaintext = record[RECORD_HEADER_LEN..RECORD_HEADER_LEN + length].to_vec();
        let tag = Tag::from_slice(&record[RECORD_HEADER_LEN + length..]);
        self.cipher
            .decrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut plaintext, tag)
            .map_err(|_| JsValue::from_str("Ciphertext authentication failed"))?;

        Ok(plaintext)
    }
}

impl StreamDecryptor {
    fn from_secret(header: &[u8], private_key: &StaticSecret) -> Result<StreamDecryptor, JsValue> {
        if header.len() != HEADER_LEN {
            return Err(JsValue::from_str("Invalid stream header"));
        }
        let header: [u8; HEADER_LEN] = header
            .try_into()
            .map_err(|_| JsValue::from_str("Invalid stream header"))?;
        let ephemeral_key: [u8; PUBLIC_KEY_LEN] = header[..PUBLIC_KEY_LEN]
            .try_into()
            .map_err(|_| JsValue::from_str("Invalid ephemeral public key"))?;
        let shared_secret = private_key.diffie_hellman(&PublicKey::from(ephemeral_key));
        if !shared_secret.was_contributory() {
            return Err(JsValue::from_str("Invalid ephemeral public key"));
        }

        let hkdf = Hkdf::<Sha256>::new(
            Some(b"NTEC streaming encryption v1"),
            shared_secret.as_bytes(),
        );
        let mut key = [0u8; 32];
        hkdf.expand(b"ChaCha20-Poly1305 key", &mut key)
            .map_err(|_| JsValue::from_str("Failed to derive decryption key"))?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| JsValue::from_str("Failed to initialize cipher"))?;

        Ok(Self { header, cipher })
    }
}
