use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};
use x25519_dalek::{PublicKey, StaticSecret};

pub const CHUNK_SIZE: usize = 64 * 1024;
pub const PUBLIC_KEY_LEN: usize = 32;
pub const NONCE_PREFIX_LEN: usize = 4;
pub const HEADER_LEN: usize = PUBLIC_KEY_LEN + NONCE_PREFIX_LEN;
pub const RECORD_HEADER_LEN: usize = 4;
#[cfg(test)]
const TAG_LEN: usize = 16;
const AAD_LEN: usize = HEADER_LEN + 8 + RECORD_HEADER_LEN;

pub fn is_valid_recipient_key(recipient_key: [u8; PUBLIC_KEY_LEN]) -> bool {
    let mut ephemeral_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut ephemeral_bytes);
    StaticSecret::from(ephemeral_bytes)
        .diffie_hellman(&PublicKey::from(recipient_key))
        .was_contributory()
}

/// Writes independently authenticated chunks, followed by an authenticated end marker.
pub fn encrypt_file(
    input_path: &Path,
    output: &mut impl Write,
    recipient_key: [u8; PUBLIC_KEY_LEN],
    corrupt: bool,
) -> io::Result<()> {
    let mut ephemeral_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut ephemeral_bytes);
    let ephemeral_secret = StaticSecret::from(ephemeral_bytes);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let recipient_public = PublicKey::from(recipient_key);
    let shared_secret = ephemeral_secret.diffie_hellman(&recipient_public);

    if !shared_secret.was_contributory() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "recipient public key is invalid",
        ));
    }

    let hkdf = Hkdf::<Sha256>::new(
        Some(b"NTEC streaming encryption v1"),
        shared_secret.as_bytes(),
    );
    let mut key = [0u8; 32];
    hkdf.expand(b"ChaCha20-Poly1305 key", &mut key)
        .map_err(|_| io::Error::other("failed to derive encryption key"))?;

    let cipher =
        ChaCha20Poly1305::new_from_slice(&key).map_err(|_| io::Error::other("invalid key"))?;

    let mut header = [0u8; HEADER_LEN];
    header[..PUBLIC_KEY_LEN].copy_from_slice(ephemeral_public.as_bytes());
    rand::thread_rng().fill_bytes(&mut header[PUBLIC_KEY_LEN..]);
    output.write_all(&header)?;

    let mut input = File::open(input_path)?;
    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut counter = 0u64;
    let mut first_chunk = true;

    loop {
        let length = input.read(&mut buffer)?;
        if length == 0 {
            break;
        }

        let length = u32::try_from(length)
            .map_err(|_| io::Error::other("chunk length exceeds protocol limit"))?;
        let length_bytes = length.to_be_bytes();
        let nonce = make_nonce(&header, counter);
        let aad = make_aad(&header, counter, &length_bytes);
        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &aad,
                &mut buffer[..length as usize],
            )
            .map_err(|_| io::Error::other("failed to encrypt chunk"))?;

        output.write_all(&length_bytes)?;
        output.write_all(&buffer[..length as usize])?;
        if corrupt && first_chunk {
            let mut tag = tag;
            tag[0] ^= 0xFF;
            output.write_all(&tag)?;
        } else {
            output.write_all(&tag)?;
        }

        first_chunk = false;
        counter = counter
            .checked_add(1)
            .ok_or_else(|| io::Error::other("chunk counter overflow"))?;
    }

    let final_length = 0u32.to_be_bytes();
    let nonce = make_nonce(&header, counter);
    let aad = make_aad(&header, counter, &final_length);
    let final_tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut [])
        .map_err(|_| io::Error::other("failed to authenticate end marker"))?;
    output.write_all(&final_length)?;
    if corrupt && first_chunk {
        let mut final_tag = final_tag;
        final_tag[0] ^= 0xFF;
        output.write_all(&final_tag)?;
    } else {
        output.write_all(&final_tag)?;
    }
    output.flush()
}

#[cfg(test)]
fn decrypt_chunk(
    header: &[u8],
    counter: u64,
    record: &[u8],
    private_key: &[u8; 32],
) -> Result<Vec<u8>, &'static str> {
    if header.len() != HEADER_LEN {
        return Err("Invalid stream header");
    }
    if record.len() < RECORD_HEADER_LEN + TAG_LEN {
        return Err("Truncated chunk record");
    }

    let header: [u8; HEADER_LEN] = header.try_into().map_err(|_| "Invalid stream header")?;
    let length_bytes: [u8; RECORD_HEADER_LEN] = record[..RECORD_HEADER_LEN]
        .try_into()
        .map_err(|_| "Invalid chunk length")?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length > CHUNK_SIZE || record.len() != RECORD_HEADER_LEN + length + TAG_LEN {
        return Err("Invalid chunk record length");
    }

    let ephemeral_key: [u8; PUBLIC_KEY_LEN] = header[..PUBLIC_KEY_LEN]
        .try_into()
        .map_err(|_| "Invalid ephemeral public key")?;
    let secret = StaticSecret::from(*private_key);
    let shared_secret = secret.diffie_hellman(&PublicKey::from(ephemeral_key));
    if !shared_secret.was_contributory() {
        return Err("Invalid ephemeral public key");
    }

    let hkdf = Hkdf::<Sha256>::new(
        Some(b"NTEC streaming encryption v1"),
        shared_secret.as_bytes(),
    );
    let mut key = [0u8; 32];
    hkdf.expand(b"ChaCha20-Poly1305 key", &mut key)
        .map_err(|_| "Failed to derive decryption key")?;
    let cipher =
        ChaCha20Poly1305::new_from_slice(&key).map_err(|_| "Failed to initialize cipher")?;
    let nonce = make_nonce(&header, counter);
    let aad = make_aad(&header, counter, &length_bytes);
    let mut plaintext = record[RECORD_HEADER_LEN..RECORD_HEADER_LEN + length].to_vec();
    let tag = chacha20poly1305::Tag::from_slice(&record[RECORD_HEADER_LEN + length..]);
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut plaintext, tag)
        .map_err(|_| "Ciphertext authentication failed")?;

    Ok(plaintext)
}

fn make_nonce(header: &[u8; HEADER_LEN], counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..NONCE_PREFIX_LEN].copy_from_slice(&header[PUBLIC_KEY_LEN..]);
    nonce[NONCE_PREFIX_LEN..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn make_aad(
    header: &[u8; HEADER_LEN],
    counter: u64,
    length: &[u8; RECORD_HEADER_LEN],
) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[..HEADER_LEN].copy_from_slice(header);
    aad[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&counter.to_be_bytes());
    aad[HEADER_LEN + 8..].copy_from_slice(length);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn decrypt_stream(encrypted: &[u8], private_key: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        let header = &encrypted[..HEADER_LEN];
        let mut offset = HEADER_LEN;
        let mut counter = 0;
        let mut plaintext = Vec::new();

        loop {
            let length = u32::from_be_bytes(
                encrypted[offset..offset + RECORD_HEADER_LEN]
                    .try_into()
                    .map_err(|_| "Invalid record length")?,
            ) as usize;
            let record_len = RECORD_HEADER_LEN + length + 16;
            let end = offset + record_len;
            let chunk = decrypt_chunk(header, counter, &encrypted[offset..end], private_key)?;
            offset = end;
            counter += 1;

            if length == 0 {
                if offset != encrypted.len() {
                    return Err("Unexpected data after end marker");
                }
                return Ok(plaintext);
            }
            plaintext.extend_from_slice(&chunk);
        }
    }

    #[test]
    fn encrypts_and_authenticates_multiple_chunks() {
        let input = (0..(CHUNK_SIZE * 2 + 137))
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let mut input_file = tempfile::NamedTempFile::new().unwrap();
        input_file.write_all(&input).unwrap();

        let private_key = [7; 32];
        let recipient_key = PublicKey::from(&StaticSecret::from(private_key)).to_bytes();
        let mut encrypted = Vec::new();
        encrypt_file(input_file.path(), &mut encrypted, recipient_key, false).unwrap();

        assert_eq!(decrypt_stream(&encrypted, &private_key).unwrap(), input);
    }

    #[test]
    fn authenticates_empty_input_and_detects_corruption() {
        let input_file = tempfile::NamedTempFile::new().unwrap();
        let private_key = [9; 32];
        let recipient_key = PublicKey::from(&StaticSecret::from(private_key)).to_bytes();
        let mut encrypted = Vec::new();
        encrypt_file(input_file.path(), &mut encrypted, recipient_key, false).unwrap();
        assert!(decrypt_stream(&encrypted, &private_key).unwrap().is_empty());

        encrypted.clear();
        encrypt_file(input_file.path(), &mut encrypted, recipient_key, true).unwrap();
        assert!(decrypt_stream(&encrypted, &private_key).is_err());
    }
}
