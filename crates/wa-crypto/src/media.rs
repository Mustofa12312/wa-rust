use crate::error::CryptoError;
use aes::Aes256;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use subtle::ConstantTimeEq;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const CHUNK_SIZE: usize = 8192; // 8 KiB streaming chunks to keep RAM flat

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaType {
    Image,
    Video,
    Audio,
    Document,
    History,
    AppState,
}

impl MediaType {
    pub fn hkdf_info(self) -> &'static [u8] {
        match self {
            Self::Image => b"WhatsApp Image Keys",
            Self::Video => b"WhatsApp Video Keys",
            Self::Audio => b"WhatsApp Audio Keys",
            Self::Document => b"WhatsApp Document Keys",
            Self::History => b"WhatsApp History Keys",
            Self::AppState => b"WhatsApp App State Keys",
        }
    }
}

#[derive(Debug, Clone)]
pub struct MediaKeys {
    pub iv: [u8; 16],
    pub cipher_key: [u8; 32],
    pub mac_key: [u8; 32],
    pub ref_key: [u8; 32],
}

/// Derives 112 bytes of WhatsApp media keys via HKDF-SHA256 from a 32-byte `media_key`.
pub fn derive_media_keys(media_key: &[u8], media_type: MediaType) -> Result<MediaKeys, CryptoError> {
    if media_key.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: media_key.len(),
        });
    }
    let hk = Hkdf::<Sha256>::new(None, media_key);
    let mut okm = [0u8; 112];
    hk.expand(media_type.hkdf_info(), &mut okm)
        .expect("112-byte HKDF expand");
    let mut iv = [0u8; 16];
    let mut cipher_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    let mut ref_key = [0u8; 32];
    iv.copy_from_slice(&okm[0..16]);
    cipher_key.copy_from_slice(&okm[16..48]);
    mac_key.copy_from_slice(&okm[48..80]);
    ref_key.copy_from_slice(&okm[80..112]);
    Ok(MediaKeys {
        iv,
        cipher_key,
        mac_key,
        ref_key,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaUploadHashes {
    pub file_sha256: [u8; 32],
    pub file_enc_sha256: [u8; 32],
    pub plain_len: u64,
    pub enc_len: u64,
}

/// Encrypts media from `reader` into `writer` using fixed-size streaming buffers (O(1) RAM):
/// output format is `AES-256-CBC(plaintext) || HMAC-SHA256(iv || ciphertext)[..10]`.
pub fn encrypt_media_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    media_key: &[u8; 32],
    media_type: MediaType,
) -> Result<MediaUploadHashes, CryptoError> {
    let keys = derive_media_keys(media_key, media_type)?;
    let mut enc = Aes256CbcEnc::new(&keys.cipher_key.into(), &keys.iv.into());
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&keys.mac_key).unwrap();
    mac.update(&keys.iv);

    let mut plain_hasher = Sha256::new();
    let mut enc_hasher = Sha256::new();

    let mut plain_len: u64 = 0;
    let mut enc_len: u64 = 0;
    let mut buf = [0u8; CHUNK_SIZE];
    let mut carry = Vec::with_capacity(16);

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        plain_hasher.update(&buf[..n]);
        plain_len += n as u64;
        carry.extend_from_slice(&buf[..n]);

        // Process full 16-byte AES blocks, leaving up to 15 bytes (or final block) for padding
        let full_blocks = (carry.len().saturating_sub(1) / 16) * 16;
        if full_blocks > 0 {
            let (chunks, _) = carry[..full_blocks].as_chunks_mut::<16>();
            for chunk in chunks {
                let block = aes::cipher::generic_array::GenericArray::from_mut_slice(chunk);
                use aes::cipher::BlockEncryptMut as _;
                enc.encrypt_block_mut(block);
            }
            writer.write_all(&carry[..full_blocks])?;
            mac.update(&carry[..full_blocks]);
            enc_hasher.update(&carry[..full_blocks]);
            enc_len += full_blocks as u64;
            carry.drain(..full_blocks);
        }
    }

    // Final PKCS7 padded block
    let final_ct = enc.encrypt_padded_vec_mut::<Pkcs7>(&carry);
    writer.write_all(&final_ct)?;
    mac.update(&final_ct);
    enc_hasher.update(&final_ct);
    enc_len += final_ct.len() as u64;

    let tag = mac.finalize().into_bytes();
    let mac10 = &tag[..10];
    writer.write_all(mac10)?;
    enc_hasher.update(mac10);
    enc_len += 10;
    writer.flush()?;

    Ok(MediaUploadHashes {
        file_sha256: plain_hasher.finalize().into(),
        file_enc_sha256: enc_hasher.finalize().into(),
        plain_len,
        enc_len,
    })
}

/// Decrypts media from `reader` (streaming encrypted download) into `writer` (disk temp file)
/// using O(1) RAM, verifying HMAC-SHA256 (`..10`) and optional `expected_file_sha256`.
pub fn decrypt_media_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    media_key: &[u8; 32],
    media_type: MediaType,
    expected_file_sha256: Option<&[u8]>,
) -> Result<[u8; 32], CryptoError> {
    let keys = derive_media_keys(media_key, media_type)?;
    let mut dec = Aes256CbcDec::new(&keys.cipher_key.into(), &keys.iv.into());
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&keys.mac_key).unwrap();
    mac.update(&keys.iv);

    let mut plain_hasher = Sha256::new();
    let mut read_buf = [0u8; CHUNK_SIZE];
    // Hold tail >= 10 bytes + at least 16 bytes so we know when the final PKCS7 block + 10-byte MAC arrive
    let mut pending = Vec::with_capacity(CHUNK_SIZE + 32);

    loop {
        let n = reader.read(&mut read_buf)?;
        if n == 0 {
            break;
        }
        pending.extend_from_slice(&read_buf[..n]);

        // Keep at least 26 bytes buffered (16-byte final block + 10-byte MAC) while streaming
        if pending.len() > 26 {
            let safe_len = ((pending.len() - 26) / 16) * 16;
            if safe_len > 0 {
                mac.update(&pending[..safe_len]);
                let (chunks, _) = pending[..safe_len].as_chunks_mut::<16>();
                for chunk in chunks {
                    let block = aes::cipher::generic_array::GenericArray::from_mut_slice(chunk);
                    use aes::cipher::BlockDecryptMut as _;
                    dec.decrypt_block_mut(block);
                }
                writer.write_all(&pending[..safe_len])?;
                plain_hasher.update(&pending[..safe_len]);
                pending.drain(..safe_len);
            }
        }
    }

    if pending.len() < 10 {
        return Err(CryptoError::DecryptionFailed);
    }
    let mac_offset = pending.len() - 10;
    let received_mac = pending[mac_offset..].to_vec();
    let final_ct = &mut pending[..mac_offset];
    if final_ct.is_empty() || final_ct.len() % 16 != 0 {
        return Err(CryptoError::DecryptionFailed);
    }

    mac.update(final_ct);
    let computed_mac = mac.finalize().into_bytes();
    if computed_mac[..10].ct_eq(&received_mac).unwrap_u8() != 1 {
        return Err(CryptoError::InvalidMac);
    }

    let final_pt = dec
        .decrypt_padded_mut::<Pkcs7>(final_ct)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    writer.write_all(final_pt)?;
    plain_hasher.update(final_pt);
    writer.flush()?;

    let file_hash: [u8; 32] = plain_hasher.finalize().into();
    if let Some(expected) = expected_file_sha256
        && file_hash.as_slice().ct_eq(expected).unwrap_u8() != 1
    {
        return Err(CryptoError::ChecksumMismatch);
    }

    Ok(file_hash)
}
