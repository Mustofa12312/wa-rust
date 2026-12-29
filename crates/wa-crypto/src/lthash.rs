use crate::error::CryptoError;
use aes::Aes256;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha512 = Hmac<Sha512>;

/// Derived keys for WhatsApp App State Sync (`SyncdMutation`) decryption & MAC verification.
#[derive(Debug, Clone)]
pub struct AppStateMutationKeys {
    pub index_key: [u8; 32],
    pub value_enc_key: [u8; 32],
    pub value_mac_key: [u8; 32],
    pub snapshot_mac_key: [u8; 32],
    pub patch_mac_key: [u8; 32],
}

impl Drop for AppStateMutationKeys {
    fn drop(&mut self) {
        self.index_key.zeroize();
        self.value_enc_key.zeroize();
        self.value_mac_key.zeroize();
        self.snapshot_mac_key.zeroize();
        self.patch_mac_key.zeroize();
    }
}

/// Derives 160 bytes of App State mutation keys from a 32-byte `app_state_key` via HKDF-SHA256.
pub fn derive_app_state_keys(key_data: &[u8]) -> Result<AppStateMutationKeys, CryptoError> {
    if key_data.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: key_data.len(),
        });
    }
    let hk = Hkdf::<Sha256>::new(None, key_data);
    let mut okm = [0u8; 160];
    hk.expand(b"WhatsApp Mutation Keys", &mut okm)
        .expect("160-byte HKDF expand");
    let mut out = AppStateMutationKeys {
        index_key: [0u8; 32],
        value_enc_key: [0u8; 32],
        value_mac_key: [0u8; 32],
        snapshot_mac_key: [0u8; 32],
        patch_mac_key: [0u8; 32],
    };
    out.index_key.copy_from_slice(&okm[0..32]);
    out.value_enc_key.copy_from_slice(&okm[32..64]);
    out.value_mac_key.copy_from_slice(&okm[64..96]);
    out.snapshot_mac_key.copy_from_slice(&okm[96..128]);
    out.patch_mac_key.copy_from_slice(&okm[128..160]);
    okm.zeroize();
    Ok(out)
}

fn compute_syncd_content_mac(
    op_byte: u8,
    key_id: &[u8],
    iv_and_ct: &[u8],
    value_mac_key: &[u8; 32],
) -> [u8; 32] {
    let mut assoc = Vec::with_capacity(1 + key_id.len());
    assoc.push(op_byte);
    assoc.extend_from_slice(key_id);
    let assoc_len_be = (assoc.len() as u64).to_be_bytes();

    let mut mac = <HmacSha512 as Mac>::new_from_slice(value_mac_key).unwrap();
    mac.update(&assoc);
    mac.update(iv_and_ct);
    mac.update(&assoc_len_be);
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&full[..32]);
    tag
}

/// Encrypts a `SyncActionData` protobuf into WhatsApp `SyncdValue.blob` format:
/// `iv (16B) || AES-256-CBC(plaintext) || HMAC-SHA512_32(associated || iv || ct || len(associated))`.
pub fn encrypt_syncd_value(
    key_data: &[u8],
    key_id: &[u8],
    op_is_remove: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let keys = derive_app_state_keys(key_data)?;
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);
    let enc = Aes256CbcEnc::new(&keys.value_enc_key.into(), &iv.into());
    let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut iv_and_ct = Vec::with_capacity(16 + ct.len());
    iv_and_ct.extend_from_slice(&iv);
    iv_and_ct.extend_from_slice(&ct);

    let op_byte = if op_is_remove { 2 } else { 1 };
    let mac = compute_syncd_content_mac(op_byte, key_id, &iv_and_ct, &keys.value_mac_key);

    iv_and_ct.extend_from_slice(&mac);
    Ok(iv_and_ct)
}

/// Verifies HMAC-SHA512 and decrypts an encrypted WhatsApp `SyncdValue.blob`.
pub fn decrypt_syncd_value(
    key_data: &[u8],
    key_id: &[u8],
    op_is_remove: bool,
    value_blob: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if value_blob.len() < 16 + 16 + 32 {
        return Err(CryptoError::DecryptionFailed);
    }
    let keys = derive_app_state_keys(key_data)?;
    let (iv_and_ct, tag) = value_blob.split_at(value_blob.len() - 32);
    let op_byte = if op_is_remove { 2 } else { 1 };
    let expected = compute_syncd_content_mac(op_byte, key_id, iv_and_ct, &keys.value_mac_key);
    if expected.as_slice().ct_eq(tag).unwrap_u8() != 1 {
        return Err(CryptoError::InvalidMac);
    }

    let (iv_slice, ct) = iv_and_ct.split_at(16);
    let iv: [u8; 16] = iv_slice.try_into().unwrap();
    let dec = Aes256CbcDec::new(&keys.value_enc_key.into(), &iv.into());
    let mut buf = ct.to_vec();
    let pt = dec
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(pt.to_vec())
}

/// WhatsApp 128-byte (64 x u16) homomorphic set-hash (`LtHash16`) used to verify
/// App State Sync collection snapshots and incremental patches without re-downloading full state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LtHash16 {
    state: [u8; 128],
}

impl Default for LtHash16 {
    fn default() -> Self {
        Self::new()
    }
}

impl LtHash16 {
    pub fn new() -> Self {
        Self { state: [0u8; 128] }
    }

    pub fn from_bytes(bytes: [u8; 128]) -> Self {
        Self { state: bytes }
    }

    pub fn as_bytes(&self) -> &[u8; 128] {
        &self.state
    }

    /// Expands an item digest via HKDF-SHA256 (`"WhatsApp Patch Integrity"`) to 128 bytes
    /// and adds or subtracts 64 little-endian `u16` lanes modularly.
    pub fn add_item(&mut self, item: &[u8]) {
        let expanded = expand_item(item);
        for i in 0..64 {
            let idx = i * 2;
            let a = u16::from_le_bytes([self.state[idx], self.state[idx + 1]]);
            let b = u16::from_le_bytes([expanded[idx], expanded[idx + 1]]);
            let sum = a.wrapping_add(b).to_le_bytes();
            self.state[idx] = sum[0];
            self.state[idx + 1] = sum[1];
        }
    }

    pub fn remove_item(&mut self, item: &[u8]) {
        let expanded = expand_item(item);
        for i in 0..64 {
            let idx = i * 2;
            let a = u16::from_le_bytes([self.state[idx], self.state[idx + 1]]);
            let b = u16::from_le_bytes([expanded[idx], expanded[idx + 1]]);
            let diff = a.wrapping_sub(b).to_le_bytes();
            self.state[idx] = diff[0];
            self.state[idx + 1] = diff[1];
        }
    }

    /// Applies a batch of additions and removals (`subtract_items` first, then `add_items`).
    pub fn apply_patch<'a>(
        &mut self,
        add_items: impl IntoIterator<Item = &'a [u8]>,
        remove_items: impl IntoIterator<Item = &'a [u8]>,
    ) {
        for item in remove_items {
            self.remove_item(item);
        }
        for item in add_items {
            self.add_item(item);
        }
    }
}

fn expand_item(item: &[u8]) -> [u8; 128] {
    let hk = Hkdf::<Sha256>::new(None, item);
    let mut out = [0u8; 128];
    hk.expand(b"WhatsApp Patch Integrity", &mut out)
        .expect("128-byte HKDF expand");
    out
}
