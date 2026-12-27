use crate::error::CryptoError;
use crate::signal::{strip_djb_prefix, to_djb_public, xed_sign, CurveKeyPair};
use aes::Aes256;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use prost::Message;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use wa_proto::e2e::{SenderKeyDistributionWire, SenderKeyMessage};
use xeddsa::xed25519::PublicKey as XedPublicKey;
use xeddsa::Verify;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const SENDER_KEY_VERSION_BYTE: u8 = 0x33;
const MAX_SENDER_KEY_SKIP: u32 = 2000;

/// Group Sender Key state stored per `(group_jid, sender_jid)` using XEd25519 Curve25519 signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderKeyState {
    pub key_id: u32,
    pub iteration: u32,
    pub chain_key: [u8; 32],
    pub signing_public: [u8; 32],
    pub signing_private: Option<[u8; 32]>,
    pub message_keys: BTreeMap<u32, [u8; 32]>,
}

impl SenderKeyState {
    /// Generates a fresh Sender Key state for sending to a group.
    pub fn generate(key_id: u32) -> Self {
        let mut chain_key = [0u8; 32];
        OsRng.fill_bytes(&mut chain_key);
        let kp = CurveKeyPair::generate();
        Self {
            key_id,
            iteration: 0,
            chain_key,
            signing_public: kp.public,
            signing_private: Some(kp.private),
            message_keys: BTreeMap::new(),
        }
    }

    /// Exports a `SenderKeyDistributionMessage` wire payload (`0x33 || proto`) to share with group members.
    pub fn to_distribution_bytes(&self) -> Vec<u8> {
        let msg = SenderKeyDistributionWire {
            id: Some(self.key_id),
            iteration: Some(self.iteration),
            chain_key: Some(self.chain_key.to_vec().into()),
            signing_key: Some(to_djb_public(&self.signing_public).to_vec().into()),
        };
        let encoded = msg.encode_to_vec();
        let mut wire = Vec::with_capacity(1 + encoded.len());
        wire.push(SENDER_KEY_VERSION_BYTE);
        wire.extend_from_slice(&encoded);
        wire
    }

    /// Creates or rotates a receiving `SenderKeyState` from an incoming distribution message.
    pub fn from_distribution_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let proto_bytes = if bytes.first().copied() == Some(SENDER_KEY_VERSION_BYTE) {
            &bytes[1..]
        } else {
            bytes
        };
        let msg = SenderKeyDistributionWire::decode(proto_bytes)?;
        let key_id = msg
            .id
            .ok_or_else(|| CryptoError::MissingState("sender key id".into()))?;
        let iteration = msg.iteration.unwrap_or(0);
        let chain_key: [u8; 32] = msg
            .chain_key
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("sender chain_key".into()))?
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 0,
            })?;
        let signing_public = strip_djb_prefix(
            msg.signing_key
                .as_ref()
                .ok_or_else(|| CryptoError::MissingState("sender signing_key".into()))?,
        )?;

        Ok(Self {
            key_id,
            iteration,
            chain_key,
            signing_public,
            signing_private: None,
            message_keys: BTreeMap::new(),
        })
    }

    /// Encrypts a group message (`0x33 || proto || 64-byte XEd25519 signature`).
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sig_priv = self.signing_private.ok_or_else(|| {
            CryptoError::MissingState("no signing private key on sender state".into())
        })?;
        let iter = self.iteration;
        let (next_ck, seed) = advance_sender_chain(&self.chain_key);
        self.chain_key = next_ck;
        self.iteration = self.iteration.saturating_add(1);

        let (iv, cipher_key) = derive_sender_message_key(&seed);
        let enc = Aes256CbcEnc::new(&cipher_key.into(), &iv.into());
        let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext);

        let skmsg = SenderKeyMessage {
            id: Some(self.key_id),
            iteration: Some(iter),
            ciphertext: Some(ct.into()),
        };
        let encoded = skmsg.encode_to_vec();

        let mut signed_part = Vec::with_capacity(1 + encoded.len());
        signed_part.push(SENDER_KEY_VERSION_BYTE);
        signed_part.extend_from_slice(&encoded);

        let sig: [u8; 64] = xed_sign(&sig_priv, &signed_part);

        let mut wire = Vec::with_capacity(signed_part.len() + 64);
        wire.extend_from_slice(&signed_part);
        wire.extend_from_slice(&sig);
        Ok(wire)
    }

    /// Verifies XEd25519 signature and decrypts an incoming group `SenderKeyMessage`.
    pub fn decrypt(&mut self, wire: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if wire.len() < 1 + 64 {
            return Err(CryptoError::InvalidSignature);
        }
        let (signed_part, sig_bytes) = wire.split_at(wire.len() - 64);
        let sig: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        XedPublicKey(self.signing_public)
            .verify(signed_part, &sig)
            .map_err(|_| CryptoError::InvalidSignature)?;

        let proto_bytes = if signed_part[0] == SENDER_KEY_VERSION_BYTE {
            &signed_part[1..]
        } else {
            return Err(CryptoError::DecryptionFailed);
        };
        let skmsg = SenderKeyMessage::decode(proto_bytes)?;
        let msg_key_id = skmsg.id.unwrap_or(0);
        if msg_key_id != self.key_id {
            return Err(CryptoError::MissingState(format!(
                "sender key id mismatch: expected {}, got {}",
                self.key_id, msg_key_id
            )));
        }
        let target_iter = skmsg
            .iteration
            .ok_or_else(|| CryptoError::MissingState("missing sender key iteration".into()))?;
        let ct = skmsg
            .ciphertext
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("missing sender key ciphertext".into()))?;

        let seed = self.get_seed_for_iteration(target_iter)?;
        let (iv, cipher_key) = derive_sender_message_key(&seed);
        let dec = Aes256CbcDec::new(&cipher_key.into(), &iv.into());
        let mut buf = ct.to_vec();
        let pt = dec
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(pt.to_vec())
    }

    fn get_seed_for_iteration(&mut self, target: u32) -> Result<[u8; 32], CryptoError> {
        if let Some(seed) = self.message_keys.remove(&target) {
            return Ok(seed);
        }
        if target < self.iteration {
            return Err(CryptoError::StaleMessageCounter(target));
        }
        let gap = target - self.iteration;
        if gap > MAX_SENDER_KEY_SKIP {
            return Err(CryptoError::CounterGapTooLarge { gap });
        }

        while self.iteration < target {
            let (next_ck, seed) = advance_sender_chain(&self.chain_key);
            self.chain_key = next_ck;
            if self.message_keys.len() >= MAX_SENDER_KEY_SKIP as usize
                && let Some(k) = self.message_keys.keys().next().cloned()
            {
                self.message_keys.remove(&k);
            }
            self.message_keys.insert(self.iteration, seed);
            self.iteration += 1;
        }

        let (next_ck, seed) = advance_sender_chain(&self.chain_key);
        self.chain_key = next_ck;
        self.iteration += 1;
        Ok(seed)
    }
}

fn advance_sender_chain(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut mac_seed = <HmacSha256 as Mac>::new_from_slice(chain_key).unwrap();
    mac_seed.update(&[0x01]);
    let seed: [u8; 32] = mac_seed.finalize().into_bytes().into();

    let mut mac_next = <HmacSha256 as Mac>::new_from_slice(chain_key).unwrap();
    mac_next.update(&[0x02]);
    let next_ck: [u8; 32] = mac_next.finalize().into_bytes().into();
    (next_ck, seed)
}

fn derive_sender_message_key(seed: &[u8; 32]) -> ([u8; 16], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(None, seed);
    let mut okm = [0u8; 48];
    hk.expand(b"WhisperGroup", &mut okm)
        .expect("48-byte HKDF expand");
    let mut iv = [0u8; 16];
    let mut key = [0u8; 32];
    iv.copy_from_slice(&okm[..16]);
    key.copy_from_slice(&okm[16..48]);
    (iv, key)
}
