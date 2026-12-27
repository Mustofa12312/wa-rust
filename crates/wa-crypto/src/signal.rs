use crate::error::CryptoError;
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
use subtle::ConstantTimeEq;
use wa_proto::e2e::{PreKeySignalMessage, SignalMessage};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use xeddsa::xed25519::{PrivateKey as XedPrivateKey, PublicKey as XedPublicKey};
use xeddsa::{Sign, Verify};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub fn xed_sign(priv_key: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    XedPrivateKey(*priv_key).sign(msg, rand10::rng())
}

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

pub const DJB_KEY_TYPE: u8 = 0x05;
pub const SIGNAL_CURRENT_VERSION: u8 = 3;
const SIGNAL_VERSION_BYTE: u8 = (SIGNAL_CURRENT_VERSION << 4) | SIGNAL_CURRENT_VERSION; // 0x33
const MAX_SKIP: u32 = 1000;
const MAX_SKIPPED_CACHE: usize = 2000;

/// Prepends `0x05` DJB curve type byte to a 32-byte Curve25519 public key.
pub fn to_djb_public(key32: &[u8; 32]) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = DJB_KEY_TYPE;
    out[1..].copy_from_slice(key32);
    out
}

/// Strips optional `0x05` DJB prefix from a 32- or 33-byte Curve25519 public key.
pub fn strip_djb_prefix(bytes: &[u8]) -> Result<[u8; 32], CryptoError> {
    if bytes.len() == 33 && bytes[0] == DJB_KEY_TYPE {
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes[1..]);
        Ok(out)
    } else if bytes.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(bytes);
        Ok(out)
    } else {
        Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: bytes.len(),
        })
    }
}

/// WhatsApp random padding (`1..=16` bytes filled with pad length) applied before Signal encryption.
pub fn pad_wa_message(plaintext: &[u8]) -> Vec<u8> {
    let mut r = [0u8; 1];
    OsRng.fill_bytes(&mut r);
    let pad_len = ((r[0] & 0x0F) + 1) as usize;
    let mut out = Vec::with_capacity(plaintext.len() + pad_len);
    out.extend_from_slice(plaintext);
    out.resize(plaintext.len() + pad_len, pad_len as u8);
    out
}

/// Strips WhatsApp Signal message padding.
pub fn unpad_wa_message(padded: &[u8]) -> &[u8] {
    if let Some(&last) = padded.last() {
        let pad_len = last as usize;
        if (1..=16).contains(&pad_len)
            && pad_len <= padded.len()
            && padded[padded.len() - pad_len..]
                .iter()
                .all(|&b| b == last)
        {
            return &padded[..padded.len() - pad_len];
        }
    }
    padded
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CurveKeyPair {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl CurveKeyPair {
    pub fn generate() -> Self {
        let secret = X25519Secret::random_from_rng(OsRng);
        let public = X25519PublicKey::from(&secret);
        Self {
            private: secret.to_bytes(),
            public: public.to_bytes(),
        }
    }

    pub fn diffie_hellman(&self, peer_pub: &[u8; 32]) -> [u8; 32] {
        let sk = X25519Secret::from(self.private);
        let pk = X25519PublicKey::from(*peer_pub);
        sk.diffie_hellman(&pk).to_bytes()
    }
}

/// Unified Curve25519 Signal Identity KeyPair (uses X25519 for DH and XEd25519 for signing,
/// matching `libsignal` / WhatsApp Multi-Device).
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeyPair {
    pub dh: CurveKeyPair,
    pub registration_id: u32,
}

impl IdentityKeyPair {
    pub fn generate(registration_id: u32) -> Self {
        Self {
            dh: CurveKeyPair::generate(),
            registration_id,
        }
    }

    pub fn sign(&self, data: &[u8]) -> [u8; 64] {
        xed_sign(&self.dh.private, data)
    }

    pub fn verify_with_pubkey(
        pub_key: &[u8; 32],
        data: &[u8],
        sig: &[u8; 64],
    ) -> Result<(), CryptoError> {
        XedPublicKey(*pub_key)
            .verify(data, sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreKeyRecord {
    pub id: u32,
    pub keypair: CurveKeyPair,
}

impl PreKeyRecord {
    pub fn generate(id: u32) -> Self {
        Self {
            id,
            keypair: CurveKeyPair::generate(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPreKeyRecord {
    pub id: u32,
    pub keypair: CurveKeyPair,
    pub signature: Vec<u8>,
    pub timestamp: i64,
}

impl SignedPreKeyRecord {
    pub fn generate(id: u32, identity: &IdentityKeyPair, timestamp: i64) -> Self {
        let keypair = CurveKeyPair::generate();
        // libsignal signs the 33-byte DJB-prefixed public key (`0x05 || pub`)
        let prefixed = to_djb_public(&keypair.public);
        let signature = identity.sign(&prefixed).to_vec();
        Self {
            id,
            keypair,
            signature,
            timestamp,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreKeyBundle {
    pub registration_id: u32,
    pub identity_dh_pub: [u8; 32],
    pub signed_prekey_id: u32,
    pub signed_prekey_pub: [u8; 32],
    pub signed_prekey_sig: Vec<u8>,
    pub one_time_prekey_id: Option<u32>,
    pub one_time_prekey_pub: Option<[u8; 32]>,
}

/// Serializable Double Ratchet session state stored atomically per `(jid, device_id)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionState {
    pub root_key: [u8; 32],
    pub dh_send: CurveKeyPair,
    pub dh_recv: Option<[u8; 32]>,
    pub chain_key_send: Option<[u8; 32]>,
    pub chain_key_recv: Option<[u8; 32]>,
    pub send_count: u32,
    pub recv_count: u32,
    pub prev_send_count: u32,
    pub remote_identity_pub: [u8; 32],
    pub remote_registration_id: u32,
    pub skipped_keys: BTreeMap<(String, u32), [u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalCiphertext {
    PreKey(Vec<u8>),
    Whisper(Vec<u8>),
}

impl SessionState {
    /// Initiates an X3DH + Double Ratchet session as Alice using Bob's `PreKeyBundle`,
    /// producing a wire-formatted `PreKeySignalMessage` (`0x33 || proto`).
    pub fn initiate_x3dh_and_encrypt(
        local_identity: &IdentityKeyPair,
        bundle: &PreKeyBundle,
        plaintext: &[u8],
    ) -> Result<(Self, SignalCiphertext), CryptoError> {
        let sig_arr: [u8; 64] = bundle
            .signed_prekey_sig
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let spk_prefixed = to_djb_public(&bundle.signed_prekey_pub);
        IdentityKeyPair::verify_with_pubkey(&bundle.identity_dh_pub, &spk_prefixed, &sig_arr)?;

        let ephemeral = CurveKeyPair::generate();
        let dh1 = local_identity.dh.diffie_hellman(&bundle.signed_prekey_pub);
        let dh2 = ephemeral.diffie_hellman(&bundle.identity_dh_pub);
        let dh3 = ephemeral.diffie_hellman(&bundle.signed_prekey_pub);
        let dh4 = bundle
            .one_time_prekey_pub
            .map(|opk| ephemeral.diffie_hellman(&opk));

        let shared_secret = x3dh_kdf(&dh1, &dh2, &dh3, dh4.as_ref());
        let dh_send = CurveKeyPair::generate();
        let (root_key, chain_key_send) =
            kdf_rk(&shared_secret, &dh_send.diffie_hellman(&bundle.signed_prekey_pub));

        let mut session = Self {
            root_key,
            dh_send,
            dh_recv: Some(bundle.signed_prekey_pub),
            chain_key_send: Some(chain_key_send),
            chain_key_recv: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            remote_identity_pub: bundle.identity_dh_pub,
            remote_registration_id: bundle.registration_id,
            skipped_keys: BTreeMap::new(),
        };

        let inner_whisper = session.encrypt_whisper_bytes(
            &local_identity.dh.public,
            &bundle.identity_dh_pub,
            plaintext,
        )?;

        let pkmsg = PreKeySignalMessage {
            registration_id: Some(local_identity.registration_id),
            pre_key_id: bundle.one_time_prekey_id,
            signed_pre_key_id: Some(bundle.signed_prekey_id),
            base_key: Some(to_djb_public(&ephemeral.public).to_vec().into()),
            identity_key: Some(to_djb_public(&local_identity.dh.public).to_vec().into()),
            message: Some(inner_whisper.into()),
        };

        let encoded = pkmsg.encode_to_vec();
        let mut wire = Vec::with_capacity(1 + encoded.len());
        wire.push(SIGNAL_VERSION_BYTE);
        wire.extend_from_slice(&encoded);

        Ok((session, SignalCiphertext::PreKey(wire)))
    }

    /// Responds to an incoming wire-formatted `PreKeySignalMessage` (`0x33 || proto`),
    /// initializes Bob's Double Ratchet state, and decrypts the enclosed message.
    pub fn accept_x3dh_and_decrypt(
        local_identity: &IdentityKeyPair,
        signed_prekey: &SignedPreKeyRecord,
        one_time_prekey: Option<&PreKeyRecord>,
        prekey_wire: &[u8],
    ) -> Result<(Self, Vec<u8>, Option<u32>), CryptoError> {
        let proto_bytes = strip_signal_version(prekey_wire)?;
        let pkmsg = PreKeySignalMessage::decode(proto_bytes)?;

        let alice_base_key = strip_djb_prefix(
            pkmsg
                .base_key
                .as_ref()
                .ok_or_else(|| CryptoError::MissingState("missing base_key".into()))?,
        )?;
        let alice_ident_key = strip_djb_prefix(
            pkmsg
                .identity_key
                .as_ref()
                .ok_or_else(|| CryptoError::MissingState("missing identity_key".into()))?,
        )?;
        let inner = pkmsg
            .message
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("missing inner message".into()))?;

        let dh1 = signed_prekey.keypair.diffie_hellman(&alice_ident_key);
        let dh2 = local_identity.dh.diffie_hellman(&alice_base_key);
        let dh3 = signed_prekey.keypair.diffie_hellman(&alice_base_key);
        let dh4 = one_time_prekey.map(|opk| opk.keypair.diffie_hellman(&alice_base_key));

        let shared_secret = x3dh_kdf(&dh1, &dh2, &dh3, dh4.as_ref());

        let mut session = Self {
            root_key: shared_secret,
            dh_send: signed_prekey.keypair.clone(),
            dh_recv: None,
            chain_key_send: None,
            chain_key_recv: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            remote_identity_pub: alice_ident_key,
            remote_registration_id: pkmsg.registration_id.unwrap_or(0),
            skipped_keys: BTreeMap::new(),
        };

        let plaintext =
            session.decrypt_whisper_bytes(&alice_ident_key, &local_identity.dh.public, inner)?;
        Ok((session, plaintext, pkmsg.pre_key_id))
    }

    pub fn encrypt(
        &mut self,
        local_identity_pub: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<SignalCiphertext, CryptoError> {
        let remote_id = self.remote_identity_pub;
        let bytes = self.encrypt_whisper_bytes(local_identity_pub, &remote_id, plaintext)?;
        Ok(SignalCiphertext::Whisper(bytes))
    }

    pub fn decrypt(
        &mut self,
        local_identity_pub: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let remote_id = self.remote_identity_pub;
        self.decrypt_whisper_bytes(&remote_id, local_identity_pub, ciphertext)
    }

    fn encrypt_whisper_bytes(
        &mut self,
        sender_identity: &[u8; 32],
        receiver_identity: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if self.chain_key_send.is_none() {
            let dh_recv = self
                .dh_recv
                .ok_or_else(|| CryptoError::MissingState("missing remote ratchet key".into()))?;
            self.prev_send_count = self.send_count;
            self.send_count = 0;
            self.dh_send = CurveKeyPair::generate();
            let (new_rk, new_cks) = kdf_rk(&self.root_key, &self.dh_send.diffie_hellman(&dh_recv));
            self.root_key = new_rk;
            self.chain_key_send = Some(new_cks);
        }

        let ck = self.chain_key_send.unwrap();
        let (next_ck, mk) = kdf_ck(&ck);
        self.chain_key_send = Some(next_ck);

        let counter = self.send_count;
        self.send_count = self.send_count.saturating_add(1);

        let (cipher_key, mac_key, iv) = derive_message_keys(&mk);
        let enc = Aes256CbcEnc::new(&cipher_key.into(), &iv.into());
        let ciphertext = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext);

        let msg = SignalMessage {
            ratchet_key: Some(to_djb_public(&self.dh_send.public).to_vec().into()),
            counter: Some(counter),
            previous_counter: Some(self.prev_send_count),
            ciphertext: Some(ciphertext.into()),
        };
        let encoded = msg.encode_to_vec();

        let mut serialized = Vec::with_capacity(1 + encoded.len() + 8);
        serialized.push(SIGNAL_VERSION_BYTE);
        serialized.extend_from_slice(&encoded);

        let mac8 = compute_signal_mac(&mac_key, sender_identity, receiver_identity, &serialized);
        serialized.extend_from_slice(&mac8);
        Ok(serialized)
    }

    fn decrypt_whisper_bytes(
        &mut self,
        sender_identity: &[u8; 32],
        receiver_identity: &[u8; 32],
        whisper_wire: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if whisper_wire.len() < 1 + 8 {
            return Err(CryptoError::DecryptionFailed);
        }
        let (msg_with_ver, tag) = whisper_wire.split_at(whisper_wire.len() - 8);
        let proto_bytes = strip_signal_version(msg_with_ver)?;
        let msg = SignalMessage::decode(proto_bytes)?;

        let remote_ratchet = strip_djb_prefix(
            msg.ratchet_key
                .as_ref()
                .ok_or_else(|| CryptoError::MissingState("missing ratchet_key".into()))?,
        )?;
        let counter = msg
            .counter
            .ok_or_else(|| CryptoError::MissingState("missing counter".into()))?;
        let prev_counter = msg.previous_counter.unwrap_or(0);
        let ciphertext = msg
            .ciphertext
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("missing ciphertext".into()))?;

        let rkey_hex = hex::encode(remote_ratchet);
        if let Some(mk) = self.skipped_keys.remove(&(rkey_hex.clone(), counter)) {
            return verify_and_decrypt_mk(
                &mk,
                sender_identity,
                receiver_identity,
                msg_with_ver,
                tag,
                ciphertext,
            );
        }

        if self.dh_recv.as_ref() != Some(&remote_ratchet) {
            self.skip_message_keys(prev_counter)?;
            self.dh_ratchet_step(remote_ratchet);
        }

        self.skip_message_keys(counter)?;

        let ck = self
            .chain_key_recv
            .ok_or_else(|| CryptoError::MissingState("missing receiving chain key".into()))?;
        let (next_ck, mk) = kdf_ck(&ck);
        self.chain_key_recv = Some(next_ck);
        self.recv_count = counter + 1;

        verify_and_decrypt_mk(
            &mk,
            sender_identity,
            receiver_identity,
            msg_with_ver,
            tag,
            ciphertext,
        )
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), CryptoError> {
        if until < self.recv_count {
            return Err(CryptoError::StaleMessageCounter(until));
        }
        let gap = until - self.recv_count;
        if gap > MAX_SKIP {
            return Err(CryptoError::CounterGapTooLarge { gap });
        }
        if let (Some(mut ck), Some(dh_r)) = (self.chain_key_recv, self.dh_recv) {
            let rkey_hex = hex::encode(dh_r);
            while self.recv_count < until {
                let (next_ck, mk) = kdf_ck(&ck);
                ck = next_ck;
                if self.skipped_keys.len() >= MAX_SKIPPED_CACHE
                    && let Some(first_key) = self.skipped_keys.keys().next().cloned()
                {
                    self.skipped_keys.remove(&first_key);
                }
                self.skipped_keys
                    .insert((rkey_hex.clone(), self.recv_count), mk);
                self.recv_count += 1;
            }
            self.chain_key_recv = Some(ck);
        }
        Ok(())
    }

    fn dh_ratchet_step(&mut self, remote_ratchet: [u8; 32]) {
        self.prev_send_count = self.send_count;
        self.send_count = 0;
        self.recv_count = 0;
        self.dh_recv = Some(remote_ratchet);

        let (rk1, ckr) = kdf_rk(&self.root_key, &self.dh_send.diffie_hellman(&remote_ratchet));
        self.root_key = rk1;
        self.chain_key_recv = Some(ckr);

        self.dh_send = CurveKeyPair::generate();
        let (rk2, cks) = kdf_rk(&self.root_key, &self.dh_send.diffie_hellman(&remote_ratchet));
        self.root_key = rk2;
        self.chain_key_send = Some(cks);
    }
}

fn strip_signal_version(wire: &[u8]) -> Result<&[u8], CryptoError> {
    if wire.is_empty() || (wire[0] >> 4) != SIGNAL_CURRENT_VERSION {
        return Err(CryptoError::DecryptionFailed);
    }
    Ok(&wire[1..])
}

fn compute_signal_mac(
    mac_key: &[u8; 32],
    sender_identity: &[u8; 32],
    receiver_identity: &[u8; 32],
    serialized_with_version: &[u8],
) -> [u8; 8] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(mac_key).unwrap();
    mac.update(&to_djb_public(sender_identity));
    mac.update(&to_djb_public(receiver_identity));
    mac.update(serialized_with_version);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    out
}

fn verify_and_decrypt_mk(
    mk: &[u8; 32],
    sender_id: &[u8; 32],
    receiver_id: &[u8; 32],
    msg_with_ver: &[u8],
    tag: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let (cipher_key, mac_key, iv) = derive_message_keys(mk);
    let computed = compute_signal_mac(&mac_key, sender_id, receiver_id, msg_with_ver);
    if computed.as_slice().ct_eq(tag).unwrap_u8() != 1 {
        return Err(CryptoError::InvalidMac);
    }
    let dec = Aes256CbcDec::new(&cipher_key.into(), &iv.into());
    let mut buf = ciphertext.to_vec();
    let pt = dec
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(pt.to_vec())
}

fn x3dh_kdf(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    dh3: &[u8; 32],
    dh4: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut ikm = Vec::with_capacity(32 * 5);
    ikm.extend_from_slice(&[0xFFu8; 32]);
    ikm.extend_from_slice(dh1);
    ikm.extend_from_slice(dh2);
    ikm.extend_from_slice(dh3);
    if let Some(d4) = dh4 {
        ikm.extend_from_slice(d4);
    }
    let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), &ikm);
    let mut okm = [0u8; 32];
    hk.expand(b"WhisperText", &mut okm)
        .expect("32-byte HKDF expand");
    ikm.zeroize();
    okm
}

fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(rk), dh_out);
    let mut okm = [0u8; 64];
    hk.expand(b"WhisperRatchet", &mut okm)
        .expect("64-byte HKDF expand");
    let mut new_rk = [0u8; 32];
    let mut new_ck = [0u8; 32];
    new_rk.copy_from_slice(&okm[..32]);
    new_ck.copy_from_slice(&okm[32..]);
    okm.zeroize();
    (new_rk, new_ck)
}

fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut mac_mk = <HmacSha256 as Mac>::new_from_slice(ck).unwrap();
    mac_mk.update(&[0x01]);
    let mk: [u8; 32] = mac_mk.finalize().into_bytes().into();

    let mut mac_ck = <HmacSha256 as Mac>::new_from_slice(ck).unwrap();
    mac_ck.update(&[0x02]);
    let next_ck: [u8; 32] = mac_ck.finalize().into_bytes().into();
    (next_ck, mk)
}

fn derive_message_keys(mk: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 16]) {
    let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), mk);
    let mut okm = [0u8; 80];
    hk.expand(b"WhisperMessageKeys", &mut okm)
        .expect("80-byte HKDF expand");
    let mut cipher_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    let mut iv = [0u8; 16];
    cipher_key.copy_from_slice(&okm[..32]);
    mac_key.copy_from_slice(&okm[32..64]);
    iv.copy_from_slice(&okm[64..80]);
    okm.zeroize();
    (cipher_key, mac_key, iv)
}
