use crate::error::CryptoError;
use crate::signal::CurveKeyPair;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use prost::Message;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use wa_binary::DEFAULT_PROTOCOL_CONFIG;
use wa_proto::cert::{cert_chain, CertChain};
use wa_proto::wa6::{handshake_message, HandshakeMessage};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use xeddsa::xed25519::PublicKey as XedPublicKey;
use xeddsa::Verify;

const NOISE_START_PATTERN: [u8; 32] = *b"Noise_XX_25519_AESGCM_SHA256\x00\x00\x00\x00";
const WA_CERT_ISSUER_SERIAL: u32 = 0;

/// WhatsApp official root Curve25519/XEdDSA public key for verifying `NoiseCertificate` chains.
pub const WA_CERT_PUB_KEY: [u8; 32] = [
    0x14, 0x23, 0x75, 0x57, 0x4d, 0x0a, 0x58, 0x71, 0x66, 0xaa, 0xe7, 0x1e, 0xbe, 0x51, 0x64,
    0x37, 0xc4, 0xa2, 0x8b, 0x73, 0xe3, 0x69, 0x5c, 0x6c, 0xe1, 0xf7, 0xf9, 0x54, 0x5d, 0xa8,
    0xee, 0x6b,
];

/// Generates a fresh X25519 static keypair for Noise XX.
pub fn generate_noise_keypair() -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let kp = CurveKeyPair::generate();
    Ok((kp.private.to_vec(), kp.public.to_vec()))
}

fn generate_be_iv(count: u32) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[8..12].copy_from_slice(&count.to_be_bytes());
    iv
}

fn hkdf_extract_expand_64(salt: &[u8], data: &[u8]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(salt), data);
    let mut okm = [0u8; 64];
    hk.expand(&[], &mut okm).expect("64-byte HKDF expand");
    let mut left = [0u8; 32];
    let mut right = [0u8; 32];
    left.copy_from_slice(&okm[..32]);
    right.copy_from_slice(&okm[32..]);
    (left, right)
}

fn x25519_dh(priv_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> [u8; 32] {
    let sk = X25519Secret::from(*priv_bytes);
    let pk = X25519PublicKey::from(*pub_bytes);
    sk.diffie_hellman(&pk).to_bytes()
}

/// Verifies WhatsApp's `CertChain` (`WA_CERT_PUB_KEY` -> Intermediate -> Leaf -> `server_static_key`).
pub fn verify_server_cert(
    cert_bytes: &[u8],
    server_static_key: &[u8],
) -> Result<(), CryptoError> {
    let chain = CertChain::decode(cert_bytes)?;
    let intermediate = chain
        .intermediate
        .ok_or_else(|| CryptoError::MissingState("missing intermediate noise cert".into()))?;
    let leaf = chain
        .leaf
        .ok_or_else(|| CryptoError::MissingState("missing leaf noise cert".into()))?;

    let inter_details_raw = intermediate
        .details
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing intermediate cert details".into()))?;
    let inter_sig: [u8; 64] = intermediate
        .signature
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing intermediate cert signature".into()))?
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;

    XedPublicKey(WA_CERT_PUB_KEY)
        .verify(inter_details_raw, &inter_sig)
        .map_err(|_| CryptoError::InvalidSignature)?;

    let inter_details = cert_chain::noise_certificate::Details::decode(inter_details_raw.as_ref())?;
    if inter_details.issuer_serial.unwrap_or(u32::MAX) != WA_CERT_ISSUER_SERIAL {
        return Err(CryptoError::InvalidSignature);
    }
    check_cert_validity(inter_details.not_before, inter_details.not_after)?;

    let inter_key: [u8; 32] = inter_details
        .key
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing intermediate cert key".into()))?
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength {
            expected: 32,
            actual: 0,
        })?;

    let leaf_details_raw = leaf
        .details
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing leaf cert details".into()))?;
    let leaf_sig: [u8; 64] = leaf
        .signature
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing leaf cert signature".into()))?
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;

    XedPublicKey(inter_key)
        .verify(leaf_details_raw, &leaf_sig)
        .map_err(|_| CryptoError::InvalidSignature)?;

    let leaf_details = cert_chain::noise_certificate::Details::decode(leaf_details_raw.as_ref())?;
    if leaf_details.issuer_serial != inter_details.serial {
        return Err(CryptoError::InvalidSignature);
    }
    check_cert_validity(leaf_details.not_before, leaf_details.not_after)?;

    let leaf_key = leaf_details
        .key
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing leaf cert key".into()))?;
    if leaf_key.as_ref().ct_eq(server_static_key).unwrap_u8() != 1 {
        return Err(CryptoError::InvalidSignature);
    }

    Ok(())
}

fn check_cert_validity(not_before: Option<u64>, not_after: Option<u64>) -> Result<(), CryptoError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Some(nb) = not_before
        && nb > 0
        && now < nb
    {
        return Err(CryptoError::InvalidSignature);
    }
    if let Some(na) = not_after
        && na > 0
        && now > na
    {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(())
}

/// Separate send/recv transport cipher states using WhatsApp's big-endian 12-byte AES-256-GCM IV.
pub struct NoiseTransport {
    send_key: Aes256Gcm,
    recv_key: Aes256Gcm,
    send_counter: u32,
    recv_counter: u32,
    remote_static: Option<Vec<u8>>,
}

impl NoiseTransport {
    pub fn remote_static_key(&self) -> Option<&[u8]> {
        self.remote_static.as_deref()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let iv = generate_be_iv(self.send_counter);
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .ok_or(CryptoError::DecryptionFailed)?;
        self.send_key
            .encrypt(Nonce::from_slice(&iv), plaintext)
            .map_err(|_| CryptoError::DecryptionFailed)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if ciphertext.len() < 16 {
            return Err(CryptoError::DecryptionFailed);
        }
        let iv = generate_be_iv(self.recv_counter);
        self.recv_counter = self
            .recv_counter
            .checked_add(1)
            .ok_or(CryptoError::DecryptionFailed)?;
        self.recv_key
            .decrypt(Nonce::from_slice(&iv), ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)
    }
}

/// WhatsApp `Noise_XX_25519_AESGCM_SHA256` handshake state machine
/// (bound to `WA\x06\x03` prologue and WhatsApp's big-endian GCM IV convention).
pub struct NoiseHandshake {
    hash: [u8; 32],
    salt: [u8; 32],
    key: Aes256Gcm,
    counter: u32,
    local_static: CurveKeyPair,
    local_ephemeral: Option<CurveKeyPair>,
    remote_ephemeral: Option<[u8; 32]>,
    remote_static: Option<[u8; 32]>,
    is_initiator: bool,
    step: u8,
}

impl NoiseHandshake {
    pub fn new_initiator(private_key: &[u8]) -> Result<Self, CryptoError> {
        Self::init(private_key, true)
    }

    pub fn new_responder(private_key: &[u8]) -> Result<Self, CryptoError> {
        Self::init(private_key, false)
    }

    fn init(private_key: &[u8], is_initiator: bool) -> Result<Self, CryptoError> {
        let priv_arr: [u8; 32] =
            private_key
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: 32,
                    actual: private_key.len(),
                })?;
        let sk = X25519Secret::from(priv_arr);
        let pk = X25519PublicKey::from(&sk);

        let hash = NOISE_START_PATTERN;
        let salt = hash;
        let key = Aes256Gcm::new_from_slice(&hash).unwrap();

        let mut hs = Self {
            hash,
            salt,
            key,
            counter: 0,
            local_static: CurveKeyPair {
                private: priv_arr,
                public: pk.to_bytes(),
            },
            local_ephemeral: None,
            remote_ephemeral: None,
            remote_static: None,
            is_initiator,
            step: 0,
        };
        hs.authenticate(&DEFAULT_PROTOCOL_CONFIG.noise_header);
        Ok(hs)
    }

    fn authenticate(&mut self, data: &[u8]) {
        let mut h = Sha256::new();
        h.update(self.hash);
        h.update(data);
        self.hash = h.finalize().into();
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        self.counter = 0;
        let (next_salt, next_key) = hkdf_extract_expand_64(&self.salt, ikm);
        self.salt = next_salt;
        self.key = Aes256Gcm::new_from_slice(&next_key).unwrap();
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let iv = generate_be_iv(self.counter);
        self.counter += 1;
        let ct = self
            .key
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: plaintext,
                    aad: &self.hash,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;
        self.authenticate(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let iv = generate_be_iv(self.counter);
        self.counter += 1;
        let pt = self
            .key
            .decrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: ciphertext,
                    aad: &self.hash,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;
        self.authenticate(ciphertext);
        Ok(pt)
    }

    /// Initiator Step 1: builds `HandshakeMessage { client_hello }` containing ephemeral key `-> e`.
    pub fn start_client_hello(&mut self) -> Result<Vec<u8>, CryptoError> {
        assert!(self.is_initiator && self.step == 0);
        let eph = CurveKeyPair::generate();
        self.authenticate(&eph.public);
        let e_pub = eph.public.to_vec();
        self.local_ephemeral = Some(eph);
        self.step = 1;

        let hs = HandshakeMessage {
            client_hello: Some(handshake_message::ClientHello {
                ephemeral: Some(e_pub.into()),
                static_key: None,
                payload: None,
            }),
            server_hello: None,
            client_finish: None,
        };
        Ok(hs.encode_to_vec())
    }

    /// Responder Step 1 -> 2: reads `ClientHello` and produces `HandshakeMessage { server_hello }`.
    pub fn respond_server_hello(
        &mut self,
        client_hello_proto: &[u8],
        server_cert_payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        assert!(!self.is_initiator && self.step == 0);
        let hs = HandshakeMessage::decode(client_hello_proto)?;
        let ch = hs
            .client_hello
            .ok_or_else(|| CryptoError::MissingState("missing client_hello".into()))?;
        let c_eph: [u8; 32] = ch
            .ephemeral
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("missing client_hello.ephemeral".into()))?
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 0,
            })?;

        self.authenticate(&c_eph);
        self.remote_ephemeral = Some(c_eph);

        let s_eph = CurveKeyPair::generate();
        self.authenticate(&s_eph.public);
        self.mix_key(&x25519_dh(&s_eph.private, &c_eph));

        let s_pub = self.local_static.public;
        let s_enc = self.encrypt_and_hash(&s_pub)?;
        self.mix_key(&x25519_dh(&self.local_static.private, &c_eph));

        let payload_enc = self.encrypt_and_hash(server_cert_payload)?;
        let se_pub = s_eph.public.to_vec();
        self.local_ephemeral = Some(s_eph);
        self.step = 1;

        let resp = HandshakeMessage {
            client_hello: None,
            server_hello: Some(handshake_message::ServerHello {
                ephemeral: Some(se_pub.into()),
                static_key: Some(s_enc.into()),
                payload: Some(payload_enc.into()),
            }),
            client_finish: None,
        };
        Ok(resp.encode_to_vec())
    }

    /// Initiator Step 2 -> 3 without strict `WACertPubKey` chain validation (for local mock tests).
    pub fn finish_client(
        self,
        server_hello_proto: &[u8],
        client_payload: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, NoiseTransport), CryptoError> {
        self.finish_client_with_cert_check(server_hello_proto, client_payload, false)
    }

    /// Initiator Step 2 -> 3 with optional strict `WACertPubKey` Noise certificate verification.
    pub fn finish_client_with_cert_check(
        mut self,
        server_hello_proto: &[u8],
        client_payload: &[u8],
        verify_cert: bool,
    ) -> Result<(Vec<u8>, Vec<u8>, NoiseTransport), CryptoError> {
        assert!(self.is_initiator && self.step == 1);
        let hs = HandshakeMessage::decode(server_hello_proto)?;
        let sh = hs
            .server_hello
            .ok_or_else(|| CryptoError::MissingState("missing server_hello".into()))?;

        let s_eph: [u8; 32] = sh
            .ephemeral
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("missing server_hello.ephemeral".into()))?
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 0,
            })?;
        let s_static_enc = sh
            .static_key
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("missing server_hello.static".into()))?;
        let s_cert_enc = sh
            .payload
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("missing server_hello.payload".into()))?;

        let c_eph = self
            .local_ephemeral
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("missing client ephemeral".into()))?
            .clone();

        self.authenticate(&s_eph);
        self.mix_key(&x25519_dh(&c_eph.private, &s_eph));

        let s_static_vec = self.decrypt_and_hash(s_static_enc)?;
        let s_static: [u8; 32] =
            s_static_vec
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: 32,
                    actual: s_static_vec.len(),
                })?;
        self.remote_static = Some(s_static);
        self.mix_key(&x25519_dh(&c_eph.private, &s_static));

        let server_payload = self.decrypt_and_hash(s_cert_enc)?;
        if verify_cert {
            verify_server_cert(&server_payload, &s_static)?;
        }

        let c_static_pub = self.local_static.public;
        let c_static_enc = self.encrypt_and_hash(&c_static_pub)?;
        self.mix_key(&x25519_dh(&self.local_static.private, &s_eph));

        let payload_enc = self.encrypt_and_hash(client_payload)?;
        let finish_msg = HandshakeMessage {
            client_hello: None,
            server_hello: None,
            client_finish: Some(handshake_message::ClientFinish {
                static_key: Some(c_static_enc.into()),
                payload: Some(payload_enc.into()),
            }),
        };

        let (write_key, read_key) = hkdf_extract_expand_64(&self.salt, &[]);
        Ok((
            finish_msg.encode_to_vec(),
            server_payload,
            NoiseTransport {
                send_key: Aes256Gcm::new_from_slice(&write_key).unwrap(),
                recv_key: Aes256Gcm::new_from_slice(&read_key).unwrap(),
                send_counter: 0,
                recv_counter: 0,
                remote_static: Some(s_static.to_vec()),
            },
        ))
    }

    /// Responder Step 3: processes `ClientFinish` and enters transport mode.
    pub fn complete_server(
        mut self,
        client_finish_proto: &[u8],
    ) -> Result<(Vec<u8>, NoiseTransport), CryptoError> {
        assert!(!self.is_initiator && self.step == 1);
        let hs = HandshakeMessage::decode(client_finish_proto)?;
        let cf = hs
            .client_finish
            .ok_or_else(|| CryptoError::MissingState("missing client_finish".into()))?;
        let c_static_enc = cf
            .static_key
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("missing client_finish.static".into()))?;
        let c_payload_enc = cf
            .payload
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("missing client_finish.payload".into()))?;

        let s_eph = self
            .local_ephemeral
            .as_ref()
            .ok_or_else(|| CryptoError::MissingState("missing server ephemeral".into()))?
            .clone();

        let c_static_vec = self.decrypt_and_hash(c_static_enc)?;
        let c_static: [u8; 32] =
            c_static_vec
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: 32,
                    actual: c_static_vec.len(),
                })?;
        self.mix_key(&x25519_dh(&s_eph.private, &c_static));

        let client_payload = self.decrypt_and_hash(c_payload_enc)?;
        let (init_write, init_read) = hkdf_extract_expand_64(&self.salt, &[]);

        Ok((
            client_payload,
            NoiseTransport {
                send_key: Aes256Gcm::new_from_slice(&init_read).unwrap(),
                recv_key: Aes256Gcm::new_from_slice(&init_write).unwrap(),
                send_counter: 0,
                recv_counter: 0,
                remote_static: Some(c_static.to_vec()),
            },
        ))
    }
}
