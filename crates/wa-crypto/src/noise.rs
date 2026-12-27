use crate::error::CryptoError;
use prost::Message;
use snow::{Builder, HandshakeState, StatelessTransportState};
use subtle::ConstantTimeEq;
use wa_binary::DEFAULT_PROTOCOL_CONFIG;
use wa_proto::cert::{cert_chain, CertChain};
use wa_proto::wa6::{handshake_message, HandshakeMessage};
use xeddsa::xed25519::PublicKey as XedPublicKey;
use xeddsa::Verify;

const NOISE_PATTERN: &str = "Noise_XX_25519_AESGCM_SHA256";
const WA_CERT_ISSUER_SERIAL: u32 = 0;

/// WhatsApp official root Curve25519/XEdDSA public key for verifying `NoiseCertificate` chains.
pub const WA_CERT_PUB_KEY: [u8; 32] = [
    0x14, 0x23, 0x75, 0x57, 0x4d, 0x0a, 0x58, 0x71, 0x66, 0xaa, 0xe7, 0x1e, 0xbe, 0x51, 0x64,
    0x37, 0xc4, 0xa2, 0x8b, 0x73, 0xe3, 0x69, 0x5c, 0x6c, 0xe1, 0xf7, 0xf9, 0x54, 0x5d, 0xa8,
    0xee, 0x6b,
];

/// Generates a fresh X25519 static keypair for Noise XX.
pub fn generate_noise_keypair() -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let builder = Builder::new(NOISE_PATTERN.parse()?);
    let kp = builder.generate_keypair()?;
    Ok((kp.private, kp.public))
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

/// Separate send/recv transport cipher states with independent 64-bit counters.
pub struct NoiseTransport {
    state: StatelessTransportState,
    send_nonce: u64,
    recv_nonce: u64,
    remote_static: Option<Vec<u8>>,
}

impl NoiseTransport {
    pub fn remote_static_key(&self) -> Option<&[u8]> {
        self.remote_static.as_deref()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut out = vec![0u8; plaintext.len() + 16];
        let len = self.state.write_message(self.send_nonce, plaintext, &mut out)?;
        self.send_nonce = self
            .send_nonce
            .checked_add(1)
            .ok_or(CryptoError::DecryptionFailed)?;
        out.truncate(len);
        Ok(out)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if ciphertext.len() < 16 {
            return Err(CryptoError::DecryptionFailed);
        }
        let mut out = vec![0u8; ciphertext.len()];
        let len = self.state.read_message(self.recv_nonce, ciphertext, &mut out)?;
        self.recv_nonce = self
            .recv_nonce
            .checked_add(1)
            .ok_or(CryptoError::DecryptionFailed)?;
        out.truncate(len);
        Ok(out)
    }
}

/// Noise_XX_25519_AESGCM_SHA256 handshake state machine bound to the `WA\x06\x03` prologue.
pub struct NoiseHandshake {
    state: HandshakeState,
    is_initiator: bool,
    step: u8,
}

impl NoiseHandshake {
    pub fn new_initiator(private_key: &[u8]) -> Result<Self, CryptoError> {
        let state = Builder::new(NOISE_PATTERN.parse()?)
            .local_private_key(private_key)?
            .prologue(&DEFAULT_PROTOCOL_CONFIG.noise_header)?
            .build_initiator()?;
        Ok(Self {
            state,
            is_initiator: true,
            step: 0,
        })
    }

    pub fn new_responder(private_key: &[u8]) -> Result<Self, CryptoError> {
        let state = Builder::new(NOISE_PATTERN.parse()?)
            .local_private_key(private_key)?
            .prologue(&DEFAULT_PROTOCOL_CONFIG.noise_header)?
            .build_responder()?;
        Ok(Self {
            state,
            is_initiator: false,
            step: 0,
        })
    }

    /// Initiator Step 1: builds `HandshakeMessage { client_hello }` containing ephemeral key `-> e`.
    pub fn start_client_hello(&mut self) -> Result<Vec<u8>, CryptoError> {
        assert!(self.is_initiator && self.step == 0);
        let mut msg_buf = [0u8; 64];
        let len = self.state.write_message(&[], &mut msg_buf)?;
        self.step = 1;

        let hs = HandshakeMessage {
            client_hello: Some(handshake_message::ClientHello {
                ephemeral: Some(msg_buf[..len].to_vec().into()),
                static_key: None,
                payload: None,
            }),
            server_hello: None,
            client_finish: None,
        };
        Ok(hs.encode_to_vec())
    }

    /// Responder Step 1 -> 2: reads ClientHello and produces `HandshakeMessage { server_hello }`.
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
        let ephemeral = ch
            .ephemeral
            .ok_or_else(|| CryptoError::MissingState("missing client_hello.ephemeral".into()))?;

        let mut sink = [0u8; 128];
        self.state.read_message(&ephemeral, &mut sink)?;

        let mut out = vec![0u8; 256 + server_cert_payload.len()];
        let len = self.state.write_message(server_cert_payload, &mut out)?;
        out.truncate(len);
        self.step = 1;

        let e = out[..32].to_vec();
        let s_enc = out[32..80].to_vec();
        let payload_enc = out[80..].to_vec();

        let resp = HandshakeMessage {
            client_hello: None,
            server_hello: Some(handshake_message::ServerHello {
                ephemeral: Some(e.into()),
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

        let mut noise_msg2 = Vec::new();
        if let Some(e) = &sh.ephemeral {
            noise_msg2.extend_from_slice(e);
        }
        if let Some(s) = &sh.static_key {
            noise_msg2.extend_from_slice(s);
        }
        if let Some(p) = &sh.payload {
            noise_msg2.extend_from_slice(p);
        }

        let mut server_payload = vec![0u8; noise_msg2.len() + 64];
        let p_len = self.state.read_message(&noise_msg2, &mut server_payload)?;
        server_payload.truncate(p_len);

        let remote_static = self.state.get_remote_static().map(|s| s.to_vec());
        if verify_cert {
            let static_key = remote_static
                .as_deref()
                .ok_or_else(|| CryptoError::MissingState("missing server static key".into()))?;
            verify_server_cert(&server_payload, static_key)?;
        }

        let mut out = vec![0u8; client_payload.len() + 128];
        let len = self.state.write_message(client_payload, &mut out)?;
        out.truncate(len);

        let s_enc = out[..48].to_vec();
        let payload_enc = out[48..].to_vec();

        let finish_msg = HandshakeMessage {
            client_hello: None,
            server_hello: None,
            client_finish: Some(handshake_message::ClientFinish {
                static_key: Some(s_enc.into()),
                payload: Some(payload_enc.into()),
            }),
        };

        let transport = self.state.into_stateless_transport_mode()?;
        Ok((
            finish_msg.encode_to_vec(),
            server_payload,
            NoiseTransport {
                state: transport,
                send_nonce: 0,
                recv_nonce: 0,
                remote_static,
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

        let mut noise_msg3 = Vec::new();
        if let Some(s) = &cf.static_key {
            noise_msg3.extend_from_slice(s);
        }
        if let Some(p) = &cf.payload {
            noise_msg3.extend_from_slice(p);
        }

        let mut client_payload = vec![0u8; noise_msg3.len() + 64];
        let p_len = self.state.read_message(&noise_msg3, &mut client_payload)?;
        client_payload.truncate(p_len);

        let remote_static = self.state.get_remote_static().map(|s| s.to_vec());
        let transport = self.state.into_stateless_transport_mode()?;
        Ok((
            client_payload,
            NoiseTransport {
                state: transport,
                send_nonce: 0,
                recv_nonce: 0,
                remote_static,
            },
        ))
    }
}
