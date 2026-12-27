use crate::error::CryptoError;
use prost::Message;
use snow::{Builder, HandshakeState, StatelessTransportState};
use wa_binary::DEFAULT_PROTOCOL_CONFIG;
use wa_proto::wa6::{handshake_message, HandshakeMessage};

const NOISE_PATTERN: &str = "Noise_XX_25519_AESGCM_SHA256";

/// Generates a fresh X25519 static keypair for Noise XX.
pub fn generate_noise_keypair() -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let builder = Builder::new(NOISE_PATTERN.parse()?);
    let kp = builder.generate_keypair()?;
    Ok((kp.private, kp.public))
}

/// Separate send/recv transport cipher states with independent 64-bit counters
/// so reading and writing over the WebSocket can run concurrently without contention.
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
        self.send_nonce = self.send_nonce.checked_add(1).ok_or(CryptoError::DecryptionFailed)?;
        out.truncate(len);
        Ok(out)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if ciphertext.len() < 16 {
            return Err(CryptoError::DecryptionFailed);
        }
        let mut out = vec![0u8; ciphertext.len()];
        let len = self.state.read_message(self.recv_nonce, ciphertext, &mut out)?;
        self.recv_nonce = self.recv_nonce.checked_add(1).ok_or(CryptoError::DecryptionFailed)?;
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

        // In standard Noise XX, message 2 is `e (32) || encrypted_s (32+16) || encrypted_payload`.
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

    /// Initiator Step 2 -> 3: processes `ServerHello` and emits `ClientFinish(ClientPayload)` + enters transport mode.
    pub fn finish_client(
        mut self,
        server_hello_proto: &[u8],
        client_payload: &[u8],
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

        let mut out = vec![0u8; client_payload.len() + 128];
        let len = self.state.write_message(client_payload, &mut out)?;
        out.truncate(len);

        // Noise XX message 3 is `encrypted_s (32+16 = 48 bytes) || encrypted_payload`.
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

        let remote_static = self.state.get_remote_static().map(|s| s.to_vec());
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
