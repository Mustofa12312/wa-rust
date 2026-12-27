use crate::error::ClientError;
use crate::stanza::build_client_payload;
use crate::types::ClientConfig;
use futures_util::{SinkExt, StreamExt};
use prost::Message as ProstMessage;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message as WsMessage},
    MaybeTlsStream, WebSocketStream,
};
use wa_binary::{encode_frame, marshal, unmarshal, FrameBuffer, Node, DEFAULT_PROTOCOL_CONFIG};
use wa_crypto::{NoiseHandshake, NoiseTransport, SignedPreKeyRecord};
use wa_store::StoredDeviceIdentity;

pub type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub struct WaTransport {
    ws: WsStream,
    noise: NoiseTransport,
    recv_buf: FrameBuffer,
}

impl WaTransport {
    /// Connects over WebSocket, sends the `WA\x06\x03` header, performs `Noise_XX_25519_AESGCM_SHA256`,
    /// transmits `ClientPayload`, and transitions to encrypted binary stanza transport.
    pub async fn connect_and_handshake(
        config: &ClientConfig,
        identity: &StoredDeviceIdentity,
        spk: &SignedPreKeyRecord,
    ) -> Result<Self, ClientError> {
        let mut req = config
            .ws_url
            .as_str()
            .into_client_request()
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        req.headers_mut().insert(
            "Origin",
            config
                .origin
                .parse()
                .map_err(|_| ClientError::Transport("invalid origin header".into()))?,
        );

        let (mut ws, _) = connect_async(req)
            .await
            .map_err(|e| ClientError::Transport(format!("WebSocket connect failed: {e}")))?;

        let mut hs = NoiseHandshake::new_initiator(&identity.noise_priv)?;
        let client_hello = hs.start_client_hello()?;
        let first_frame = encode_frame(&client_hello, Some(&DEFAULT_PROTOCOL_CONFIG.noise_header))?;

        ws.send(WsMessage::Binary(first_frame))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;

        let mut recv_buf = FrameBuffer::new();
        let server_hello_frame = read_next_raw_frame(&mut ws, &mut recv_buf).await?;

        let payload = build_client_payload(identity, spk);
        let payload_bytes = payload.encode_to_vec();
        let (client_finish, _server_cert, noise) =
            hs.finish_client_with_cert_check(&server_hello_frame, &payload_bytes, config.verify_noise_cert)?;

        let finish_frame = encode_frame(&client_finish, None)?;
        ws.send(WsMessage::Binary(finish_frame))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;

        Ok(Self {
            ws,
            noise,
            recv_buf,
        })
    }

    pub async fn send_node(&mut self, node: &Node) -> Result<(), ClientError> {
        let binary = marshal(node, true)?;
        let encrypted = self.noise.encrypt(&binary)?;
        let framed = encode_frame(&encrypted, None)?;
        self.ws
            .send(WsMessage::Binary(framed))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        Ok(())
    }

    pub async fn recv_node(&mut self) -> Result<Option<Node>, ClientError> {
        loop {
            if let Some(frame) = self.recv_buf.next_frame()? {
                let plaintext = self.noise.decrypt(&frame)?;
                let node = unmarshal(&plaintext)?;
                return Ok(Some(node));
            }
            match self.ws.next().await {
                Some(Ok(WsMessage::Binary(data))) => {
                    self.recv_buf.push(&data);
                }
                Some(Ok(WsMessage::Ping(p))) => {
                    let _ = self.ws.send(WsMessage::Pong(p)).await;
                }
                Some(Ok(WsMessage::Close(_))) | None => {
                    return Ok(None);
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    return Err(ClientError::Transport(e.to_string()));
                }
            }
        }
    }

    pub async fn close(&mut self) {
        let _ = self.ws.close(None).await;
    }
}

async fn read_next_raw_frame(
    ws: &mut WsStream,
    recv_buf: &mut FrameBuffer,
) -> Result<Vec<u8>, ClientError> {
    loop {
        if let Some(frame) = recv_buf.next_frame()? {
            return Ok(frame.to_vec());
        }
        match ws.next().await {
            Some(Ok(WsMessage::Binary(data))) => {
                recv_buf.push(&data);
            }
            Some(Ok(WsMessage::Close(_))) | None => {
                return Err(ClientError::Transport(
                    "connection closed during Noise handshake".into(),
                ));
            }
            Some(Ok(_)) => {}
            Some(Err(e)) => {
                return Err(ClientError::Transport(e.to_string()));
            }
        }
    }
}
