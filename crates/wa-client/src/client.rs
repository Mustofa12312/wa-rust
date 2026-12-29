use crate::error::ClientError;
use crate::media_client::{download_and_decrypt_media, MediaDownloadSpec};
use crate::stanza::{
    build_encrypted_message_stanza, build_pair_success_ack, build_ping_iq, build_pong_iq,
    build_prekey_query_iq, build_prekey_upload_iq, build_receipt_node, build_retry_receipt_node,
    format_qr_payload, parse_prekey_bundle_response,
};
use crate::sync::apply_syncd_patch;
use crate::transport::WaTransport;
use crate::types::{ClientCommand, ClientConfig, ClientEvent, ConnectionState, UiMessage};
use prost::Message as ProstMessage;
use rand::Rng;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{debug, info, warn};
use wa_binary::{Jid, Node};
use wa_crypto::{
    adv, pad_wa_message, unpad_wa_message, SenderKeyState, SessionState, SignalCiphertext,
};
use wa_proto::adv::{AdvEncryptionType, AdvSignedDeviceIdentityHmac};
use wa_proto::e2e::{
    ContextInfo, ExtendedTextMessage, Message as E2eMessage, ProtocolMessage,
};
use wa_proto::syncd::SyncdPatch;
use wa_store::{MessageStatus, StoredMessage, WaStore};

const BOUNDED_CHANNEL_CAPACITY: usize = 256;
const MAX_DECRYPT_RETRIES: u8 = 3;

type DecryptOutcome = (Vec<u8>, Option<(SessionState, Option<u32>)>);

#[derive(Clone)]
pub struct WaClientHandle {
    cmd_tx: mpsc::Sender<ClientCommand>,
    event_tx: broadcast::Sender<ClientEvent>,
    store: WaStore,
}

impl WaClientHandle {
    pub async fn send_command(&self, cmd: ClientCommand) -> Result<(), ClientError> {
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|_| ClientError::Transport("client command channel closed".into()))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ClientEvent> {
        self.event_tx.subscribe()
    }

    pub fn store(&self) -> &WaStore {
        &self.store
    }
}

pub fn spawn_client(
    config: ClientConfig,
) -> Result<(WaClientHandle, tokio::task::JoinHandle<()>), ClientError> {
    let store = WaStore::open(&config.db_path)?;
    let _ = store.get_or_init_device_identity(&config.push_name)?;

    let (cmd_tx, cmd_rx) = mpsc::channel(BOUNDED_CHANNEL_CAPACITY);
    let (event_tx, _) = broadcast::channel(BOUNDED_CHANNEL_CAPACITY);

    let handle = WaClientHandle {
        cmd_tx,
        event_tx: event_tx.clone(),
        store: store.clone(),
    };

    let join = tokio::spawn(async move {
        let mut engine = ClientEngine::new(config, store, cmd_rx, event_tx);
        engine.run().await;
    });

    Ok((handle, join))
}

enum SessionLoopOutcome {
    Disconnect,
    Shutdown,
    ReconnectWithBackoff,
    ImmediateReconnect,
}

struct ClientEngine {
    config: ClientConfig,
    store: WaStore,
    http: reqwest::Client,
    cmd_rx: mpsc::Receiver<ClientCommand>,
    event_tx: broadcast::Sender<ClientEvent>,
    msg_counter: AtomicU64,
    retry_counts: HashMap<String, u8>,
    pending_iqs: HashMap<String, oneshot::Sender<Node>>,
}

impl ClientEngine {
    fn new(
        config: ClientConfig,
        store: WaStore,
        cmd_rx: mpsc::Receiver<ClientCommand>,
        event_tx: broadcast::Sender<ClientEvent>,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            config,
            store,
            http,
            cmd_rx,
            event_tx,
            msg_counter: AtomicU64::new(1),
            retry_counts: HashMap::new(),
            pending_iqs: HashMap::new(),
        }
    }

    fn emit(&self, ev: ClientEvent) {
        let _ = self.event_tx.send(ev);
    }

    fn next_stanza_id(&self) -> String {
        let n = self.msg_counter.fetch_add(1, Ordering::Relaxed);
        let ts = chrono::Utc::now().timestamp() as u32;
        format!("3EB0{ts:08X}{n:04X}")
    }

    async fn run(&mut self) {
        self.emit(ClientEvent::ConnectionStateChanged(
            ConnectionState::Disconnected,
        ));
        if let Ok(chats) = self.store.list_chats(100, false) {
            self.emit(ClientEvent::ChatListUpdated(chats));
        }

        let mut want_connected = false;
        let mut attempt: u32 = 0;

        loop {
            if !want_connected {
                match self.cmd_rx.recv().await {
                    Some(ClientCommand::Connect | ClientCommand::StartPairing) => {
                        want_connected = true;
                        attempt = 0;
                    }
                    Some(ClientCommand::Shutdown) | None => break,
                    Some(cmd) => {
                        self.handle_offline_command(cmd).await;
                    }
                }
                continue;
            }

            self.emit(ClientEvent::ConnectionStateChanged(
                ConnectionState::Connecting,
            ));
            let identity = match self.store.get_or_init_device_identity(&self.config.push_name) {
                Ok(id) => id,
                Err(e) => {
                    self.emit(ClientEvent::Error(e.into()));
                    want_connected = false;
                    continue;
                }
            };
            let spk = match self.store.load_latest_signed_prekey() {
                Ok(Some(s)) => s,
                Ok(None) => {
                    self.emit(ClientEvent::Error(ClientError::Storage(
                        "missing signed prekey".into(),
                    )));
                    want_connected = false;
                    continue;
                }
                Err(e) => {
                    self.emit(ClientEvent::Error(e.into()));
                    want_connected = false;
                    continue;
                }
            };

            self.emit(ClientEvent::ConnectionStateChanged(
                ConnectionState::Handshaking,
            ));
            match WaTransport::connect_and_handshake(&self.config, &identity, &spk).await {
                Ok(mut transport) => {
                    attempt = 0;
                    let init_state = if identity.is_paired() {
                        ConnectionState::Connected
                    } else {
                        ConnectionState::WaitingForQr
                    };
                    self.emit(ClientEvent::ConnectionStateChanged(init_state));

                    let outcome = self.run_connected_session(&mut transport).await;
                    transport.close().await;
                    self.pending_iqs.clear();

                    match outcome {
                        SessionLoopOutcome::Disconnect => {
                            want_connected = false;
                            self.emit(ClientEvent::ConnectionStateChanged(
                                ConnectionState::Disconnected,
                            ));
                            continue;
                        }
                        SessionLoopOutcome::Shutdown => {
                            self.emit(ClientEvent::ConnectionStateChanged(
                                ConnectionState::Disconnected,
                            ));
                            return;
                        }
                        SessionLoopOutcome::ImmediateReconnect => {
                            info!("performing immediate post-pairing reconnect (515)");
                            continue;
                        }
                        SessionLoopOutcome::ReconnectWithBackoff => {}
                    }
                }
                Err(e) => {
                    warn!("connection attempt failed: {e}");
                    self.emit(ClientEvent::Error(e));
                }
            }

            attempt = attempt.saturating_add(1);
            let delay_ms = compute_backoff_with_jitter(
                self.config.initial_backoff_ms,
                self.config.max_backoff_ms,
                attempt,
            );
            self.emit(ClientEvent::ConnectionStateChanged(
                ConnectionState::Reconnecting { attempt, delay_ms },
            ));

            let sleep = tokio::time::sleep(Duration::from_millis(delay_ms));
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    _ = &mut sleep => break,
                    cmd = self.cmd_rx.recv() => {
                        match cmd {
                            Some(ClientCommand::Disconnect) => {
                                want_connected = false;
                                self.emit(ClientEvent::ConnectionStateChanged(ConnectionState::Disconnected));
                                break;
                            }
                            Some(ClientCommand::Shutdown) | None => return,
                            Some(ClientCommand::Connect) => break,
                            Some(other) => self.handle_offline_command(other).await,
                        }
                    }
                }
            }
        }
    }

    async fn run_connected_session(&mut self, transport: &mut WaTransport) -> SessionLoopOutcome {
        let mut keepalive =
            tokio::time::interval(Duration::from_secs(self.config.keepalive_interval_secs));
        keepalive.tick().await;

        loop {
            tokio::select! {
                _ = keepalive.tick() => {
                    let ping_id = self.next_stanza_id();
                    let ping = build_ping_iq(&ping_id);
                    if let Err(e) = transport.send_node(&ping).await {
                        warn!("keepalive ping failed: {e}");
                        return SessionLoopOutcome::ReconnectWithBackoff;
                    }
                }
                res = transport.recv_node() => {
                    match res {
                        Ok(Some(node)) => {
                            if node.tag == "stream:error" {
                                let code = node.get_attr_str("code").unwrap_or_default();
                                if code == "515" {
                                    return SessionLoopOutcome::ImmediateReconnect;
                                }
                                if code == "401" {
                                    self.emit(ClientEvent::Error(ClientError::Protocol("device logged out (401)".into())));
                                    return SessionLoopOutcome::Disconnect;
                                }
                                self.emit(ClientEvent::Error(ClientError::Protocol(format!("stream:error ({code})"))));
                                return SessionLoopOutcome::ReconnectWithBackoff;
                            }
                            if let Err(e) = self.handle_incoming_node(transport, node).await {
                                warn!("error handling incoming stanza: {e}");
                                self.emit(ClientEvent::Error(e));
                            }
                        }
                        Ok(None) => {
                            info!("WebSocket stream closed by peer");
                            return SessionLoopOutcome::ReconnectWithBackoff;
                        }
                        Err(e) => {
                            warn!("transport read error: {e}");
                            self.emit(ClientEvent::Error(e));
                            return SessionLoopOutcome::ReconnectWithBackoff;
                        }
                    }
                }
                cmd = self.cmd_rx.recv() => {
                    match cmd {
                        Some(ClientCommand::Disconnect) => {
                            return SessionLoopOutcome::Disconnect;
                        }
                        Some(ClientCommand::Shutdown) | None => {
                            return SessionLoopOutcome::Shutdown;
                        }
                        Some(other) => {
                            if let Err(e) = self.handle_online_command(transport, other).await {
                                self.emit(ClientEvent::Error(e));
                            }
                        }
                    }
                }
            }
        }
    }

    async fn handle_offline_command(&self, cmd: ClientCommand) {
        match cmd {
            ClientCommand::FetchMessages {
                chat_jid,
                before_timestamp,
                limit,
            } => {
                let eff_limit = if limit == 0 {
                    self.config.page_size
                } else {
                    limit
                };
                match self
                    .store
                    .fetch_messages(&chat_jid, before_timestamp.as_ref(), eff_limit)
                {
                    Ok((msgs, has_more)) => {
                        self.emit(ClientEvent::MessagesPage {
                            chat_jid,
                            messages: msgs.into_iter().map(UiMessage::from).collect(),
                            has_more,
                            prepended: before_timestamp.is_some(),
                        });
                    }
                    Err(e) => self.emit(ClientEvent::Error(e.into())),
                }
            }
            ClientCommand::RefreshChats => {
                if let Ok(chats) = self.store.list_chats(100, false) {
                    self.emit(ClientEvent::ChatListUpdated(chats));
                }
            }
            ClientCommand::MarkRead { chat_jid } => {
                let _ = self.store.mark_chat_read(&chat_jid);
                if let Ok(chats) = self.store.list_chats(100, false) {
                    self.emit(ClientEvent::ChatListUpdated(chats));
                }
            }
            ClientCommand::SearchMessages { query, limit } => {
                match self.store.search_messages(&query, limit.max(20)) {
                    Ok(rows) => {
                        self.emit(ClientEvent::SearchResults {
                            query,
                            results: rows.into_iter().map(UiMessage::from).collect(),
                        });
                    }
                    Err(e) => self.emit(ClientEvent::Error(e.into())),
                }
            }
            ClientCommand::DownloadMedia { msg_id } => {
                self.handle_download_media(&msg_id).await;
            }
            ClientCommand::SendText { .. } => {
                self.emit(ClientEvent::Error(ClientError::NotConnected));
            }
            _ => {}
        }
    }

    async fn handle_online_command(
        &mut self,
        transport: &mut WaTransport,
        cmd: ClientCommand,
    ) -> Result<(), ClientError> {
        match cmd {
            ClientCommand::SendText {
                chat_jid,
                text,
                reply_to,
            } => {
                self.send_text_message(transport, &chat_jid, &text, reply_to.as_deref())
                    .await
            }
            ClientCommand::MarkRead { chat_jid } => {
                self.store.mark_chat_read(&chat_jid)?;
                if let Ok(chats) = self.store.list_chats(100, false) {
                    self.emit(ClientEvent::ChatListUpdated(chats));
                }
                Ok(())
            }
            other => {
                self.handle_offline_command(other).await;
                Ok(())
            }
        }
    }

    async fn handle_download_media(&self, msg_id: &str) {
        let Ok(Some(msg)) = self.store.get_message(msg_id) else {
            self.emit(ClientEvent::Error(ClientError::Media(format!(
                "message {msg_id} not found"
            ))));
            return;
        };
        let Some(raw_meta) = msg.raw_media_meta else {
            self.emit(ClientEvent::Error(ClientError::Media(format!(
                "message {msg_id} has no media metadata"
            ))));
            return;
        };
        match serde_json::from_str::<MediaDownloadSpec>(&raw_meta) {
            Ok(spec) => {
                match download_and_decrypt_media(
                    &self.http,
                    &self.store,
                    &self.config.media_dir,
                    &spec,
                )
                .await
                {
                    Ok(path) => {
                        self.emit(ClientEvent::MediaReady {
                            msg_id: msg_id.to_string(),
                            path: path.to_string_lossy().to_string(),
                        });
                    }
                    Err(e) => self.emit(ClientEvent::Error(e)),
                }
            }
            Err(e) => self.emit(ClientEvent::Error(ClientError::Media(e.to_string()))),
        }
    }

    async fn send_iq_and_wait(
        &mut self,
        transport: &mut WaTransport,
        iq: Node,
    ) -> Result<Node, ClientError> {
        let iq_id = iq
            .get_attr_str("id")
            .ok_or_else(|| ClientError::Protocol("IQ missing id".into()))?;
        let (tx, mut rx) = oneshot::channel();
        self.pending_iqs.insert(iq_id.clone(), tx);
        transport.send_node(&iq).await?;

        let deadline = tokio::time::sleep(Duration::from_secs(15));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                res = &mut rx => {
                    return res.map_err(|_| ClientError::Transport("IQ waiter dropped".into()));
                }
                _ = &mut deadline => {
                    self.pending_iqs.remove(&iq_id);
                    return Err(ClientError::Transport(format!("IQ {iq_id} timed out")));
                }
                node_res = transport.recv_node() => {
                    match node_res? {
                        Some(node) => {
                            if let Err(e) = self.handle_incoming_node(transport, node).await {
                                warn!("error processing node during IQ wait: {e}");
                            }
                        }
                        None => return Err(ClientError::Transport("stream closed while awaiting IQ".into())),
                    }
                }
            }
        }
    }

    async fn send_text_message(
        &mut self,
        transport: &mut WaTransport,
        chat_jid_str: &str,
        text: &str,
        reply_to: Option<&str>,
    ) -> Result<(), ClientError> {
        let to_jid: Jid = chat_jid_str.parse()?;
        let identity = self
            .store
            .load_device_identity()?
            .ok_or_else(|| ClientError::Storage("missing device identity".into()))?;
        let my_jid = identity
            .jid
            .clone()
            .unwrap_or_else(|| "me@s.whatsapp.net".to_string());

        let proto_msg = if let Some(reply_id) = reply_to {
            E2eMessage {
                extended_text_message: Some(Box::new(ExtendedTextMessage {
                    text: Some(text.to_string()),
                    context_info: Some(Box::new(ContextInfo {
                        stanza_id: Some(reply_id.to_string()),
                        remote_jid: Some(chat_jid_str.to_string()),
                        ..Default::default()
                    })),
                    ..Default::default()
                })),
                ..Default::default()
            }
        } else {
            E2eMessage {
                conversation: Some(text.to_string()),
                ..Default::default()
            }
        };
        let plaintext = pad_wa_message(&proto_msg.encode_to_vec());
        let msg_id = self.next_stanza_id();
        let now = chrono::Utc::now().timestamp();

        let stored = StoredMessage {
            id: msg_id.clone(),
            chat_jid: to_jid.bare_string(),
            sender_jid: my_jid,
            from_me: true,
            timestamp: now,
            seq: self.msg_counter.load(Ordering::Relaxed) as i64,
            msg_type: "text".to_string(),
            body_text: Some(text.to_string()),
            reply_to_id: reply_to.map(str::to_string),
            status: MessageStatus::Pending,
            raw_media_meta: None,
        };

        let (enc_type, ciphertext) = if to_jid.is_group() {
            let group_bare = to_jid.bare_string();
            let mut sk = self
                .store
                .load_sender_key(&group_bare, &stored.sender_jid)?
                .unwrap_or_else(|| SenderKeyState::generate(rand::random::<u32>()));
            let ct = sk.encrypt(&plaintext)?;
            self.store
                .save_sender_key(&group_bare, &stored.sender_jid, &sk)?;
            self.store.insert_message(&group_bare, &stored, false)?;
            ("skmsg", ct)
        } else {
            let bare = to_jid.bare_string();
            let (session, ct) = if let Some(mut existing) =
                self.store.load_session(&bare, to_jid.device)?
            {
                let ct = existing.encrypt(&identity.identity_dh_pub, &plaintext)?;
                (existing, ct)
            } else {
                // Auto-fetch peer PreKeyBundle from WhatsApp server via IQ (`xmlns="encrypt"`)
                let iq_id = self.next_stanza_id();
                let query = build_prekey_query_iq(&iq_id, &to_jid);
                let resp = self.send_iq_and_wait(transport, query).await?;
                let bundle = parse_prekey_bundle_response(&resp)?;
                let signal_id = identity.to_signal_identity();
                SessionState::initiate_x3dh_and_encrypt(&signal_id, &bundle, &plaintext)?
            };

            let (etype, cbytes) = match ct {
                SignalCiphertext::PreKey(b) => ("pkmsg", b),
                SignalCiphertext::Whisper(b) => ("msg", b),
            };
            self.store
                .commit_outgoing_signal_message(&bare, to_jid.device, &session, &bare, &stored)?;
            (etype, cbytes)
        };

        let stanza =
            build_encrypted_message_stanza(&msg_id, &to_jid, enc_type, ciphertext, now, None);
        transport.send_node(&stanza).await?;

        self.emit(ClientEvent::MessageReceived(UiMessage::from(stored)));
        if let Ok(chats) = self.store.list_chats(100, false) {
            self.emit(ClientEvent::ChatListUpdated(chats));
        }
        Ok(())
    }

    async fn upload_unuploaded_prekeys(
        &mut self,
        transport: &mut WaTransport,
    ) -> Result<(), ClientError> {
        let Some(identity) = self.store.load_device_identity()? else {
            return Ok(());
        };
        let Some(spk) = self.store.load_latest_signed_prekey()? else {
            return Ok(());
        };
        let _ = self.store.ensure_prekeys(10, 50);
        let prekeys = self.store.list_unuploaded_prekeys(50)?;
        if prekeys.is_empty() {
            return Ok(());
        }
        let max_id = prekeys.last().map(|p| p.id).unwrap_or(0);
        let iq_id = self.next_stanza_id();
        let iq = build_prekey_upload_iq(&iq_id, &identity, &spk, &prekeys);
        transport.send_node(&iq).await?;
        self.store.mark_prekeys_uploaded(max_id)?;
        info!("uploaded {} prekeys to WhatsApp server", prekeys.len());
        Ok(())
    }

    async fn handle_incoming_node(
        &mut self,
        transport: &mut WaTransport,
        node: Node,
    ) -> Result<(), ClientError> {
        debug!("received stanza <{}>", node.tag);
        match node.tag.as_str() {
            "iq" => self.handle_iq(transport, node).await?,
            "success" => {
                self.emit(ClientEvent::ConnectionStateChanged(ConnectionState::Connected));
                if let Err(e) = self.upload_unuploaded_prekeys(transport).await {
                    warn!("failed to upload prekeys after connect: {e}");
                }
            }
            "message" => self.handle_incoming_message(transport, &node).await?,
            "ack" => self.handle_ack(&node)?,
            "receipt" => self.handle_receipt(&node)?,
            "notification" => self.handle_notification(&node)?,
            "ib" => {
                if let Some(off) = node.find_child("offline") {
                    debug!("offline sync completed: count={:?}", off.get_attr_str("count"));
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn handle_iq(
        &mut self,
        transport: &mut WaTransport,
        node: Node,
    ) -> Result<(), ClientError> {
        let iq_id = node.get_attr_str("id").unwrap_or_default();
        let iq_type = node.get_attr_str("type").unwrap_or_default();

        if (iq_type == "result" || iq_type == "error")
            && let Some(waiter) = self.pending_iqs.remove(&iq_id)
        {
            let _ = waiter.send(node);
            return Ok(());
        }

        if let Some(pair) = node.find_child("pair-device") {
            if let Some(ref_node) = pair.find_child("ref")
                && let Some(ref_bytes) = ref_node.content_bytes()
            {
                let ref_str = String::from_utf8_lossy(ref_bytes).to_string();
                if let Some(identity) = self.store.load_device_identity()? {
                    let qr = format_qr_payload(&ref_str, &identity);
                    self.emit(ClientEvent::ConnectionStateChanged(
                        ConnectionState::WaitingForQr,
                    ));
                    self.emit(ClientEvent::QrCodeUpdated(qr));
                }
                let ack = Node::new("iq")
                    .attr("id", iq_id)
                    .attr("type", "result")
                    .attr_jid("to", Jid::server_only("s.whatsapp.net"));
                transport.send_node(&ack).await?;
            }
            return Ok(());
        }

        if let Some(pair_success) = node.find_child("pair-success") {
            self.handle_pair_success(transport, &iq_id, pair_success)
                .await?;
            return Ok(());
        }

        if iq_type == "get" && node.find_child("ping").is_some() {
            let from = node
                .get_attr_jid("from")
                .unwrap_or_else(|| Jid::server_only("s.whatsapp.net"));
            transport.send_node(&build_pong_iq(&iq_id, &from)).await?;
        }

        Ok(())
    }

    async fn handle_pair_success(
        &mut self,
        transport: &mut WaTransport,
        iq_id: &str,
        pair_success: &Node,
    ) -> Result<(), ClientError> {
        let mut identity = self
            .store
            .load_device_identity()?
            .ok_or_else(|| ClientError::Storage("missing device identity".into()))?;

        let device_node = pair_success
            .find_child("device")
            .ok_or_else(|| ClientError::Protocol("pair-success missing <device>".into()))?;
        let device_jid = device_node
            .get_attr_str("jid")
            .ok_or_else(|| ClientError::Protocol("pair-success missing device jid".into()))?;
        let device_lid = device_node.get_attr_str("lid");

        let dev_id_bytes = pair_success
            .find_child("device-identity")
            .and_then(|n| n.content_bytes())
            .ok_or_else(|| ClientError::Protocol("pair-success missing device-identity".into()))?;

        let hmac_msg = AdvSignedDeviceIdentityHmac::decode(dev_id_bytes)
            .map_err(|e| ClientError::Crypto(e.to_string()))?;
        let mut signed_id = adv::verify_adv_hmac(&hmac_msg, &identity.adv_secret)?;

        let details = adv::sign_companion_device_identity(
            &mut signed_id,
            &identity.identity_dh_priv,
            &identity.identity_dh_pub,
        )?;
        let is_hosted = details.device_type == Some(AdvEncryptionType::Hosted as i32);
        let _ = adv::verify_account_signature(&signed_id, &identity.identity_dh_pub, is_hosted)?;

        identity.jid = Some(device_jid.clone());
        identity.lid = device_lid;
        identity.adv_signed_identity_blob = Some(signed_id.encode_to_vec());
        identity.paired_at = Some(chrono::Utc::now().timestamp());
        self.store.save_device_identity(&identity)?;

        // Per WhatsApp protocol, omit `account_signature_key` from the self-signed device-identity response.
        signed_id.account_signature_key = None;
        let self_signed_blob = signed_id.encode_to_vec();
        let key_index = details.key_index.unwrap_or(0);

        transport
            .send_node(&build_pair_success_ack(iq_id, self_signed_blob, key_index))
            .await?;

        self.emit(ClientEvent::Paired {
            jid: device_jid,
            push_name: identity.push_name,
        });
        self.emit(ClientEvent::ConnectionStateChanged(ConnectionState::Connected));
        Ok(())
    }

    async fn handle_incoming_message(
        &mut self,
        transport: &mut WaTransport,
        node: &Node,
    ) -> Result<(), ClientError> {
        let msg_id = node
            .get_attr_str("id")
            .unwrap_or_else(|| self.next_stanza_id());
        let from_jid = node
            .get_attr_jid("from")
            .ok_or_else(|| ClientError::Protocol("message missing 'from' JID".into()))?;
        let participant_jid = node.get_attr_jid("participant");
        let sender_jid = participant_jid.clone().unwrap_or_else(|| from_jid.clone());
        let timestamp = node
            .get_attr_str("t")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or_else(|| chrono::Utc::now().timestamp());

        let Some(enc_node) = node.find_child("enc") else {
            return Ok(());
        };
        let enc_type = enc_node.get_attr_str("type").unwrap_or_default();
        let ct_bytes = enc_node
            .content_bytes()
            .ok_or_else(|| ClientError::Protocol("enc node missing ciphertext".into()))?;

        let identity = self
            .store
            .load_device_identity()?
            .ok_or_else(|| ClientError::Storage("missing device identity".into()))?;
        let signal_id = identity.to_signal_identity();
        let chat_bare = from_jid.bare_string();
        let sender_bare = sender_jid.bare_string();

        let decrypt_res = match enc_type.as_str() {
            "pkmsg" => self.decrypt_pkmsg(&signal_id, &sender_bare, sender_jid.device, ct_bytes),
            "msg" => self.decrypt_whisper(&signal_id, &sender_bare, sender_jid.device, ct_bytes),
            "skmsg" => self.decrypt_skmsg(&chat_bare, &sender_bare, ct_bytes),
            other => Err(ClientError::Protocol(format!("unsupported enc type: {other}"))),
        };

        let (raw_plaintext, session_update) = match decrypt_res {
            Ok(ok) => {
                self.retry_counts.remove(&msg_id);
                ok
            }
            Err(e) => {
                let count = self.retry_counts.entry(msg_id.clone()).or_insert(0);
                if *count < MAX_DECRYPT_RETRIES {
                    *count += 1;
                    let retry =
                        build_retry_receipt_node(&from_jid, &msg_id, *count, identity.registration_id);
                    let _ = transport.send_node(&retry).await;
                }
                return Err(e);
            }
        };

        let unpadded = unpad_wa_message(&raw_plaintext);
        let e2e = E2eMessage::decode(unpadded)
            .map_err(|e| ClientError::Protocol(e.to_string()))?;

        if let Some(sk_dist) = &e2e.sender_key_distribution_message
            && let (Some(gid), Some(dist_bytes)) = (
                &sk_dist.group_id,
                &sk_dist.axolotl_sender_key_distribution_message,
            )
            && let Ok(sk_state) = SenderKeyState::from_distribution_bytes(dist_bytes)
        {
            let _ = self.store.save_sender_key(gid, &sender_bare, &sk_state);
        }

        if let Some(proto_msg) = &e2e.protocol_message {
            self.handle_protocol_message(proto_msg)?;
        }

        let (msg_type, body_text, reply_to_id, raw_media_meta) =
            extract_ui_content(&msg_id, &e2e);

        if body_text.is_some() || raw_media_meta.is_some() {
            let stored = StoredMessage {
                id: msg_id.clone(),
                chat_jid: chat_bare.clone(),
                sender_jid: sender_bare.clone(),
                from_me: false,
                timestamp,
                seq: self.msg_counter.fetch_add(1, Ordering::Relaxed) as i64,
                msg_type,
                body_text,
                reply_to_id,
                status: MessageStatus::Delivered,
                raw_media_meta,
            };

            if let Some((sess, used_opk)) = session_update {
                self.store.commit_incoming_signal_message(
                    &sender_bare,
                    sender_jid.device,
                    &sess,
                    used_opk,
                    &chat_bare,
                    &stored,
                )?;
                let _ = self.store.ensure_prekeys(10, 50);
            } else {
                self.store.insert_message(&chat_bare, &stored, true)?;
            }

            self.emit(ClientEvent::MessageReceived(UiMessage::from(stored)));
            if let Ok(chats) = self.store.list_chats(100, false) {
                self.emit(ClientEvent::ChatListUpdated(chats));
            }
        }

        let receipt = build_receipt_node(&from_jid, &msg_id, None, participant_jid.as_ref());
        transport.send_node(&receipt).await?;
        Ok(())
    }

    fn decrypt_pkmsg(
        &self,
        signal_id: &wa_crypto::IdentityKeyPair,
        _sender_bare: &str,
        _device_id: u16,
        ct_bytes: &[u8],
    ) -> Result<DecryptOutcome, ClientError> {
        let spk = self
            .store
            .load_latest_signed_prekey()?
            .ok_or_else(|| ClientError::Storage("missing signed prekey".into()))?;
        let proto_slice = if ct_bytes.len() > 1 && (ct_bytes[0] >> 4) == 3 {
            &ct_bytes[1..]
        } else {
            ct_bytes
        };
        let pk_msg = wa_proto::e2e::PreKeySignalMessage::decode(proto_slice)
            .map_err(|e| ClientError::Crypto(e.to_string()))?;
        let opk = match pk_msg.pre_key_id {
            Some(id) => self.store.load_prekey(id)?,
            None => None,
        };
        let (sess, pt, used_opk) =
            SessionState::accept_x3dh_and_decrypt(signal_id, &spk, opk.as_ref(), ct_bytes)?;
        Ok((pt, Some((sess, used_opk))))
    }

    fn decrypt_whisper(
        &self,
        signal_id: &wa_crypto::IdentityKeyPair,
        sender_bare: &str,
        device_id: u16,
        ct_bytes: &[u8],
    ) -> Result<DecryptOutcome, ClientError> {
        let mut sess = self
            .store
            .load_session(sender_bare, device_id)?
            .ok_or_else(|| ClientError::MissingSession(sender_bare.to_string()))?;
        let pt = sess.decrypt(&signal_id.dh.public, ct_bytes)?;
        Ok((pt, Some((sess, None))))
    }

    fn decrypt_skmsg(
        &self,
        group_bare: &str,
        sender_bare: &str,
        ct_bytes: &[u8],
    ) -> Result<DecryptOutcome, ClientError> {
        let mut sk = self
            .store
            .load_sender_key(group_bare, sender_bare)?
            .ok_or_else(|| ClientError::MissingSession(format!("{group_bare}/{sender_bare}")))?;
        let pt = sk.decrypt(ct_bytes)?;
        self.store.save_sender_key(group_bare, sender_bare, &sk)?;
        Ok((pt, None))
    }

    fn handle_protocol_message(&self, proto: &ProtocolMessage) -> Result<(), ClientError> {
        if let Some(share) = &proto.app_state_sync_key_share {
            for k in &share.keys {
                if let (Some(id), Some(data)) = (&k.key_id, &k.key_data)
                    && let Some(raw) = &data.key_data
                {
                    self.store.save_app_state_key(
                        id,
                        raw,
                        data.timestamp.unwrap_or_else(|| chrono::Utc::now().timestamp()),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn handle_ack(&self, node: &Node) -> Result<(), ClientError> {
        if let Some(id) = node.get_attr_str("id") {
            let class = node.get_attr_str("class").unwrap_or_default();
            if class == "message" {
                self.store.update_message_status(&id, MessageStatus::ServerAck)?;
                self.emit(ClientEvent::MessageAckUpdated {
                    msg_id: id,
                    status: MessageStatus::ServerAck,
                });
            }
        }
        Ok(())
    }

    fn handle_receipt(&self, node: &Node) -> Result<(), ClientError> {
        if let Some(id) = node.get_attr_str("id") {
            let rtype = node.get_attr_str("type").unwrap_or_default();
            let status = match rtype.as_str() {
                "read" | "read-self" => MessageStatus::Read,
                _ => MessageStatus::Delivered,
            };
            self.store.update_message_status(&id, status)?;
            self.emit(ClientEvent::MessageAckUpdated { msg_id: id, status });
        }
        Ok(())
    }

    fn handle_notification(&self, node: &Node) -> Result<(), ClientError> {
        if let Some(sync_node) = node.find_child("sync") {
            for col in sync_node.children_nodes() {
                if col.tag == "collection" {
                    let name = col.get_attr_str("name").unwrap_or_else(|| "regular".into());
                    for patch_node in col.children_nodes() {
                        if patch_node.tag == "patch"
                            && let Some(bytes) = patch_node.content_bytes()
                            && let Ok(patch) = SyncdPatch::decode(bytes)
                        {
                            let _ = apply_syncd_patch(&self.store, &name, &patch);
                        }
                    }
                }
            }
            if let Ok(chats) = self.store.list_chats(100, false) {
                self.emit(ClientEvent::ChatListUpdated(chats));
            }
        }
        Ok(())
    }
}

fn extract_ui_content(
    msg_id: &str,
    e2e: &E2eMessage,
) -> (String, Option<String>, Option<String>, Option<String>) {
    if let Some(conv) = &e2e.conversation {
        return ("text".to_string(), Some(conv.clone()), None, None);
    }
    if let Some(ext) = &e2e.extended_text_message {
        let reply_to = ext.context_info.as_ref().and_then(|c| c.stanza_id.clone());
        return ("text".to_string(), ext.text.clone(), reply_to, None);
    }
    if let Some(img) = &e2e.image_message {
        let spec = MediaDownloadSpec {
            msg_id: msg_id.to_string(),
            url: img.url.clone().unwrap_or_default(),
            media_key: img.media_key.as_ref().map(|b| b.to_vec()).unwrap_or_default(),
            media_type: "image".to_string(),
            file_sha256: img.file_sha256.as_ref().map(|b| b.to_vec()),
            mime: img.mimetype.clone(),
            file_name: None,
        };
        let meta = serde_json::to_string(&spec).ok();
        let caption = img.caption.clone().or_else(|| Some("[Gambar]".to_string()));
        return ("image".to_string(), caption, None, meta);
    }
    if let Some(doc) = &e2e.document_message {
        let spec = MediaDownloadSpec {
            msg_id: msg_id.to_string(),
            url: doc.url.clone().unwrap_or_default(),
            media_key: doc.media_key.as_ref().map(|b| b.to_vec()).unwrap_or_default(),
            media_type: "document".to_string(),
            file_sha256: doc.file_sha256.as_ref().map(|b| b.to_vec()),
            mime: doc.mimetype.clone(),
            file_name: doc.file_name.clone(),
        };
        let meta = serde_json::to_string(&spec).ok();
        let label = doc
            .file_name
            .clone()
            .map(|n| format!("[Dokumen: {n}]"))
            .or_else(|| doc.caption.clone())
            .or_else(|| Some("[Dokumen]".to_string()));
        return ("document".to_string(), label, None, meta);
    }
    if let Some(aud) = &e2e.audio_message {
        let spec = MediaDownloadSpec {
            msg_id: msg_id.to_string(),
            url: aud.url.clone().unwrap_or_default(),
            media_key: aud.media_key.as_ref().map(|b| b.to_vec()).unwrap_or_default(),
            media_type: "audio".to_string(),
            file_sha256: aud.file_sha256.as_ref().map(|b| b.to_vec()),
            mime: aud.mimetype.clone(),
            file_name: None,
        };
        let meta = serde_json::to_string(&spec).ok();
        return ("audio".to_string(), Some("[Audio/VN]".to_string()), None, meta);
    }
    ("system".to_string(), None, None, None)
}

/// Exponential backoff with +/-20% jitter capped at `max_ms`.
pub fn compute_backoff_with_jitter(initial_ms: u64, max_ms: u64, attempt: u32) -> u64 {
    let shift = attempt.saturating_sub(1).min(10);
    let base = initial_ms.saturating_mul(1u64 << shift).min(max_ms);
    let jitter_span = (base / 5).max(1);
    let mut rng = rand::thread_rng();
    let offset = rng.gen_range(0..=jitter_span * 2);
    base.saturating_sub(jitter_span)
        .saturating_add(offset)
        .min(max_ms)
}
