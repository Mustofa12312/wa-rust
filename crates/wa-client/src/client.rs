use crate::error::ClientError;
use crate::media_client::{
    download_and_decrypt_media, upload_encrypted_media_to_mms, MediaDownloadSpec,
};
use crate::stanza::{
    build_active_iq, build_app_state_sync_iq, build_encrypted_message_stanza, build_group_info_iq,
    build_media_conn_iq, build_multi_prekey_query_iq, build_pair_success_ack,
    build_participants_message_stanza, build_participating_groups_iq, build_ping_iq, build_pong_iq,
    build_prekey_upload_iq, build_presence_available, build_profile_picture_iq, build_receipt_node,
    build_retry_receipt_node, build_usync_devices_iq, compute_phash, format_qr_payload,
    parse_group_info_response, parse_media_conn_response, parse_multi_prekey_bundle_response,
    parse_participating_groups_response, parse_profile_picture_response,
    parse_usync_devices_response,
};
use crate::sync::{
    apply_syncd_patch, extract_ui_content, process_app_state_sync_response,
    process_history_sync_notification,
};
use crate::transport::WaTransport;
use crate::types::{ClientCommand, ClientConfig, ClientEvent, ConnectionState, UiMessage};
use prost::Message as ProstMessage;
use rand::Rng;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{debug, info, warn};
use wa_binary::{Jid, Node};
use wa_crypto::{
    adv, pad_wa_message, unpad_wa_message, MediaType, PreKeyBundle, SenderKeyState, SessionState,
    SignalCiphertext,
};
use wa_proto::adv::{AdvEncryptionType, AdvSignedDeviceIdentityHmac};
use wa_proto::e2e::{
    AudioMessage, ContextInfo, DeviceSentMessage, DocumentMessage, ExtendedTextMessage,
    ImageMessage, Message as E2eMessage, ProtocolMessage, SenderKeyDistributionMessage,
};
use wa_proto::syncd::SyncdPatch;
use wa_store::{ensure_secure_dir, MessageStatus, StoredDeviceIdentity, StoredMessage, WaStore};

const BOUNDED_CHANNEL_CAPACITY: usize = 256;
const MAX_DECRYPT_RETRIES: u8 = 3;
const APP_STATE_COLLECTIONS: &[&str] = &[
    "critical_block",
    "critical_unblock_low",
    "regular_high",
    "regular_low",
    "regular",
];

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
    pending_app_state_iqs: HashSet<String>,
    pending_prekey_uploads: HashMap<String, u32>,
    pending_groups_iqs: HashSet<String>,
    pending_avatar_iqs: HashMap<String, String>,
    qr_refs: Vec<String>,
    qr_ref_index: usize,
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
            pending_app_state_iqs: HashSet::new(),
            pending_prekey_uploads: HashMap::new(),
            pending_groups_iqs: HashSet::new(),
            pending_avatar_iqs: HashMap::new(),
            qr_refs: Vec::new(),
            qr_ref_index: 0,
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
        if let Ok(chats) = self.store.list_chats(300, false) {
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
                        ConnectionState::Handshaking
                    } else {
                        ConnectionState::WaitingForQr
                    };
                    self.emit(ClientEvent::ConnectionStateChanged(init_state));

                    let outcome = self.run_connected_session(&mut transport).await;
                    transport.close().await;
                    self.pending_iqs.clear();
                    self.pending_app_state_iqs.clear();
                    self.pending_prekey_uploads.clear();
                    self.pending_groups_iqs.clear();
                    self.pending_avatar_iqs.clear();
                    self.qr_refs.clear();
                    self.qr_ref_index = 0;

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
        let mut qr_rotate = tokio::time::interval(Duration::from_secs(20));
        qr_rotate.tick().await;
        let mut qr_ticks_on_first = 0u8;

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
                _ = qr_rotate.tick(), if !self.qr_refs.is_empty() => {
                    if self.qr_ref_index == 0 && qr_ticks_on_first == 0 {
                        // Keep initial QR ref visible for ~40s before starting 20s rotations.
                        qr_ticks_on_first = 1;
                        continue;
                    }
                    self.qr_ref_index += 1;
                    if self.qr_ref_index < self.qr_refs.len() {
                        if let Ok(Some(identity)) = self.store.load_device_identity() {
                            let qr = format_qr_payload(&self.qr_refs[self.qr_ref_index], &identity);
                            info!("rotating QR code ref ({}/{})", self.qr_ref_index + 1, self.qr_refs.len());
                            self.emit(ClientEvent::QrCodeUpdated(qr));
                        }
                    } else {
                        info!("all QR refs expired, reconnecting for fresh QR");
                        self.qr_refs.clear();
                        return SessionLoopOutcome::ImmediateReconnect;
                    }
                }
                res = transport.recv_node() => {
                    match res {
                        Ok(Some(node)) => {
                            if let Some(outcome) = self.check_stream_error(&node) {
                                return outcome;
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

    fn check_stream_error(&self, node: &Node) -> Option<SessionLoopOutcome> {
        if node.tag != "stream:error" {
            return None;
        }
        let code = node.get_attr_str("code").unwrap_or_default();
        let children: Vec<&str> = node.children_nodes().iter().map(|c| c.tag.as_str()).collect();
        warn!("received stream:error code={code:?} attrs={:?} children={children:?}", node.attrs);
        if code == "515" {
            return Some(SessionLoopOutcome::ImmediateReconnect);
        }
        if code == "401" {
            self.emit(ClientEvent::Error(ClientError::Protocol(
                "device logged out (401)".into(),
            )));
            return Some(SessionLoopOutcome::Disconnect);
        }
        self.emit(ClientEvent::Error(ClientError::Protocol(format!(
            "stream:error ({code})"
        ))));
        Some(SessionLoopOutcome::ReconnectWithBackoff)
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
                if let Ok(chats) = self.store.list_chats(300, false) {
                    self.emit(ClientEvent::ChatListUpdated(chats));
                }
            }
            ClientCommand::MarkRead { chat_jid } => {
                let _ = self.store.mark_chat_read(&chat_jid);
                if let Ok(chats) = self.store.list_chats(300, false) {
                    self.emit(ClientEvent::ChatListUpdated(chats));
                }
            }
            ClientCommand::StartChat { jid, title } => {
                let bare = jid
                    .parse::<Jid>()
                    .map(|j| j.bare_string())
                    .unwrap_or(jid);
                let disp = title.unwrap_or_else(|| bare.clone());
                if let Err(e) = self.store.ensure_chat_exists(&bare, &disp) {
                    self.emit(ClientEvent::Error(e.into()));
                } else if let Ok(chats) = self.store.list_chats(300, false) {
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
            ClientCommand::SendText { .. } | ClientCommand::SendMedia { .. } => {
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
            ClientCommand::SendMedia {
                chat_jid,
                file_path,
                caption,
            } => {
                self.send_media_message(transport, &chat_jid, &file_path, caption.as_deref())
                    .await
            }
            ClientCommand::MarkRead { chat_jid } => {
                self.store.mark_chat_read(&chat_jid)?;
                if let Ok(chats) = self.store.list_chats(300, false) {
                    self.emit(ClientEvent::ChatListUpdated(chats));
                }
                Ok(())
            }
            ClientCommand::FetchAvatar { jid } => {
                self.request_avatar(transport, &jid).await;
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
                            if node.tag == "stream:error" {
                                let code = node.get_attr_str("code").unwrap_or_default();
                                return Err(ClientError::Protocol(format!("stream:error ({code}) during IQ")));
                            }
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

        self.encrypt_and_send_e2e_message(
            transport,
            &identity,
            &to_jid,
            proto_msg,
            &msg_id,
            "text",
            None,
            now,
            &stored,
        )
        .await
    }

    async fn send_media_message(
        &mut self,
        transport: &mut WaTransport,
        chat_jid_str: &str,
        file_path_str: &str,
        caption: Option<&str>,
    ) -> Result<(), ClientError> {
        let path = Path::new(file_path_str);
        if !path.is_file() {
            return Err(ClientError::Media(format!(
                "file not found: {}",
                path.display()
            )));
        }

        let to_jid: Jid = chat_jid_str.parse()?;
        let identity = self
            .store
            .load_device_identity()?
            .ok_or_else(|| ClientError::Storage("missing device identity".into()))?;
        let my_jid = identity
            .jid
            .clone()
            .unwrap_or_else(|| "me@s.whatsapp.net".to_string());

        let (media_type, mime, wa_media_label, ui_msg_type) = detect_media_kind(path);
        let iq_id = self.next_stanza_id();
        let mc_resp = self
            .send_iq_and_wait(transport, build_media_conn_iq(&iq_id))
            .await?;
        let (auth, hosts) = parse_media_conn_response(&mc_resp)?;

        let media_key: [u8; 32] = rand::random();
        let (hashes, url, direct_path) =
            upload_encrypted_media_to_mms(&self.http, &hosts[0], &auth, path, media_key, media_type)
                .await?;

        let now = chrono::Utc::now().timestamp();
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string();

        let (proto_msg, body_text) = match media_type {
            MediaType::Image => (
                E2eMessage {
                    image_message: Some(Box::new(ImageMessage {
                        url: Some(url),
                        mimetype: Some(mime.clone()),
                        caption: caption.map(str::to_string),
                        file_sha256: Some(hashes.file_sha256.to_vec().into()),
                        file_length: Some(hashes.plain_len),
                        media_key: Some(media_key.to_vec().into()),
                        file_enc_sha256: Some(hashes.file_enc_sha256.to_vec().into()),
                        direct_path: Some(direct_path),
                        media_key_timestamp: Some(now),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
                caption
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("[Gambar: {file_name}]")),
            ),
            MediaType::Audio => (
                E2eMessage {
                    audio_message: Some(Box::new(AudioMessage {
                        url: Some(url),
                        mimetype: Some(mime.clone()),
                        file_sha256: Some(hashes.file_sha256.to_vec().into()),
                        file_length: Some(hashes.plain_len),
                        media_key: Some(media_key.to_vec().into()),
                        file_enc_sha256: Some(hashes.file_enc_sha256.to_vec().into()),
                        direct_path: Some(direct_path),
                        media_key_timestamp: Some(now),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
                format!("[Audio: {file_name}]"),
            ),
            _ => (
                E2eMessage {
                    document_message: Some(Box::new(DocumentMessage {
                        url: Some(url),
                        mimetype: Some(mime.clone()),
                        title: Some(file_name.clone()),
                        file_name: Some(file_name.clone()),
                        file_sha256: Some(hashes.file_sha256.to_vec().into()),
                        file_length: Some(hashes.plain_len),
                        media_key: Some(media_key.to_vec().into()),
                        file_enc_sha256: Some(hashes.file_enc_sha256.to_vec().into()),
                        direct_path: Some(direct_path),
                        media_key_timestamp: Some(now),
                        caption: caption.map(str::to_string),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
                format!("[Dokumen: {file_name}]"),
            ),
        };

        let msg_id = self.next_stanza_id();
        let stored = StoredMessage {
            id: msg_id.clone(),
            chat_jid: to_jid.bare_string(),
            sender_jid: my_jid,
            from_me: true,
            timestamp: now,
            seq: self.msg_counter.load(Ordering::Relaxed) as i64,
            msg_type: ui_msg_type.to_string(),
            body_text: Some(body_text),
            reply_to_id: None,
            status: MessageStatus::Pending,
            raw_media_meta: None,
        };

        self.encrypt_and_send_e2e_message(
            transport,
            &identity,
            &to_jid,
            proto_msg,
            &msg_id,
            "media",
            Some(wa_media_label),
            now,
            &stored,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn encrypt_and_send_e2e_message(
        &mut self,
        transport: &mut WaTransport,
        identity: &StoredDeviceIdentity,
        to_jid: &Jid,
        proto_msg: E2eMessage,
        msg_id: &str,
        stanza_type: &str,
        media_type: Option<&str>,
        timestamp: i64,
        stored: &StoredMessage,
    ) -> Result<(), ClientError> {
        let my_jid: Jid = identity
            .jid
            .as_deref()
            .unwrap_or("me@s.whatsapp.net")
            .parse()
            .unwrap_or_else(|_| Jid::user("me"));
        let my_bare = my_jid.bare_string();

        if to_jid.is_group() {
            let group_bare = to_jid.bare_string();
            let mut chat_title = group_bare.clone();
            let mut group_members = Vec::new();
            if self.config.use_usync {
                let iq_id = self.next_stanza_id();
                if let Ok(resp) = self
                    .send_iq_and_wait(transport, build_group_info_iq(&iq_id, to_jid))
                    .await
                    && let Ok((subj, members)) = parse_group_info_response(&resp)
                {
                    if let Some(s) = subj {
                        chat_title = s;
                    }
                    group_members = members;
                }
            }

            let mut sk = self
                .store
                .load_sender_key(&group_bare, &my_bare)?
                .unwrap_or_else(|| SenderKeyState::generate(rand::random::<u32>()));

            let mut participant_encs = Vec::new();
            let mut has_pkmsg = false;
            let mut distributed_targets = Vec::new();

            if !group_members.is_empty() {
                let devices = self.resolve_device_targets(transport, &group_members, &my_jid).await;
                let pending_devs: Vec<Jid> = devices
                    .into_iter()
                    .filter(|d| {
                        !self
                            .store
                            .is_sender_key_distributed(
                                &group_bare,
                                &my_bare,
                                &d.bare_string(),
                                d.device,
                                sk.key_id,
                            )
                            .unwrap_or(false)
                    })
                    .collect();

                if !pending_devs.is_empty() {
                    let dist_proto = E2eMessage {
                        sender_key_distribution_message: Some(SenderKeyDistributionMessage {
                            group_id: Some(group_bare.clone()),
                            axolotl_sender_key_distribution_message: Some(
                                sk.to_distribution_bytes().into(),
                            ),
                        }),
                        ..Default::default()
                    };
                    let dist_plain = pad_wa_message(&dist_proto.encode_to_vec());
                    let bundles = self
                        .fetch_missing_prekey_bundles(transport, &pending_devs)
                        .await?;
                    for dev in pending_devs {
                        if let Ok((enc_type, ct, sess)) =
                            self.encrypt_for_target_device(identity, &dev, &dist_plain, &bundles)
                        {
                            if enc_type == "pkmsg" {
                                has_pkmsg = true;
                            }
                            self.store
                                .save_session(&dev.bare_string(), dev.device, &sess)?;
                            participant_encs.push((dev.clone(), enc_type, ct));
                            distributed_targets.push(dev);
                        }
                    }
                }
            }

            let plaintext = pad_wa_message(&proto_msg.encode_to_vec());
            let sk_ct = sk.encrypt(&plaintext)?;
            self.store.save_sender_key(&group_bare, &my_bare, &sk)?;
            self.store.insert_message(&chat_title, stored, false)?;

            let stanza = if participant_encs.is_empty() {
                build_encrypted_message_stanza(msg_id, to_jid, "skmsg", sk_ct, timestamp, media_type)
            } else {
                let dev_id_blob = if has_pkmsg {
                    identity.adv_signed_identity_blob.clone()
                } else {
                    None
                };
                build_participants_message_stanza(
                    msg_id,
                    to_jid,
                    stanza_type,
                    timestamp,
                    participant_encs,
                    Some(sk_ct),
                    media_type,
                    dev_id_blob,
                    None,
                )
            };
            transport.send_node(&stanza).await?;

            for dev in distributed_targets {
                let _ = self.store.mark_sender_key_distributed(
                    &group_bare,
                    &my_bare,
                    &dev.bare_string(),
                    dev.device,
                    sk.key_id,
                );
            }
        } else {
            let targets = if self.config.use_usync {
                let mut query_users = vec![to_jid.to_bare()];
                if my_bare != to_jid.bare_string() {
                    query_users.push(my_jid.to_bare());
                }
                let devs = self
                    .resolve_device_targets(transport, &query_users, &my_jid)
                    .await;
                if devs.is_empty() {
                    vec![to_jid.clone()]
                } else {
                    devs
                }
            } else {
                vec![to_jid.clone()]
            };

            let bundles = self
                .fetch_missing_prekey_bundles(transport, &targets)
                .await?;
            let phash = compute_phash(&targets);
            let bare = to_jid.bare_string();

            if targets.len() == 1 && !self.config.use_usync {
                let dev = &targets[0];
                let pt = pad_wa_message(&proto_msg.encode_to_vec());
                let (etype, cbytes, session) =
                    self.encrypt_for_target_device(identity, dev, &pt, &bundles)?;
                self.store
                    .commit_outgoing_signal_message(&bare, dev.device, &session, &bare, stored)?;
                let stanza = build_encrypted_message_stanza(
                    msg_id,
                    to_jid,
                    etype,
                    cbytes,
                    timestamp,
                    media_type,
                );
                transport.send_node(&stanza).await?;
            } else {
                let mut participant_encs = Vec::new();
                let mut has_pkmsg = false;
                for dev in &targets {
                    let is_own_device = dev.bare_string() == my_bare;
                    let payload_proto = if is_own_device {
                        E2eMessage {
                            device_sent_message: Some(Box::new(DeviceSentMessage {
                                destination_jid: Some(bare.clone()),
                                message: Some(Box::new(proto_msg.clone())),
                                phash: Some(phash.clone()),
                            })),
                            ..Default::default()
                        }
                    } else {
                        proto_msg.clone()
                    };
                    let pt = pad_wa_message(&payload_proto.encode_to_vec());
                    match self.encrypt_for_target_device(identity, dev, &pt, &bundles) {
                        Ok((etype, ct, session)) => {
                            if etype == "pkmsg" {
                                has_pkmsg = true;
                            }
                            self.store
                                .save_session(&dev.bare_string(), dev.device, &session)?;
                            participant_encs.push((dev.clone(), etype, ct));
                        }
                        Err(e) => {
                            warn!("skipping device {} due to encrypt error: {e}", dev);
                        }
                    }
                }
                if participant_encs.is_empty() {
                    return Err(ClientError::Protocol(format!(
                        "no encryptable devices found for {bare}"
                    )));
                }
                self.store.insert_message(&bare, stored, false)?;
                let dev_id_blob = if has_pkmsg {
                    identity.adv_signed_identity_blob.clone()
                } else {
                    None
                };
                let stanza = build_participants_message_stanza(
                    msg_id,
                    &to_jid.to_bare(),
                    stanza_type,
                    timestamp,
                    participant_encs,
                    None,
                    media_type,
                    dev_id_blob,
                    Some(&phash),
                );
                transport.send_node(&stanza).await?;
            }
        }

        self.emit(ClientEvent::MessageReceived(UiMessage::from(stored.clone())));
        if let Ok(chats) = self.store.list_chats(300, false) {
            self.emit(ClientEvent::ChatListUpdated(chats));
        }
        Ok(())
    }

    async fn resolve_device_targets(
        &mut self,
        transport: &mut WaTransport,
        users: &[Jid],
        my_jid: &Jid,
    ) -> Vec<Jid> {
        if !self.config.use_usync || users.is_empty() {
            return Vec::new();
        }
        let iq_id = self.next_stanza_id();
        let sid = self.next_stanza_id();
        let iq = build_usync_devices_iq(&iq_id, &sid, users);
        match self.send_iq_and_wait(transport, iq).await {
            Ok(resp) => match parse_usync_devices_response(&resp) {
                Ok(devs) => devs
                    .into_iter()
                    .filter(|d| !(d.user == my_jid.user && d.device == my_jid.device))
                    .collect(),
                Err(e) => {
                    warn!("usync parse failed: {e}");
                    Vec::new()
                }
            },
            Err(e) => {
                warn!("usync query failed: {e}");
                Vec::new()
            }
        }
    }

    async fn fetch_missing_prekey_bundles(
        &mut self,
        transport: &mut WaTransport,
        targets: &[Jid],
    ) -> Result<HashMap<String, PreKeyBundle>, ClientError> {
        let mut missing = Vec::new();
        for dev in targets {
            if self
                .store
                .load_session(&dev.bare_string(), dev.device)?
                .is_none()
            {
                missing.push(dev.clone());
            }
        }
        let mut map = HashMap::new();
        if missing.is_empty() {
            return Ok(map);
        }
        let iq_id = self.next_stanza_id();
        let iq = build_multi_prekey_query_iq(&iq_id, &missing);
        let resp = self.send_iq_and_wait(transport, iq).await?;
        for (jid, bundle) in parse_multi_prekey_bundle_response(&resp)? {
            map.insert(jid.to_string(), bundle);
        }
        Ok(map)
    }

    fn encrypt_for_target_device(
        &self,
        identity: &StoredDeviceIdentity,
        dev: &Jid,
        padded_plaintext: &[u8],
        fetched_bundles: &HashMap<String, PreKeyBundle>,
    ) -> Result<(&'static str, Vec<u8>, SessionState), ClientError> {
        let bare = dev.bare_string();
        let (session, ct) = if let Some(mut existing) = self.store.load_session(&bare, dev.device)? {
            let ct = existing.encrypt(&identity.identity_dh_pub, padded_plaintext)?;
            (existing, ct)
        } else {
            let bundle = fetched_bundles
                .get(&dev.to_string())
                .or_else(|| fetched_bundles.get(&bare))
                .ok_or_else(|| {
                    ClientError::Protocol(format!("missing prekey bundle for {dev}"))
                })?;
            let signal_id = identity.to_signal_identity();
            SessionState::initiate_x3dh_and_encrypt(&signal_id, bundle, padded_plaintext)?
        };
        let (etype, cbytes) = match ct {
            SignalCiphertext::PreKey(b) => ("pkmsg", b),
            SignalCiphertext::Whisper(b) => ("msg", b),
        };
        Ok((etype, cbytes, session))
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
        self.pending_prekey_uploads.insert(iq_id, max_id);
        transport.send_node(&iq).await?;
        info!("sent {} prekeys to WhatsApp server", prekeys.len());
        Ok(())
    }

    async fn trigger_app_state_sync(&mut self, transport: &mut WaTransport) {
        if !self.config.use_usync {
            return;
        }
        for &col in APP_STATE_COLLECTIONS {
            let ver = self
                .store
                .load_app_state_version(col)
                .ok()
                .flatten()
                .map(|v| v.version)
                .unwrap_or(0);
            let iq_id = self.next_stanza_id();
            self.pending_app_state_iqs.insert(iq_id.clone());
            let iq = build_app_state_sync_iq(&iq_id, col, ver, ver == 0);
            if let Err(e) = transport.send_node(&iq).await {
                warn!("failed sending app state sync IQ for {col}: {e}");
                self.pending_app_state_iqs.remove(&iq_id);
            }
        }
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
                info!("login <success/> received");
                self.emit(ClientEvent::ConnectionStateChanged(ConnectionState::Connected));
                if self.config.use_usync {
                    let active_id = self.next_stanza_id();
                    let _ = transport.send_node(&build_active_iq(&active_id)).await;
                    let _ = transport
                        .send_node(&build_presence_available(&self.config.push_name))
                        .await;
                    let grp_id = self.next_stanza_id();
                    self.pending_groups_iqs.insert(grp_id.clone());
                    let _ = transport
                        .send_node(&build_participating_groups_iq(&grp_id))
                        .await;
                }
                if let Err(e) = self.upload_unuploaded_prekeys(transport).await {
                    warn!("failed to upload prekeys after connect: {e}");
                }
            }
            "failure" => {
                let reason = node.get_attr_str("reason").unwrap_or_default();
                warn!("login <failure> reason={reason:?} attrs={:?}", node.attrs);
                self.emit(ClientEvent::Error(ClientError::Protocol(format!(
                    "login failure ({reason})"
                ))));
            }
            "message" => self.handle_incoming_message(transport, &node).await?,
            "ack" => self.handle_ack(&node)?,
            "receipt" => self.handle_receipt(&node)?,
            "notification" => {
                info!(
                    "received <notification type={:?} from={:?}>",
                    node.get_attr_str("type"),
                    node.get_attr_str("from")
                );
                self.handle_notification(transport, &node).await?;
            }
            "ib" => {
                let tags: Vec<&str> = node.children_nodes().iter().map(|c| c.tag.as_str()).collect();
                info!("received <ib> children={tags:?}");
                if let Some(off) = node.find_child("offline") {
                    info!("offline sync completed: count={:?}", off.get_attr_str("count"));
                }
            }
            other => {
                info!("unhandled stanza <{other}> attrs={:?}", node.attrs);
            }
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

        if let Some(max_id) = self.pending_prekey_uploads.remove(&iq_id) {
            if iq_type == "result" {
                self.store.mark_prekeys_uploaded(max_id)?;
                info!("confirmed prekey upload up to id {max_id}");
            } else {
                warn!("server rejected prekey upload: {iq_type}");
            }
            return Ok(());
        }

        if self.pending_groups_iqs.remove(&iq_id) {
            if iq_type == "result" {
                let groups = parse_participating_groups_response(&node);
                info!("fetched {} participating group(s)", groups.len());
                let sample_jids: Vec<String> = groups.iter().take(25).map(|(j, _)| j.clone()).collect();
                for (gjid, subj) in groups {
                    let _ = self.store.update_chat_history_meta(
                        &gjid,
                        Some(&subj),
                        None,
                        None,
                        None,
                        None,
                    );
                }
                if let Ok(chats) = self.store.list_chats(300, false) {
                    self.emit(ClientEvent::ChatListUpdated(chats));
                }
                for jid in sample_jids {
                    self.request_avatar(transport, &jid).await;
                }
            } else {
                warn!("participating groups IQ failed: {iq_type}");
            }
            return Ok(());
        }

        if let Some(target_jid) = self.pending_avatar_iqs.remove(&iq_id) {
            if iq_type == "result"
                && let Some(url) = parse_profile_picture_response(&node)
            {
                let http = self.http.clone();
                let media_dir = self.config.media_dir.clone();
                let tx = self.event_tx.clone();
                tokio::spawn(async move {
                    if let Ok(path) = download_avatar_file(&http, &media_dir, &target_jid, &url).await {
                        let _ = tx.send(ClientEvent::AvatarReady {
                            jid: target_jid,
                            path: path.to_string_lossy().to_string(),
                        });
                    }
                });
            }
            return Ok(());
        }

        if self.pending_app_state_iqs.remove(&iq_id) {
            if iq_type == "result" {
                let http = self.http.clone();
                let store = self.store.clone();
                let tx = self.event_tx.clone();
                tokio::spawn(async move {
                    match process_app_state_sync_response(&http, &store, &node).await {
                        Ok(n) if n > 0 => {
                            if let Ok(chats) = store.list_chats(100, false) {
                                let _ = tx.send(ClientEvent::ChatListUpdated(chats));
                            }
                        }
                        Err(e) => warn!("app state sync parse failed: {e}"),
                        _ => {}
                    }
                });
            }
            return Ok(());
        }

        if let Some(pair) = node.find_child("pair-device") {
            let refs: Vec<String> = pair
                .children_nodes()
                .iter()
                .filter(|n| n.tag == "ref")
                .filter_map(|n| n.content_bytes())
                .map(|b| String::from_utf8_lossy(b).to_string())
                .collect();
            info!("received <pair-device> with {} ref token(s)", refs.len());
            if let Some(first_ref) = refs.first() {
                if let Some(identity) = self.store.load_device_identity()? {
                    let qr = format_qr_payload(first_ref, &identity);
                    self.qr_refs = refs;
                    self.qr_ref_index = 0;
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
        self.qr_refs.clear();
        info!("received <pair-success> iq_id={iq_id}");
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
        info!("pair-success device_jid={device_jid} lid={device_lid:?}");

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
        let is_hosted = details.account_type == Some(AdvEncryptionType::Hosted as i32)
            || hmac_msg.account_type == Some(AdvEncryptionType::Hosted as i32)
            || details.device_type == Some(AdvEncryptionType::Hosted as i32);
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

        let enc_nodes: Vec<&Node> = node
            .children_nodes()
            .iter()
            .filter(|n| n.tag == "enc")
            .collect();
        info!(
            "received <message id={msg_id} from={from_jid} enc_count={}>",
            enc_nodes.len()
        );
        if enc_nodes.is_empty() {
            return Ok(());
        }
        let mut sorted_enc = enc_nodes;
        // Process pkmsg/msg before skmsg when a group message bundles sender key distribution + payload.
        sorted_enc.sort_by_key(|n| match n.get_attr_str("type").as_deref() {
            Some("pkmsg") => 0,
            Some("msg") => 1,
            _ => 2,
        });
        let enc_nodes = sorted_enc;

        let identity = self
            .store
            .load_device_identity()?
            .ok_or_else(|| ClientError::Storage("missing device identity".into()))?;
        let signal_id = identity.to_signal_identity();
        let chat_bare = from_jid.bare_string();
        let sender_bare = sender_jid.bare_string();
        let my_bare = identity
            .jid
            .as_deref()
            .and_then(|s| s.parse::<Jid>().ok())
            .map(|j| j.bare_string());
        let my_lid_bare = identity
            .lid
            .as_deref()
            .and_then(|s| s.parse::<Jid>().ok())
            .map(|j| j.bare_string());

        let mut any_from_me = false;
        let mut need_app_state_sync = false;

        for enc_node in enc_nodes {
            let enc_type = enc_node.get_attr_str("type").unwrap_or_default();
            let ct_bytes = enc_node
                .content_bytes()
                .ok_or_else(|| ClientError::Protocol("enc node missing ciphertext".into()))?;

            let decrypt_res = match enc_type.as_str() {
                "pkmsg" => self.decrypt_pkmsg(&signal_id, &sender_bare, sender_jid.device, ct_bytes),
                "msg" => self.decrypt_whisper(&signal_id, &sender_bare, sender_jid.device, ct_bytes),
                "skmsg" => self.decrypt_skmsg(&chat_bare, &sender_bare, ct_bytes),
                other => Err(ClientError::Protocol(format!(
                    "unsupported enc type: {other}"
                ))),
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
                        let retry = build_retry_receipt_node(
                            &from_jid,
                            &msg_id,
                            *count,
                            identity.registration_id,
                        );
                        let _ = transport.send_node(&retry).await;
                    }
                    return Err(e);
                }
            };

            // Always persist Signal ratchet state even if payload has no UI message (e.g. SKDM / ProtocolMessage).
            if let Some((ref sess, used_opk)) = session_update {
                self.store
                    .save_session(&sender_bare, sender_jid.device, sess)?;
                if let Some(pk_id) = used_opk {
                    let _ = self.store.delete_prekey(pk_id);
                    let _ = self.store.ensure_prekeys(10, 50);
                }
            }

            let unpadded = unpad_wa_message(&raw_plaintext);
            let e2e =
                E2eMessage::decode(unpadded).map_err(|e| ClientError::Protocol(e.to_string()))?;

            if let Some(sk_dist) = &e2e.sender_key_distribution_message
                && let (Some(gid), Some(dist_bytes)) = (
                    &sk_dist.group_id,
                    &sk_dist.axolotl_sender_key_distribution_message,
                )
                && let Ok(sk_state) = SenderKeyState::from_distribution_bytes(dist_bytes)
            {
                let _ = self.store.save_sender_key(gid, &sender_bare, &sk_state);
            }

            if let Some(proto_msg) = &e2e.protocol_message
                && self.handle_protocol_message(proto_msg)?
            {
                need_app_state_sync = true;
            }

            let (effective_chat_bare, effective_from_me, is_dsm_echo, effective_e2e) =
                if let Some(dsm) = &e2e.device_sent_message
                    && let Some(inner) = &dsm.message
                {
                    let dest_bare = dsm
                        .destination_jid
                        .as_deref()
                        .and_then(|s| s.parse::<Jid>().ok())
                        .map(|j| j.bare_string())
                        .unwrap_or_else(|| chat_bare.clone());
                    (dest_bare, true, true, inner.as_ref())
                } else {
                    let is_self = my_bare.as_deref() == Some(sender_bare.as_str())
                        || my_lid_bare.as_deref() == Some(sender_bare.as_str());
                    (chat_bare.clone(), is_self, is_self && e2e.protocol_message.is_none(), &e2e)
                };
            if is_dsm_echo {
                any_from_me = true;
            }

            let (msg_type, body_text, reply_to_id, raw_media_meta) =
                extract_ui_content(&msg_id, effective_e2e);

            if body_text.is_some() || raw_media_meta.is_some() {
                let stored = StoredMessage {
                    id: msg_id.clone(),
                    chat_jid: effective_chat_bare.clone(),
                    sender_jid: sender_bare.clone(),
                    from_me: effective_from_me,
                    timestamp,
                    seq: self.msg_counter.fetch_add(1, Ordering::Relaxed) as i64,
                    msg_type,
                    body_text,
                    reply_to_id,
                    status: MessageStatus::Delivered,
                    raw_media_meta,
                };

                self.store
                    .insert_message(&effective_chat_bare, &stored, !effective_from_me)?;
                self.emit(ClientEvent::MessageReceived(UiMessage::from(stored)));
                if let Ok(chats) = self.store.list_chats(300, false) {
                    self.emit(ClientEvent::ChatListUpdated(chats));
                }
            }
        }

        let receipt_type = if any_from_me { Some("sender") } else { None };
        let receipt =
            build_receipt_node(&from_jid, &msg_id, receipt_type, participant_jid.as_ref());
        transport.send_node(&receipt).await?;

        if need_app_state_sync {
            self.trigger_app_state_sync(transport).await;
        }
        Ok(())
    }

    async fn request_avatar(&mut self, transport: &mut WaTransport, jid_str: &str) {
        let Ok(jid) = jid_str.parse::<Jid>() else {
            return;
        };
        let bare = jid.bare_string();
        let cached = avatar_cache_path(&self.config.media_dir, &bare);
        if cached.exists()
            && let Ok(meta) = std::fs::metadata(&cached)
            && let Ok(modified) = meta.modified()
            && modified
                .elapsed()
                .is_ok_and(|age| age < Duration::from_secs(6 * 3600))
        {
            self.emit(ClientEvent::AvatarReady {
                jid: bare,
                path: cached.to_string_lossy().to_string(),
            });
            return;
        }
        if self.pending_avatar_iqs.values().any(|v| v == &bare) {
            return;
        }
        let iq_id = self.next_stanza_id();
        self.pending_avatar_iqs.insert(iq_id.clone(), bare);
        let iq = build_profile_picture_iq(&iq_id, &jid);
        let _ = transport.send_node(&iq).await;
    }

    fn decrypt_pkmsg(
        &self,
        signal_id: &wa_crypto::IdentityKeyPair,
        sender_bare: &str,
        device_id: u16,
        ct_bytes: &[u8],
    ) -> Result<DecryptOutcome, ClientError> {
        let proto_slice = if ct_bytes.len() > 1 && (ct_bytes[0] >> 4) == 3 {
            &ct_bytes[1..]
        } else {
            ct_bytes
        };
        let pk_msg = wa_proto::e2e::PreKeySignalMessage::decode(proto_slice)
            .map_err(|e| ClientError::Crypto(e.to_string()))?;

        // Standard libsignal behavior: when a sender transmits a burst of concurrent `pkmsg`
        // stanzas sharing the same base_key before receiving an ACK, the first `pkmsg` creates
        // the session and consumes the one-time prekey; subsequent `pkmsg`s must decrypt their
        // inner Whisper message using that existing session rather than re-running X3DH without OPK.
        if let Some(inner) = pk_msg.message.as_ref()
            && let Some(mut existing) = self.store.load_session(sender_bare, device_id)?
            && let Ok(pt) = existing.decrypt(&signal_id.dh.public, inner)
        {
            return Ok((pt, Some((existing, None))));
        }

        let spk = match pk_msg.signed_pre_key_id {
            Some(id) => self
                .store
                .load_signed_prekey(id)?
                .or(self.store.load_latest_signed_prekey()?),
            None => self.store.load_latest_signed_prekey()?,
        }
        .ok_or_else(|| ClientError::Storage("missing signed prekey".into()))?;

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

    fn handle_protocol_message(&self, proto: &ProtocolMessage) -> Result<bool, ClientError> {
        let mut got_app_state_keys = false;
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
                    got_app_state_keys = true;
                }
            }
        }

        if let Some(hs_notif) = proto.history_sync_notification.clone() {
            let http = self.http.clone();
            let store = self.store.clone();
            let tx = self.event_tx.clone();
            tokio::spawn(async move {
                match process_history_sync_notification(&http, &store, &hs_notif).await {
                    Ok(count) => {
                        info!("history sync imported {count} messages");
                        if let Ok(chats) = store.list_chats(100, false) {
                            let _ = tx.send(ClientEvent::ChatListUpdated(chats));
                        }
                    }
                    Err(e) => warn!("history sync failed: {e}"),
                }
            });
        }
        Ok(got_app_state_keys)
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

    async fn handle_notification(
        &mut self,
        transport: &mut WaTransport,
        node: &Node,
    ) -> Result<(), ClientError> {
        if let Some(sync_node) = node.find_child("sync") {
            let mut needs_iq_collections = Vec::new();
            for col in sync_node.children_nodes() {
                if col.tag == "collection" {
                    let name = col.get_attr_str("name").unwrap_or_else(|| "regular".into());
                    let mut had_inline_patch = false;
                    for patch_node in col.children_nodes() {
                        if patch_node.tag == "patch"
                            && let Some(bytes) = patch_node.content_bytes()
                            && let Ok(patch) = SyncdPatch::decode(bytes)
                        {
                            had_inline_patch = true;
                            let _ = apply_syncd_patch(&self.store, &name, &patch);
                        }
                    }
                    if !had_inline_patch {
                        needs_iq_collections.push(name);
                    }
                }
            }
            if let Ok(chats) = self.store.list_chats(100, false) {
                self.emit(ClientEvent::ChatListUpdated(chats));
            }
            if self.config.use_usync {
                for col_name in needs_iq_collections {
                    let ver = self
                        .store
                        .load_app_state_version(&col_name)
                        .ok()
                        .flatten()
                        .map(|v| v.version)
                        .unwrap_or(0);
                    let iq_id = self.next_stanza_id();
                    self.pending_app_state_iqs.insert(iq_id.clone());
                    let iq = build_app_state_sync_iq(&iq_id, &col_name, ver, ver == 0);
                    let _ = transport.send_node(&iq).await;
                }
            }
        }
        Ok(())
    }
}

fn detect_media_kind(path: &Path) -> (MediaType, String, &'static str, &'static str) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => (MediaType::Image, "image/png".into(), "image", "image"),
        "jpg" | "jpeg" => (MediaType::Image, "image/jpeg".into(), "image", "image"),
        "webp" => (MediaType::Image, "image/webp".into(), "image", "image"),
        "ogg" | "opus" => (MediaType::Audio, "audio/ogg; codecs=opus".into(), "audio", "audio"),
        "mp3" => (MediaType::Audio, "audio/mpeg".into(), "audio", "audio"),
        "m4a" => (MediaType::Audio, "audio/mp4".into(), "audio", "audio"),
        "pdf" => (MediaType::Document, "application/pdf".into(), "document", "document"),
        _ => (MediaType::Document, "application/octet-stream".into(), "document", "document"),
    }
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

fn avatar_cache_path(media_dir: &Path, bare_jid: &str) -> std::path::PathBuf {
    let safe: String = bare_jid
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    media_dir.join("avatars").join(format!("{safe}.jpg"))
}

async fn download_avatar_file(
    http: &reqwest::Client,
    media_dir: &Path,
    bare_jid: &str,
    url: &str,
) -> Result<std::path::PathBuf, ClientError> {
    let dir = media_dir.join("avatars");
    ensure_secure_dir(&dir)?;
    let final_path = avatar_cache_path(media_dir, bare_jid);
    let tmp_path = dir.join(format!(
        ".{}.tmp",
        final_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("avatar")
    ));
    let bytes = http
        .get(url)
        .send()
        .await
        .map_err(|e| ClientError::Media(e.to_string()))?
        .error_for_status()
        .map_err(|e| ClientError::Media(e.to_string()))?
        .bytes()
        .await
        .map_err(|e| ClientError::Media(e.to_string()))?;
    tokio::fs::write(&tmp_path, &bytes)
        .await
        .map_err(|e| ClientError::Media(e.to_string()))?;
    tokio::fs::rename(&tmp_path, &final_path)
        .await
        .map_err(|e| ClientError::Media(e.to_string()))?;
    Ok(final_path)
}
