use crate::error::ClientError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use wa_store::{ChatSummary, MessageCursor, MessageStatus, StoredMessage};

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub ws_url: String,
    pub origin: String,
    pub push_name: String,
    pub db_path: PathBuf,
    pub media_dir: PathBuf,
    pub keepalive_interval_secs: u64,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub page_size: usize,
    pub verify_noise_cert: bool,
    pub use_usync: bool,
}

impl ClientConfig {
    pub fn with_data_dir(data_dir: PathBuf) -> Self {
        Self {
            ws_url: wa_binary::DEFAULT_PROTOCOL_CONFIG.ws_url.to_string(),
            origin: wa_binary::DEFAULT_PROTOCOL_CONFIG.origin.to_string(),
            push_name: "wa-rust".to_string(),
            db_path: data_dir.join("wa.db"),
            media_dir: data_dir.join("media"),
            keepalive_interval_secs: 25,
            initial_backoff_ms: 1000,
            max_backoff_ms: 60_000,
            page_size: 40,
            verify_noise_cert: true,
            use_usync: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Handshaking,
    WaitingForQr,
    Connected,
    Reconnecting { attempt: u32, delay_ms: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiMessage {
    pub id: String,
    pub chat_jid: String,
    pub sender_jid: String,
    pub from_me: bool,
    pub timestamp: i64,
    pub seq: i64,
    pub msg_type: String,
    pub body: String,
    pub reply_to_id: Option<String>,
    pub status: MessageStatus,
    pub has_media: bool,
}

impl From<StoredMessage> for UiMessage {
    fn from(m: StoredMessage) -> Self {
        let has_media = m.raw_media_meta.is_some();
        let body = m
            .body_text
            .unwrap_or_else(|| format!("[{}]", m.msg_type));
        Self {
            id: m.id,
            chat_jid: m.chat_jid,
            sender_jid: m.sender_jid,
            from_me: m.from_me,
            timestamp: m.timestamp,
            seq: m.seq,
            msg_type: m.msg_type,
            body,
            reply_to_id: m.reply_to_id,
            status: m.status,
            has_media,
        }
    }
}

impl UiMessage {
    pub fn to_cursor(&self) -> MessageCursor {
        MessageCursor {
            timestamp: self.timestamp,
            seq: self.seq,
            id: self.id.clone(),
        }
    }
}

/// Commands sent from UI (`wa-ui`) to Core (`wa-client`) via bounded `mpsc::Sender`.
#[derive(Debug, Clone)]
pub enum ClientCommand {
    Connect,
    Disconnect,
    StartPairing,
    SendText {
        chat_jid: String,
        text: String,
        reply_to: Option<String>,
    },
    SendMedia {
        chat_jid: String,
        file_path: String,
        caption: Option<String>,
    },
    StartChat {
        jid: String,
        title: Option<String>,
    },
    FetchMessages {
        chat_jid: String,
        before_timestamp: Option<MessageCursor>,
        limit: usize,
    },
    RefreshChats,
    DownloadMedia {
        msg_id: String,
    },
    FetchAvatar {
        jid: String,
    },
    MarkRead {
        chat_jid: String,
    },
    SearchMessages {
        query: String,
        limit: usize,
    },
    Shutdown,
}

/// Events pushed from Core (`wa-client`) to UI (`wa-ui`) via `broadcast::Sender`.
#[derive(Debug, Clone)]
pub enum ClientEvent {
    ConnectionStateChanged(ConnectionState),
    QrCodeUpdated(String),
    Paired { jid: String, push_name: String },
    MessageReceived(UiMessage),
    MessagesPage {
        chat_jid: String,
        messages: Vec<UiMessage>,
        has_more: bool,
        prepended: bool,
    },
    MessageAckUpdated {
        msg_id: String,
        status: MessageStatus,
    },
    ChatListUpdated(Vec<ChatSummary>),
    MediaReady {
        msg_id: String,
        path: String,
    },
    AvatarReady {
        jid: String,
        path: String,
    },
    SearchResults {
        query: String,
        results: Vec<UiMessage>,
    },
    Error(ClientError),
}
