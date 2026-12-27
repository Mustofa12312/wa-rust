use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDeviceIdentity {
    pub noise_priv: Vec<u8>,
    pub noise_pub: Vec<u8>,
    pub identity_dh_priv: [u8; 32],
    pub identity_dh_pub: [u8; 32],
    pub identity_sig_priv: [u8; 32],
    pub identity_sig_pub: [u8; 32],
    pub registration_id: u32,
    pub adv_secret: [u8; 32],
    pub jid: Option<String>,
    pub push_name: String,
    pub adv_signed_identity_blob: Option<Vec<u8>>,
    pub paired_at: Option<i64>,
}

impl StoredDeviceIdentity {
    pub fn to_signal_identity(&self) -> wa_crypto::IdentityKeyPair {
        wa_crypto::IdentityKeyPair {
            dh: wa_crypto::CurveKeyPair {
                private: self.identity_dh_priv,
                public: self.identity_dh_pub,
            },
            signing_private: self.identity_sig_priv,
            signing_public: self.identity_sig_pub,
            registration_id: self.registration_id,
        }
    }

    pub fn is_paired(&self) -> bool {
        self.jid.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum MessageStatus {
    Error = 0,
    Pending = 1,
    ServerAck = 2,
    Delivered = 3,
    Read = 4,
}

impl MessageStatus {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Pending,
            2 => Self::ServerAck,
            3 => Self::Delivered,
            4 => Self::Read,
            _ => Self::Error,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatSummary {
    pub jid: String,
    pub title: String,
    pub unread_count: u32,
    pub last_msg_ts: i64,
    pub last_msg_preview: Option<String>,
    pub pinned: bool,
    pub archived: bool,
    pub muted_until: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessage {
    pub id: String,
    pub chat_jid: String,
    pub sender_jid: String,
    pub from_me: bool,
    pub timestamp: i64,
    pub seq: i64,
    pub msg_type: String,
    pub body_text: Option<String>,
    pub reply_to_id: Option<String>,
    pub status: MessageStatus,
    pub raw_media_meta: Option<String>,
}

/// Composite cursor preventing duplicates/skips when multiple messages share the same timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageCursor {
    pub timestamp: i64,
    pub seq: i64,
    pub id: String,
}

impl StoredMessage {
    pub fn cursor(&self) -> MessageCursor {
        MessageCursor {
            timestamp: self.timestamp,
            seq: self.seq,
            id: self.id.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaMetaRecord {
    pub msg_id: String,
    pub local_path: Option<String>,
    pub mime: Option<String>,
    pub size: u64,
    pub downloaded_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRecord {
    pub jid: String,
    pub name: Option<String>,
    pub push_name: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppStateVersionRecord {
    pub collection: String,
    pub version: u64,
    pub lt_hash: [u8; 128],
}
