//! Isolated WhatsApp Multi-Device protocol version constants and Binary XML token dictionaries.
//!
//! Keeping protocol parameters and token tables in this dedicated module allows
//! rapid updates when Meta updates WA Web versions or dictionary tokens without
//! touching `wa-client` or `wa-ui`.

use std::collections::HashMap;
use std::sync::OnceLock;

/// Active WhatsApp WebSocket noise prologue & client version configuration.
#[derive(Debug, Clone)]
pub struct ProtocolConfig {
    pub ws_url: &'static str,
    pub origin: &'static str,
    pub noise_header: [u8; 4],
    pub dict_version: u8,
    pub wa_web_version: (u32, u32, u32),
}

pub const DEFAULT_PROTOCOL_CONFIG: ProtocolConfig = ProtocolConfig {
    ws_url: "wss://web.whatsapp.com/ws/chat",
    origin: "https://web.whatsapp.com",
    // "WA" + protocol major 6, dict/minor version 3
    noise_header: [b'W', b'A', 6, 3],
    dict_version: 3,
    wa_web_version: (2, 3000, 1020000000),
};

/// Binary XML wire tags.
pub mod tags {
    pub const LIST_EMPTY: u8 = 0;
    pub const DICTIONARY_0: u8 = 236;
    pub const DICTIONARY_1: u8 = 237;
    pub const DICTIONARY_2: u8 = 238;
    pub const DICTIONARY_3: u8 = 239;
    pub const AD_JID: u8 = 247;
    pub const LIST_8: u8 = 248;
    pub const LIST_16: u8 = 249;
    pub const JID_PAIR: u8 = 250;
    pub const HEX_8: u8 = 251;
    pub const BINARY_8: u8 = 252;
    pub const BINARY_20: u8 = 253;
    pub const BINARY_32: u8 = 254;
    pub const NIBBLE_8: u8 = 255;
    pub const PACKED_MAX: u8 = 127;
}

/// Binary frame payload flags.
pub const FLAG_UNCOMPRESSED: u8 = 0x00;
pub const FLAG_COMPRESSED: u8 = 0x02;

/// Single-byte token dictionary (indices 0..=235).
/// Index 0 is empty placeholder (`LIST_EMPTY`).
pub const SINGLE_BYTE_TOKENS: &[&str] = &[
    "",
    "xmlstreamstart",
    "xmlstreamend",
    "s.whatsapp.net",
    "type",
    "participant",
    "from",
    "receipt",
    "id",
    "broadcast",
    "status",
    "message",
    "notification",
    "notify",
    "to",
    "jid",
    "user",
    "class",
    "offline",
    "g.us",
    "result",
    "mediatype",
    "enc",
    "skmsg",
    "off_cnt",
    "xmlns",
    "presence",
    "participants",
    "ack",
    "t",
    "iq",
    "device_hash",
    "read",
    "value",
    "media",
    "picture",
    "chatstate",
    "unavailable",
    "text",
    "urn:xmpp:whatsapp:push",
    "devices",
    "verified_name",
    "contact",
    "composing",
    "edge_routing",
    "routing_info",
    "item",
    "image",
    "verified_level",
    "get",
    "fallback_hostname",
    "2",
    "media_conn",
    "1",
    "v",
    "handshake",
    "fallback_class",
    "count",
    "config",
    "offline_preview",
    "download_buckets",
    "w:profile:picture",
    "set",
    "creation",
    "subject",
    "ns",
    "category",
    "delete",
    "leaving",
    "delivery",
    "ig_status",
    "status_v3",
    "active",
    "true",
    "false",
    "0",
    "error",
    "call",
    "audio",
    "video",
    "ptt",
    "document",
    "sticker",
    "gif",
    "vcard",
    "location",
    "live_location",
    "product",
    "catalog",
    "order",
    "invite",
    "group",
    "encrypt",
    "identity",
    "registration",
    "signed_prekey",
    "prekey",
    "key",
    "skey",
    "list",
    "pair-device",
    "pair-success",
    "device-identity",
    "ref",
    "platform",
    "biz",
    "companion-props",
    "sync",
    "w:sync:app:state",
    "collection",
    "patch",
    "snapshot",
    "version",
    "name",
    "pushname",
    "phash",
    "retry",
    "pkmsg",
    "msg",
    "dsm",
    "sender",
    "recipient",
    "addressed_mode",
    "pn",
    "lid",
    "ping",
    "pong",
    "w:g2",
    "w:p",
    "w:m",
    "w:stats",
    "w:sync",
    "urn:xmpp:ping",
    "urn:xmpp:receipts",
    "urn:xmpp:whatsapp:dirty",
    "urn:xmpp:whatsapp:account",
    "ib",
    "dirty",
    "bits",
    "timestamp",
    "epoch",
    "code",
    "reason",
    "host",
    "port",
    "auth",
    "ttl",
    "max_buckets",
    "download",
    "upload",
    "resume",
    "direct_path",
    "hash",
    "enc_hash",
    "media_key",
    "size",
    "mimetype",
    "duration",
    "width",
    "height",
    "file_name",
    "caption",
    "ephemeral",
    "expiration",
    "disappearing_mode",
    "trigger",
    "edit",
    "revoke",
    "reaction",
    "poll",
    "vote",
    "pin",
    "unpin",
    "archive",
    "unarchive",
    "mute",
    "unmute",
    "star",
    "unstar",
    "read_receipts",
    "privacy",
    "blocklist",
    "props",
    "abprops",
    "query",
    "add",
    "remove",
    "promote",
    "demote",
    "announce",
    "restrict",
    "locked",
    "unlocked",
    "desc",
    "desc_id",
    "membership_approval_mode",
    "join",
    "leave",
    "create",
    "picture_id",
    "preview",
    "url",
    "admin",
    "superadmin",
    "member",
    "creator",
    "s_t",
    "s_o",
    "device",
    "devices_list",
    "device_index",
    "raw_id",
    "key_index",
    "account_type",
    "hosted",
    "e2ee",
    "adv",
    "history_sync",
    "bootstrap",
    "recent",
    "full",
    "non_blocking_data",
    "on_demand",
    "success",
    "failure",
    "not-authorized",
    "bad-request",
    "item-not-found",
    "conflict",
    "resource-constraint",
    "internal-server-error",
    "unavailable-service",
    "timeout",
    "stream:error",
    "xml-not-well-formed",
    "connection-closed",
];

/// Double-byte dictionary tables (dict 0..=3).
pub const DOUBLE_BYTE_DICTS: &[&[&str]] = &[
    // Dict 0
    &[
        "120363",
        "c.us",
        "status@broadcast",
        "s.whatsapp.net",
        "newsletter",
        "lid",
        "w:sync:app:state",
        "critical_block",
        "critical_unblock_low",
        "regular_high",
        "regular_low",
        "regular",
        "has_more",
        "before",
        "after",
        "limit",
    ],
    // Dict 1
    &[
        "mediaretry",
        "rmr",
        "encrypted",
        "plaintext",
        "mms",
        "mmg.whatsapp.net",
        "media-sin",
        "media-cgk",
        "thumbnail",
        "progressive_jpeg",
        "webp",
        "ogg",
        "mp4",
        "pdf",
    ],
    // Dict 2
    &[
        "usync",
        "context",
        "interactive",
        "registration",
        "business",
        "verified_biz",
        "sidelist",
        "disappearing",
        "keep_in_chat",
        "bot",
    ],
    // Dict 3
    &[
        "compact",
        "device_logout",
        "companion_reg",
        "link_code_companion_reg",
        "link_code_pairing_wrapped_key",
        "link_code_pairing_ref",
        "primary_hello",
        "companion_hello",
        "companion_finish",
    ],
];

static SINGLE_TOKEN_MAP: OnceLock<HashMap<&'static str, u8>> = OnceLock::new();
static DOUBLE_TOKEN_MAP: OnceLock<HashMap<&'static str, (u8, u8)>> = OnceLock::new();

pub fn single_token_index(s: &str) -> Option<u8> {
    let map = SINGLE_TOKEN_MAP.get_or_init(|| {
        let mut m = HashMap::with_capacity(SINGLE_BYTE_TOKENS.len());
        for (idx, &tok) in SINGLE_BYTE_TOKENS.iter().enumerate() {
            if idx > 0 && idx < 236 && !tok.is_empty() {
                m.entry(tok).or_insert(idx as u8);
            }
        }
        m
    });
    map.get(s).copied()
}

pub fn single_token_str(idx: u8) -> Option<&'static str> {
    if idx == 0 {
        return None;
    }
    SINGLE_BYTE_TOKENS.get(idx as usize).copied()
}

pub fn double_token_index(s: &str) -> Option<(u8, u8)> {
    let map = DOUBLE_TOKEN_MAP.get_or_init(|| {
        let mut m = HashMap::new();
        for (dict_idx, dict) in DOUBLE_BYTE_DICTS.iter().enumerate() {
            for (tok_idx, &tok) in dict.iter().enumerate() {
                if tok_idx <= u8::MAX as usize && !tok.is_empty() {
                    m.entry(tok).or_insert((dict_idx as u8, tok_idx as u8));
                }
            }
        }
        m
    });
    map.get(s).copied()
}

pub fn double_token_str(dict: u8, index: u8) -> Option<&'static str> {
    DOUBLE_BYTE_DICTS
        .get(dict as usize)
        .and_then(|d| d.get(index as usize))
        .copied()
}
