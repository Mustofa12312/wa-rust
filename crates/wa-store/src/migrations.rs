use crate::error::StoreError;
use rusqlite::Connection;

const CURRENT_SCHEMA_VERSION: i32 = 3;

pub fn run_migrations(conn: &mut Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         CREATE TABLE IF NOT EXISTS schema_migrations (
             version INTEGER PRIMARY KEY,
             applied_at INTEGER NOT NULL
         );",
    )?;

    let existing: i32 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    if existing < 1 {
        let tx = conn.transaction()?;
        tx.execute_batch(MIGRATION_V1)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (1, strftime('%s', 'now'))",
            [],
        )?;
        tx.commit()?;
    }
    if existing < 2 {
        let tx = conn.transaction()?;
        let _ = tx.execute("ALTER TABLE device_identity ADD COLUMN lid TEXT", []);
        tx.execute(
            "INSERT OR REPLACE INTO schema_migrations (version, applied_at) VALUES (2, strftime('%s', 'now'))",
            [],
        )?;
        tx.commit()?;
    }
    if existing < 3 {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS sender_key_distributions (
                group_jid TEXT NOT NULL,
                sender_jid TEXT NOT NULL,
                recipient_jid TEXT NOT NULL,
                device_id INTEGER NOT NULL,
                key_id INTEGER NOT NULL,
                PRIMARY KEY (group_jid, sender_jid, recipient_jid, device_id)
            );",
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO schema_migrations (version, applied_at) VALUES (?1, strftime('%s', 'now'))",
            [CURRENT_SCHEMA_VERSION],
        )?;
        tx.commit()?;
    }

    Ok(())
}

const MIGRATION_V1: &str = r#"
CREATE TABLE IF NOT EXISTS device_identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    noise_priv BLOB NOT NULL,
    noise_pub BLOB NOT NULL,
    identity_dh_priv BLOB NOT NULL,
    identity_dh_pub BLOB NOT NULL,
    identity_sig_priv BLOB NOT NULL,
    identity_sig_pub BLOB NOT NULL,
    registration_id INTEGER NOT NULL,
    adv_secret BLOB NOT NULL,
    jid TEXT,
    push_name TEXT NOT NULL DEFAULT 'wa-rust',
    adv_signed_identity_blob BLOB,
    paired_at INTEGER
);

CREATE TABLE IF NOT EXISTS prekeys (
    id INTEGER PRIMARY KEY,
    keypair_json TEXT NOT NULL,
    uploaded INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS signed_prekeys (
    id INTEGER PRIMARY KEY,
    record_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    jid TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    state_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (jid, device_id)
);

CREATE TABLE IF NOT EXISTS sender_keys (
    group_jid TEXT NOT NULL,
    sender_jid TEXT NOT NULL,
    state_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (group_jid, sender_jid)
);

CREATE TABLE IF NOT EXISTS app_state_keys (
    key_id BLOB PRIMARY KEY,
    key_data BLOB NOT NULL,
    timestamp INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS app_state_versions (
    collection TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    lt_hash BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS contacts (
    jid TEXT PRIMARY KEY,
    name TEXT,
    push_name TEXT,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS chats (
    jid TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    unread_count INTEGER NOT NULL DEFAULT 0,
    last_msg_ts INTEGER NOT NULL DEFAULT 0,
    last_msg_preview TEXT,
    pinned INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    muted_until INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_chats_order
    ON chats(archived, pinned DESC, last_msg_ts DESC);

CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    chat_jid TEXT NOT NULL,
    sender_jid TEXT NOT NULL,
    from_me INTEGER NOT NULL,
    timestamp INTEGER NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0,
    msg_type TEXT NOT NULL,
    body_text TEXT,
    reply_to_id TEXT,
    status INTEGER NOT NULL DEFAULT 1,
    raw_media_meta TEXT
);

CREATE INDEX IF NOT EXISTS idx_messages_chat_ts
    ON messages(chat_jid, timestamp DESC, seq DESC, id DESC);

CREATE TABLE IF NOT EXISTS media_meta (
    msg_id TEXT PRIMARY KEY,
    local_path TEXT,
    mime TEXT,
    size INTEGER NOT NULL DEFAULT 0,
    downloaded_at INTEGER
);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    id UNINDEXED,
    chat_jid UNINDEXED,
    body_text,
    content='messages',
    content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, id, chat_jid, body_text)
    VALUES (new.rowid, new.id, new.chat_jid, new.body_text);
END;

CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, id, chat_jid, body_text)
    VALUES ('delete', old.rowid, old.id, old.chat_jid, old.body_text);
END;

CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, id, chat_jid, body_text)
    VALUES ('delete', old.rowid, old.id, old.chat_jid, old.body_text);
    INSERT INTO messages_fts(rowid, id, chat_jid, body_text)
    VALUES (new.rowid, new.id, new.chat_jid, new.body_text);
END;
"#;
