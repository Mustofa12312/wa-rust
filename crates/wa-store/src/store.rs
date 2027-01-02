use crate::error::StoreError;
use crate::migrations::run_migrations;
use crate::models::{
    AppStateVersionRecord, ChatSummary, ContactRecord, MediaMetaRecord, MessageCursor,
    MessageStatus, StoredDeviceIdentity, StoredMessage,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::sync::{Arc, Mutex};
use wa_crypto::{PreKeyRecord, SenderKeyState, SessionState, SignedPreKeyRecord};

/// Ensures directory exists with strict `0700` permissions on Linux.
pub fn ensure_secure_dir(path: &Path) -> Result<(), StoreError> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Ensures file has strict `0600` permissions on Linux.
pub fn ensure_secure_file(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    if path.exists() {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct WaStore {
    conn: Arc<Mutex<Connection>>,
}

impl WaStore {
    pub fn open(db_path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_secure_dir(parent)?;
        }
        let mut conn = Connection::open(db_path)?;
        run_migrations(&mut conn)?;
        ensure_secure_file(db_path)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let mut conn = Connection::open_in_memory()?;
        run_migrations(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    // ---- Device Identity & Pairing ----

    pub fn load_device_identity(&self) -> Result<Option<StoredDeviceIdentity>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT noise_priv, noise_pub, identity_dh_priv, identity_dh_pub,
                        identity_sig_priv, identity_sig_pub, registration_id, adv_secret,
                        jid, lid, push_name, adv_signed_identity_blob, paired_at
                 FROM device_identity WHERE id = 1",
                [],
                |r| {
                    let dh_priv: Vec<u8> = r.get(2)?;
                    let dh_pub: Vec<u8> = r.get(3)?;
                    let sig_priv: Vec<u8> = r.get(4)?;
                    let sig_pub: Vec<u8> = r.get(5)?;
                    let adv_sec: Vec<u8> = r.get(7)?;
                    Ok(StoredDeviceIdentity {
                        noise_priv: r.get(0)?,
                        noise_pub: r.get(1)?,
                        identity_dh_priv: dh_priv.try_into().unwrap_or([0u8; 32]),
                        identity_dh_pub: dh_pub.try_into().unwrap_or([0u8; 32]),
                        identity_sig_priv: sig_priv.try_into().unwrap_or([0u8; 32]),
                        identity_sig_pub: sig_pub.try_into().unwrap_or([0u8; 32]),
                        registration_id: r.get(6)?,
                        adv_secret: adv_sec.try_into().unwrap_or([0u8; 32]),
                        jid: r.get(8)?,
                        lid: r.get(9)?,
                        push_name: r.get(10)?,
                        adv_signed_identity_blob: r.get(11)?,
                        paired_at: r.get(12)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn save_device_identity(&self, id: &StoredDeviceIdentity) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO device_identity (
                id, noise_priv, noise_pub, identity_dh_priv, identity_dh_pub,
                identity_sig_priv, identity_sig_pub, registration_id, adv_secret,
                jid, lid, push_name, adv_signed_identity_blob, paired_at
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
                noise_priv = excluded.noise_priv,
                noise_pub = excluded.noise_pub,
                identity_dh_priv = excluded.identity_dh_priv,
                identity_dh_pub = excluded.identity_dh_pub,
                identity_sig_priv = excluded.identity_sig_priv,
                identity_sig_pub = excluded.identity_sig_pub,
                registration_id = excluded.registration_id,
                adv_secret = excluded.adv_secret,
                jid = excluded.jid,
                lid = excluded.lid,
                push_name = excluded.push_name,
                adv_signed_identity_blob = excluded.adv_signed_identity_blob,
                paired_at = excluded.paired_at",
            params![
                id.noise_priv,
                id.noise_pub,
                id.identity_dh_priv.as_slice(),
                id.identity_dh_pub.as_slice(),
                id.identity_sig_priv.as_slice(),
                id.identity_sig_pub.as_slice(),
                id.registration_id,
                id.adv_secret.as_slice(),
                id.jid,
                id.lid,
                id.push_name,
                id.adv_signed_identity_blob,
                id.paired_at,
            ],
        )?;
        Ok(())
    }

    /// Initializes fresh device cryptographic keys + initial signed prekey + batch of one-time prekeys.
    pub fn get_or_init_device_identity(
        &self,
        push_name: &str,
    ) -> Result<StoredDeviceIdentity, StoreError> {
        if let Some(existing) = self.load_device_identity()? {
            return Ok(existing);
        }

        let (noise_priv, noise_pub) = wa_crypto::generate_noise_keypair()
            .map_err(|e| StoreError::NotFound(e.to_string()))?;
        let reg_id: u32 = (rand_u32() % 16380) + 1;
        let signal_id = wa_crypto::IdentityKeyPair::generate(reg_id);
        let mut adv_secret = [0u8; 32];
        fill_random(&mut adv_secret);

        let identity = StoredDeviceIdentity {
            noise_priv,
            noise_pub,
            identity_dh_priv: signal_id.dh.private,
            identity_dh_pub: signal_id.dh.public,
            identity_sig_priv: signal_id.dh.private,
            identity_sig_pub: signal_id.dh.public,
            registration_id: reg_id,
            adv_secret,
            jid: None,
            lid: None,
            push_name: push_name.to_string(),
            adv_signed_identity_blob: None,
            paired_at: None,
        };

        self.save_device_identity(&identity)?;
        let spk = SignedPreKeyRecord::generate(1, &signal_id, chrono::Utc::now().timestamp());
        self.save_signed_prekey(&spk)?;
        self.ensure_prekeys(10, 50)?;
        Ok(identity)
    }

    // ---- Prekeys & Signal Sessions ----

    pub fn save_signed_prekey(&self, spk: &SignedPreKeyRecord) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(spk)?;
        conn.execute(
            "INSERT INTO signed_prekeys (id, record_json, created_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET record_json = excluded.record_json, created_at = excluded.created_at",
            params![spk.id, json, spk.timestamp],
        )?;
        Ok(())
    }

    pub fn load_latest_signed_prekey(&self) -> Result<Option<SignedPreKeyRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT record_json FROM signed_prekeys ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match json {
            Some(j) => Ok(Some(serde_json::from_str(&j)?)),
            None => Ok(None),
        }
    }

    pub fn load_signed_prekey(&self, id: u32) -> Result<Option<SignedPreKeyRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT record_json FROM signed_prekeys WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        match json {
            Some(j) => Ok(Some(serde_json::from_str(&j)?)),
            None => Ok(None),
        }
    }

    pub fn count_prekeys(&self) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM prekeys", [], |r| r.get(0))?;
        Ok(count as usize)
    }

    pub fn list_unuploaded_prekeys(&self, limit: usize) -> Result<Vec<PreKeyRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT keypair_json FROM prekeys WHERE uploaded = 0 ORDER BY id ASC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map([limit as i64], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for j in rows {
            out.push(serde_json::from_str(&j)?);
        }
        Ok(out)
    }

    pub fn mark_prekeys_uploaded(&self, up_to_id: u32) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("UPDATE prekeys SET uploaded = 1 WHERE id <= ?1", [up_to_id])?;
        Ok(())
    }

    pub fn ensure_prekeys(&self, min_threshold: usize, target_count: usize) -> Result<Vec<PreKeyRecord>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let current: i64 = conn.query_row("SELECT COUNT(*) FROM prekeys", [], |r| r.get(0))?;
        if (current as usize) >= min_threshold {
            return Ok(Vec::new());
        }
        let max_id: i64 = conn.query_row("SELECT COALESCE(MAX(id), 0) FROM prekeys", [], |r| r.get(0))?;
        let to_create = target_count.saturating_sub(current as usize);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut created = Vec::with_capacity(to_create);
        for offset in 1..=to_create {
            let id = (max_id as u32) + (offset as u32);
            let rec = PreKeyRecord::generate(id);
            let json = serde_json::to_string(&rec)?;
            tx.execute(
                "INSERT INTO prekeys (id, keypair_json, uploaded) VALUES (?1, ?2, 0)",
                params![id, json],
            )?;
            created.push(rec);
        }
        tx.commit()?;
        Ok(created)
    }

    pub fn load_prekey(&self, id: u32) -> Result<Option<PreKeyRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row("SELECT keypair_json FROM prekeys WHERE id = ?1", [id], |r| r.get(0))
            .optional()?;
        match json {
            Some(j) => Ok(Some(serde_json::from_str(&j)?)),
            None => Ok(None),
        }
    }

    pub fn delete_prekey(&self, id: u32) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM prekeys WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn load_session(&self, jid: &str, device_id: u16) -> Result<Option<SessionState>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT state_json FROM sessions WHERE jid = ?1 AND device_id = ?2",
                params![jid, device_id],
                |r| r.get(0),
            )
            .optional()?;
        match json {
            Some(j) => Ok(Some(serde_json::from_str(&j)?)),
            None => Ok(None),
        }
    }

    pub fn save_session(
        &self,
        jid: &str,
        device_id: u16,
        state: &SessionState,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(state)?;
        let now = chrono::Utc::now().timestamp();
        conn.execute(
            "INSERT INTO sessions (jid, device_id, state_json, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(jid, device_id) DO UPDATE SET state_json = excluded.state_json, updated_at = excluded.updated_at",
            params![jid, device_id, json, now],
        )?;
        Ok(())
    }

    /// Atomically updates Double Ratchet session, consumes optional one-time prekey, upserts chat,
    /// and stores the decrypted incoming message in a single SQLite transaction.
    pub fn commit_incoming_signal_message(
        &self,
        peer_jid: &str,
        device_id: u16,
        session: &SessionState,
        consumed_prekey_id: Option<u32>,
        chat_title: &str,
        msg: &StoredMessage,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let sess_json = serde_json::to_string(session)?;
        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO sessions (jid, device_id, state_json, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(jid, device_id) DO UPDATE SET state_json = excluded.state_json, updated_at = excluded.updated_at",
            params![peer_jid, device_id, sess_json, now],
        )?;

        if let Some(pk_id) = consumed_prekey_id {
            tx.execute("DELETE FROM prekeys WHERE id = ?1", [pk_id])?;
        }

        upsert_message_in_tx(&tx, chat_title, msg, !msg.from_me)?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically updates Double Ratchet session and records the outgoing message.
    pub fn commit_outgoing_signal_message(
        &self,
        peer_jid: &str,
        device_id: u16,
        session: &SessionState,
        chat_title: &str,
        msg: &StoredMessage,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let sess_json = serde_json::to_string(session)?;
        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO sessions (jid, device_id, state_json, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(jid, device_id) DO UPDATE SET state_json = excluded.state_json, updated_at = excluded.updated_at",
            params![peer_jid, device_id, sess_json, now],
        )?;

        upsert_message_in_tx(&tx, chat_title, msg, false)?;
        tx.commit()?;
        Ok(())
    }

    // ---- Sender Keys ----

    pub fn load_sender_key(
        &self,
        group_jid: &str,
        sender_jid: &str,
    ) -> Result<Option<SenderKeyState>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT state_json FROM sender_keys WHERE group_jid = ?1 AND sender_jid = ?2",
                params![group_jid, sender_jid],
                |r| r.get(0),
            )
            .optional()?;
        match json {
            Some(j) => Ok(Some(serde_json::from_str(&j)?)),
            None => Ok(None),
        }
    }

    pub fn save_sender_key(
        &self,
        group_jid: &str,
        sender_jid: &str,
        state: &SenderKeyState,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(state)?;
        let now = chrono::Utc::now().timestamp();
        conn.execute(
            "INSERT INTO sender_keys (group_jid, sender_jid, state_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(group_jid, sender_jid) DO UPDATE SET state_json = excluded.state_json, updated_at = excluded.updated_at",
            params![group_jid, sender_jid, json, now],
        )?;
        Ok(())
    }

    pub fn clear_device_identity(&self) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM device_identity", [])?;
        conn.execute("DELETE FROM sessions", [])?;
        conn.execute("DELETE FROM sender_keys", [])?;
        conn.execute("DELETE FROM sender_key_distributions", [])?;
        conn.execute("DELETE FROM prekeys", [])?;
        conn.execute("DELETE FROM signed_prekeys", [])?;
        conn.execute("DELETE FROM app_state_keys", [])?;
        conn.execute("DELETE FROM app_state_versions", [])?;
        conn.execute("DELETE FROM messages", [])?;
        conn.execute("DELETE FROM chats", [])?;
        conn.execute("DELETE FROM contacts", [])?;
        conn.execute("DELETE FROM media_meta", [])?;
        Ok(())
    }

    pub fn is_sender_key_distributed(
        &self,
        group_jid: &str,
        sender_jid: &str,
        recipient_jid: &str,
        device_id: u16,
        key_id: u32,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let found: Option<u32> = conn
            .query_row(
                "SELECT key_id FROM sender_key_distributions
                 WHERE group_jid = ?1 AND sender_jid = ?2 AND recipient_jid = ?3 AND device_id = ?4",
                params![group_jid, sender_jid, recipient_jid, device_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found == Some(key_id))
    }

    pub fn mark_sender_key_distributed(
        &self,
        group_jid: &str,
        sender_jid: &str,
        recipient_jid: &str,
        device_id: u16,
        key_id: u32,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO sender_key_distributions (group_jid, sender_jid, recipient_jid, device_id, key_id)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(group_jid, sender_jid, recipient_jid, device_id) DO UPDATE SET key_id = excluded.key_id",
            params![group_jid, sender_jid, recipient_jid, device_id, key_id],
        )?;
        Ok(())
    }

    pub fn ensure_chat_exists(&self, jid: &str, title: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO chats (jid, title, unread_count, last_msg_ts)
             VALUES (?1, ?2, 0, ?3)
             ON CONFLICT(jid) DO UPDATE SET
                title = CASE WHEN chats.title = chats.jid THEN excluded.title ELSE chats.title END",
            params![jid, title, chrono::Utc::now().timestamp()],
        )?;
        Ok(())
    }

    pub fn update_chat_history_meta(
        &self,
        jid: &str,
        title: Option<&str>,
        unread_count: Option<u32>,
        pinned: Option<bool>,
        archived: Option<bool>,
        muted_until: Option<i64>,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let display = title.unwrap_or(jid);
        conn.execute(
            "INSERT INTO chats (jid, title, unread_count, last_msg_ts)
             VALUES (?1, ?2, ?3, 0)
             ON CONFLICT(jid) DO UPDATE SET
                title = COALESCE(?4, chats.title)",
            params![jid, display, unread_count.unwrap_or(0) as i64, title],
        )?;
        if let Some(u) = unread_count {
            conn.execute(
                "UPDATE chats SET unread_count = MAX(unread_count, ?2) WHERE jid = ?1",
                params![jid, u as i64],
            )?;
        }
        if let Some(p) = pinned {
            conn.execute(
                "UPDATE chats SET pinned = ?2 WHERE jid = ?1",
                params![jid, i32::from(p)],
            )?;
        }
        if let Some(a) = archived {
            conn.execute(
                "UPDATE chats SET archived = ?2 WHERE jid = ?1",
                params![jid, i32::from(a)],
            )?;
        }
        if let Some(m) = muted_until {
            conn.execute(
                "UPDATE chats SET muted_until = ?2 WHERE jid = ?1",
                params![jid, m],
            )?;
        }
        Ok(())
    }

    // ---- App State Sync ----

    pub fn save_app_state_key(
        &self,
        key_id: &[u8],
        key_data: &[u8],
        timestamp: i64,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO app_state_keys (key_id, key_data, timestamp) VALUES (?1, ?2, ?3)
             ON CONFLICT(key_id) DO UPDATE SET key_data = excluded.key_data, timestamp = excluded.timestamp",
            params![key_id, key_data, timestamp],
        )?;
        Ok(())
    }

    pub fn load_app_state_key(&self, key_id: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let data: Option<Vec<u8>> = conn
            .query_row(
                "SELECT key_data FROM app_state_keys WHERE key_id = ?1",
                [key_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(data)
    }

    pub fn save_app_state_version(&self, rec: &AppStateVersionRecord) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO app_state_versions (collection, version, lt_hash) VALUES (?1, ?2, ?3)
             ON CONFLICT(collection) DO UPDATE SET version = excluded.version, lt_hash = excluded.lt_hash",
            params![rec.collection, rec.version as i64, rec.lt_hash.as_slice()],
        )?;
        Ok(())
    }

    pub fn load_app_state_version(
        &self,
        collection: &str,
    ) -> Result<Option<AppStateVersionRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT collection, version, lt_hash FROM app_state_versions WHERE collection = ?1",
                [collection],
                |r| {
                    let hash: Vec<u8> = r.get(2)?;
                    Ok(AppStateVersionRecord {
                        collection: r.get(0)?,
                        version: r.get::<_, i64>(1)? as u64,
                        lt_hash: hash.try_into().unwrap_or([0u8; 128]),
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    // ---- Contacts, Chats & Messages (Cursor Pagination + FTS5) ----

    pub fn upsert_contact(&self, contact: &ContactRecord) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO contacts (jid, name, push_name, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(jid) DO UPDATE SET
                name = COALESCE(excluded.name, contacts.name),
                push_name = COALESCE(excluded.push_name, contacts.push_name),
                updated_at = excluded.updated_at",
            params![contact.jid, contact.name, contact.push_name, contact.updated_at],
        )?;
        if let Some(display) = contact.name.as_ref().or(contact.push_name.as_ref()) {
            tx.execute(
                "UPDATE chats SET title = ?2 WHERE jid = ?1",
                params![contact.jid, display],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn update_chat_flags(
        &self,
        jid: &str,
        pinned: Option<bool>,
        archived: Option<bool>,
        muted_until: Option<i64>,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        if let Some(p) = pinned {
            conn.execute(
                "UPDATE chats SET pinned = ?2 WHERE jid = ?1",
                params![jid, i32::from(p)],
            )?;
        }
        if let Some(a) = archived {
            conn.execute(
                "UPDATE chats SET archived = ?2 WHERE jid = ?1",
                params![jid, i32::from(a)],
            )?;
        }
        if let Some(m) = muted_until {
            conn.execute(
                "UPDATE chats SET muted_until = ?2 WHERE jid = ?1",
                params![jid, m],
            )?;
        }
        Ok(())
    }

    pub fn mark_chat_read(&self, jid: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("UPDATE chats SET unread_count = 0 WHERE jid = ?1", [jid])?;
        Ok(())
    }

    pub fn list_chats(&self, limit: usize, include_archived: bool) -> Result<Vec<ChatSummary>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = if include_archived {
            "SELECT jid, title, unread_count, last_msg_ts, last_msg_preview, pinned, archived, muted_until
             FROM chats
             ORDER BY pinned DESC, (last_msg_ts > 0) DESC, last_msg_ts DESC, title COLLATE NOCASE ASC
             LIMIT ?1"
        } else {
            "SELECT jid, title, unread_count, last_msg_ts, last_msg_preview, pinned, archived, muted_until
             FROM chats
             WHERE archived = 0
             ORDER BY pinned DESC, (last_msg_ts > 0) DESC, last_msg_ts DESC, title COLLATE NOCASE ASC
             LIMIT ?1"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt
            .query_map([limit as i64], |r| {
                Ok(ChatSummary {
                    jid: r.get(0)?,
                    title: r.get(1)?,
                    unread_count: r.get::<_, i64>(2)? as u32,
                    last_msg_ts: r.get(3)?,
                    last_msg_preview: r.get(4)?,
                    pinned: r.get::<_, i32>(5)? != 0,
                    archived: r.get::<_, i32>(6)? != 0,
                    muted_until: r.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT jid, name, push_name, updated_at FROM contacts")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ContactRecord {
                    jid: r.get(0)?,
                    name: r.get(1)?,
                    push_name: r.get(2)?,
                    updated_at: r.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn insert_message(&self, chat_title: &str, msg: &StoredMessage, increment_unread: bool) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        upsert_message_in_tx(&tx, chat_title, msg, increment_unread)?;
        tx.commit()?;
        Ok(())
    }

    pub fn update_message_status(&self, msg_id: &str, status: MessageStatus) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE messages SET status = ?2 WHERE id = ?1 AND status < ?2",
            params![msg_id, status as i32],
        )?;
        Ok(())
    }

    pub fn get_message(&self, msg_id: &str) -> Result<Option<StoredMessage>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let msg = conn
            .query_row(
                "SELECT id, chat_jid, sender_jid, from_me, timestamp, seq, msg_type, body_text, reply_to_id, status, raw_media_meta
                 FROM messages WHERE id = ?1",
                [msg_id],
                row_to_stored_message,
            )
            .optional()?;
        Ok(msg)
    }

    /// Cursor-paginated message query returning messages in ascending chronological order
    /// plus `has_more` flag (`true` if older messages exist before the oldest returned item).
    pub fn fetch_messages(
        &self,
        chat_jid: &str,
        before: Option<&MessageCursor>,
        limit: usize,
    ) -> Result<(Vec<StoredMessage>, bool), StoreError> {
        let conn = self.conn.lock().unwrap();
        let fetch_limit = (limit.max(1) + 1) as i64;
        let mut rows = if let Some(cur) = before {
            let mut stmt = conn.prepare(
                "SELECT id, chat_jid, sender_jid, from_me, timestamp, seq, msg_type, body_text, reply_to_id, status, raw_media_meta
                 FROM messages
                 WHERE chat_jid = ?1
                   AND (timestamp < ?2
                        OR (timestamp = ?2 AND seq < ?3)
                        OR (timestamp = ?2 AND seq = ?3 AND id < ?4))
                 ORDER BY timestamp DESC, seq DESC, id DESC
                 LIMIT ?5",
            )?;
            stmt.query_map(
                params![chat_jid, cur.timestamp, cur.seq, cur.id, fetch_limit],
                row_to_stored_message,
            )?
            .collect::<Result<Vec<_>, _>>()?
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, chat_jid, sender_jid, from_me, timestamp, seq, msg_type, body_text, reply_to_id, status, raw_media_meta
                 FROM messages
                 WHERE chat_jid = ?1
                 ORDER BY timestamp DESC, seq DESC, id DESC
                 LIMIT ?2",
            )?;
            stmt.query_map(params![chat_jid, fetch_limit], row_to_stored_message)?
                .collect::<Result<Vec<_>, _>>()?
        };

        let has_more = rows.len() > limit;
        if has_more {
            rows.truncate(limit);
        }
        rows.reverse();
        Ok((rows, has_more))
    }

    /// Full-text search over local messages via SQLite FTS5 without loading entire tables into RAM.
    pub fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<StoredMessage>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT m.id, m.chat_jid, m.sender_jid, m.from_me, m.timestamp, m.seq,
                    m.msg_type, m.body_text, m.reply_to_id, m.status, m.raw_media_meta
             FROM messages_fts f
             JOIN messages m ON m.rowid = f.rowid
             WHERE messages_fts MATCH ?1
             ORDER BY m.timestamp DESC
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![query, limit as i64], row_to_stored_message)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn save_media_meta(&self, rec: &MediaMetaRecord) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO media_meta (msg_id, local_path, mime, size, downloaded_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(msg_id) DO UPDATE SET
                local_path = excluded.local_path,
                mime = excluded.mime,
                size = excluded.size,
                downloaded_at = excluded.downloaded_at",
            params![
                rec.msg_id,
                rec.local_path,
                rec.mime,
                rec.size as i64,
                rec.downloaded_at
            ],
        )?;
        Ok(())
    }

    pub fn get_media_meta(&self, msg_id: &str) -> Result<Option<MediaMetaRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT msg_id, local_path, mime, size, downloaded_at FROM media_meta WHERE msg_id = ?1",
                [msg_id],
                |r| {
                    Ok(MediaMetaRecord {
                        msg_id: r.get(0)?,
                        local_path: r.get(1)?,
                        mime: r.get(2)?,
                        size: r.get::<_, i64>(3)? as u64,
                        downloaded_at: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }
}

fn upsert_message_in_tx(
    tx: &rusqlite::Transaction<'_>,
    chat_title: &str,
    msg: &StoredMessage,
    increment_unread: bool,
) -> Result<(), StoreError> {
    let preview = msg
        .body_text
        .as_deref()
        .map(|t| {
            let trimmed: String = t.chars().take(80).collect();
            trimmed
        })
        .unwrap_or_else(|| format!("[{}]", msg.msg_type));

    let unread_inc = if increment_unread { 1i64 } else { 0i64 };
    tx.execute(
        "INSERT INTO chats (jid, title, unread_count, last_msg_ts, last_msg_preview)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(jid) DO UPDATE SET
            unread_count = chats.unread_count + ?3,
            last_msg_ts = MAX(chats.last_msg_ts, excluded.last_msg_ts),
            last_msg_preview = CASE
                WHEN excluded.last_msg_ts >= chats.last_msg_ts THEN excluded.last_msg_preview
                ELSE chats.last_msg_preview
            END",
        params![msg.chat_jid, chat_title, unread_inc, msg.timestamp, preview],
    )?;

    tx.execute(
        "INSERT OR IGNORE INTO messages (
            id, chat_jid, sender_jid, from_me, timestamp, seq,
            msg_type, body_text, reply_to_id, status, raw_media_meta
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            msg.id,
            msg.chat_jid,
            msg.sender_jid,
            i32::from(msg.from_me),
            msg.timestamp,
            msg.seq,
            msg.msg_type,
            msg.body_text,
            msg.reply_to_id,
            msg.status as i32,
            msg.raw_media_meta,
        ],
    )?;
    Ok(())
}

fn row_to_stored_message(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    Ok(StoredMessage {
        id: r.get(0)?,
        chat_jid: r.get(1)?,
        sender_jid: r.get(2)?,
        from_me: r.get::<_, i32>(3)? != 0,
        timestamp: r.get(4)?,
        seq: r.get(5)?,
        msg_type: r.get(6)?,
        body_text: r.get(7)?,
        reply_to_id: r.get(8)?,
        status: MessageStatus::from_i32(r.get(9)?),
        raw_media_meta: r.get(10)?,
    })
}

fn fill_random(buf: &mut [u8]) {
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(buf);
    }
}

fn rand_u32() -> u32 {
    let mut b = [0u8; 4];
    fill_random(&mut b);
    u32::from_le_bytes(b)
}
