//! SQLite WAL persistence, atomic ratchet/prekey transactions, cursor pagination, and FTS5 search.

pub mod error;
pub mod migrations;
pub mod models;
pub mod store;

pub use error::StoreError;
pub use models::{
    AppStateVersionRecord, ChatSummary, ContactRecord, MediaMetaRecord, MessageCursor,
    MessageStatus, StoredDeviceIdentity, StoredMessage,
};
pub use store::{ensure_secure_dir, ensure_secure_file, WaStore};

#[cfg(test)]
mod tests {
    use super::*;
    use wa_crypto::{IdentityKeyPair, SessionState, SignalCiphertext, SignedPreKeyRecord};

    #[test]
    fn wal_mode_migrations_and_permissions() {
        let dir = std::env::temp_dir().join(format!("wa_rust_test_{}", std::process::id()));
        let db_path = dir.join("wa.db");
        let _ = std::fs::remove_dir_all(&dir);

        let store = WaStore::open(&db_path).unwrap();
        let id = store.get_or_init_device_identity("wa-rust-test").unwrap();
        assert!(!id.is_paired());
        assert_eq!(store.count_prekeys().unwrap(), 50);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cursor_pagination_identical_timestamps_no_duplicates_or_skips() {
        let store = WaStore::open_in_memory().unwrap();
        let chat = "628111222333@s.whatsapp.net";

        // Insert 12 messages sharing only 3 distinct timestamps
        for i in 0..12 {
            let msg = StoredMessage {
                id: format!("MSG-{i:03}"),
                chat_jid: chat.to_string(),
                sender_jid: chat.to_string(),
                from_me: i % 2 == 0,
                timestamp: 1_735_300_000 + (i / 4) as i64,
                seq: i as i64,
                msg_type: "text".to_string(),
                body_text: Some(format!("Pesan ke-{i}")),
                reply_to_id: None,
                status: MessageStatus::Delivered,
                raw_media_meta: None,
            };
            store.insert_message("Budi", &msg, false).unwrap();
        }

        // Page 1 (newest 5)
        let (p1, has_more1) = store.fetch_messages(chat, None, 5).unwrap();
        assert!(has_more1);
        assert_eq!(p1.len(), 5);
        assert_eq!(p1.first().unwrap().id, "MSG-007");
        assert_eq!(p1.last().unwrap().id, "MSG-011");

        // Page 2 (previous 5 before p1[0])
        let cur1 = p1.first().unwrap().cursor();
        let (p2, has_more2) = store.fetch_messages(chat, Some(&cur1), 5).unwrap();
        assert!(has_more2);
        assert_eq!(p2.len(), 5);
        assert_eq!(p2.first().unwrap().id, "MSG-002");
        assert_eq!(p2.last().unwrap().id, "MSG-006");

        // Page 3 (remaining 2)
        let cur2 = p2.first().unwrap().cursor();
        let (p3, has_more3) = store.fetch_messages(chat, Some(&cur2), 5).unwrap();
        assert!(!has_more3);
        assert_eq!(p3.len(), 2);
        assert_eq!(p3[0].id, "MSG-000");
        assert_eq!(p3[1].id, "MSG-001");
    }

    #[test]
    fn fts5_search_and_atomic_signal_commit() {
        let store = WaStore::open_in_memory().unwrap();
        let alice = IdentityKeyPair::generate(1);
        let bob = IdentityKeyPair::generate(2);
        let bob_spk = SignedPreKeyRecord::generate(1, &bob, 1700000000);
        let opk = store.ensure_prekeys(1, 5).unwrap().pop().unwrap();

        let bundle = wa_crypto::PreKeyBundle {
            registration_id: bob.registration_id,
            identity_dh_pub: bob.dh.public,
            identity_sig_pub: bob.signing_public,
            signed_prekey_id: bob_spk.id,
            signed_prekey_pub: bob_spk.keypair.public,
            signed_prekey_sig: bob_spk.signature.clone(),
            one_time_prekey_id: Some(opk.id),
            one_time_prekey_pub: Some(opk.keypair.public),
        };
        let (alice_sess, ct) =
            SessionState::initiate_x3dh_and_encrypt(&alice, &bundle, b"Kirim dokumen arsitektur Rust")
                .unwrap();
        let ct_bytes = match ct {
            SignalCiphertext::PreKey(b) => b,
            _ => unreachable!(),
        };
        let (bob_sess, pt, used_opk) =
            SessionState::accept_x3dh_and_decrypt(&bob, &bob_spk, Some(&opk), &ct_bytes).unwrap();
        let text = String::from_utf8(pt).unwrap();

        let msg = StoredMessage {
            id: "SIG-001".to_string(),
            chat_jid: "6281999@s.whatsapp.net".to_string(),
            sender_jid: "6281999@s.whatsapp.net".to_string(),
            from_me: false,
            timestamp: 1_735_300_100,
            seq: 1,
            msg_type: "text".to_string(),
            body_text: Some(text),
            reply_to_id: None,
            status: MessageStatus::Delivered,
            raw_media_meta: None,
        };

        store
            .commit_incoming_signal_message(
                "6281999@s.whatsapp.net",
                0,
                &bob_sess,
                used_opk,
                "Alice",
                &msg,
            )
            .unwrap();
        assert!(store.load_prekey(opk.id).unwrap().is_none());
        assert!(store.load_session("6281999@s.whatsapp.net", 0).unwrap().is_some());
        drop(alice_sess);

        let hits = store.search_messages("arsitektur", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "SIG-001");
    }
}
