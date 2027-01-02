use crate::error::ClientError;
use crate::media_client::MediaDownloadSpec;
use flate2::read::ZlibDecoder;
use futures_util::StreamExt;
use prost::Message;
use std::io::{BufWriter, Read, Write};
use tokio::io::AsyncWriteExt;
use wa_binary::{Jid, Node};
use wa_crypto::{decrypt_media_stream, decrypt_syncd_value, LtHash16, MediaType};
use wa_proto::e2e::{
    web_message_info, HistorySync, HistorySyncNotification, Message as E2eMessage,
};
use wa_proto::syncd::{
    syncd_mutation::SyncdOperation, ExternalBlobReference, SyncActionData, SyncdMutations,
    SyncdPatch, SyncdSnapshot,
};
use wa_store::{AppStateVersionRecord, ContactRecord, MessageStatus, StoredMessage, WaStore};

/// Extracts UI display fields and optional media metadata from a decoded `E2eMessage`.
pub(crate) fn extract_ui_content(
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
        let url = img
            .url
            .clone()
            .filter(|u| !u.is_empty())
            .or_else(|| {
                img.direct_path
                    .as_deref()
                    .map(|dp| format!("https://mmg.whatsapp.net{}", normalize_dp(dp)))
            })
            .unwrap_or_default();
        let spec = MediaDownloadSpec {
            msg_id: msg_id.to_string(),
            url,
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
        let url = doc
            .url
            .clone()
            .filter(|u| !u.is_empty())
            .or_else(|| {
                doc.direct_path
                    .as_deref()
                    .map(|dp| format!("https://mmg.whatsapp.net{}", normalize_dp(dp)))
            })
            .unwrap_or_default();
        let spec = MediaDownloadSpec {
            msg_id: msg_id.to_string(),
            url,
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
        let url = aud
            .url
            .clone()
            .filter(|u| !u.is_empty())
            .or_else(|| {
                aud.direct_path
                    .as_deref()
                    .map(|dp| format!("https://mmg.whatsapp.net{}", normalize_dp(dp)))
            })
            .unwrap_or_default();
        let spec = MediaDownloadSpec {
            msg_id: msg_id.to_string(),
            url,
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

fn normalize_dp(dp: &str) -> String {
    if dp.starts_with('/') {
        dp.to_string()
    } else {
        format!("/{dp}")
    }
}

/// Applies a `SyncdPatch` (encrypted via `key_id` or plaintext fallback) to SQLite and updates `LtHash16`.
pub fn apply_syncd_patch(
    store: &WaStore,
    collection: &str,
    patch: &SyncdPatch,
) -> Result<usize, ClientError> {
    let patch_key_id = patch.key_id.as_ref().and_then(|k| k.id.as_deref());
    let prev = store.load_app_state_version(collection)?;
    let mut lthash = prev
        .as_ref()
        .map(|r| LtHash16::from_bytes(r.lt_hash))
        .unwrap_or_else(LtHash16::new);

    let applied = apply_mutations_to_store(
        store,
        &mut lthash,
        &patch.mutations,
        patch_key_id,
    )?;

    let version = patch
        .version
        .as_ref()
        .and_then(|v| v.version)
        .unwrap_or_else(|| prev.map_or(1, |p| p.version + 1));

    store.save_app_state_version(&AppStateVersionRecord {
        collection: collection.to_string(),
        version,
        lt_hash: *lthash.as_bytes(),
    })?;

    Ok(applied)
}

/// Applies a `SyncdSnapshot` to SQLite and resets the collection's `LtHash16`.
pub fn apply_syncd_snapshot(
    store: &WaStore,
    collection: &str,
    snapshot: &SyncdSnapshot,
) -> Result<usize, ClientError> {
    let snap_key_id = snapshot.key_id.as_ref().and_then(|k| k.id.as_deref());
    let mut lthash = LtHash16::new();
    let mut applied = 0usize;

    for rec in &snapshot.records {
        let Some(idx_blob) = rec.index.as_ref().and_then(|i| i.blob.as_ref()) else {
            continue;
        };
        let Some(val_blob) = rec.value.as_ref().and_then(|v| v.blob.as_ref()) else {
            continue;
        };
        let rec_key_id = rec
            .key_id
            .as_ref()
            .and_then(|k| k.id.as_deref())
            .or(snap_key_id);
        let plain_bytes = decode_or_decrypt_syncd_value(store, rec_key_id, false, val_blob)?;
        lthash.add_item(&plain_bytes);
        if let Ok(action) = SyncActionData::decode(plain_bytes.as_slice()) {
            apply_sync_action(store, idx_blob, &action)?;
            applied += 1;
        }
    }

    let version = snapshot.version.as_ref().and_then(|v| v.version).unwrap_or(1);
    store.save_app_state_version(&AppStateVersionRecord {
        collection: collection.to_string(),
        version,
        lt_hash: *lthash.as_bytes(),
    })?;
    Ok(applied)
}

fn apply_mutations_to_store(
    store: &WaStore,
    lthash: &mut LtHash16,
    mutations: &[wa_proto::syncd::SyncdMutation],
    default_key_id: Option<&[u8]>,
) -> Result<usize, ClientError> {
    let mut applied = 0usize;
    for mutation in mutations {
        let Some(rec) = &mutation.record else {
            continue;
        };
        let Some(idx_blob) = rec.index.as_ref().and_then(|i| i.blob.as_ref()) else {
            continue;
        };
        let op = mutation.operation();
        let rec_key_id = rec
            .key_id
            .as_ref()
            .and_then(|k| k.id.as_deref())
            .or(default_key_id);

        match op {
            SyncdOperation::Set => {
                if let Some(val_blob) = rec.value.as_ref().and_then(|v| v.blob.as_ref()) {
                    let plain = decode_or_decrypt_syncd_value(store, rec_key_id, false, val_blob)?;
                    lthash.add_item(&plain);
                    if let Ok(action) = SyncActionData::decode(plain.as_slice()) {
                        apply_sync_action(store, idx_blob, &action)?;
                        applied += 1;
                    }
                }
            }
            SyncdOperation::Remove => {
                if let Some(val_blob) = rec.value.as_ref().and_then(|v| v.blob.as_ref()) {
                    if let Ok(plain) =
                        decode_or_decrypt_syncd_value(store, rec_key_id, true, val_blob)
                    {
                        lthash.remove_item(&plain);
                    } else {
                        lthash.remove_item(val_blob);
                    }
                } else {
                    lthash.remove_item(idx_blob);
                }
                applied += 1;
            }
        }
    }
    Ok(applied)
}

fn decode_or_decrypt_syncd_value(
    store: &WaStore,
    key_id: Option<&[u8]>,
    op_is_remove: bool,
    val_blob: &[u8],
) -> Result<Vec<u8>, ClientError> {
    if let Some(kid) = key_id
        && let Some(key_data) = store.load_app_state_key(kid)?
    {
        return decrypt_syncd_value(&key_data, kid, op_is_remove, val_blob)
            .map_err(ClientError::from);
    }
    Ok(val_blob.to_vec())
}

/// Processes a `<sync>` App State IQ response, fetching any `ExternalBlobReference` blobs.
pub async fn process_app_state_sync_response(
    http: &reqwest::Client,
    store: &WaStore,
    resp: &Node,
) -> Result<usize, ClientError> {
    let Some(sync_node) = resp.find_child("sync") else {
        return Ok(0);
    };
    let mut total = 0usize;
    for col in sync_node.children_nodes() {
        if col.tag != "collection" {
            continue;
        }
        let name = col.get_attr_str("name").unwrap_or_else(|| "regular".into());
        if let Some(snap_node) = col.find_child("snapshot")
            && let Some(bytes) = snap_node.content_bytes()
        {
            if let Ok(ext) = ExternalBlobReference::decode(bytes)
                && ext.direct_path.is_some()
                && ext.media_key.is_some()
            {
                let dec = download_and_decrypt_external_blob(http, &ext, MediaType::AppState).await?;
                let snap = SyncdSnapshot::decode(dec.as_slice())
                    .map_err(|e| ClientError::Protocol(e.to_string()))?;
                total += apply_syncd_snapshot(store, &name, &snap)?;
            } else if let Ok(snap) = SyncdSnapshot::decode(bytes) {
                total += apply_syncd_snapshot(store, &name, &snap)?;
            }
        }
        if let Some(patches_node) = col.find_child("patches") {
            for patch_node in patches_node.children_nodes() {
                if patch_node.tag == "patch"
                    && let Some(bytes) = patch_node.content_bytes()
                    && let Ok(mut patch) = SyncdPatch::decode(bytes)
                {
                    if let Some(ext) = &patch.external_mutations {
                        let dec =
                            download_and_decrypt_external_blob(http, ext, MediaType::AppState)
                                .await?;
                        if let Ok(muts) = SyncdMutations::decode(dec.as_slice()) {
                            patch.mutations.extend(muts.mutations);
                        }
                    }
                    total += apply_syncd_patch(store, &name, &patch)?;
                }
            }
        }
    }
    Ok(total)
}

/// Downloads/extracts, decrypts (`MediaType::History`), zlib-decompresses, and stores a `HistorySyncNotification`.
pub async fn process_history_sync_notification(
    http: &reqwest::Client,
    store: &WaStore,
    notif: &HistorySyncNotification,
) -> Result<usize, ClientError> {
    let plain_bytes = if let Some(inline) = notif
        .initial_hist_bootstrap_inline_payload
        .as_ref()
        .filter(|b| !b.is_empty())
    {
        tracing::info!(
            "processing inline history sync payload ({} bytes)",
            inline.len()
        );
        inline.to_vec()
    } else {
        let direct_path = notif
            .direct_path
            .as_deref()
            .ok_or_else(|| ClientError::Media("history sync missing direct_path".into()))?;
        let media_key: [u8; 32] = notif
            .media_key
            .as_deref()
            .ok_or_else(|| ClientError::Media("history sync missing media_key".into()))?
            .try_into()
            .map_err(|_| ClientError::Media("history sync invalid media_key length".into()))?;

        let url = format!("https://mmg.whatsapp.net{}", normalize_dp(direct_path));
        let expected_sha = notif.file_sha256.as_deref().map(|b| b.to_vec());
        download_and_decrypt_to_bytes(
            http,
            &url,
            &media_key,
            MediaType::History,
            expected_sha.as_deref(),
        )
        .await?
    };

    let mut decompressed = Vec::new();
    let mut decoder = ZlibDecoder::new(plain_bytes.as_slice());
    decoder
        .read_to_end(&mut decompressed)
        .map_err(|e| ClientError::Protocol(format!("history sync zlib decode failed: {e}")))?;

    let hs = HistorySync::decode(decompressed.as_slice())
        .map_err(|e| ClientError::Protocol(format!("history sync protobuf decode failed: {e}")))?;
    tracing::info!(
        "decoded HistorySync sync_type={:?} conversations={} pushnames={}",
        hs.sync_type,
        hs.conversations.len(),
        hs.pushnames.len()
    );

    let now = chrono::Utc::now().timestamp();
    for pn in &hs.pushnames {
        if let (Some(id), Some(name)) = (&pn.id, &pn.pushname)
            && !name.is_empty()
        {
            let _ = store.upsert_contact(&ContactRecord {
                jid: id.clone(),
                name: None,
                push_name: Some(name.clone()),
                updated_at: now,
            });
        }
    }

    let mut count = 0usize;
    for conv in &hs.conversations {
        let chat_jid = conv
            .id
            .parse::<Jid>()
            .map(|j| j.bare_string())
            .unwrap_or_else(|_| conv.id.clone());
        let muted_until = conv.mute_end_time.map(|t| t as i64);
        let pinned = conv.pinned.map(|p| p > 0);
        let _ = store.update_chat_history_meta(
            &chat_jid,
            conv.name.as_deref(),
            conv.unread_count,
            pinned,
            conv.archived,
            muted_until,
        );

        for hmsg in &conv.messages {
            let Some(wmi) = &hmsg.message else {
                continue;
            };
            let Some(msg_id) = &wmi.key.id else {
                continue;
            };
            let from_me = wmi.key.from_me.unwrap_or(false);
            let sender = wmi
                .participant
                .as_deref()
                .or(wmi.key.participant.as_deref())
                .or(wmi.key.remote_jid.as_deref())
                .unwrap_or(&chat_jid);
            let sender_bare = sender
                .parse::<Jid>()
                .map(|j| j.bare_string())
                .unwrap_or_else(|_| sender.to_string());
            let ts = wmi.message_timestamp.unwrap_or(0) as i64;
            let seq = hmsg.msg_order_id.unwrap_or(0) as i64;
            let status = match wmi.status.and_then(|s| web_message_info::Status::try_from(s).ok()) {
                Some(web_message_info::Status::Pending) => MessageStatus::Pending,
                Some(web_message_info::Status::ServerAck) => MessageStatus::ServerAck,
                Some(web_message_info::Status::DeliveryAck) => MessageStatus::Delivered,
                Some(web_message_info::Status::Read)
                | Some(web_message_info::Status::Played) => MessageStatus::Read,
                _ => MessageStatus::Delivered,
            };

            let Some(e2e) = &wmi.message else {
                continue;
            };
            let (msg_type, body_text, reply_to_id, raw_media_meta) =
                extract_ui_content(msg_id, e2e);
            if body_text.is_none() && raw_media_meta.is_none() {
                continue;
            }

            let title = conv.name.as_deref().unwrap_or(&chat_jid);
            let stored = StoredMessage {
                id: msg_id.clone(),
                chat_jid: chat_jid.clone(),
                sender_jid: sender_bare,
                from_me,
                timestamp: ts,
                seq,
                msg_type,
                body_text,
                reply_to_id,
                status,
                raw_media_meta,
            };
            if store.insert_message(title, &stored, false).is_ok() {
                count += 1;
            }
        }
    }

    Ok(count)
}

async fn download_and_decrypt_external_blob(
    http: &reqwest::Client,
    ext: &ExternalBlobReference,
    media_type: MediaType,
) -> Result<Vec<u8>, ClientError> {
    let direct_path = ext
        .direct_path
        .as_deref()
        .ok_or_else(|| ClientError::Media("external blob missing direct_path".into()))?;
    let media_key: [u8; 32] = ext
        .media_key
        .as_deref()
        .ok_or_else(|| ClientError::Media("external blob missing media_key".into()))?
        .try_into()
        .map_err(|_| ClientError::Media("external blob invalid media_key length".into()))?;
    let url = format!("https://mmg.whatsapp.net{}", normalize_dp(direct_path));
    download_and_decrypt_to_bytes(http, &url, &media_key, media_type, ext.file_sha256.as_deref())
        .await
}

async fn download_and_decrypt_to_bytes(
    http: &reqwest::Client,
    url: &str,
    media_key: &[u8; 32],
    media_type: MediaType,
    expected_sha256: Option<&[u8]>,
) -> Result<Vec<u8>, ClientError> {
    let stamp = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let enc_tmp = std::env::temp_dir().join(format!("wa_blob_{}_{stamp}.enc.tmp", std::process::id()));
    let dec_tmp = std::env::temp_dir().join(format!("wa_blob_{}_{stamp}.dec.tmp", std::process::id()));

    let resp = http
        .get(url)
        .send()
        .await
        .map_err(|e| ClientError::Media(format!("blob download failed: {e}")))?
        .error_for_status()
        .map_err(|e| ClientError::Media(format!("blob HTTP status error: {e}")))?;

    let mut enc_file = tokio::fs::File::create(&enc_tmp)
        .await
        .map_err(|e| ClientError::Media(e.to_string()))?;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| ClientError::Media(e.to_string()))?;
        enc_file
            .write_all(&bytes)
            .await
            .map_err(|e| ClientError::Media(e.to_string()))?;
    }
    enc_file
        .flush()
        .await
        .map_err(|e| ClientError::Media(e.to_string()))?;
    drop(enc_file);

    let enc_c = enc_tmp.clone();
    let dec_c = dec_tmp.clone();
    let key_c = *media_key;
    let sha_c = expected_sha256.map(|s| s.to_vec());

    let res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, ClientError> {
        let r = std::fs::File::open(&enc_c).map_err(|e| ClientError::Media(e.to_string()))?;
        let w = std::fs::File::create(&dec_c).map_err(|e| ClientError::Media(e.to_string()))?;
        let mut bw = BufWriter::new(w);
        decrypt_media_stream(r, &mut bw, &key_c, media_type, sha_c.as_deref())?;
        bw.flush().map_err(|e| ClientError::Media(e.to_string()))?;
        std::fs::read(&dec_c).map_err(|e| ClientError::Media(e.to_string()))
    })
    .await
    .map_err(|e| ClientError::Media(e.to_string()))?;

    let _ = tokio::fs::remove_file(&enc_tmp).await;
    let _ = tokio::fs::remove_file(&dec_tmp).await;
    res
}

fn apply_sync_action(
    store: &WaStore,
    index_blob: &[u8],
    action: &SyncActionData,
) -> Result<(), ClientError> {
    let idx_str = String::from_utf8_lossy(index_blob);
    let target_jid = extract_jid_from_index(&idx_str);
    let Some(val) = &action.value else {
        return Ok(());
    };
    let ts = val.timestamp.unwrap_or_else(|| chrono::Utc::now().timestamp());

    if let Some(contact) = &val.contact_action
        && let Some(jid) = target_jid.as_deref()
    {
        store.upsert_contact(&ContactRecord {
            jid: jid.to_string(),
            name: contact.full_name.clone().or_else(|| contact.first_name.clone()),
            push_name: None,
            updated_at: ts,
        })?;
    }

    if let Some(jid) = target_jid.as_deref() {
        let pinned = val.pin_action.as_ref().and_then(|p| p.pinned);
        let archived = val.archive_chat_action.as_ref().and_then(|a| a.archived);
        let muted_until = val.mute_action.as_ref().map(|m| {
            if m.muted == Some(true) {
                m.mute_end_timestamp.unwrap_or(i64::MAX)
            } else {
                0
            }
        });
        if pinned.is_some() || archived.is_some() || muted_until.is_some() {
            store.update_chat_flags(jid, pinned, archived, muted_until)?;
        }
        if val
            .mark_chat_as_read_action
            .as_ref()
            .and_then(|r| r.read)
            == Some(true)
        {
            store.mark_chat_read(jid)?;
        }
    }

    Ok(())
}

fn extract_jid_from_index(idx_str: &str) -> Option<String> {
    if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(idx_str) {
        for item in arr.iter().skip(1) {
            if let Some(s) = item.as_str()
                && s.contains('@')
            {
                return Some(s.to_string());
            }
        }
    }
    None
}
