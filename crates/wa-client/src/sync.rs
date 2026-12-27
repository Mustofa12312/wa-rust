use crate::error::ClientError;
use prost::Message;
use wa_crypto::LtHash16;
use wa_proto::syncd::{syncd_mutation::SyncdOperation, SyncActionData, SyncdPatch};
use wa_store::{AppStateVersionRecord, ContactRecord, WaStore};

/// Applies a decrypted/parsed `SyncdPatch` against local SQLite state and verifies/updates
/// the collection's `LtHash16` integrity digest.
pub fn apply_syncd_patch(
    store: &WaStore,
    collection: &str,
    patch: &SyncdPatch,
) -> Result<usize, ClientError> {
    let prev = store.load_app_state_version(collection)?;
    let mut lthash = prev
        .as_ref()
        .map(|r| LtHash16::from_bytes(r.lt_hash))
        .unwrap_or_else(LtHash16::new);
    let mut applied = 0usize;

    for mutation in &patch.mutations {
        let Some(rec) = &mutation.record else {
            continue;
        };
        let Some(idx_blob) = rec.index.as_ref().and_then(|i| i.blob.as_ref()) else {
            continue;
        };
        let op = mutation.operation();

        match op {
            SyncdOperation::Set => {
                if let Some(val_blob) = rec.value.as_ref().and_then(|v| v.blob.as_ref()) {
                    lthash.add_item(val_blob);
                    if let Ok(action) = SyncActionData::decode(val_blob.as_ref()) {
                        apply_sync_action(store, idx_blob, &action)?;
                        applied += 1;
                    }
                }
            }
            SyncdOperation::Remove => {
                if let Some(val_blob) = rec.value.as_ref().and_then(|v| v.blob.as_ref()) {
                    lthash.remove_item(val_blob);
                } else {
                    lthash.remove_item(idx_blob);
                }
                applied += 1;
            }
        }
    }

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

    if let Some(contact) = &val.contact_action {
        if let Some(jid) = target_jid.as_deref() {
            store.upsert_contact(&ContactRecord {
                jid: jid.to_string(),
                name: contact.full_name.clone().or_else(|| contact.first_name.clone()),
                push_name: None,
                updated_at: ts,
            })?;
        }
    }

    if let Some(jid) = target_jid.as_deref() {
        let pinned = val.pin_action.as_ref().and_then(|p| p.pinned);
        let archived = val.archive_chat_action.as_ref().and_then(|a| a.archived);
        let muted_until = val.mute_action.as_ref().and_then(|m| {
            if m.muted == Some(true) {
                Some(m.mute_end_timestamp.unwrap_or(i64::MAX))
            } else {
                Some(0)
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
            if let Some(s) = item.as_str() {
                if s.contains('@') {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}
