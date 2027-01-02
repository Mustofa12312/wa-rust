use crate::error::ClientError;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use md5::{Digest, Md5};
use prost::Message;
use sha2::Sha256;
use wa_binary::{Jid, Node, DEFAULT_PROTOCOL_CONFIG};
use wa_crypto::{PreKeyBundle, PreKeyRecord, SignedPreKeyRecord, DJB_KEY_TYPE};
use wa_proto::wa6::{
    client_payload::{
        user_agent, web_info, ConnectReason, ConnectType, DevicePairingRegistrationData,
        UserAgent, WebInfo,
    },
    companion_props, ClientPayload, CompanionProps,
};
use wa_store::StoredDeviceIdentity;

/// Builds the `ClientPayload` protobuf sent inside `HandshakeMessage.client_finish.payload`.
pub fn build_client_payload(
    identity: &StoredDeviceIdentity,
    spk: &SignedPreKeyRecord,
) -> ClientPayload {
    let (v1, v2, v3) = DEFAULT_PROTOCOL_CONFIG.wa_web_version;
    let version_str = format!("{v1}.{v2}.{v3}");
    let version_hash: [u8; 16] = Md5::digest(version_str.as_bytes()).into();

    let app_version = user_agent::AppVersion {
        primary: Some(v1),
        secondary: Some(v2),
        tertiary: Some(v3),
        quaternary: None,
        quinary: None,
    };

    let user_agent = UserAgent {
        platform: Some(user_agent::Platform::Web as i32),
        app_version: Some(app_version),
        mcc: Some("000".to_string()),
        mnc: Some("000".to_string()),
        os_version: Some("0.1".to_string()),
        manufacturer: Some(String::new()),
        device: Some("Desktop".to_string()),
        os_build_number: Some("0.1".to_string()),
        release_channel: Some(user_agent::ReleaseChannel::Release as i32),
        locale_language_iso6391: Some("en".to_string()),
        locale_country_iso31661_alpha2: Some("US".to_string()),
        ..Default::default()
    };

    let web_info = WebInfo {
        ref_token: None,
        version: Some(version_str),
        web_sub_platform: Some(web_info::WebSubPlatform::WebBrowser as i32),
        webd_payload: Some(web_info::WebdPayload {
            uses_participant_in_key: Some(true),
            supports_starred_messages: Some(true),
            supports_document_messages: Some(true),
            supports_url_messages: Some(true),
            supports_media_retry: Some(true),
            supports_e2e_image: Some(true),
            supports_e2e_video: Some(true),
            supports_e2e_audio: Some(true),
            supports_e2e_document: Some(true),
            document_types: None,
            features: None,
        }),
    };

    if let Some(jid_str) = &identity.jid {
        let parsed_jid: Option<Jid> = jid_str.parse().ok();
        let username = parsed_jid
            .as_ref()
            .and_then(|j| j.user.parse::<u64>().ok());
        let device = parsed_jid.as_ref().map(|j| j.device as u32);

        return ClientPayload {
            username,
            device,
            passive: Some(false),
            pull: Some(true),
            lid_db_migrated: Some(true),
            lc: Some(1),
            user_agent: Some(user_agent),
            web_info: Some(web_info),
            push_name: Some(identity.push_name.clone()),
            session_id: Some(rand::random::<i32>()),
            short_connect: Some(true),
            connect_type: Some(ConnectType::WifiUnknown as i32),
            connect_reason: Some(ConnectReason::UserActivated as i32),
            ..Default::default()
        };
    }

    let companion_props = CompanionProps {
        os: Some("Linux".to_string()),
        version: Some(user_agent::AppVersion {
            primary: Some(0),
            secondary: Some(1),
            tertiary: Some(0),
            quaternary: None,
            quinary: None,
        }),
        platform_type: Some(companion_props::PlatformType::Chrome as i32),
        require_full_sync: Some(false),
        history_sync_config: Some(companion_props::HistorySyncConfig {
            storage_quota_mb: Some(10240),
            recent_sync_days_limit: Some(30),
            inline_initial_payload_in_e2ee_msg: Some(true),
            support_call_log_history: Some(true),
            support_bot_user_agent_chat_history: Some(true),
            support_cag_reactions_and_polls: Some(true),
            support_biz_hosted_msg: Some(true),
            support_recent_sync_chunk_message_count_tuning: Some(true),
            support_hosted_group_msg: Some(true),
            support_fbid_bot_chat_history: Some(true),
            support_message_association: Some(true),
            support_group_history: Some(true),
            thumbnail_sync_days_limit: Some(60),
            ..Default::default()
        }),
    };

    let reg_id_bytes = identity.registration_id.to_be_bytes();
    let spk_be = spk.id.to_be_bytes();

    ClientPayload {
        passive: Some(false),
        pull: Some(false),
        user_agent: Some(user_agent),
        web_info: Some(web_info),
        push_name: Some(identity.push_name.clone()),
        connect_type: Some(ConnectType::WifiUnknown as i32),
        connect_reason: Some(ConnectReason::UserActivated as i32),
        device_pairing_data: Some(DevicePairingRegistrationData {
            e_regid: Some(reg_id_bytes.to_vec().into()),
            e_keytype: Some(vec![DJB_KEY_TYPE].into()),
            e_ident: Some(identity.identity_dh_pub.to_vec().into()),
            e_skey_id: Some(spk_be[1..4].to_vec().into()),
            e_skey_val: Some(spk.keypair.public.to_vec().into()),
            e_skey_sig: Some(spk.signature.clone().into()),
            build_hash: Some(version_hash.to_vec().into()),
            device_props: Some(companion_props.encode_to_vec().into()),
        }),
        ..Default::default()
    }
}

/// Formats the WhatsApp Web Multi-Device QR payload string:
/// `<ref>,<noise_pub_b64>,<identity_pub_b64>,<adv_secret_b64>`
pub fn format_qr_payload(ref_token: &str, identity: &StoredDeviceIdentity) -> String {
    format!(
        "{},{},{},{}",
        ref_token,
        B64.encode(&identity.noise_pub),
        B64.encode(identity.identity_dh_pub),
        B64.encode(identity.adv_secret),
    )
}

pub fn build_ping_iq(id: &str) -> Node {
    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "w:p")
        .attr("type", "get")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .children(vec![Node::new("ping")])
}

pub fn build_pong_iq(id: &str, to: &Jid) -> Node {
    Node::new("iq")
        .attr("id", id)
        .attr("type", "result")
        .attr_jid("to", to.clone())
}

pub fn build_receipt_node(
    to: &Jid,
    msg_id: &str,
    receipt_type: Option<&str>,
    participant: Option<&Jid>,
) -> Node {
    let mut node = Node::new("receipt")
        .attr("id", msg_id)
        .attr_jid("to", to.clone());
    if let Some(rt) = receipt_type {
        node = node.attr("type", rt);
    }
    if let Some(p) = participant {
        node = node.attr_jid("participant", p.clone());
    }
    node
}

pub fn build_retry_receipt_node(to: &Jid, msg_id: &str, retry_count: u8, reg_id: u32) -> Node {
    let reg_bytes = reg_id.to_be_bytes();
    Node::new("receipt")
        .attr("id", msg_id)
        .attr("type", "retry")
        .attr_jid("to", to.clone())
        .children(vec![
            Node::new("retry")
                .attr("count", retry_count.to_string())
                .attr("id", msg_id),
            Node::new("registration").bytes(reg_bytes.to_vec()),
        ])
}

pub fn build_encrypted_message_stanza(
    id: &str,
    to: &Jid,
    enc_type: &str,
    ciphertext: Vec<u8>,
    timestamp: i64,
    media_type: Option<&str>,
) -> Node {
    let mut enc = Node::new("enc")
        .attr("v", "2")
        .attr("type", enc_type)
        .bytes(ciphertext);
    if let Some(mt) = media_type {
        enc = enc.attr("mediatype", mt);
    }

    Node::new("message")
        .attr("id", id)
        .attr("type", if media_type.is_some() { "media" } else { "text" })
        .attr("t", timestamp.to_string())
        .attr_jid("to", to.clone())
        .children(vec![enc])
}

pub fn build_prekey_upload_iq(
    id: &str,
    identity: &StoredDeviceIdentity,
    spk: &SignedPreKeyRecord,
    prekeys: &[PreKeyRecord],
) -> Node {
    let reg_bytes = identity.registration_id.to_be_bytes();
    let pk_nodes: Vec<Node> = prekeys
        .iter()
        .map(|pk| {
            let pk_be = pk.id.to_be_bytes();
            Node::new("key").children(vec![
                Node::new("id").bytes(pk_be[1..4].to_vec()),
                Node::new("value").bytes(pk.keypair.public.to_vec()),
            ])
        })
        .collect();
    let spk_be = spk.id.to_be_bytes();
    let spk_node = Node::new("skey").children(vec![
        Node::new("id").bytes(spk_be[1..4].to_vec()),
        Node::new("value").bytes(spk.keypair.public.to_vec()),
        Node::new("signature").bytes(spk.signature.clone()),
    ]);

    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "encrypt")
        .attr("type", "set")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .children(vec![
            Node::new("registration").bytes(reg_bytes.to_vec()),
            Node::new("type").bytes(vec![DJB_KEY_TYPE]),
            Node::new("identity").bytes(identity.identity_dh_pub.to_vec()),
            Node::new("list").children(pk_nodes),
            spk_node,
        ])
}

pub fn build_prekey_query_iq(id: &str, target: &Jid) -> Node {
    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "encrypt")
        .attr("type", "get")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .children(vec![Node::new("key").children(vec![Node::new("user")
            .attr_jid("jid", target.clone())
            .attr("reason", "identity")])])
}

/// Parses `<iq type="result"><list><user jid="...">...</user></list></iq>` into a `PreKeyBundle`.
pub fn parse_prekey_bundle_response(resp: &Node) -> Result<PreKeyBundle, ClientError> {
    let list = resp
        .find_child("list")
        .ok_or_else(|| ClientError::Protocol("prekey response missing <list>".into()))?;
    let user = list
        .find_child("user")
        .ok_or_else(|| ClientError::Protocol("prekey response missing <user>".into()))?;
    if let Some(err) = user.find_child("error") {
        return Err(ClientError::Protocol(format!(
            "prekey query error: {:?}",
            err.get_attr_str("text")
        )));
    }

    let reg_bytes = user
        .find_child("registration")
        .and_then(|n| n.content_bytes())
        .ok_or_else(|| ClientError::Protocol("missing <registration>".into()))?;
    if reg_bytes.len() != 4 {
        return Err(ClientError::Protocol("invalid <registration> length".into()));
    }
    let registration_id = u32::from_be_bytes(reg_bytes.try_into().unwrap());

    let keys_node = user.find_child("keys").unwrap_or(user);
    let ident_bytes = keys_node
        .find_child("identity")
        .and_then(|n| n.content_bytes())
        .ok_or_else(|| ClientError::Protocol("missing <identity>".into()))?;
    let identity_dh_pub: [u8; 32] = ident_bytes
        .try_into()
        .map_err(|_| ClientError::Protocol("invalid <identity> length".into()))?;

    let skey = keys_node
        .find_child("skey")
        .ok_or_else(|| ClientError::Protocol("missing <skey>".into()))?;
    let skey_id_bytes = skey
        .find_child("id")
        .and_then(|n| n.content_bytes())
        .ok_or_else(|| ClientError::Protocol("missing <skey>/<id>".into()))?;
    let signed_prekey_id = parse_3_or_4_byte_id(skey_id_bytes)?;
    let signed_prekey_pub: [u8; 32] = skey
        .find_child("value")
        .and_then(|n| n.content_bytes())
        .ok_or_else(|| ClientError::Protocol("missing <skey>/<value>".into()))?
        .try_into()
        .map_err(|_| ClientError::Protocol("invalid <skey>/<value> length".into()))?;
    let signed_prekey_sig = skey
        .find_child("signature")
        .and_then(|n| n.content_bytes())
        .ok_or_else(|| ClientError::Protocol("missing <skey>/<signature>".into()))?
        .to_vec();

    let (one_time_prekey_id, one_time_prekey_pub) = if let Some(key_node) = keys_node.find_child("key") {
        let kid_bytes = key_node
            .find_child("id")
            .and_then(|n| n.content_bytes())
            .ok_or_else(|| ClientError::Protocol("missing <key>/<id>".into()))?;
        let kid = parse_3_or_4_byte_id(kid_bytes)?;
        let kval: [u8; 32] = key_node
            .find_child("value")
            .and_then(|n| n.content_bytes())
            .ok_or_else(|| ClientError::Protocol("missing <key>/<value>".into()))?
            .try_into()
            .map_err(|_| ClientError::Protocol("invalid <key>/<value> length".into()))?;
        (Some(kid), Some(kval))
    } else {
        (None, None)
    };

    Ok(PreKeyBundle {
        registration_id,
        identity_dh_pub,
        signed_prekey_id,
        signed_prekey_pub,
        signed_prekey_sig,
        one_time_prekey_id,
        one_time_prekey_pub,
    })
}

fn parse_3_or_4_byte_id(bytes: &[u8]) -> Result<u32, ClientError> {
    match bytes.len() {
        3 => Ok(u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]])),
        4 => Ok(u32::from_be_bytes(bytes.try_into().unwrap())),
        _ => Err(ClientError::Protocol("invalid prekey id byte length".into())),
    }
}

pub fn build_pair_success_ack(
    iq_id: &str,
    self_signed_identity_blob: Vec<u8>,
    key_index: u32,
) -> Node {
    Node::new("iq")
        .attr("id", iq_id)
        .attr("type", "result")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .children(vec![Node::new("pair-device-sign").children(vec![
            Node::new("device-identity")
                .attr("key-index", key_index.to_string())
                .bytes(self_signed_identity_blob),
        ])])
}

pub fn build_usync_devices_iq(id: &str, sid: &str, users: &[Jid]) -> Node {
    let user_nodes: Vec<Node> = users
        .iter()
        .map(|j| Node::new("user").attr_jid("jid", j.to_bare()))
        .collect();
    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "usync")
        .attr("type", "get")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .children(vec![Node::new("usync")
            .attr("sid", sid)
            .attr("mode", "query")
            .attr("last", "true")
            .attr("index", "0")
            .attr("context", "message")
            .children(vec![
                Node::new("query").children(vec![Node::new("devices").attr("version", "2")]),
                Node::new("list").children(user_nodes),
            ])])
}

/// Extracts all `(user_bare_jid, device_id)` targets from a `usync` devices response.
pub fn parse_usync_devices_response(resp: &Node) -> Result<Vec<Jid>, ClientError> {
    let mut devices = Vec::new();
    let Some(usync) = resp.find_child("usync") else {
        return Ok(devices);
    };
    let Some(list) = usync.find_child("list") else {
        return Ok(devices);
    };
    for user in list.children_nodes() {
        if user.tag != "user" {
            continue;
        }
        let Some(base_jid) = user.get_attr_jid("jid") else {
            continue;
        };
        if let Some(devs) = user.find_child("devices")
            && let Some(dlist) = devs.find_child("device-list")
        {
            for d in dlist.children_nodes() {
                if d.tag == "device"
                    && let Some(id_str) = d.get_attr_str("id")
                    && let Ok(dev_id) = id_str.parse::<u16>()
                {
                    let mut j = base_jid.to_bare();
                    j.device = dev_id;
                    devices.push(j);
                }
            }
        }
    }
    Ok(devices)
}

pub fn build_multi_prekey_query_iq(id: &str, targets: &[Jid]) -> Node {
    let users: Vec<Node> = targets
        .iter()
        .map(|t| {
            Node::new("user")
                .attr_jid("jid", t.clone())
                .attr("reason", "identity")
        })
        .collect();
    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "encrypt")
        .attr("type", "get")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .children(vec![Node::new("key").children(users)])
}

pub fn parse_multi_prekey_bundle_response(
    resp: &Node,
) -> Result<Vec<(Jid, PreKeyBundle)>, ClientError> {
    let list = resp
        .find_child("list")
        .ok_or_else(|| ClientError::Protocol("prekey response missing <list>".into()))?;
    let mut out = Vec::new();
    for user in list.children_nodes() {
        if user.tag != "user" {
            continue;
        }
        if user.find_child("error").is_some() {
            continue;
        }
        let Some(jid) = user.get_attr_jid("jid") else {
            continue;
        };
        if let Ok(bundle) = parse_user_prekey_node(user) {
            out.push((jid, bundle));
        }
    }
    Ok(out)
}

fn parse_user_prekey_node(user: &Node) -> Result<PreKeyBundle, ClientError> {
    let reg_bytes = user
        .find_child("registration")
        .and_then(|n| n.content_bytes())
        .ok_or_else(|| ClientError::Protocol("missing <registration>".into()))?;
    if reg_bytes.len() != 4 {
        return Err(ClientError::Protocol("invalid <registration> length".into()));
    }
    let registration_id = u32::from_be_bytes(reg_bytes.try_into().unwrap());

    let keys_node = user.find_child("keys").unwrap_or(user);
    let ident_bytes = keys_node
        .find_child("identity")
        .and_then(|n| n.content_bytes())
        .ok_or_else(|| ClientError::Protocol("missing <identity>".into()))?;
    let identity_dh_pub: [u8; 32] = ident_bytes
        .try_into()
        .map_err(|_| ClientError::Protocol("invalid <identity> length".into()))?;

    let skey = keys_node
        .find_child("skey")
        .ok_or_else(|| ClientError::Protocol("missing <skey>".into()))?;
    let skey_id_bytes = skey
        .find_child("id")
        .and_then(|n| n.content_bytes())
        .ok_or_else(|| ClientError::Protocol("missing <skey>/<id>".into()))?;
    let signed_prekey_id = parse_3_or_4_byte_id(skey_id_bytes)?;
    let signed_prekey_pub: [u8; 32] = skey
        .find_child("value")
        .and_then(|n| n.content_bytes())
        .ok_or_else(|| ClientError::Protocol("missing <skey>/<value>".into()))?
        .try_into()
        .map_err(|_| ClientError::Protocol("invalid <skey>/<value> length".into()))?;
    let signed_prekey_sig = skey
        .find_child("signature")
        .and_then(|n| n.content_bytes())
        .ok_or_else(|| ClientError::Protocol("missing <skey>/<signature>".into()))?
        .to_vec();

    let (one_time_prekey_id, one_time_prekey_pub) =
        if let Some(key_node) = keys_node.find_child("key") {
            let kid_bytes = key_node
                .find_child("id")
                .and_then(|n| n.content_bytes())
                .ok_or_else(|| ClientError::Protocol("missing <key>/<id>".into()))?;
            let kid = parse_3_or_4_byte_id(kid_bytes)?;
            let kval: [u8; 32] = key_node
                .find_child("value")
                .and_then(|n| n.content_bytes())
                .ok_or_else(|| ClientError::Protocol("missing <key>/<value>".into()))?
                .try_into()
                .map_err(|_| ClientError::Protocol("invalid <key>/<value> length".into()))?;
            (Some(kid), Some(kval))
        } else {
            (None, None)
        };

    Ok(PreKeyBundle {
        registration_id,
        identity_dh_pub,
        signed_prekey_id,
        signed_prekey_pub,
        signed_prekey_sig,
        one_time_prekey_id,
        one_time_prekey_pub,
    })
}

pub fn build_group_info_iq(id: &str, group_jid: &Jid) -> Node {
    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "w:g2")
        .attr("type", "get")
        .attr_jid("to", group_jid.clone())
        .children(vec![Node::new("query").attr("request", "interactive")])
}

pub fn parse_group_info_response(resp: &Node) -> Result<(Option<String>, Vec<Jid>), ClientError> {
    let group = resp
        .find_child("group")
        .ok_or_else(|| ClientError::Protocol("group info missing <group>".into()))?;
    let subject = group.get_attr_str("subject");
    let mut participants = Vec::new();
    for child in group.children_nodes() {
        if child.tag == "participant"
            && let Some(jid) = child.get_attr_jid("jid")
        {
            participants.push(jid.to_bare());
        }
    }
    Ok((subject, participants))
}

pub fn build_media_conn_iq(id: &str) -> Node {
    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "w:m")
        .attr("type", "set")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .children(vec![Node::new("media_conn")])
}

pub fn parse_media_conn_response(resp: &Node) -> Result<(String, Vec<String>), ClientError> {
    let mc = resp
        .find_child("media_conn")
        .ok_or_else(|| ClientError::Protocol("missing <media_conn>".into()))?;
    let auth = mc
        .get_attr_str("auth")
        .ok_or_else(|| ClientError::Protocol("media_conn missing auth".into()))?;
    let hosts: Vec<String> = mc
        .children_nodes()
        .iter()
        .filter(|n| n.tag == "host")
        .filter_map(|n| n.get_attr_str("hostname"))
        .collect();
    if hosts.is_empty() {
        return Err(ClientError::Protocol("media_conn returned no hosts".into()));
    }
    Ok((auth, hosts))
}

pub fn build_app_state_sync_iq(
    id: &str,
    collection: &str,
    version: u64,
    return_snapshot: bool,
) -> Node {
    let mut col = Node::new("collection")
        .attr("name", collection)
        .attr("version", version.to_string());
    if return_snapshot {
        col = col.attr("return_snapshot", "true");
    }
    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "w:sync:app:state")
        .attr("type", "set")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .children(vec![Node::new("sync").children(vec![col])])
}

pub fn compute_phash(jids: &[Jid]) -> String {
    let mut strs: Vec<String> = jids.iter().map(ToString::to_string).collect();
    strs.sort();
    let mut hasher = Sha256::new();
    for s in &strs {
        hasher.update(s.as_bytes());
    }
    let digest = hasher.finalize();
    format!("2:{}", B64.encode(&digest[..6]))
}

#[allow(clippy::too_many_arguments)]
pub fn build_participants_message_stanza(
    id: &str,
    to: &Jid,
    msg_type: &str,
    timestamp: i64,
    participants: Vec<(Jid, &'static str, Vec<u8>)>,
    skmsg_ct: Option<Vec<u8>>,
    media_type: Option<&str>,
    device_identity_blob: Option<Vec<u8>>,
    phash: Option<&str>,
) -> Node {
    let mut children = Vec::new();
    if let Some(sk_bytes) = skmsg_ct {
        let mut enc = Node::new("enc")
            .attr("v", "2")
            .attr("type", "skmsg")
            .bytes(sk_bytes);
        if let Some(mt) = media_type {
            enc = enc.attr("mediatype", mt);
        }
        children.push(enc);
    }

    if !participants.is_empty() {
        let to_nodes: Vec<Node> = participants
            .into_iter()
            .map(|(jid, enc_type, ct)| {
                let mut enc = Node::new("enc")
                    .attr("v", "2")
                    .attr("type", enc_type)
                    .bytes(ct);
                if let Some(mt) = media_type {
                    enc = enc.attr("mediatype", mt);
                }
                Node::new("to").attr_jid("jid", jid).children(vec![enc])
            })
            .collect();
        children.push(Node::new("participants").children(to_nodes));
    }

    if let Some(blob) = device_identity_blob {
        children.push(Node::new("device-identity").bytes(blob));
    }

    let mut msg = Node::new("message")
        .attr("id", id)
        .attr("type", msg_type)
        .attr("t", timestamp.to_string())
        .attr_jid("to", to.clone());
    if let Some(ph) = phash {
        msg = msg.attr("phash", ph);
    }
    msg.children(children)
}

pub fn build_active_iq(id: &str) -> Node {
    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "passive")
        .attr("type", "set")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .children(vec![Node::new("active")])
}

pub fn build_presence_available(push_name: &str) -> Node {
    Node::new("presence")
        .attr("type", "available")
        .attr("name", push_name)
}

pub fn build_participating_groups_iq(id: &str) -> Node {
    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "w:g2")
        .attr("type", "get")
        .attr_jid("to", Jid::server_only("g.us"))
        .children(vec![Node::new("participating").children(vec![
            Node::new("participants"),
            Node::new("description"),
        ])])
}

pub fn parse_participating_groups_response(resp: &Node) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(groups) = resp.find_child("groups") else {
        return out;
    };
    for g in groups.children_nodes() {
        if g.tag != "group" {
            continue;
        }
        let Some(id_attr) = g.get_attr_str("id") else {
            continue;
        };
        let jid = if id_attr.contains('@') {
            id_attr
        } else {
            format!("{id_attr}@g.us")
        };
        let subject = g.get_attr_str("subject").unwrap_or_else(|| jid.clone());
        out.push((jid, subject));
    }
    out
}

pub fn build_profile_picture_iq(id: &str, target: &Jid) -> Node {
    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "w:profile:picture")
        .attr("type", "get")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .attr_jid("target", target.to_bare())
        .children(vec![Node::new("picture")
            .attr("type", "preview")
            .attr("query", "url")])
}

pub fn parse_profile_picture_response(resp: &Node) -> Option<String> {
    resp.find_child("picture")?.get_attr_str("url")
}
