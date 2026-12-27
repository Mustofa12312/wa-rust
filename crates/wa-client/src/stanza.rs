use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use prost::Message;
use wa_binary::{Jid, Node, DEFAULT_PROTOCOL_CONFIG};
use wa_crypto::SignedPreKeyRecord;
use wa_proto::wa6::{
    client_payload::{user_agent, web_info, ConnectReason, ConnectType, DevicePairingRegistrationData, UserAgent, WebInfo},
    companion_props, ClientPayload, CompanionProps,
};
use wa_store::StoredDeviceIdentity;

/// Builds the `ClientPayload` protobuf sent inside `HandshakeMessage.client_finish.payload`.
pub fn build_client_payload(
    identity: &StoredDeviceIdentity,
    spk: &SignedPreKeyRecord,
) -> ClientPayload {
    let (v1, v2, v3) = DEFAULT_PROTOCOL_CONFIG.wa_web_version;
    let app_version = user_agent::AppVersion {
        primary: Some(v1),
        secondary: Some(v2),
        tertiary: Some(v3),
        quaternary: None,
        quinary: None,
    };

    let user_agent = UserAgent {
        platform: Some(user_agent::Platform::Web as i32),
        app_version: Some(app_version.clone()),
        os_version: Some("0.1".to_string()),
        manufacturer: Some(String::new()),
        device: Some("Linux".to_string()),
        os_build_number: Some("0.1".to_string()),
        release_channel: Some(user_agent::ReleaseChannel::Release as i32),
        locale_language_iso6391: Some("en".to_string()),
        locale_country_iso31661_alpha2: Some("US".to_string()),
        ..Default::default()
    };

    let web_info = WebInfo {
        ref_token: None,
        version: Some(format!("{v1}.{v2}.{v3}")),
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
        let username = jid_str
            .split('@')
            .next()
            .and_then(|u| u.split(':').next())
            .and_then(|n| n.parse::<u64>().ok());

        return ClientPayload {
            username,
            passive: Some(false),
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
        os: Some("Ubuntu Linux".to_string()),
        version: Some(app_version),
        platform_type: Some(companion_props::PlatformType::Desktop as i32),
        require_full_sync: Some(false),
        history_sync_config: Some(companion_props::HistorySyncConfig {
            recent_sync_days_limit: Some(30),
            inline_initial_payload_in_e2ee_msg: Some(true),
            ..Default::default()
        }),
    };

    let mut reg_id_bytes = [0u8; 4];
    reg_id_bytes.copy_from_slice(&identity.registration_id.to_be_bytes());
    let mut spk_id_bytes = [0u8; 3];
    let spk_be = spk.id.to_be_bytes();
    spk_id_bytes.copy_from_slice(&spk_be[1..4]);

    ClientPayload {
        passive: Some(false),
        user_agent: Some(user_agent),
        web_info: Some(web_info),
        push_name: Some(identity.push_name.clone()),
        connect_type: Some(ConnectType::WifiUnknown as i32),
        connect_reason: Some(ConnectReason::UserActivated as i32),
        device_pairing_data: Some(DevicePairingRegistrationData {
            e_regid: Some(reg_id_bytes.to_vec().into()),
            e_keytype: Some(vec![5u8].into()),
            e_ident: Some(identity.identity_dh_pub.to_vec().into()),
            e_skey_id: Some(spk_id_bytes.to_vec().into()),
            e_skey_val: Some(spk.keypair.public.to_vec().into()),
            e_skey_sig: Some(spk.signature.clone().into()),
            build_hash: Some(vec![0u8; 16].into()),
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
    let mut reg_bytes = [0u8; 4];
    reg_bytes.copy_from_slice(&reg_id.to_be_bytes());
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

pub fn build_prekey_query_iq(id: &str, target: &Jid) -> Node {
    Node::new("iq")
        .attr("id", id)
        .attr("xmlns", "encrypt")
        .attr("type", "get")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .children(vec![Node::new("key").children(vec![
            Node::new("user").attr_jid("jid", target.clone()),
        ])])
}

pub fn build_pair_success_ack(iq_id: &str, signed_identity_blob: Vec<u8>) -> Node {
    Node::new("iq")
        .attr("id", iq_id)
        .attr("type", "result")
        .attr_jid("to", Jid::server_only("s.whatsapp.net"))
        .children(vec![Node::new("pair-device-sign").children(vec![
            Node::new("device-identity").bytes(signed_identity_blob),
        ])])
}
