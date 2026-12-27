//! Generated WhatsApp Multi-Device Protocol Buffer definitions.

pub mod wa6 {
    include!(concat!(env!("OUT_DIR"), "/wa.wa6.rs"));
}

pub mod cert {
    include!(concat!(env!("OUT_DIR"), "/wa.cert.rs"));
}

pub mod adv {
    include!(concat!(env!("OUT_DIR"), "/wa.adv.rs"));
}

pub mod e2e {
    include!(concat!(env!("OUT_DIR"), "/wa.e2e.rs"));
}

pub mod syncd {
    include!(concat!(env!("OUT_DIR"), "/wa.syncd.rs"));
}

pub use prost::Message as ProstMessage;

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn handshake_message_roundtrip() {
        let msg = wa6::HandshakeMessage {
            client_hello: Some(wa6::handshake_message::ClientHello {
                ephemeral: Some(vec![1u8; 32].into()),
                static_key: None,
                payload: Some(b"hello".to_vec().into()),
            }),
            server_hello: None,
            client_finish: None,
        };
        let encoded = msg.encode_to_vec();
        let decoded = wa6::HandshakeMessage::decode(&encoded[..]).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn e2e_text_message_roundtrip() {
        let msg = e2e::Message {
            conversation: Some("Halo dari wa-rust!".to_string()),
            ..Default::default()
        };
        let encoded = msg.encode_to_vec();
        let decoded = e2e::Message::decode(&encoded[..]).unwrap();
        assert_eq!(decoded.conversation.as_deref(), Some("Halo dari wa-rust!"));
    }

    #[test]
    fn adv_signed_device_identity_roundtrip() {
        let dev = adv::AdvDeviceIdentity {
            raw_id: Some(12345),
            timestamp: Some(1700000000),
            key_index: Some(1),
            account_type: Some(adv::AdvEncryptionType::E2ee as i32),
            device_type: Some(adv::AdvEncryptionType::E2ee as i32),
        };
        let signed = adv::AdvSignedDeviceIdentity {
            details: Some(dev.encode_to_vec().into()),
            account_signature_key: Some(vec![7u8; 32].into()),
            account_signature: Some(vec![8u8; 64].into()),
            device_signature: Some(vec![9u8; 64].into()),
        };
        let bytes = signed.encode_to_vec();
        let decoded = adv::AdvSignedDeviceIdentity::decode(&bytes[..]).unwrap();
        let inner = adv::AdvDeviceIdentity::decode(decoded.details.unwrap()).unwrap();
        assert_eq!(inner.raw_id, Some(12345));
    }
}
