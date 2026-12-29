//! WhatsApp Multi-Device Binary XML encoder/decoder, JID types, token dictionaries, and 3-byte framing.

pub mod codec;
pub mod error;
pub mod frame;
pub mod jid;
pub mod node;
pub mod tokens;

pub use codec::{decode_node, encode_node, marshal, unmarshal};
pub use error::BinaryError;
pub use frame::{decode_frame, encode_frame, FrameBuffer, MAX_FRAME_LEN};
pub use jid::{Jid, BROADCAST_SERVER, DEFAULT_USER_SERVER, GROUP_SERVER, LID_SERVER};
pub use node::{AttrValue, Node, NodeContent};
pub use tokens::{ProtocolConfig, DEFAULT_PROTOCOL_CONFIG};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn jid_parse_and_display() {
        let j1: Jid = "628123456789@s.whatsapp.net".parse().unwrap();
        assert_eq!(j1.user, "628123456789");
        assert_eq!(j1.device, 0);
        assert_eq!(j1.server, "s.whatsapp.net");
        assert_eq!(j1.to_string(), "628123456789@s.whatsapp.net");

        let j2: Jid = "628123456789:3@s.whatsapp.net".parse().unwrap();
        assert_eq!(j2.device, 3);
        assert!(j2.is_ad());
        assert_eq!(j2.to_bare(), j1);
        assert_eq!(j2.to_string(), "628123456789:3@s.whatsapp.net");

        let grp: Jid = "12036301234567890@g.us".parse().unwrap();
        assert!(grp.is_group());
        assert_eq!(grp.to_string(), "12036301234567890@g.us");

        let lid_bare: Jid = "100200300@lid".parse().unwrap();
        let lid_dev: Jid = "100200300:2@lid".parse().unwrap();
        let node = Node::new("message")
            .attr_jid("from", lid_bare.clone())
            .attr_jid("participant", lid_dev.clone())
            .attr_jid("to", j2.clone());
        let decoded = unmarshal(&marshal(&node, false).unwrap()).unwrap();
        assert_eq!(decoded.get_attr_jid("from").as_ref(), Some(&lid_bare));
        assert_eq!(decoded.get_attr_jid("participant").as_ref(), Some(&lid_dev));
        assert_eq!(decoded.get_attr_jid("to").as_ref(), Some(&j2));
    }

    #[test]
    fn binary_xml_nested_node_roundtrip() {
        let from_jid: Jid = "628111222333:2@s.whatsapp.net".parse().unwrap();
        let to_jid = Jid::server_only("s.whatsapp.net");
        let stanza = Node::new("iq")
            .attr("id", "ABCDEF0123")
            .attr("type", "get")
            .attr("xmlns", "urn:xmpp:ping")
            .attr_jid("from", from_jid.clone())
            .attr_jid("to", to_jid.clone())
            .children(vec![
                Node::new("ping").attr("t", "1700000000"),
                Node::new("enc")
                    .attr("type", "pkmsg")
                    .attr("v", "2")
                    .bytes(Bytes::from_static(b"\x01\x02\x03\x04hello")),
            ]);

        let marshaled = marshal(&stanza, false).unwrap();
        assert_eq!(marshaled[0], tokens::FLAG_UNCOMPRESSED);
        let decoded = unmarshal(&marshaled).unwrap();
        assert_eq!(stanza, decoded);
    }

    #[test]
    fn binary_xml_zlib_compression_roundtrip() {
        let large_text = "Pesan uji panjang untuk memicu kompresi zlib. ".repeat(20);
        let stanza = Node::new("message")
            .attr("id", "DEAD1234BEEF")
            .attr("type", "text")
            .attr_jid("to", Jid::user("628987654321"))
            .children(vec![Node::new("body").text(large_text.clone())]);

        let marshaled = marshal(&stanza, true).unwrap();
        assert_eq!(marshaled[0], tokens::FLAG_COMPRESSED);
        assert!(marshaled.len() < large_text.len());
        let decoded = unmarshal(&marshaled).unwrap();
        assert_eq!(decoded.tag, stanza.tag);
        assert_eq!(decoded.attrs, stanza.attrs);
        assert_eq!(
            decoded.find_child("body").unwrap().content_str().as_deref(),
            Some(large_text.as_str())
        );
    }

    #[test]
    fn binary_xml_nibble_hex_and_double_tokens() {
        let node = Node::new("sync")
            .attr("collection", "critical_block")
            .attr("id", "DEADBEEF007") // odd-length HEX
            .attr("t", "17353000001") // odd-length NIBBLE
            .attr("status", "status@broadcast"); // double token
        let encoded = marshal(&node, false).unwrap();
        let decoded = unmarshal(&encoded).unwrap();
        assert_eq!(node, decoded);
    }

    #[test]
    fn binary_20_large_payload_roundtrip() {
        let big = vec![0xABu8; 70_000];
        let node = Node::new("media").bytes(Bytes::from(big.clone()));
        let mut buf = bytes::BytesMut::new();
        encode_node(&node, &mut buf).unwrap();
        let decoded = decode_node(&buf).unwrap();
        assert_eq!(decoded.content_bytes(), Some(big.as_slice()));
    }

    #[test]
    fn transport_3byte_frame_roundtrip_and_partial_chunks() {
        let payload = b"noise-handshake-payload-12345";
        let framed = encode_frame(payload, Some(&DEFAULT_PROTOCOL_CONFIG.noise_header)).unwrap();
        assert_eq!(&framed[..4], b"WA\x06\x03");

        let mut fb = FrameBuffer::new();
        // Skip 4-byte WA header on first packet as receiver does
        fb.push(&framed[4..10]);
        assert!(fb.next_frame().unwrap().is_none());
        fb.push(&framed[10..]);
        let extracted = fb.next_frame().unwrap().unwrap();
        assert_eq!(extracted.as_ref(), payload);
        assert!(fb.next_frame().unwrap().is_none());
    }
}
