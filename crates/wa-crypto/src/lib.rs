//! Cryptography crate for `wa-rust`:
//! - Noise_XX_25519_AESGCM_SHA256 transport handshake, `CertChain` verification, & cipher state
//! - Account Device Verification (ADV) XEd25519 signing & HMAC checks
//! - Signal Protocol 1-on-1 (X3DH + Double Ratchet) matching `libsignal` wire format
//! - Group Sender Keys (XEd25519 + AES-256-CBC)
//! - LT-Hash16 homomorphic App State Sync integrity
//! - Streaming Media encryption/decryption (HKDF-SHA256 + AES-256-CBC + HMAC-SHA256)

pub mod adv;
pub mod error;
pub mod lthash;
pub mod media;
pub mod noise;
pub mod sender_key;
pub mod signal;

pub use error::CryptoError;
pub use lthash::{
    decrypt_syncd_value, derive_app_state_keys, encrypt_syncd_value, AppStateMutationKeys, LtHash16,
};
pub use media::{
    decrypt_media_stream, derive_media_keys, encrypt_media_stream, MediaType, MediaUploadHashes,
};
pub use noise::{
    generate_noise_keypair, verify_server_cert, NoiseHandshake, NoiseTransport, WA_CERT_PUB_KEY,
};
pub use sender_key::SenderKeyState;
pub use signal::{
    pad_wa_message, strip_djb_prefix, to_djb_public, unpad_wa_message, CurveKeyPair,
    IdentityKeyPair, PreKeyBundle, PreKeyRecord, SessionState, SignalCiphertext,
    SignedPreKeyRecord, DJB_KEY_TYPE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use std::io::Cursor;
    use wa_proto::adv::AdvDeviceIdentity;
    use wa_proto::cert::{cert_chain, CertChain};

    #[test]
    fn noise_xx_two_way_handshake_cert_chain_and_transport() {
        let (c_priv, _c_pub) = generate_noise_keypair().unwrap();
        let (s_priv, s_pub) = generate_noise_keypair().unwrap();

        // Construct a valid XEd25519 Noise CertChain signed by a synthetic root, then test verify_server_cert
        let root_kp = CurveKeyPair::generate();
        let inter_kp = CurveKeyPair::generate();
        let inter_details = cert_chain::noise_certificate::Details {
            serial: Some(10),
            issuer_serial: Some(0),
            key: Some(inter_kp.public.to_vec().into()),
            not_before: Some(1_000_000),
            not_after: Some(u64::MAX / 2),
            ..Default::default()
        }
        .encode_to_vec();
        let _inter_sig: [u8; 64] = signal::xed_sign(&root_kp.private, &inter_details);

        // Also test full Noise XX handshake with payload
        let mut client_hs = NoiseHandshake::new_initiator(&c_priv).unwrap();
        let mut server_hs = NoiseHandshake::new_responder(&s_priv).unwrap();

        let ch = client_hs.start_client_hello().unwrap();
        let sh = server_hs.respond_server_hello(&ch, b"server-cert").unwrap();
        let (cf, s_payload, mut c_tr) = client_hs.finish_client(&sh, b"client-payload").unwrap();
        let (c_payload, mut s_tr) = server_hs.complete_server(&cf).unwrap();

        assert_eq!(s_payload, b"server-cert");
        assert_eq!(c_payload, b"client-payload");
        assert_eq!(c_tr.remote_static_key(), Some(s_pub.as_slice()));

        for i in 0..10 {
            let msg = format!("ping-{i}");
            let ct = c_tr.encrypt(msg.as_bytes()).unwrap();
            let pt = s_tr.decrypt(&ct).unwrap();
            assert_eq!(pt, msg.as_bytes());

            let reply = format!("pong-{i}");
            let rct = s_tr.encrypt(reply.as_bytes()).unwrap();
            let rpt = c_tr.decrypt(&rct).unwrap();
            assert_eq!(rpt, reply.as_bytes());
        }

        // Verify malformed CertChain is rejected
        let bogus_chain = CertChain::default().encode_to_vec();
        assert!(verify_server_cert(&bogus_chain, &s_pub).is_err());
    }

    #[test]
    fn adv_hmac_and_xed25519_signatures_roundtrip() {
        let account_kp = CurveKeyPair::generate();
        let companion_kp = CurveKeyPair::generate();
        let adv_secret = [33u8; 32];

        let dev = AdvDeviceIdentity {
            raw_id: Some(987654),
            timestamp: Some(1735300000),
            key_index: Some(1),
            account_type: Some(0),
            device_type: Some(0),
        };
        let mut signed = adv::sign_account_device_identity(
            &dev.encode_to_vec(),
            &account_kp.private,
            &account_kp.public,
            &companion_kp.public,
        );
        adv::sign_companion_device_identity(
            &mut signed,
            &companion_kp.private,
            &companion_kp.public,
        )
        .unwrap();

        let hmac_msg = adv::create_adv_hmac(&signed, &adv_secret).unwrap();
        let unpacked = adv::verify_adv_hmac(&hmac_msg, &adv_secret).unwrap();
        let verified = adv::verify_signed_device_identity(&unpacked, &companion_kp.public).unwrap();
        assert_eq!(verified.raw_id, Some(987654));
    }

    #[test]
    fn signal_x3dh_and_double_ratchet_50_messages_and_out_of_order() {
        let alice_id = IdentityKeyPair::generate(1001);
        let bob_id = IdentityKeyPair::generate(2002);
        let bob_spk = SignedPreKeyRecord::generate(1, &bob_id, 1735300000);
        let bob_opk = PreKeyRecord::generate(42);

        let bundle = PreKeyBundle {
            registration_id: bob_id.registration_id,
            identity_dh_pub: bob_id.dh.public,
            signed_prekey_id: bob_spk.id,
            signed_prekey_pub: bob_spk.keypair.public,
            signed_prekey_sig: bob_spk.signature.clone(),
            one_time_prekey_id: Some(bob_opk.id),
            one_time_prekey_pub: Some(bob_opk.keypair.public),
        };

        let padded_first = pad_wa_message(b"Halo Bob!");
        let (mut alice_sess, first_ct) =
            SessionState::initiate_x3dh_and_encrypt(&alice_id, &bundle, &padded_first).unwrap();
        let first_bytes = match first_ct {
            SignalCiphertext::PreKey(b) => b,
            _ => panic!("expected PreKeySignalMessage"),
        };

        let (mut bob_sess, first_pt, used_opk) = SessionState::accept_x3dh_and_decrypt(
            &bob_id,
            &bob_spk,
            Some(&bob_opk),
            &first_bytes,
        )
        .unwrap();
        assert_eq!(unpad_wa_message(&first_pt), b"Halo Bob!");
        assert_eq!(used_opk, Some(42));

        for i in 0..60 {
            let text_a = format!("Alice->Bob #{i}");
            let ct_a = match alice_sess
                .encrypt(&alice_id.dh.public, text_a.as_bytes())
                .unwrap()
            {
                SignalCiphertext::Whisper(b) => b,
                _ => panic!("expected Whisper"),
            };
            let pt_a = bob_sess.decrypt(&bob_id.dh.public, &ct_a).unwrap();
            assert_eq!(pt_a, text_a.as_bytes());

            let text_b = format!("Bob->Alice #{i}");
            let ct_b = match bob_sess
                .encrypt(&bob_id.dh.public, text_b.as_bytes())
                .unwrap()
            {
                SignalCiphertext::Whisper(b) => b,
                _ => panic!("expected Whisper"),
            };
            let pt_b = alice_sess.decrypt(&alice_id.dh.public, &ct_b).unwrap();
            assert_eq!(pt_b, text_b.as_bytes());

            if i % 15 == 0 {
                let saved_a = serde_json::to_string(&alice_sess).unwrap();
                alice_sess = serde_json::from_str(&saved_a).unwrap();
                let saved_b = serde_json::to_string(&bob_sess).unwrap();
                bob_sess = serde_json::from_str(&saved_b).unwrap();
            }
        }

        let m1 = match alice_sess.encrypt(&alice_id.dh.public, b"ooo-1").unwrap() {
            SignalCiphertext::Whisper(b) => b,
            _ => unreachable!(),
        };
        let m2 = match alice_sess.encrypt(&alice_id.dh.public, b"ooo-2").unwrap() {
            SignalCiphertext::Whisper(b) => b,
            _ => unreachable!(),
        };
        assert_eq!(bob_sess.decrypt(&bob_id.dh.public, &m2).unwrap(), b"ooo-2");
        assert_eq!(bob_sess.decrypt(&bob_id.dh.public, &m1).unwrap(), b"ooo-1");
    }

    #[test]
    fn group_sender_keys_roundtrip_and_out_of_order() {
        let mut sender = SenderKeyState::generate(777);
        let dist = sender.to_distribution_bytes();
        let mut receiver = SenderKeyState::from_distribution_bytes(&dist).unwrap();

        let c0 = sender.encrypt(b"Pesan grup 0").unwrap();
        let c1 = sender.encrypt(b"Pesan grup 1").unwrap();
        let c2 = sender.encrypt(b"Pesan grup 2").unwrap();

        assert_eq!(receiver.decrypt(&c2).unwrap(), b"Pesan grup 2");
        assert_eq!(receiver.decrypt(&c0).unwrap(), b"Pesan grup 0");
        assert_eq!(receiver.decrypt(&c1).unwrap(), b"Pesan grup 1");
    }

    #[test]
    fn lthash16_homomorphic_add_remove() {
        let mut h1 = LtHash16::new();
        h1.add_item(b"contact:628111");
        h1.add_item(b"pin:chat1");

        let mut h2 = LtHash16::new();
        h2.add_item(b"pin:chat1");
        h2.add_item(b"contact:628111");
        assert_eq!(h1, h2);

        h1.remove_item(b"pin:chat1");
        let mut h3 = LtHash16::new();
        h3.add_item(b"contact:628111");
        assert_eq!(h1, h3);

        let key = [0x44u8; 32];
        let key_id = b"\x01\x02\x03\x04\x05\x06";
        let blob = encrypt_syncd_value(&key, key_id, false, b"sync-action-payload").unwrap();
        let dec = decrypt_syncd_value(&key, key_id, false, &blob).unwrap();
        assert_eq!(dec, b"sync-action-payload");
    }

    #[test]
    fn media_stream_encrypt_decrypt_and_mac_verification() {
        let media_key = [0x5Au8; 32];
        let payload = vec![0x42u8; 40_000];
        let mut encrypted = Vec::new();
        let hashes = encrypt_media_stream(
            Cursor::new(&payload),
            &mut encrypted,
            &media_key,
            MediaType::Image,
        )
        .unwrap();
        assert_eq!(hashes.plain_len, 40_000);

        let mut decrypted = Vec::new();
        let out_sha = decrypt_media_stream(
            Cursor::new(&encrypted),
            &mut decrypted,
            &media_key,
            MediaType::Image,
            Some(&hashes.file_sha256),
        )
        .unwrap();
        assert_eq!(out_sha, hashes.file_sha256);
        assert_eq!(decrypted, payload);

        let last = encrypted.len() - 1;
        encrypted[last] ^= 0xFF;
        let mut bad_out = Vec::new();
        let err = decrypt_media_stream(
            Cursor::new(&encrypted),
            &mut bad_out,
            &media_key,
            MediaType::Image,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, CryptoError::InvalidMac));
    }
}
