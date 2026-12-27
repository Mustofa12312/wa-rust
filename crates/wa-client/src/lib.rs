//! Async WhatsApp Multi-Device client engine (`wa-client`), completely decoupled from UI.

pub mod client;
pub mod error;
pub mod media_client;
pub mod stanza;
pub mod sync;
pub mod transport;
pub mod types;

pub use client::{compute_backoff_with_jitter, spawn_client, WaClientHandle};
pub use error::ClientError;
pub use media_client::{download_and_decrypt_media, encrypt_and_upload_media, MediaDownloadSpec};
pub use types::{ClientCommand, ClientConfig, ClientEvent, ConnectionState, UiMessage};

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use prost::Message as ProstMessage;
    use std::io::Cursor;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, tungstenite::Message as WsMessage};
    use wa_binary::{encode_frame, marshal, unmarshal, FrameBuffer, Jid, Node};
    use wa_crypto::{
        adv, encrypt_media_stream, generate_noise_keypair, CurveKeyPair, IdentityKeyPair,
        MediaType, NoiseHandshake, PreKeyBundle, SessionState, SignalCiphertext,
    };
    use wa_proto::adv::AdvDeviceIdentity;
    use wa_proto::e2e::Message as E2eMessage;
    use wa_proto::syncd::{
        syncd_mutation::SyncdOperation, ContactAction, PinAction, SyncActionData, SyncActionValue,
        SyncdIndex, SyncdMutation, SyncdPatch, SyncdRecord, SyncdValue, SyncdVersion,
    };
    use wa_store::MessageStatus;

    #[tokio::test]
    async fn full_mock_e2e_pairing_515_reconnect_and_encrypted_chat() {
        let dir = std::env::temp_dir().join(format!("wa_client_e2e_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (server_priv, _) = generate_noise_keypair().unwrap();
        let (qr_tx, qr_rx) = tokio::sync::oneshot::channel::<([u8; 32], [u8; 32], PreKeyBundle)>();
        let peer_id = IdentityKeyPair::generate(9999);
        let peer_id_srv = peer_id.clone();

        let server = tokio::spawn(async move {
            let account_kp = CurveKeyPair::generate();

            // Conn 1: Pair -> send stream:error 515 (real WhatsApp post-pairing flow)
            let (s1, _) = listener.accept().await.unwrap();
            let mut ws1 = accept_async(s1).await.unwrap();
            let mut fb1 = FrameBuffer::new();
            let mut hs1 = NoiseHandshake::new_responder(&server_priv).unwrap();
            let first = match ws1.next().await.unwrap().unwrap() {
                WsMessage::Binary(b) => b,
                _ => unreachable!(),
            };
            assert_eq!(&first[..4], b"WA\x06\x03");
            fb1.push(&first[4..]);
            let ch = fb1.next_frame().unwrap().unwrap();
            let sh = hs1.respond_server_hello(&ch, b"cert").unwrap();
            ws1.send(WsMessage::Binary(encode_frame(&sh, None).unwrap()))
                .await
                .unwrap();
            let cf_pkt = match ws1.next().await.unwrap().unwrap() {
                WsMessage::Binary(b) => b,
                _ => unreachable!(),
            };
            fb1.push(&cf_pkt);
            let cf = fb1.next_frame().unwrap().unwrap();
            let (cp_bytes, mut tr1) = hs1.complete_server(&cf).unwrap();
            let cp = wa_proto::wa6::ClientPayload::decode(cp_bytes.as_slice()).unwrap();
            assert!(cp.username.is_none());

            let pair_iq = Node::new("iq")
                .attr("id", "P1")
                .attr("type", "set")
                .children(vec![Node::new("pair-device")
                    .children(vec![Node::new("ref").bytes(b"qr-ref-xyz".to_vec())])]);
            ws1.send(WsMessage::Binary(
                encode_frame(&tr1.encrypt(&marshal(&pair_iq, false).unwrap()).unwrap(), None)
                    .unwrap(),
            ))
            .await
            .unwrap();

            let ack_pkt = match ws1.next().await.unwrap().unwrap() {
                WsMessage::Binary(b) => b,
                _ => unreachable!(),
            };
            fb1.push(&ack_pkt);
            let ack_raw = fb1.next_frame().unwrap().unwrap();
            let _ = unmarshal(&tr1.decrypt(&ack_raw).unwrap()).unwrap();

            let (adv_secret, companion_pub, bundle) = qr_rx.await.unwrap();
            let dev_details = AdvDeviceIdentity {
                raw_id: Some(77),
                timestamp: Some(1735300000),
                key_index: Some(2),
                account_type: Some(0),
                device_type: Some(0),
            };
            let signed_id = adv::sign_account_device_identity(
                &dev_details.encode_to_vec(),
                &account_kp.private,
                &account_kp.public,
                &companion_pub,
            );
            let hmac_msg = adv::create_adv_hmac(&signed_id, &adv_secret).unwrap();

            let pair_succ = Node::new("iq")
                .attr("id", "P2")
                .attr("type", "set")
                .children(vec![Node::new("pair-success").children(vec![
                    Node::new("device")
                        .attr("jid", "628111000111:1@s.whatsapp.net")
                        .attr("lid", "100200300:1@lid"),
                    Node::new("device-identity").bytes(hmac_msg.encode_to_vec()),
                ])]);
            ws1.send(WsMessage::Binary(
                encode_frame(
                    &tr1.encrypt(&marshal(&pair_succ, false).unwrap()).unwrap(),
                    None,
                )
                .unwrap(),
            ))
            .await
            .unwrap();

            let p2_ack = match ws1.next().await.unwrap().unwrap() {
                WsMessage::Binary(b) => b,
                _ => unreachable!(),
            };
            fb1.push(&p2_ack);
            let p2_raw = fb1.next_frame().unwrap().unwrap();
            let p2_node = unmarshal(&tr1.decrypt(&p2_raw).unwrap()).unwrap();
            assert_eq!(p2_node.get_attr_str("id").as_deref(), Some("P2"));

            // Send real WA 515 stream error requiring immediate login reconnect
            let err515 = Node::new("stream:error").attr("code", "515");
            ws1.send(WsMessage::Binary(
                encode_frame(&tr1.encrypt(&marshal(&err515, false).unwrap()).unwrap(), None)
                    .unwrap(),
            ))
            .await
            .unwrap();
            drop(ws1);

            // Conn 2: Immediate reconnect with username + device == 1
            let (s2, _) = listener.accept().await.unwrap();
            let mut ws2 = accept_async(s2).await.unwrap();
            let mut fb2 = FrameBuffer::new();
            let mut hs2 = NoiseHandshake::new_responder(&server_priv).unwrap();
            let first2 = match ws2.next().await.unwrap().unwrap() {
                WsMessage::Binary(b) => b,
                _ => unreachable!(),
            };
            fb2.push(&first2[4..]);
            let ch2 = fb2.next_frame().unwrap().unwrap();
            let sh2 = hs2.respond_server_hello(&ch2, b"cert").unwrap();
            ws2.send(WsMessage::Binary(encode_frame(&sh2, None).unwrap()))
                .await
                .unwrap();
            let cf_pkt2 = match ws2.next().await.unwrap().unwrap() {
                WsMessage::Binary(b) => b,
                _ => unreachable!(),
            };
            fb2.push(&cf_pkt2);
            let cf2 = fb2.next_frame().unwrap().unwrap();
            let (cp2_bytes, mut tr2) = hs2.complete_server(&cf2).unwrap();
            let cp2 = wa_proto::wa6::ClientPayload::decode(cp2_bytes.as_slice()).unwrap();
            assert_eq!(cp2.username, Some(628111000111));
            assert_eq!(cp2.device, Some(1));

            // Send <success/> and expect client to upload prekeys
            let succ = Node::new("success");
            ws2.send(WsMessage::Binary(
                encode_frame(&tr2.encrypt(&marshal(&succ, false).unwrap()).unwrap(), None)
                    .unwrap(),
            ))
            .await
            .unwrap();

            // Deliver E2EE PreKeySignalMessage from peer to companion
            let e2e = E2eMessage {
                conversation: Some("Halo wa-rust, pesan terenkripsi!".to_string()),
                ..Default::default()
            };
            let (mut peer_sess, ct) =
                SessionState::initiate_x3dh_and_encrypt(&peer_id_srv, &bundle, &e2e.encode_to_vec())
                    .unwrap();
            let pk_bytes = match ct {
                SignalCiphertext::PreKey(b) => b,
                _ => unreachable!(),
            };
            let in_stanza = Node::new("message")
                .attr("id", "IN-MSG-1")
                .attr("type", "text")
                .attr("t", "1735300500")
                .attr_jid("from", Jid::user("628999888777"))
                .children(vec![Node::new("enc")
                    .attr("v", "2")
                    .attr("type", "pkmsg")
                    .bytes(pk_bytes)]);
            ws2.send(WsMessage::Binary(
                encode_frame(
                    &tr2.encrypt(&marshal(&in_stanza, false).unwrap()).unwrap(),
                    None,
                )
                .unwrap(),
            ))
            .await
            .unwrap();

            let mut got_prekey_upload = false;
            let mut got_receipt = false;
            let mut got_reply_text = None;
            while !got_prekey_upload || !got_receipt || got_reply_text.is_none() {
                let pkt = match ws2.next().await.unwrap().unwrap() {
                    WsMessage::Binary(b) => b,
                    _ => continue,
                };
                fb2.push(&pkt);
                while let Some(raw) = fb2.next_frame().unwrap() {
                    let node = unmarshal(&tr2.decrypt(&raw).unwrap()).unwrap();
                    if node.tag == "iq"
                        && node.get_attr_str("xmlns").as_deref() == Some("encrypt")
                        && node.get_attr_str("type").as_deref() == Some("set")
                    {
                        got_prekey_upload = true;
                        let ok = Node::new("iq")
                            .attr("id", node.get_attr_str("id").unwrap())
                            .attr("type", "result");
                        ws2.send(WsMessage::Binary(
                            encode_frame(&tr2.encrypt(&marshal(&ok, false).unwrap()).unwrap(), None)
                                .unwrap(),
                        ))
                        .await
                        .unwrap();
                    } else if node.tag == "receipt"
                        && node.get_attr_str("id").as_deref() == Some("IN-MSG-1")
                    {
                        got_receipt = true;
                    } else if node.tag == "message" {
                        let enc = node.find_child("enc").unwrap();
                        let pt = peer_sess
                            .decrypt(&peer_id_srv.dh.public, enc.content_bytes().unwrap())
                            .unwrap();
                        let unpadded = wa_crypto::unpad_wa_message(&pt);
                        let dec_msg = E2eMessage::decode(unpadded).unwrap();
                        got_reply_text = dec_msg.conversation;
                        let ack = Node::new("ack")
                            .attr("id", node.get_attr_str("id").unwrap())
                            .attr("class", "message");
                        ws2.send(WsMessage::Binary(
                            encode_frame(&tr2.encrypt(&marshal(&ack, false).unwrap()).unwrap(), None)
                                .unwrap(),
                        ))
                        .await
                        .unwrap();
                    }
                }
            }
            assert!(got_prekey_upload);
            assert!(got_receipt);
            assert_eq!(got_reply_text.as_deref(), Some("Balasan dari wa-rust!"));
        });

        let mut cfg = ClientConfig::with_data_dir(dir.clone());
        cfg.ws_url = format!("ws://{addr}");
        cfg.keepalive_interval_secs = 30;
        cfg.initial_backoff_ms = 50;
        cfg.max_backoff_ms = 100;
        cfg.verify_noise_cert = false; // mock server uses dummy cert payload

        let (handle, join) = spawn_client(cfg).unwrap();
        let mut rx = handle.subscribe();
        handle.send_command(ClientCommand::Connect).await.unwrap();

        let mut qr_tx_opt = Some(qr_tx);
        let mut received_msg = None;
        let mut sent_reply = false;
        let mut got_server_ack = false;

        tokio::time::timeout(Duration::from_secs(10), async {
            while !got_server_ack {
                match rx.recv().await.unwrap() {
                    ClientEvent::QrCodeUpdated(qr) => {
                        if let Some(tx) = qr_tx_opt.take() {
                            let parts: Vec<&str> = qr.split(',').collect();
                            use base64::Engine;
                            let adv_sec: [u8; 32] = base64::engine::general_purpose::STANDARD
                                .decode(parts[3])
                                .unwrap()
                                .try_into()
                                .unwrap();
                            let id = handle.store().load_device_identity().unwrap().unwrap();
                            let spk = handle.store().load_latest_signed_prekey().unwrap().unwrap();
                            let opk = handle.store().load_prekey(1).unwrap().unwrap();
                            let bundle = PreKeyBundle {
                                registration_id: id.registration_id,
                                identity_dh_pub: id.identity_dh_pub,
                                signed_prekey_id: spk.id,
                                signed_prekey_pub: spk.keypair.public,
                                signed_prekey_sig: spk.signature,
                                one_time_prekey_id: Some(opk.id),
                                one_time_prekey_pub: Some(opk.keypair.public),
                            };
                            let _ = tx.send((adv_sec, id.identity_dh_pub, bundle));
                        }
                    }
                    ClientEvent::MessageReceived(m) if !m.from_me => {
                        received_msg = Some(m.body.clone());
                        if !sent_reply {
                            sent_reply = true;
                            handle
                                .send_command(ClientCommand::SendText {
                                    chat_jid: m.chat_jid,
                                    text: "Balasan dari wa-rust!".to_string(),
                                    reply_to: None,
                                })
                                .await
                                .unwrap();
                        }
                    }
                    ClientEvent::MessageAckUpdated {
                        status: MessageStatus::ServerAck,
                        ..
                    } => {
                        got_server_ack = true;
                    }
                    _ => {}
                }
            }
        })
        .await
        .unwrap();

        assert_eq!(
            received_msg.as_deref(),
            Some("Halo wa-rust, pesan terenkripsi!")
        );
        server.await.unwrap();
        handle.send_command(ClientCommand::Shutdown).await.unwrap();
        let _ = join.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn app_state_sync_patch_and_streaming_media_download() {
        let dir = std::env::temp_dir().join(format!("wa_client_media_sync_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = wa_store::WaStore::open(&dir.join("wa.db")).unwrap();

        let contact_jid = "628123000999@s.whatsapp.net";
        store
            .insert_message(
                contact_jid,
                &wa_store::StoredMessage {
                    id: "M-SYNC-1".to_string(),
                    chat_jid: contact_jid.to_string(),
                    sender_jid: contact_jid.to_string(),
                    from_me: false,
                    timestamp: 1735300000,
                    seq: 1,
                    msg_type: "text".to_string(),
                    body_text: Some("Tes kontak".to_string()),
                    reply_to_id: None,
                    status: MessageStatus::Delivered,
                    raw_media_meta: None,
                },
                true,
            )
            .unwrap();

        let action = SyncActionData {
            index: Some(format!("[\"contact\",\"{contact_jid}\"]").into_bytes().into()),
            value: Some(SyncActionValue {
                timestamp: Some(1735300100),
                contact_action: Some(ContactAction {
                    full_name: Some("Siti Nurhaliza".to_string()),
                    first_name: Some("Siti".to_string()),
                    lid_jid: None,
                }),
                pin_action: Some(PinAction { pinned: Some(true) }),
                ..Default::default()
            }),
            padding: None,
            version: Some(1),
        };
        let patch = SyncdPatch {
            version: Some(SyncdVersion { version: Some(5) }),
            mutations: vec![SyncdMutation {
                operation: Some(SyncdOperation::Set as i32),
                record: Some(SyncdRecord {
                    index: Some(SyncdIndex {
                        blob: Some(format!("[\"contact\",\"{contact_jid}\"]").into_bytes().into()),
                    }),
                    value: Some(SyncdValue {
                        blob: Some(action.encode_to_vec().into()),
                    }),
                    key_id: None,
                }),
            }],
            ..Default::default()
        };
        let applied = sync::apply_syncd_patch(&store, "regular", &patch).unwrap();
        assert_eq!(applied, 1);
        let chats = store.list_chats(10, false).unwrap();
        assert_eq!(chats[0].title, "Siti Nurhaliza");
        assert!(chats[0].pinned);

        let media_key = [0x7Bu8; 32];
        let sample_img = vec![0x89u8; 32_768];
        let mut enc_buf = Vec::new();
        let hashes = encrypt_media_stream(
            Cursor::new(&sample_img),
            &mut enc_buf,
            &media_key,
            MediaType::Image,
        )
        .unwrap();

        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let enc_clone = enc_buf.clone();
        let http_srv = tokio::spawn(async move {
            let (mut sock, _) = http_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await.unwrap();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                enc_clone.len()
            );
            sock.write_all(header.as_bytes()).await.unwrap();
            sock.write_all(&enc_clone).await.unwrap();
            sock.flush().await.unwrap();
        });

        let http = reqwest::Client::new();
        let spec = MediaDownloadSpec {
            msg_id: "IMG-TEST-1".to_string(),
            url: format!("http://{http_addr}/media.enc"),
            media_key: media_key.to_vec(),
            media_type: "image".to_string(),
            file_sha256: Some(hashes.file_sha256.to_vec()),
            mime: Some("image/png".to_string()),
            file_name: None,
        };
        let out_path =
            download_and_decrypt_media(&http, &store, &dir.join("media"), &spec)
                .await
                .unwrap();
        http_srv.await.unwrap();

        let disk_bytes = std::fs::read(&out_path).unwrap();
        assert_eq!(disk_bytes, sample_img);
        assert!(store.get_media_meta("IMG-TEST-1").unwrap().is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Real live protocol verification against `wss://web.whatsapp.com/ws/chat`:
    /// Performs `WA\x06\x03` + `Noise_XX_25519_AESGCM_SHA256` + `WACertPubKey` chain verification
    /// + `ClientPayload` + receives the real `pair-device` QR `<ref>` from Meta's servers.
    #[tokio::test]
    #[ignore = "connects over internet to wss://web.whatsapp.com/ws/chat"]
    async fn live_whatsapp_noise_handshake_and_qr_ref() {
        let dir = std::env::temp_dir().join(format!("wa_live_probe_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = ClientConfig::with_data_dir(dir.clone());
        let (handle, join) = spawn_client(cfg).unwrap();
        let mut rx = handle.subscribe();

        handle.send_command(ClientCommand::StartPairing).await.unwrap();
        let qr = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                match rx.recv().await.unwrap() {
                    ClientEvent::QrCodeUpdated(q) => return Ok::<String, ClientError>(q),
                    ClientEvent::Error(e) => return Err(e),
                    _ => continue,
                }
            }
        })
        .await
        .expect("timed out waiting for live QR ref from WhatsApp server")
        .expect("live handshake failed");

        assert!(qr.contains(','));
        handle.send_command(ClientCommand::Shutdown).await.unwrap();
        let _ = join.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
