mod config;
mod notify;
mod qr;
mod tui;

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::{load_or_create_config, XdgPaths};
use qr::render_qr_unicode_with_invert;
use tracing_appender::rolling;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
use tui::TuiApp;
use wa_client::{spawn_client, ClientCommand, ClientConfig, ClientEvent, ConnectionState};
use wa_store::{MessageStatus, StoredMessage, WaStore};

#[derive(Parser)]
#[command(
    name = "wa-rust",
    version,
    about = "Native Pure Rust WhatsApp Multi-Device CLI & TUI Client"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch the interactive ratatui TUI (default)
    Tui,
    /// Pair a secondary test device via terminal QR code
    Pair {
        /// Invert QR foreground/background colors (use on light-themed terminals)
        #[arg(long)]
        invert: bool,
    },
    /// Show current session, storage paths, and local statistics
    Status,
    /// Search local messages using SQLite FTS5
    Search {
        query: String,
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
    },
    /// Send a single text message via an already paired session
    Send {
        /// Phone number (e.g. 628123456789) or full JID
        target: String,
        /// Message text
        text: String,
    },
    /// Clear local pairing keys and Signal sessions to re-pair another device
    Logout,
    /// Seed sample chats/messages locally to preview TUI navigation and pagination offline
    Demo,
}

#[tokio::main]
async fn main() -> Result<()> {
    let paths = XdgPaths::resolve()?;
    let app_cfg = load_or_create_config(&paths)?;

    // Synchronous rolling local log file in ~/.local/state/wa-rust/app.log so logs never get lost on Ctrl+C.
    let file_appender = rolling::daily(&paths.state_dir, "app.log");
    let filter = EnvFilter::try_new(&app_cfg.log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().with_writer(file_appender).with_ansi(false))
        .init();

    let cli = Cli::parse();
    match cli.command.unwrap_or(Commands::Tui) {
        Commands::Tui => {
            let client_cfg = build_client_config(&paths, &app_cfg);
            let (handle, join) = spawn_client(client_cfg)?;
            let mut app = TuiApp::new(handle, app_cfg.notifications_enabled, app_cfg.page_size);
            app.run().await?;
            let _ = join.await;
        }
        Commands::Pair { invert } => {
            run_cli_pair(&paths, &app_cfg, invert).await?;
        }
        Commands::Status => {
            run_cli_status(&paths)?;
        }
        Commands::Search { query, limit } => {
            let store = WaStore::open(&paths.db_path)?;
            let hits = store.search_messages(&query, limit)?;
            if hits.is_empty() {
                println!("Tidak ada hasil untuk \"{query}\".");
            } else {
                for m in hits {
                    println!(
                        "[{}] {} ({}): {}",
                        m.timestamp,
                        m.chat_jid,
                        m.sender_jid,
                        m.body_text.as_deref().unwrap_or("")
                    );
                }
            }
        }
        Commands::Send { target, text } => {
            run_cli_send(&paths, &app_cfg, &target, &text).await?;
        }
        Commands::Logout => {
            let store = WaStore::open(&paths.db_path)?;
            store.clear_device_identity()?;
            println!("Sesi perangkat & kunci lokal dihapus. Jalankan `wa-rust pair` untuk menautkan ulang.");
        }
        Commands::Demo => {
            seed_demo_data(&paths)?;
            println!(
                "Data demo berhasil diisi ke {}. Jalankan `wa-rust` untuk melihat TUI.",
                paths.db_path.display()
            );
        }
    }

    Ok(())
}

fn build_client_config(paths: &XdgPaths, app_cfg: &config::AppConfig) -> ClientConfig {
    let mut cfg = ClientConfig::with_data_dir(paths.data_dir.clone());
    cfg.ws_url = app_cfg.ws_url.clone();
    cfg.push_name = app_cfg.push_name.clone();
    cfg.page_size = app_cfg.page_size;
    cfg
}

async fn run_cli_pair(paths: &XdgPaths, app_cfg: &config::AppConfig, invert: bool) -> Result<()> {
    let client_cfg = build_client_config(paths, app_cfg);
    let (handle, join) = spawn_client(client_cfg)?;
    let mut rx = handle.subscribe();

    if let Some(id) = handle.store().load_device_identity()?
        && let Some(jid) = id.jid
    {
        println!("Perangkat sudah tertaut sebagai {jid}.");
        handle.send_command(ClientCommand::Shutdown).await?;
        let _ = join.await;
        return Ok(());
    }

    println!("Menghubungkan ke WhatsApp server untuk pairing QR...");
    if !invert {
        println!("(Tips: jika terminal Anda berlatar terang/putih, gunakan `cargo run -p wa-ui -- pair --invert`)");
    }
    handle.send_command(ClientCommand::StartPairing).await?;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\nDibatalkan.");
                break;
            }
            ev = rx.recv() => {
                match ev {
                    Ok(ClientEvent::QrCodeUpdated(qr)) => {
                        println!("\nPindai QR code berikut dari WhatsApp -> Perangkat Tertaut:\n");
                        println!("{}", render_qr_unicode_with_invert(&qr, invert));
                    }
                    Ok(ClientEvent::Paired { jid, push_name }) => {
                        println!("Pairing terverifikasi untuk {jid} ({push_name}). Menyelesaikan reconnect...");
                    }
                    Ok(ClientEvent::ConnectionStateChanged(ConnectionState::Connected)) => {
                        println!("Sesi aktif terhubung dan siap digunakan.");
                        break;
                    }
                    Ok(ClientEvent::Error(e)) => {
                        eprintln!("Error: {e}");
                    }
                    Err(_) => break,
                    _ => {}
                }
            }
        }
    }

    handle.send_command(ClientCommand::Shutdown).await?;
    let _ = join.await;
    Ok(())
}

fn normalize_target_jid(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains('@') {
        trimmed.to_string()
    } else {
        let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
        format!("{digits}@s.whatsapp.net")
    }
}

async fn run_cli_send(
    paths: &XdgPaths,
    app_cfg: &config::AppConfig,
    target: &str,
    text: &str,
) -> Result<()> {
    let store = WaStore::open(&paths.db_path)?;
    let Some(id) = store.load_device_identity()? else {
        anyhow::bail!("Perangkat belum ditautkan. Jalankan `wa-rust pair` terlebih dahulu.");
    };
    if !id.is_paired() {
        anyhow::bail!("Perangkat belum selesai pairing. Jalankan `wa-rust pair` terlebih dahulu.");
    }
    drop(store);

    let chat_jid = normalize_target_jid(target);
    let client_cfg = build_client_config(paths, app_cfg);
    let (handle, join) = spawn_client(client_cfg)?;
    let mut rx = handle.subscribe();
    handle.send_command(ClientCommand::Connect).await?;

    let mut sent = false;
    let res = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            match rx.recv().await {
                Ok(ClientEvent::ConnectionStateChanged(ConnectionState::Connected)) if !sent => {
                    sent = true;
                    handle
                        .send_command(ClientCommand::SendText {
                            chat_jid: chat_jid.clone(),
                            text: text.to_string(),
                            reply_to: None,
                        })
                        .await?;
                }
                Ok(ClientEvent::MessageAckUpdated { msg_id, status }) => {
                    println!("Pesan terkirim ke {chat_jid} (id={msg_id}, status={status:?})");
                    break;
                }
                Ok(ClientEvent::Error(e)) => {
                    eprintln!("Error: {e}");
                }
                Err(_) => break,
                _ => {}
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await;

    let _ = handle.send_command(ClientCommand::Shutdown).await;
    let _ = join.await;
    res?
}

fn run_cli_status(paths: &XdgPaths) -> Result<()> {
    let store = WaStore::open(&paths.db_path)?;
    let id = store.load_device_identity()?;
    let chats = store.list_chats(1000, true)?;
    let prekeys = store.count_prekeys()?;

    println!("wa-rust Status");
    println!("  Config   : {}", paths.config_file.display());
    println!("  Database : {}", paths.db_path.display());
    println!("  Media    : {}", paths.media_dir.display());
    println!("  Logs     : {}/app.log*", paths.state_dir.display());
    match id {
        Some(dev) => {
            println!("  Paired   : {}", dev.is_paired());
            println!("  JID      : {}", dev.jid.as_deref().unwrap_or("(belum paired)"));
            println!("  PushName : {}", dev.push_name);
            println!("  Reg ID   : {}", dev.registration_id);
        }
        None => println!("  Identity : belum diinisialisasi"),
    }
    println!("  Prekeys  : {prekeys}");
    println!("  Chats    : {}", chats.len());
    Ok(())
}

fn seed_demo_data(paths: &XdgPaths) -> Result<()> {
    let store = WaStore::open(&paths.db_path)?;
    let _ = store.get_or_init_device_identity("wa-rust-demo")?;
    let base_ts = chrono::Utc::now().timestamp() - 3600;

    let peer1 = "628111222333@s.whatsapp.net";
    for i in 0..85 {
        let from_me = i % 3 == 0;
        let msg = StoredMessage {
            id: format!("DEMO-1-{i:03}"),
            chat_jid: peer1.to_string(),
            sender_jid: if from_me {
                "me@s.whatsapp.net".to_string()
            } else {
                peer1.to_string()
            },
            from_me,
            timestamp: base_ts + i * 30,
            seq: i,
            msg_type: "text".to_string(),
            body_text: Some(format!("Pesan uji #{i}: protokol Noise XX & Signal Double Ratchet berjalan mulus.")),
            reply_to_id: None,
            status: MessageStatus::Delivered,
            raw_media_meta: None,
        };
        store.insert_message("Budi (Uji)", &msg, !from_me && i > 82)?;
    }

    let grp = "12036309876543210@g.us";
    for i in 0..15 {
        let msg = StoredMessage {
            id: format!("DEMO-G-{i:03}"),
            chat_jid: grp.to_string(),
            sender_jid: "628555666777@s.whatsapp.net".to_string(),
            from_me: false,
            timestamp: base_ts + 2000 + i * 40,
            seq: i,
            msg_type: "text".to_string(),
            body_text: Some(format!("Diskusi grup Rust #{i}: target RSS TUI di bawah 35 MB!")),
            reply_to_id: None,
            status: MessageStatus::Delivered,
            raw_media_meta: None,
        };
        store.insert_message("Grup Riset Pure Rust", &msg, i == 14)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qr::render_qr_unicode_with_invert;

    #[test]
    fn qr_unicode_render_non_empty() {
        let rendered = render_qr_unicode_with_invert("ref123,noisePub,identPub,advSecret", false);
        assert!(rendered.lines().count() > 8);
        assert!(rendered.contains('█') || rendered.contains('▀') || rendered.contains('▄'));
    }

    #[test]
    fn config_create_and_reload() {
        let dir = std::env::temp_dir().join(format!("wa_ui_cfg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = XdgPaths {
            config_file: dir.join("config.toml"),
            data_dir: dir.join("data"),
            db_path: dir.join("data/wa.db"),
            media_dir: dir.join("data/media"),
            state_dir: dir.join("state"),
        };
        let cfg1 = load_or_create_config(&paths).unwrap();
        assert_eq!(cfg1.page_size, 40);
        let cfg2 = load_or_create_config(&paths).unwrap();
        assert_eq!(cfg2.push_name, cfg1.push_name);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
