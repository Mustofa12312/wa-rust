mod app;
mod qr_tex;

use anyhow::Result;
use app::WaGuiApp;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::sync::mpsc;
use tracing_appender::rolling;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
use wa_client::{spawn_client, ClientCommand, ClientConfig};
use wa_store::ensure_secure_dir;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AppConfig {
    push_name: String,
    notifications_enabled: bool,
    page_size: usize,
    log_level: String,
    max_media_cache_mb: u64,
    ws_url: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            push_name: "wa-rust".to_string(),
            notifications_enabled: true,
            page_size: 40,
            log_level: "info".to_string(),
            max_media_cache_mb: 512,
            ws_url: wa_binary::DEFAULT_PROTOCOL_CONFIG.ws_url.to_string(),
        }
    }
}

fn main() -> Result<()> {
    let config_base = dirs::config_dir().unwrap_or_else(|| PathBuf::from(".config"));
    let data_base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from(".local/share"));
    let state_base = dirs::state_dir().unwrap_or_else(|| PathBuf::from(".local/state"));

    let config_dir = config_base.join("wa-rust");
    let data_dir = data_base.join("wa-rust");
    let state_dir = state_base.join("wa-rust");
    ensure_secure_dir(&config_dir)?;
    ensure_secure_dir(&data_dir)?;
    ensure_secure_dir(&state_dir)?;
    ensure_secure_dir(&data_dir.join("media"))?;

    let config_file = config_dir.join("config.toml");
    let app_cfg: AppConfig = if config_file.exists() {
        toml::from_str(&std::fs::read_to_string(&config_file)?)?
    } else {
        let def = AppConfig::default();
        std::fs::write(&config_file, toml::to_string_pretty(&def)?)?;
        def
    };

    let file_appender = rolling::daily(&state_dir, "app.log");
    let filter = EnvFilter::try_new(&app_cfg.log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().with_writer(file_appender).with_ansi(false))
        .init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let mut client_cfg = ClientConfig::with_data_dir(data_dir);
    client_cfg.ws_url = app_cfg.ws_url.clone();
    client_cfg.push_name = app_cfg.push_name.clone();
    client_cfg.page_size = app_cfg.page_size;

    let (handle, join) = {
        let _guard = rt.enter();
        spawn_client(client_cfg)?
    };

    let (ev_tx, ev_rx) = mpsc::unbounded_channel();
    let mut bcast_rx = handle.subscribe();

    let native_options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 740.0])
            .with_min_inner_size([760.0, 500.0])
            .with_title("WhatsApp (wa-rust)"),
        ..Default::default()
    };

    let rt_handle = rt.handle().clone();
    let rt_handle_app = rt.handle().clone();
    let client_for_shutdown = handle.clone();
    let res = eframe::run_native(
        "WhatsApp (wa-rust)",
        native_options,
        Box::new(move |cc| {
            let ctx = cc.egui_ctx.clone();
            rt_handle.spawn(async move {
                while let Ok(ev) = bcast_rx.recv().await {
                    if ev_tx.send(ev).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                }
            });

            Ok(Box::new(WaGuiApp::new(
                cc,
                rt_handle_app,
                handle,
                ev_rx,
                app_cfg.notifications_enabled,
                app_cfg.page_size,
            )))
        }),
    );

    rt.block_on(async move {
        let _ = client_for_shutdown.send_command(ClientCommand::Shutdown).await;
        let _ = join.await;
    });

    if let Err(e) = res {
        anyhow::bail!("eframe error: {e}");
    }
    Ok(())
}
