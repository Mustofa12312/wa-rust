use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use wa_store::ensure_secure_dir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub push_name: String,
    pub notifications_enabled: bool,
    pub page_size: usize,
    pub log_level: String,
    pub max_media_cache_mb: u64,
    pub ws_url: String,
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

#[derive(Debug, Clone)]
pub struct XdgPaths {
    pub config_file: PathBuf,
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub media_dir: PathBuf,
    pub state_dir: PathBuf,
}

impl XdgPaths {
    pub fn resolve() -> Result<Self> {
        let config_base = dirs::config_dir().unwrap_or_else(|| PathBuf::from(".config"));
        let data_base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from(".local/share"));
        let state_base = dirs::state_dir().unwrap_or_else(|| PathBuf::from(".local/state"));

        let config_dir = config_base.join("wa-rust");
        let data_dir = data_base.join("wa-rust");
        let state_dir = state_base.join("wa-rust");

        ensure_secure_dir(&config_dir)?;
        ensure_secure_dir(&data_dir)?;
        ensure_secure_dir(&state_dir)?;

        let media_dir = data_dir.join("media");
        ensure_secure_dir(&media_dir)?;

        Ok(Self {
            config_file: config_dir.join("config.toml"),
            db_path: data_dir.join("wa.db"),
            data_dir,
            media_dir,
            state_dir,
        })
    }
}

pub fn load_or_create_config(paths: &XdgPaths) -> Result<AppConfig> {
    if paths.config_file.exists() {
        let text = std::fs::read_to_string(&paths.config_file)?;
        let cfg: AppConfig = toml::from_str(&text)?;
        return Ok(cfg);
    }
    let cfg = AppConfig::default();
    let serialized = toml::to_string_pretty(&cfg)?;
    std::fs::write(&paths.config_file, serialized)?;
    Ok(cfg)
}
