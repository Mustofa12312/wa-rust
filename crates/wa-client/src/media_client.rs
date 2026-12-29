use crate::error::ClientError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;
use wa_crypto::{decrypt_media_stream, encrypt_media_stream, MediaType, MediaUploadHashes};
use wa_store::{ensure_secure_dir, MediaMetaRecord, WaStore};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MediaDownloadSpec {
    pub msg_id: String,
    pub url: String,
    pub media_key: Vec<u8>,
    pub media_type: String,
    pub file_sha256: Option<Vec<u8>>,
    pub mime: Option<String>,
    pub file_name: Option<String>,
}

/// Streams encrypted media over HTTPS to a temporary file on disk, decrypts & verifies HMAC/SHA256
/// in constant memory (`O(1)` RAM), and atomically renames to `~/.local/share/wa-rust/media/<prefix>/<id>`.
pub async fn download_and_decrypt_media(
    http: &reqwest::Client,
    store: &WaStore,
    media_dir: &Path,
    spec: &MediaDownloadSpec,
) -> Result<PathBuf, ClientError> {
    let media_type = parse_media_type(&spec.media_type);
    let key_arr: [u8; 32] = spec
        .media_key
        .as_slice()
        .try_into()
        .map_err(|_| ClientError::Media("invalid 32-byte media_key".into()))?;

    let prefix = spec
        .file_sha256
        .as_ref()
        .filter(|h| !h.is_empty())
        .map(|h| hex::encode(&h[..h.len().min(2)]))
        .unwrap_or_else(|| {
            let d = Sha256::digest(spec.msg_id.as_bytes());
            hex::encode(&d[..2])
        });

    let bucket_dir = media_dir.join(prefix);
    ensure_secure_dir(&bucket_dir)?;

    let ext = spec
        .file_name
        .as_deref()
        .and_then(|f| Path::new(f).extension().and_then(|e| e.to_str()))
        .or_else(|| spec.mime.as_deref().and_then(mime_to_ext))
        .unwrap_or("bin");

    let safe_id: String = spec
        .msg_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let final_path = bucket_dir.join(format!("{safe_id}.{ext}"));
    let enc_tmp_path = bucket_dir.join(format!(".{safe_id}.enc.tmp"));
    let dec_tmp_path = bucket_dir.join(format!(".{safe_id}.dec.tmp"));

    let resp = http
        .get(&spec.url)
        .send()
        .await
        .map_err(|e| ClientError::Media(format!("HTTP download failed: {e}")))?
        .error_for_status()
        .map_err(|e| ClientError::Media(format!("HTTP status error: {e}")))?;

    let mut enc_file = tokio::fs::File::create(&enc_tmp_path)
        .await
        .map_err(|e| ClientError::Media(e.to_string()))?;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| ClientError::Media(e.to_string()))?;
        enc_file
            .write_all(&bytes)
            .await
            .map_err(|e| ClientError::Media(e.to_string()))?;
    }
    enc_file
        .flush()
        .await
        .map_err(|e| ClientError::Media(e.to_string()))?;
    drop(enc_file);

    let enc_clone = enc_tmp_path.clone();
    let dec_clone = dec_tmp_path.clone();
    let expected_sha = spec.file_sha256.clone();

    tokio::task::spawn_blocking(move || -> Result<(), ClientError> {
        let r = std::fs::File::open(&enc_clone).map_err(|e| ClientError::Media(e.to_string()))?;
        let w = std::fs::File::create(&dec_clone).map_err(|e| ClientError::Media(e.to_string()))?;
        let mut bw = BufWriter::new(w);
        decrypt_media_stream(
            r,
            &mut bw,
            &key_arr,
            media_type,
            expected_sha.as_deref(),
        )?;
        bw.flush().map_err(|e| ClientError::Media(e.to_string()))?;
        Ok(())
    })
    .await
    .map_err(|e| ClientError::Media(format!("join error: {e}")))??;

    let _ = tokio::fs::remove_file(&enc_tmp_path).await;
    tokio::fs::rename(&dec_tmp_path, &final_path)
        .await
        .map_err(|e| ClientError::Media(e.to_string()))?;

    let size = tokio::fs::metadata(&final_path)
        .await
        .map(|m| m.len())
        .unwrap_or(0);

    store.save_media_meta(&MediaMetaRecord {
        msg_id: spec.msg_id.clone(),
        local_path: Some(final_path.to_string_lossy().to_string()),
        mime: spec.mime.clone(),
        size,
        downloaded_at: Some(chrono::Utc::now().timestamp()),
    })?;

    Ok(final_path)
}

/// Streams a local file through HKDF+AES-CBC+HMAC encryption into a temp file and uploads it over HTTPS.
pub async fn encrypt_and_upload_media(
    http: &reqwest::Client,
    upload_url: &str,
    local_path: &Path,
    media_key: [u8; 32],
    media_type: MediaType,
) -> Result<MediaUploadHashes, ClientError> {
    let tmp_enc = local_path.with_extension("waenc.tmp");
    let src = local_path.to_path_buf();
    let dst = tmp_enc.clone();

    let hashes = tokio::task::spawn_blocking(move || -> Result<MediaUploadHashes, ClientError> {
        let r = std::fs::File::open(&src).map_err(|e| ClientError::Media(e.to_string()))?;
        let w = std::fs::File::create(&dst).map_err(|e| ClientError::Media(e.to_string()))?;
        let h = encrypt_media_stream(r, w, &media_key, media_type)?;
        Ok(h)
    })
    .await
    .map_err(|e| ClientError::Media(e.to_string()))??;

    let file = tokio::fs::File::open(&tmp_enc)
        .await
        .map_err(|e| ClientError::Media(e.to_string()))?;
    let body = reqwest::Body::wrap_stream(tokio_util_file_stream(file));

    let res = http
        .post(upload_url)
        .body(body)
        .send()
        .await
        .map_err(|e| ClientError::Media(format!("upload request failed: {e}")))?;
    let _ = tokio::fs::remove_file(&tmp_enc).await;

    if !res.status().is_success() {
        return Err(ClientError::Media(format!(
            "upload failed with status {}",
            res.status()
        )));
    }
    Ok(hashes)
}

#[derive(serde::Deserialize)]
struct MmsUploadResponse {
    url: Option<String>,
    direct_path: Option<String>,
}

/// Encrypts a local file and uploads it to a WhatsApp MMS host returned by `media_conn`.
/// Returns `(hashes, url, direct_path)`.
pub async fn upload_encrypted_media_to_mms(
    http: &reqwest::Client,
    host: &str,
    auth: &str,
    local_path: &Path,
    media_key: [u8; 32],
    media_type: MediaType,
) -> Result<(MediaUploadHashes, String, String), ClientError> {
    let tmp_enc = std::env::temp_dir().join(format!(
        "wa_up_{}_{}.waenc.tmp",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let src = local_path.to_path_buf();
    let dst = tmp_enc.clone();

    let hashes = tokio::task::spawn_blocking(move || -> Result<MediaUploadHashes, ClientError> {
        let r = std::fs::File::open(&src).map_err(|e| ClientError::Media(e.to_string()))?;
        let w = std::fs::File::create(&dst).map_err(|e| ClientError::Media(e.to_string()))?;
        let h = encrypt_media_stream(r, w, &media_key, media_type)?;
        Ok(h)
    })
    .await
    .map_err(|e| ClientError::Media(e.to_string()))??;

    let mms_kind = match media_type {
        MediaType::Image => "image",
        MediaType::Video => "video",
        MediaType::Audio => "audio",
        MediaType::Document => "document",
        MediaType::History => "md-msg-hist",
        MediaType::AppState => "md-app-state",
    };
    let token = URL_SAFE_NO_PAD.encode(hashes.file_enc_sha256);
    let mut url = url::Url::parse(&format!("https://{host}/mms/{mms_kind}"))
        .map_err(|e| ClientError::Media(e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("auth", auth)
        .append_pair("token", &token);

    let file = tokio::fs::File::open(&tmp_enc)
        .await
        .map_err(|e| ClientError::Media(e.to_string()))?;
    let body = reqwest::Body::wrap_stream(tokio_util_file_stream(file));

    let res = http
        .post(url.as_str())
        .body(body)
        .send()
        .await
        .map_err(|e| ClientError::Media(format!("MMS upload failed: {e}")))?;
    let _ = tokio::fs::remove_file(&tmp_enc).await;

    if !res.status().is_success() {
        return Err(ClientError::Media(format!(
            "MMS upload failed with status {}",
            res.status()
        )));
    }

    let body_bytes = res
        .bytes()
        .await
        .map_err(|e| ClientError::Media(format!("MMS response read failed: {e}")))?;
    let parsed: MmsUploadResponse = serde_json::from_slice(&body_bytes)
        .map_err(|e| ClientError::Media(format!("MMS response JSON invalid: {e}")))?;
    let final_url = parsed
        .url
        .unwrap_or_else(|| format!("https://{host}/v/t62.7118-24/{token}"));
    let direct_path = parsed
        .direct_path
        .unwrap_or_else(|| format!("/v/t62.7118-24/{token}"));

    Ok((hashes, final_url, direct_path))
}

fn tokio_util_file_stream(
    file: tokio::fs::File,
) -> impl futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> {
    futures_util::stream::unfold(file, |mut f| async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 16384];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(bytes::Bytes::from(buf)), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    })
}

fn parse_media_type(s: &str) -> MediaType {
    match s {
        "image" => MediaType::Image,
        "video" => MediaType::Video,
        "audio" | "ptt" => MediaType::Audio,
        "history" => MediaType::History,
        "appstate" => MediaType::AppState,
        _ => MediaType::Document,
    }
}

fn mime_to_ext(mime: &str) -> Option<&'static str> {
    match mime {
        "image/jpeg" => Some("jpg"),
        "image/png" => Some("png"),
        "image/webp" => Some("webp"),
        "audio/ogg" | "audio/ogg; codecs=opus" => Some("ogg"),
        "application/pdf" => Some("pdf"),
        "video/mp4" => Some("mp4"),
        _ => None,
    }
}

/// Helper for tests that read back decrypted file bytes.
#[allow(dead_code)]
fn read_exact_file(p: &Path) -> std::io::Result<Vec<u8>> {
    let mut f = std::fs::File::open(p)?;
    let mut out = Vec::new();
    f.read_to_end(&mut out)?;
    Ok(out)
}
