use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum ClientError {
    #[error("transport error: {0}")]
    Transport(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("media error: {0}")]
    Media(String),

    #[error("not connected")]
    NotConnected,

    #[error("missing Signal session for {0}; prekey bundle required")]
    MissingSession(String),
}

impl From<wa_binary::BinaryError> for ClientError {
    fn from(e: wa_binary::BinaryError) -> Self {
        Self::Protocol(e.to_string())
    }
}

impl From<wa_crypto::CryptoError> for ClientError {
    fn from(e: wa_crypto::CryptoError) -> Self {
        Self::Crypto(e.to_string())
    }
}

impl From<wa_store::StoreError> for ClientError {
    fn from(e: wa_store::StoreError) -> Self {
        Self::Storage(e.to_string())
    }
}
