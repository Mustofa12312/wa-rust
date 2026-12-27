use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("noise protocol error: {0}")]
    Noise(#[from] snow::Error),

    #[error("protobuf decode error: {0}")]
    ProtoDecode(#[from] prost::DecodeError),

    #[error("invalid key length: expected {expected}, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error("signature verification failed")]
    InvalidSignature,

    #[error("MAC verification failed")]
    InvalidMac,

    #[error("AES decryption/padding error")]
    DecryptionFailed,

    #[error("missing prekey or session state: {0}")]
    MissingState(String),

    #[error("duplicate or too-old message counter: {0}")]
    StaleMessageCounter(u32),

    #[error("message counter gap too large ({gap} > max)")]
    CounterGapTooLarge { gap: u32 },

    #[error("SHA-256 checksum mismatch")]
    ChecksumMismatch,

    #[error("I/O error during streaming crypto: {0}")]
    Io(#[from] std::io::Error),
}
