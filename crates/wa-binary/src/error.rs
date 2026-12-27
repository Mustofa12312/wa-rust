use thiserror::Error;

#[derive(Debug, Error)]
pub enum BinaryError {
    #[error("unexpected end of input while decoding binary node")]
    UnexpectedEof,

    #[error("invalid binary tag: {0:#04x}")]
    InvalidTag(u8),

    #[error("invalid single-byte token index: {0}")]
    UnknownSingleToken(u8),

    #[error("invalid double-byte token: dict={dict}, index={index}")]
    UnknownDoubleToken { dict: u8, index: u8 },

    #[error("invalid JID string: {0}")]
    InvalidJid(String),

    #[error("invalid UTF-8 in string payload: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),

    #[error("zlib compression/decompression failed: {0}")]
    Zlib(#[from] std::io::Error),

    #[error("decompressed payload exceeds maximum allowed size ({max} bytes)")]
    DecompressedTooLarge { max: usize },

    #[error("node nesting depth exceeds maximum allowed ({max})")]
    MaxDepthExceeded { max: usize },

    #[error("frame length {len} exceeds maximum allowed ({max})")]
    FrameTooLarge { len: usize, max: usize },

    #[error("invalid frame header: {0}")]
    InvalidHeader(String),

    #[error("invalid nibble/hex packed byte: {0:#04x}")]
    InvalidPackedChar(u8),
}
