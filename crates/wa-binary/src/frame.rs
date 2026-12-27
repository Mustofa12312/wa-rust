use crate::error::BinaryError;
use bytes::{Buf, BufMut, Bytes, BytesMut};

pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024 - 1; // 24-bit max (16 MiB - 1)

/// Encodes a payload with a 3-byte big-endian length prefix.
/// Optionally prepends a connection header (e.g. `WA\x06\x03`) on the first frame.
pub fn encode_frame(payload: &[u8], header: Option<&[u8]>) -> Result<Bytes, BinaryError> {
    let len = payload.len();
    if len > MAX_FRAME_LEN {
        return Err(BinaryError::FrameTooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }

    let hdr_len = header.map_or(0, |h| h.len());
    let mut out = BytesMut::with_capacity(hdr_len + 3 + len);
    if let Some(h) = header {
        out.extend_from_slice(h);
    }
    out.put_u8(((len >> 16) & 0xFF) as u8);
    out.put_u8(((len >> 8) & 0xFF) as u8);
    out.put_u8((len & 0xFF) as u8);
    out.extend_from_slice(payload);
    Ok(out.freeze())
}

/// Decodes a single 3-byte length-prefixed frame from a complete slice.
pub fn decode_frame(data: &[u8]) -> Result<(Bytes, usize), BinaryError> {
    if data.len() < 3 {
        return Err(BinaryError::UnexpectedEof);
    }
    let len = ((data[0] as usize) << 16) | ((data[1] as usize) << 8) | (data[2] as usize);
    if data.len() < 3 + len {
        return Err(BinaryError::UnexpectedEof);
    }
    Ok((Bytes::copy_from_slice(&data[3..3 + len]), 3 + len))
}

/// Incremental buffer for extracting 3-byte length-prefixed WhatsApp frames from streamed chunks.
#[derive(Debug, Default)]
pub struct FrameBuffer {
    buf: BytesMut,
}

impl FrameBuffer {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(4096),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Pops the next complete frame if available, returning `Ok(None)` if more bytes are needed.
    pub fn next_frame(&mut self) -> Result<Option<Bytes>, BinaryError> {
        if self.buf.len() < 3 {
            return Ok(None);
        }
        let len =
            ((self.buf[0] as usize) << 16) | ((self.buf[1] as usize) << 8) | (self.buf[2] as usize);
        if len > MAX_FRAME_LEN {
            return Err(BinaryError::FrameTooLarge {
                len,
                max: MAX_FRAME_LEN,
            });
        }
        if self.buf.len() < 3 + len {
            return Ok(None);
        }
        self.buf.advance(3);
        let payload = self.buf.split_to(len).freeze();
        Ok(Some(payload))
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }
}
