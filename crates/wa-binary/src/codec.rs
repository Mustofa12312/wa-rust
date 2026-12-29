use crate::error::BinaryError;
use crate::jid::Jid;
use crate::node::{AttrValue, Node, NodeContent};
use crate::tokens::{
    double_token_index, double_token_str, single_token_index, single_token_str, tags,
    FLAG_COMPRESSED, FLAG_UNCOMPRESSED,
};
use bytes::{BufMut, Bytes, BytesMut};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::collections::BTreeMap;
use std::io::{Read, Write};

const MAX_DECOMPRESSED_SIZE: usize = 8 * 1024 * 1024; // 8 MiB zip-bomb guard
const MAX_NODE_DEPTH: usize = 64;
const COMPRESS_THRESHOLD_BYTES: usize = 256;

/// Marshals a `Node` into a WhatsApp binary payload with leading flag byte (`0x00` or `0x02` zlib).
pub fn marshal(node: &Node, allow_compress: bool) -> Result<Bytes, BinaryError> {
    let mut raw = BytesMut::with_capacity(256);
    encode_node(node, &mut raw)?;

    if allow_compress && raw.len() >= COMPRESS_THRESHOLD_BYTES {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&raw)?;
        let compressed = encoder.finish()?;
        if compressed.len() + 1 < raw.len() {
            let mut out = BytesMut::with_capacity(1 + compressed.len());
            out.put_u8(FLAG_COMPRESSED);
            out.extend_from_slice(&compressed);
            return Ok(out.freeze());
        }
    }

    let mut out = BytesMut::with_capacity(1 + raw.len());
    out.put_u8(FLAG_UNCOMPRESSED);
    out.extend_from_slice(&raw);
    Ok(out.freeze())
}

/// Unmarshals a WhatsApp binary payload (handling leading flag byte and optional zlib decompression).
pub fn unmarshal(data: &[u8]) -> Result<Node, BinaryError> {
    if data.is_empty() {
        return Err(BinaryError::UnexpectedEof);
    }
    let flags = data[0];
    let body = &data[1..];

    if (flags & FLAG_COMPRESSED) != 0 {
        let decoder = ZlibDecoder::new(body);
        let mut limited = decoder.take((MAX_DECOMPRESSED_SIZE + 1) as u64);
        let mut decompressed = Vec::new();
        limited.read_to_end(&mut decompressed)?;
        if decompressed.len() > MAX_DECOMPRESSED_SIZE {
            return Err(BinaryError::DecompressedTooLarge {
                max: MAX_DECOMPRESSED_SIZE,
            });
        }
        decode_node(&decompressed)
    } else {
        decode_node(body)
    }
}

/// Encodes a `Node` directly into Binary XML bytes (without flag prefix).
pub fn encode_node(node: &Node, buf: &mut BytesMut) -> Result<(), BinaryError> {
    let has_content = !matches!(node.content, NodeContent::Empty);
    let list_len = 1 + (node.attrs.len() * 2) + usize::from(has_content);
    write_list_start(list_len, buf);
    write_string(&node.tag, buf);

    for (k, v) in &node.attrs {
        write_string(k, buf);
        match v {
            AttrValue::Jid(jid) => write_jid(jid, buf),
            AttrValue::Str(s) => write_string(s, buf),
        }
    }

    match &node.content {
        NodeContent::Empty => {}
        NodeContent::Nodes(children) => {
            write_list_start(children.len(), buf);
            for child in children {
                encode_node(child, buf)?;
            }
        }
        NodeContent::Bytes(b) => write_bytes(b, buf),
        NodeContent::Str(s) => write_string(s, buf),
    }

    Ok(())
}

/// Decodes a `Node` from Binary XML bytes (without flag prefix).
pub fn decode_node(data: &[u8]) -> Result<Node, BinaryError> {
    let mut reader = Reader::new(data);
    reader.read_node(0)
}

fn write_list_start(len: usize, buf: &mut BytesMut) {
    if len == 0 {
        buf.put_u8(tags::LIST_EMPTY);
    } else if len < 256 {
        buf.put_u8(tags::LIST_8);
        buf.put_u8(len as u8);
    } else {
        buf.put_u8(tags::LIST_16);
        buf.put_u16(len as u16);
    }
}

fn write_bytes(data: &[u8], buf: &mut BytesMut) {
    let len = data.len();
    if len < 256 {
        buf.put_u8(tags::BINARY_8);
        buf.put_u8(len as u8);
    } else if len < (1 << 20) {
        buf.put_u8(tags::BINARY_20);
        buf.put_u8(((len >> 16) & 0x0F) as u8);
        buf.put_u8(((len >> 8) & 0xFF) as u8);
        buf.put_u8((len & 0xFF) as u8);
    } else {
        buf.put_u8(tags::BINARY_32);
        buf.put_u32(len as u32);
    }
    buf.extend_from_slice(data);
}

fn write_jid(jid: &Jid, buf: &mut BytesMut) {
    if (jid.device > 0 || jid.agent > 0)
        && !jid.user.is_empty()
        && (jid.server == crate::jid::DEFAULT_USER_SERVER || jid.server == crate::jid::LID_SERVER)
    {
        buf.put_u8(tags::AD_JID);
        let domain = if jid.server == crate::jid::LID_SERVER {
            jid.agent | 1
        } else {
            jid.agent
        };
        buf.put_u8(domain);
        buf.put_u8(jid.device as u8);
        write_string(&jid.user, buf);
        return;
    }

    buf.put_u8(tags::JID_PAIR);
    if jid.user.is_empty() {
        buf.put_u8(tags::LIST_EMPTY);
    } else {
        write_string(&jid.user, buf);
    }
    write_string(&jid.server, buf);
}

fn write_string(s: &str, buf: &mut BytesMut) {
    if s.is_empty() {
        buf.put_u8(tags::BINARY_8);
        buf.put_u8(0);
        return;
    }

    if let Some(idx) = single_token_index(s) {
        buf.put_u8(idx);
        return;
    }

    if let Some((dict, idx)) = double_token_index(s) {
        let dict_tag = match dict {
            0 => tags::DICTIONARY_0,
            1 => tags::DICTIONARY_1,
            2 => tags::DICTIONARY_2,
            3 => tags::DICTIONARY_3,
            _ => unreachable!(),
        };
        buf.put_u8(dict_tag);
        buf.put_u8(idx);
        return;
    }

    if s.len() <= tags::PACKED_MAX as usize {
        if let Some(packed) = try_pack_nibble(s) {
            buf.put_u8(tags::NIBBLE_8);
            buf.extend_from_slice(&packed);
            return;
        }
        if let Some(packed) = try_pack_hex(s) {
            buf.put_u8(tags::HEX_8);
            buf.extend_from_slice(&packed);
            return;
        }
    }

    write_bytes(s.as_bytes(), buf);
}

fn try_pack_nibble(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() > 254 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut nibbles = Vec::with_capacity(bytes.len());
    for &b in bytes {
        let n = match b {
            b'0'..=b'9' => b - b'0',
            b'-' => 10,
            b'.' => 11,
            b':' => 12,
            _ => return None,
        };
        nibbles.push(n);
    }
    Some(pack_nibbles(&nibbles))
}

fn try_pack_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() > 254 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut nibbles = Vec::with_capacity(bytes.len());
    for &b in bytes {
        let n = match b {
            b'0'..=b'9' => b - b'0',
            b'A'..=b'F' => 10 + (b - b'A'),
            _ => return None,
        };
        nibbles.push(n);
    }
    Some(pack_nibbles(&nibbles))
}

fn pack_nibbles(nibbles: &[u8]) -> Vec<u8> {
    let odd = nibbles.len() % 2 == 1;
    let packed_len = nibbles.len().div_ceil(2);
    let mut header = packed_len as u8;
    if odd {
        header |= 0x80;
    }
    let mut out = Vec::with_capacity(1 + packed_len);
    out.push(header);
    let mut i = 0;
    while i < nibbles.len() {
        let hi = nibbles[i];
        let lo = if i + 1 < nibbles.len() {
            nibbles[i + 1]
        } else {
            0x0F
        };
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, BinaryError> {
        if self.pos >= self.data.len() {
            return Err(BinaryError::UnexpectedEof);
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_u16(&mut self) -> Result<u16, BinaryError> {
        let b1 = self.read_u8()? as u16;
        let b2 = self.read_u8()? as u16;
        Ok((b1 << 8) | b2)
    }

    fn read_u20(&mut self) -> Result<usize, BinaryError> {
        let b1 = (self.read_u8()? & 0x0F) as usize;
        let b2 = self.read_u8()? as usize;
        let b3 = self.read_u8()? as usize;
        Ok((b1 << 16) | (b2 << 8) | b3)
    }

    fn read_u32(&mut self) -> Result<usize, BinaryError> {
        let b1 = self.read_u8()? as usize;
        let b2 = self.read_u8()? as usize;
        let b3 = self.read_u8()? as usize;
        let b4 = self.read_u8()? as usize;
        Ok((b1 << 24) | (b2 << 16) | (b3 << 8) | b4)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], BinaryError> {
        if self.pos + len > self.data.len() {
            return Err(BinaryError::UnexpectedEof);
        }
        let s = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    fn read_list_size(&mut self, tag: u8) -> Result<usize, BinaryError> {
        match tag {
            tags::LIST_EMPTY => Ok(0),
            tags::LIST_8 => Ok(self.read_u8()? as usize),
            tags::LIST_16 => Ok(self.read_u16()? as usize),
            _ => Err(BinaryError::InvalidTag(tag)),
        }
    }

    fn read_node(&mut self, depth: usize) -> Result<Node, BinaryError> {
        if depth > MAX_NODE_DEPTH {
            return Err(BinaryError::MaxDepthExceeded {
                max: MAX_NODE_DEPTH,
            });
        }

        let list_tag = self.read_u8()?;
        let list_size = self.read_list_size(list_tag)?;
        if list_size == 0 {
            return Err(BinaryError::InvalidTag(list_tag));
        }

        let tag_byte = self.read_u8()?;
        let tag = self.read_string_with_tag(tag_byte)?;

        let attr_count = (list_size - 1) / 2;
        let mut attrs = BTreeMap::new();
        for _ in 0..attr_count {
            let k_tag = self.read_u8()?;
            let key = self.read_string_with_tag(k_tag)?;
            let v_tag = self.read_u8()?;
            let val = self.read_attr_value(v_tag)?;
            attrs.insert(key, val);
        }

        let content = if (list_size - 1) % 2 == 1 {
            let c_tag = self.read_u8()?;
            self.read_content(c_tag, depth + 1)?
        } else {
            NodeContent::Empty
        };

        Ok(Node {
            tag,
            attrs,
            content,
        })
    }

    fn read_content(&mut self, tag: u8, depth: usize) -> Result<NodeContent, BinaryError> {
        match tag {
            tags::LIST_EMPTY | tags::LIST_8 | tags::LIST_16 => {
                let count = self.read_list_size(tag)?;
                let mut children = Vec::with_capacity(count);
                for _ in 0..count {
                    children.push(self.read_node(depth)?);
                }
                Ok(NodeContent::Nodes(children))
            }
            tags::BINARY_8 => {
                let len = self.read_u8()? as usize;
                let slice = self.read_slice(len)?;
                Ok(NodeContent::Bytes(Bytes::copy_from_slice(slice)))
            }
            tags::BINARY_20 => {
                let len = self.read_u20()?;
                let slice = self.read_slice(len)?;
                Ok(NodeContent::Bytes(Bytes::copy_from_slice(slice)))
            }
            tags::BINARY_32 => {
                let len = self.read_u32()?;
                let slice = self.read_slice(len)?;
                Ok(NodeContent::Bytes(Bytes::copy_from_slice(slice)))
            }
            _ => {
                let s = self.read_string_with_tag(tag)?;
                Ok(NodeContent::Str(s))
            }
        }
    }

    fn read_attr_value(&mut self, tag: u8) -> Result<AttrValue, BinaryError> {
        match tag {
            tags::JID_PAIR => Ok(AttrValue::Jid(self.read_jid_pair()?)),
            tags::AD_JID => Ok(AttrValue::Jid(self.read_ad_jid()?)),
            _ => Ok(AttrValue::Str(self.read_string_with_tag(tag)?)),
        }
    }

    fn read_jid_pair(&mut self) -> Result<Jid, BinaryError> {
        let user_tag = self.read_u8()?;
        let user = if user_tag == tags::LIST_EMPTY {
            String::new()
        } else {
            self.read_string_with_tag(user_tag)?
        };
        let server_tag = self.read_u8()?;
        let server = self.read_string_with_tag(server_tag)?;
        Ok(Jid::new(user, server))
    }

    fn read_ad_jid(&mut self) -> Result<Jid, BinaryError> {
        let domain = self.read_u8()?;
        let device = self.read_u8()? as u16;
        let user_tag = self.read_u8()?;
        let user = self.read_string_with_tag(user_tag)?;
        let (server, agent) = if (domain & 1) == 1 {
            ("lid", domain & !1)
        } else {
            ("s.whatsapp.net", domain)
        };
        Ok(Jid::with_device(user, agent, device, server))
    }

    fn read_string_with_tag(&mut self, tag: u8) -> Result<String, BinaryError> {
        match tag {
            1..=235 => single_token_str(tag)
                .map(str::to_string)
                .ok_or(BinaryError::UnknownSingleToken(tag)),
            tags::DICTIONARY_0..=tags::DICTIONARY_3 => {
                let dict = tag - tags::DICTIONARY_0;
                let idx = self.read_u8()?;
                double_token_str(dict, idx)
                    .map(str::to_string)
                    .ok_or(BinaryError::UnknownDoubleToken { dict, index: idx })
            }
            tags::BINARY_8 => {
                let len = self.read_u8()? as usize;
                let slice = self.read_slice(len)?;
                Ok(String::from_utf8(slice.to_vec())?)
            }
            tags::BINARY_20 => {
                let len = self.read_u20()?;
                let slice = self.read_slice(len)?;
                Ok(String::from_utf8(slice.to_vec())?)
            }
            tags::BINARY_32 => {
                let len = self.read_u32()?;
                let slice = self.read_slice(len)?;
                Ok(String::from_utf8(slice.to_vec())?)
            }
            tags::NIBBLE_8 => self.read_packed(false),
            tags::HEX_8 => self.read_packed(true),
            tags::JID_PAIR => Ok(self.read_jid_pair()?.to_string()),
            tags::AD_JID => Ok(self.read_ad_jid()?.to_string()),
            _ => Err(BinaryError::InvalidTag(tag)),
        }
    }

    fn read_packed(&mut self, is_hex: bool) -> Result<String, BinaryError> {
        let start_byte = self.read_u8()?;
        let odd = (start_byte & 0x80) != 0;
        let len = (start_byte & 0x7F) as usize;
        let raw = self.read_slice(len)?;
        let mut out = String::with_capacity(len * 2);

        for (idx, &b) in raw.iter().enumerate() {
            let hi = (b >> 4) & 0x0F;
            let lo = b & 0x0F;
            out.push(unpack_nibble(hi, is_hex)?);
            if !(odd && idx + 1 == len) {
                out.push(unpack_nibble(lo, is_hex)?);
            }
        }
        Ok(out)
    }
}

fn unpack_nibble(val: u8, is_hex: bool) -> Result<char, BinaryError> {
    if is_hex {
        match val {
            0..=9 => Ok((b'0' + val) as char),
            10..=15 => Ok((b'A' + (val - 10)) as char),
            _ => Err(BinaryError::InvalidPackedChar(val)),
        }
    } else {
        match val {
            0..=9 => Ok((b'0' + val) as char),
            10 => Ok('-'),
            11 => Ok('.'),
            12 => Ok(':'),
            15 => Ok('\0'),
            _ => Err(BinaryError::InvalidPackedChar(val)),
        }
    }
}
