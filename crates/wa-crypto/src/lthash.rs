use hkdf::Hkdf;
use sha2::Sha256;

/// WhatsApp 128-byte (64 x u16) homomorphic set-hash (`LtHash16`) used to verify
/// App State Sync collection snapshots and incremental patches without re-downloading full state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LtHash16 {
    state: [u8; 128],
}

impl Default for LtHash16 {
    fn default() -> Self {
        Self::new()
    }
}

impl LtHash16 {
    pub fn new() -> Self {
        Self { state: [0u8; 128] }
    }

    pub fn from_bytes(bytes: [u8; 128]) -> Self {
        Self { state: bytes }
    }

    pub fn as_bytes(&self) -> &[u8; 128] {
        &self.state
    }

    /// Expands an item digest via HKDF-SHA256 (`"WhatsApp Patch Integrity"`) to 128 bytes
    /// and adds or subtracts 64 little-endian `u16` lanes modularly.
    pub fn add_item(&mut self, item: &[u8]) {
        let expanded = expand_item(item);
        for i in 0..64 {
            let idx = i * 2;
            let a = u16::from_le_bytes([self.state[idx], self.state[idx + 1]]);
            let b = u16::from_le_bytes([expanded[idx], expanded[idx + 1]]);
            let sum = a.wrapping_add(b).to_le_bytes();
            self.state[idx] = sum[0];
            self.state[idx + 1] = sum[1];
        }
    }

    pub fn remove_item(&mut self, item: &[u8]) {
        let expanded = expand_item(item);
        for i in 0..64 {
            let idx = i * 2;
            let a = u16::from_le_bytes([self.state[idx], self.state[idx + 1]]);
            let b = u16::from_le_bytes([expanded[idx], expanded[idx + 1]]);
            let diff = a.wrapping_sub(b).to_le_bytes();
            self.state[idx] = diff[0];
            self.state[idx + 1] = diff[1];
        }
    }

    /// Applies a batch of additions and removals (`subtract_items` first, then `add_items`).
    pub fn apply_patch<'a>(
        &mut self,
        add_items: impl IntoIterator<Item = &'a [u8]>,
        remove_items: impl IntoIterator<Item = &'a [u8]>,
    ) {
        for item in remove_items {
            self.remove_item(item);
        }
        for item in add_items {
            self.add_item(item);
        }
    }
}

fn expand_item(item: &[u8]) -> [u8; 128] {
    let hk = Hkdf::<Sha256>::new(None, item);
    let mut out = [0u8; 128];
    hk.expand(b"WhatsApp Patch Integrity", &mut out)
        .expect("128-byte HKDF expand");
    out
}
