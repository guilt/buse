//! Authenticated sector encryption wrapper (`aead@`).
//!
//! `aead@<cipher>:<key-spec>:(member)` maps each 512-byte logical sector to
//! one 540-byte record on the member (`nonce || ciphertext || tag`). A fresh
//! random nonce is generated for every write, and the sector index is
//! authenticated as AAD, so moving, truncating, zeroing or flipping any
//! ciphertext byte is detected on read.
//!
//! Uninitialized (all-zero) backing records are not valid ciphertext: write
//! every sector once before use, or call [`Aead::initialize`].

use super::sector::{SectorCodec, SectorDevice};
use crate::aead::{
    self, AeadCipher, AEAD_NONCE_LEN, AEAD_RECORD_SIZE, AEAD_SECTOR_SIZE, AEAD_TAG_LEN,
};
use crate::block::BlockDevice;
use crate::error::{Error, Result};
use std::sync::Arc;

/// A [`BlockDevice`] with per-sector authenticated encryption.
pub struct Aead {
    device: SectorDevice,
    name: &'static str,
}

struct AeadCodec {
    cipher: Box<dyn AeadCipher>,
}

impl SectorCodec for AeadCodec {
    fn read_sector(&self, inner: &dyn BlockDevice, sector: u64, out: &mut [u8]) -> Result<()> {
        let off = sector
            .checked_mul(AEAD_RECORD_SIZE as u64)
            .ok_or_else(|| Error::invalid("aead: sector offset overflows u64"))?;
        let mut record = [0u8; AEAD_RECORD_SIZE];
        inner.read_at(off, &mut record)?;
        let aad = sector.to_le_bytes();
        let plain = self
            .cipher
            .open(&record[..AEAD_NONCE_LEN], &aad, &record[AEAD_NONCE_LEN..])?;
        if plain.len() != AEAD_SECTOR_SIZE || out.len() != AEAD_SECTOR_SIZE {
            return Err(Error::invalid("aead: unexpected record plaintext length"));
        }
        out.copy_from_slice(&plain);
        Ok(())
    }

    fn write_sector(&self, inner: &dyn BlockDevice, sector: u64, plain: &[u8]) -> Result<()> {
        if plain.len() != AEAD_SECTOR_SIZE {
            return Err(Error::invalid("aead: unexpected sector plaintext length"));
        }
        let off = sector
            .checked_mul(AEAD_RECORD_SIZE as u64)
            .ok_or_else(|| Error::invalid("aead: sector offset overflows u64"))?;
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| Error::invalid(format!("aead: OS randomness unavailable: {e}")))?;
        let aad = sector.to_le_bytes();
        let sealed = self.cipher.seal(&nonce, &aad, plain)?;
        if sealed.len() != AEAD_SECTOR_SIZE + AEAD_TAG_LEN {
            return Err(Error::invalid("aead: unexpected sealed record length"));
        }
        let mut record = [0u8; AEAD_RECORD_SIZE];
        record[..AEAD_NONCE_LEN].copy_from_slice(&nonce);
        record[AEAD_NONCE_LEN..].copy_from_slice(&sealed);
        inner.write_at(off, &record)
    }
}

impl Aead {
    /// Logical size exposed for a backing store of `backing_size` bytes.
    ///
    /// The backing size must hold at least one full 540-byte record; any
    /// trailing partial record is ignored.
    pub fn logical_size(backing_size: u64) -> Result<u64> {
        let record = AEAD_RECORD_SIZE as u64;
        if backing_size < record {
            return Err(Error::invalid(format!(
                "aead: backing device size {backing_size} must be at least one {record}-byte record"
            )));
        }
        Ok((backing_size / record) * AEAD_SECTOR_SIZE as u64)
    }

    /// Wrap `inner` with an authenticated cipher and raw `key` bytes.
    pub fn new(inner: Arc<dyn BlockDevice>, cipher_name: &str, key: &[u8]) -> Result<Self> {
        let info = aead::normalize(cipher_name)?;
        if info.audit == crate::ciphers::AuditStatus::Unaudited {
            eprintln!("buse: warning: cipher '{}' is unaudited", info.name);
        }
        let size = Self::logical_size(inner.size())?;
        let cipher = aead::build(info, key)?;
        Ok(Self {
            device: SectorDevice::new(inner, Box::new(AeadCodec { cipher }), size),
            name: info.name,
        })
    }

    pub fn cipher_name(&self) -> &'static str {
        self.name
    }

    /// Authenticated write of zero plaintext across the whole logical device.
    ///
    /// Useful for initializing a freshly allocated backing store, whose
    /// all-zero records otherwise fail authentication on read.
    pub fn initialize(&self) -> Result<()> {
        if self.device.read_only() {
            return Err(Error::ReadOnly);
        }
        let size = self.device.size();
        let chunk = vec![0u8; 64 * 1024];
        let mut offset = 0u64;
        while offset < size {
            let n = (size - offset).min(chunk.len() as u64) as usize;
            self.device.write_at(offset, &chunk[..n])?;
            offset += n as u64;
        }
        self.device.flush()
    }
}

impl BlockDevice for Aead {
    fn size(&self) -> u64 {
        self.device.size()
    }

    fn block_size(&self) -> u32 {
        self.device.block_size()
    }

    fn read_only(&self) -> bool {
        self.device.read_only()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.device.read_at(offset, buf)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.device.write_at(offset, buf)
    }

    fn flush(&self) -> Result<()> {
        self.device.flush()
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        self.device.discard(offset, len)
    }

    fn initialize(&self) -> Result<()> {
        Aead::initialize(self)
    }
}
