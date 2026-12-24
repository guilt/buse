//! Raw sector encryption layer.
//!
//! `enc@<cipher>:<key-spec>:<member>` wraps any [`BlockDevice`] with a
//! registered sector cipher from [`crate::ciphers`]. The default and audited
//! options are AES-XTS and (X)ChaCha20; additional standard 128-bit block
//! ciphers use the same generic XTS wrapper. Algorithms are looked up in the
//! registry rather than hard-coded here.
//!
//! XTS ciphers encrypt each 512-byte sector independently using the sector
//! index as the tweak (IEEE 1619 / NIST SP 800-38E); stream ciphers use the
//! sector index as the nonce. There is no on-disk header. This is
//! deterministic and unauthenticated; use [`super::Aead`] when ciphertext
//! must be authenticated, or a native volume format for header/KDF support.

use super::sector::{SectorCodec, SectorDevice};
use crate::block::{BlockDevice, SECTOR_SIZE};
use crate::ciphers::{self, SectorCipher};
use crate::error::{Error, Result};
use std::sync::Arc;

/// A [`BlockDevice`] that encrypts/decrypts every 512-byte sector in place.
pub struct Enc {
    device: SectorDevice,
    name: &'static str,
}

struct EncCodec {
    cipher: Box<dyn SectorCipher>,
}

impl SectorCodec for EncCodec {
    fn read_sector(&self, inner: &dyn BlockDevice, sector: u64, out: &mut [u8]) -> Result<()> {
        inner.read_at(sector * SECTOR_SIZE, out)?;
        self.cipher.decrypt_sector(out, sector);
        Ok(())
    }

    fn write_sector(&self, inner: &dyn BlockDevice, sector: u64, plain: &[u8]) -> Result<()> {
        let mut buf = plain.to_vec();
        self.cipher.encrypt_sector(&mut buf, sector);
        inner.write_at(sector * SECTOR_SIZE, &buf)
    }
}

impl Enc {
    /// Wrap `inner` with the named cipher using raw `key` bytes.
    pub fn new(inner: Arc<dyn BlockDevice>, cipher_name: &str, key: &[u8]) -> Result<Self> {
        let size = inner.size();
        if size == 0 || !size.is_multiple_of(SECTOR_SIZE) {
            return Err(Error::invalid(format!(
                "enc: backing device size {size} must be a non-zero multiple of {SECTOR_SIZE} bytes"
            )));
        }
        let info = ciphers::normalize(cipher_name)?;
        if info.audit == ciphers::AuditStatus::Unaudited {
            eprintln!(
                "buse: warning: cipher '{}' is unaudited; prefer aes-256-gcm, chacha20-poly1305, aes-256-xts or chacha20",
                info.name
            );
        }
        let cipher = ciphers::build(info, key)?;
        let codec = EncCodec { cipher };
        Ok(Self {
            device: SectorDevice::new(inner, Box::new(codec), size),
            name: info.name,
        })
    }

    pub fn cipher_name(&self) -> &'static str {
        self.name
    }
}

impl BlockDevice for Enc {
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
}
