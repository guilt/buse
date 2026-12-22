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
//! deterministic and unauthenticated — the standard trade-off for raw sector
//! encryption; authenticated native volumes / KDFs / PQC key slots are a
//! separate higher-level format.

use crate::block::{check_bounds, BlockDevice, SECTOR_SIZE};
use crate::ciphers::{self, SectorCipher};
use crate::error::{Error, Result};
use std::sync::{Arc, Mutex};

const XTS_SECTOR: usize = 512;

/// A [`BlockDevice`] that encrypts/decrypts every 512-byte sector in place.
pub struct Enc {
    inner: Arc<dyn BlockDevice>,
    cipher: Box<dyn SectorCipher>,
    name: &'static str,
    size: u64,
    read_only: bool,
    /// Serializes sector read-modify-write cycles and reads against writes.
    lock: Mutex<()>,
}

impl Enc {
    /// Wrap `inner` with the named cipher using raw `key` bytes.
    pub fn new(inner: Arc<dyn BlockDevice>, cipher_name: &str, key: &[u8]) -> Result<Self> {
        let size = inner.size();
        if size == 0 || !size.is_multiple_of(XTS_SECTOR as u64) {
            return Err(Error::invalid(format!(
                "enc: backing device size {size} must be a non-zero multiple of {XTS_SECTOR} bytes"
            )));
        }
        let info = ciphers::normalize(cipher_name)?;
        let cipher = ciphers::build(info, key)?;
        let read_only = inner.read_only();
        Ok(Self {
            inner,
            cipher,
            name: info.name,
            size,
            read_only,
            lock: Mutex::new(()),
        })
    }

    pub fn cipher_name(&self) -> &'static str {
        self.name
    }

    fn crypt_sector(&self, sector_index: u64, buf: &mut [u8], encrypt: bool) {
        if encrypt {
            self.cipher.encrypt_sector(buf, sector_index);
        } else {
            self.cipher.decrypt_sector(buf, sector_index);
        }
    }
}

impl BlockDevice for Enc {
    fn size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, mut buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.lock.lock().expect("enc lock poisoned");
        let mut pos = offset;
        while !buf.is_empty() {
            let sector = pos / XTS_SECTOR as u64;
            let within = (pos % XTS_SECTOR as u64) as usize;
            let n = (XTS_SECTOR - within).min(buf.len());
            let mut sec = [0u8; XTS_SECTOR];
            self.inner.read_at(sector * XTS_SECTOR as u64, &mut sec)?;
            self.crypt_sector(sector, &mut sec, false);
            buf[..n].copy_from_slice(&sec[within..within + n]);
            pos += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, mut buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.lock.lock().expect("enc lock poisoned");
        let mut pos = offset;
        while !buf.is_empty() {
            let sector = pos / XTS_SECTOR as u64;
            let within = (pos % XTS_SECTOR as u64) as usize;
            let n = (XTS_SECTOR - within).min(buf.len());
            let mut sec = [0u8; XTS_SECTOR];
            if within != 0 || n != XTS_SECTOR {
                // Partial sector: decrypt the current ciphertext, patch the
                // plaintext bytes, then re-encrypt the whole sector.
                self.inner.read_at(sector * XTS_SECTOR as u64, &mut sec)?;
                self.crypt_sector(sector, &mut sec, false);
            }
            sec[within..within + n].copy_from_slice(&buf[..n]);
            self.crypt_sector(sector, &mut sec, true);
            self.inner.write_at(sector * XTS_SECTOR as u64, &sec)?;
            pos += n as u64;
            buf = &buf[n..];
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        // Advisory: leave the ciphertext intact.
        Ok(())
    }
}
