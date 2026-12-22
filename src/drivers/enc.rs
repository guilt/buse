//! Raw sector encryption layer.
//!
//! `enc@<cipher>:<key-spec>:<member>` wraps any [`BlockDevice`] with AES-XTS
//! over 512-byte sectors. It is a composable transform with no on-disk header
//! (the key comes from the key specification), so it can sit anywhere in a
//! nested topology: under RAID, above RAID, around mirrors, or as one half of
//! an encrypted disk pair.
//!
//! Supported ciphers: `aes-256-xts` (64-byte key) and `aes-128-xts` (32-byte
//! key). XTS is deterministic and unauthenticated (standard for sector-level
//! disk encryption); authenticated volumes / passphrase KDFs / PQC key slots
//! are a separate higher-level format.

use crate::block::{check_bounds, BlockDevice, SECTOR_SIZE};
use crate::error::{Error, Result};
use aes::cipher::consts::{U32, U64};
use aes::cipher::{Array, KeyInit};
use aes::{Aes128, Aes256};
use std::sync::{Arc, Mutex};
use xts_mode::{get_tweak_default, Xts128};
use zeroize::Zeroize;

const XTS_SECTOR: usize = 512;

enum XtsCipher {
    Aes128(Box<Xts128<Aes128>>),
    Aes256(Box<Xts128<Aes256>>),
}

/// A [`BlockDevice`] that encrypts/decrypts every 512-byte sector in place.
pub struct Enc {
    inner: Arc<dyn BlockDevice>,
    cipher: XtsCipher,
    size: u64,
    read_only: bool,
    /// Serializes sector read-modify-write cycles and reads against writes.
    lock: Mutex<()>,
}

impl Enc {
    /// Wrap `inner` with `cipher_name` using raw `key` bytes.
    pub fn new(inner: Arc<dyn BlockDevice>, cipher_name: &str, key: &[u8]) -> Result<Self> {
        let size = inner.size();
        if size == 0 || !size.is_multiple_of(XTS_SECTOR as u64) {
            return Err(Error::invalid(format!(
                "enc: backing device size {size} must be a non-zero multiple of {XTS_SECTOR} bytes"
            )));
        }
        let name = cipher_name.to_ascii_lowercase();
        let expected = match name.as_str() {
            "aes-256-xts" | "aes256-xts" => 64,
            "aes-128-xts" | "aes128-xts" => 32,
            other => {
                return Err(Error::invalid(format!(
                    "enc: unknown cipher '{other}' (supported: aes-256-xts, aes-128-xts)"
                )));
            }
        };
        if key.len() != expected {
            return Err(Error::invalid(format!(
                "enc: {name} requires a {expected}-byte key (got {} bytes)",
                key.len()
            )));
        }
        let mut key_buf = key.to_vec();
        let cipher = if expected == 64 {
            let key_array = Array::try_from(key_buf.as_slice())
                .map_err(|_| Error::invalid("enc: invalid aes-256-xts key length"))?;
            let key_array: Array<u8, U64> = key_array;
            let (k1, k2) = key_array.split::<U32>();
            XtsCipher::Aes256(Box::new(Xts128::new(Aes256::new(&k1), Aes256::new(&k2))))
        } else {
            let key_array = Array::try_from(key_buf.as_slice())
                .map_err(|_| Error::invalid("enc: invalid aes-128-xts key length"))?;
            let key_array: Array<u8, U32> = key_array;
            let (k1, k2) = key_array.split::<aes::cipher::consts::U16>();
            XtsCipher::Aes128(Box::new(Xts128::new(Aes128::new(&k1), Aes128::new(&k2))))
        };
        key_buf.zeroize();
        let read_only = inner.read_only();
        Ok(Self {
            inner,
            cipher,
            size,
            read_only,
            lock: Mutex::new(()),
        })
    }

    pub fn cipher_name(&self) -> &'static str {
        match self.cipher {
            XtsCipher::Aes128(_) => "aes-128-xts",
            XtsCipher::Aes256(_) => "aes-256-xts",
        }
    }

    fn crypt_sector(&self, sector_index: u64, buf: &mut [u8], encrypt: bool) {
        let tweak = get_tweak_default(sector_index as u128);
        match &self.cipher {
            XtsCipher::Aes128(c) => {
                if encrypt {
                    c.encrypt_sector(buf, tweak);
                } else {
                    c.decrypt_sector(buf, tweak);
                }
            }
            XtsCipher::Aes256(c) => {
                if encrypt {
                    c.encrypt_sector(buf, tweak);
                } else {
                    c.decrypt_sector(buf, tweak);
                }
            }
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
