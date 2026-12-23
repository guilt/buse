//! VeraCrypt standard-volume unlocker (`crypto` feature).
//!
//! Supports non-system VeraCrypt volumes with the standard primary header:
//! PBKDF2-HMAC-SHA512 or PBKDF2-HMAC-SHA256 (default PIM 0, 500,000
//! iterations) and single XTS ciphers (AES, Serpent, Twofish, Camellia,
//! Kuznyechik, all 256-bit). Hidden volumes, keyfiles, PIM values other than
//! zero, Argon2id headers, cascades, and system encryption are rejected with
//! clear errors.

use crate::block::{check_bounds, BlockDevice};
use crate::ciphers::{self, CipherInfo, SectorCipher};
use crate::error::{Error, Result};
use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha512};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const SALT_LEN: usize = 64;
const HEADER_LEN: usize = 512;
const ENCRYPTED_HEADER_LEN: usize = HEADER_LEN - SALT_LEN;
const KEY_AREA_OFFSET: usize = 192;
const KEY_AREA_LEN: usize = 256;
const HEADER_CRC_OFFSET: usize = 188;
const DEFAULT_ITERATIONS: u32 = 500_000;

const CIPHER_NAMES: &[&str] = &[
    "aes-256-xts",
    "serpent-256-xts",
    "twofish-256-xts",
    "camellia-256-xts",
    "kuznyechik-xts",
];

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn be_u16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn be_u64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

struct HeaderInfo {
    sector_size: u32,
    data_offset: u64,
    data_len: u64,
    cipher_name: &'static str,
    data_key: Zeroizing<Vec<u8>>,
}

fn parse_decrypted(
    plain: &[u8; ENCRYPTED_HEADER_LEN],
    dev_size: u64,
    cipher: &CipherInfo,
) -> Result<Option<HeaderInfo>> {
    if &plain[0..4] != b"VERA" {
        return Ok(None);
    }
    if crc32(&plain[0..HEADER_CRC_OFFSET]) != be_u32(&plain[HEADER_CRC_OFFSET..192]) {
        return Ok(None);
    }
    if crc32(&plain[KEY_AREA_OFFSET..KEY_AREA_OFFSET + KEY_AREA_LEN]) != be_u32(&plain[8..12]) {
        return Ok(None);
    }

    let version = be_u16(&plain[4..6]);
    if !(1..=5).contains(&version) {
        return Err(Error::unsupported(format!(
            "veracrypt: unsupported volume header version {version}"
        )));
    }
    let hidden_size = be_u64(&plain[28..36]);
    let volume_size = be_u64(&plain[36..44]);
    let data_offset = be_u64(&plain[44..52]);
    let data_len = be_u64(&plain[52..60]);
    let flags = be_u32(&plain[60..64]);
    let sector_size = be_u32(&plain[64..68]);

    if flags & 0x1 != 0 {
        return Err(Error::unsupported(
            "veracrypt: system-encrypted volumes are not supported",
        ));
    }
    if flags & 0x2 != 0 || data_len != volume_size {
        return Err(Error::unsupported(
            "veracrypt: in-place-encrypted or partially encrypted volumes are not supported",
        ));
    }
    if !(512..=4096).contains(&sector_size)
        || !sector_size.is_power_of_two()
        || !sector_size.is_multiple_of(512)
    {
        return Err(Error::invalid(format!(
            "veracrypt: invalid sector size {sector_size}"
        )));
    }
    let sector_size_u64 = u64::from(sector_size);
    if !data_offset.is_multiple_of(sector_size_u64)
        || data_len == 0
        || !data_len.is_multiple_of(sector_size_u64)
    {
        return Err(Error::invalid(
            "veracrypt: invalid data area offset or length",
        ));
    }
    if data_offset
        .checked_add(data_len)
        .is_none_or(|end| end > dev_size)
    {
        return Err(Error::invalid(
            "veracrypt: encrypted data area extends past the device",
        ));
    }
    if hidden_size > volume_size {
        return Err(Error::invalid(
            "veracrypt: hidden volume size exceeds the volume size",
        ));
    }
    if cipher.key_len > KEY_AREA_LEN {
        return Err(Error::invalid("veracrypt: cipher key is too large"));
    }
    let data_key =
        Zeroizing::new(plain[KEY_AREA_OFFSET..KEY_AREA_OFFSET + cipher.key_len].to_vec());
    Ok(Some(HeaderInfo {
        sector_size,
        data_offset,
        data_len,
        cipher_name: cipher.name,
        data_key,
    }))
}

fn parse_header(dev: &dyn BlockDevice, password: &[u8]) -> Result<HeaderInfo> {
    if password.is_empty() {
        return Err(Error::invalid("veracrypt: passphrase is empty"));
    }
    if dev.size() < HEADER_LEN as u64 {
        return Err(Error::invalid(
            "veracrypt: device is too small for a header",
        ));
    }
    let mut raw = [0u8; HEADER_LEN];
    dev.read_at(0, &mut raw)?;
    let salt = &raw[..SALT_LEN];
    let mut encrypted = [0u8; ENCRYPTED_HEADER_LEN];
    encrypted.copy_from_slice(&raw[SALT_LEN..]);

    for hash in [Hash::Sha512, Hash::Sha256] {
        let mut header_key = Zeroizing::new(vec![0u8; 64]);
        hash.derive(password, salt, DEFAULT_ITERATIONS, &mut header_key);
        for name in CIPHER_NAMES {
            let info = ciphers::normalize(name)?;
            if info.key_len != header_key.len() {
                continue;
            }
            let cipher = ciphers::build(info, &header_key)?;
            let mut plain = encrypted;
            cipher.decrypt_sector(&mut plain, 0);
            if let Some(header) = parse_decrypted(&plain, dev.size(), info)? {
                return Ok(header);
            }
        }
    }
    Err(Error::invalid(
        "veracrypt: wrong password or unsupported header (tried PBKDF2 SHA-512/SHA-256, PIM 0, and AES/Serpent/Twofish/Camellia/Kuznyechik XTS)",
    ))
}

enum Hash {
    Sha512,
    Sha256,
}

impl Hash {
    fn derive(&self, password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
        match self {
            Hash::Sha512 => pbkdf2_hmac::<Sha512>(password, salt, iterations, out),
            Hash::Sha256 => pbkdf2_hmac::<Sha256>(password, salt, iterations, out),
        }
    }
}

struct VeraCryptVolume {
    inner: Arc<dyn BlockDevice>,
    cipher: Box<dyn SectorCipher>,
    data_offset: u64,
    base_sector: u64,
    sector_size: usize,
    size: u64,
    read_only: bool,
    lock: Mutex<()>,
}

impl VeraCryptVolume {
    fn decrypt_unit(&self, unit: u64, buf: &mut [u8]) {
        self.cipher.decrypt_sector(buf, self.base_sector + unit);
    }

    fn encrypt_unit(&self, unit: u64, buf: &mut [u8]) {
        self.cipher.encrypt_sector(buf, self.base_sector + unit);
    }

    fn read_unit(&self, unit: u64, buf: &mut [u8]) -> Result<()> {
        let off = self
            .data_offset
            .checked_add(
                unit.checked_mul(self.sector_size as u64)
                    .ok_or_else(|| Error::invalid("veracrypt: offset overflows"))?,
            )
            .ok_or_else(|| Error::invalid("veracrypt: offset overflows"))?;
        self.inner.read_at(off, buf)?;
        self.decrypt_unit(unit, buf);
        Ok(())
    }

    fn write_unit(&self, unit: u64, buf: &mut [u8]) -> Result<()> {
        self.encrypt_unit(unit, buf);
        let off = self
            .data_offset
            .checked_add(
                unit.checked_mul(self.sector_size as u64)
                    .ok_or_else(|| Error::invalid("veracrypt: offset overflows"))?,
            )
            .ok_or_else(|| Error::invalid("veracrypt: offset overflows"))?;
        self.inner.write_at(off, buf)
    }
}

impl BlockDevice for VeraCryptVolume {
    fn size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        self.sector_size as u32
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, mut buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.lock.lock().expect("veracrypt lock poisoned");
        let mut pos = offset;
        while !buf.is_empty() {
            let unit = pos / self.sector_size as u64;
            let within = (pos % self.sector_size as u64) as usize;
            let n = (self.sector_size - within).min(buf.len());
            let mut sec = vec![0u8; self.sector_size];
            self.read_unit(unit, &mut sec)?;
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
        let _guard = self.lock.lock().expect("veracrypt lock poisoned");
        let mut pos = offset;
        while !buf.is_empty() {
            let unit = pos / self.sector_size as u64;
            let within = (pos % self.sector_size as u64) as usize;
            let n = (self.sector_size - within).min(buf.len());
            let mut sec = vec![0u8; self.sector_size];
            if within != 0 || n != self.sector_size {
                self.read_unit(unit, &mut sec)?;
            }
            sec[within..within + n].copy_from_slice(&buf[..n]);
            self.write_unit(unit, &mut sec)?;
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
        Ok(())
    }
}

pub(crate) fn open(
    member: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
    let header = parse_header(&*member, key)?;
    let info = ciphers::normalize(header.cipher_name)?;
    let cipher = ciphers::build(info, &header.data_key)?;
    let sector_size = header.sector_size as usize;
    let base_sector = header.data_offset / u64::from(header.sector_size);
    let read_only = read_only || member.read_only();
    Ok(Arc::new(VeraCryptVolume {
        inner: member,
        cipher,
        data_offset: header.data_offset,
        base_sector,
        sector_size,
        size: header.data_len,
        read_only,
        lock: Mutex::new(()),
    }))
}
