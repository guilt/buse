// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! [`Decrypted`]: a `BlockSource` that decrypts an encrypted payload as it is
//! read (and, opened over a target, a `BlockTarget` that encrypts as it is
//! written), and the sector ciphers it uses.

use std::sync::Arc;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::clip;
use super::xts::{AesKey, Xts, tweak_of};
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};

/// The most bytes read and decrypted, or encrypted and written, in one call to
/// the inner source.
const MAX_RUN: u64 = 1 << 20;
/// Runs from this size up are split over threads: one core does about
/// 1.5 GB/s of AES-XTS, a copy or a scan can use more.
const SPLIT_FROM: usize = 512 << 10;
/// The most threads one run uses.
const MAX_THREADS: usize = 4;

/// Which way a run goes through the cipher.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Decrypt,
    Encrypt,
}

/// How a sector's initialisation vector comes from its number.
#[derive(Clone, Copy)]
enum Iv {
    /// 64-bit little-endian sector number (`plain64`).
    Plain64,
    /// 32-bit little-endian sector number (`plain`).
    Plain32,
}

/// A cipher for whole sectors: what dm-crypt calls `cipher-chainmode-iv`.
///
/// Supported: AES in XTS mode with `plain` or `plain64` IVs, and AES in CBC
/// mode with `plain`, `plain64` or `essiv:sha256` IVs. The key is wiped when
/// the cipher drops.
pub struct SectorCipher(Mode);

/// The modes behind [`SectorCipher`].
enum Mode {
    /// AES-XTS; the tweak is the sector number.
    Xts(Xts, Iv),
    /// AES-CBC with the IV from the number alone.
    CbcPlain(AesKey, Iv),
    /// AES-CBC with the IV encrypted under a hash of the key.
    CbcEssiv {
        /// Decrypts the data.
        key: AesKey,
        /// Encrypts the sector number into the IV.
        iv: AesKey,
    },
    /// BitLocker AES-CBC with the Elephant diffuser and separate tweak key.
    BitLockerElephant { data: AesKey, tweak: AesKey },
}

impl SectorCipher {
    /// The cipher `spec` names (`aes-xts-plain64`, `aes-cbc-essiv:sha256`,
    /// ...) keyed with `key`. Another cipher, mode, IV or key size is
    /// `Error::Unsupported` naming it.
    pub fn parse(spec: &str, key: &[u8]) -> Result<Self> {
        let unsupported = || Error::unsupported(format!("cipher {}", clip(spec)));
        let (cipher, rest) = spec.split_once('-').ok_or_else(unsupported)?;
        let (mode, iv) = rest.split_once('-').ok_or_else(unsupported)?;
        if cipher != "aes" {
            return Err(unsupported());
        }
        let iv_kind = match iv {
            "plain64" => Some(Iv::Plain64),
            "plain" => Some(Iv::Plain32),
            _ => None,
        };
        match (mode, iv_kind, iv) {
            ("xts", Some(kind), _) => Ok(Self(Mode::Xts(
                Xts::new(key).ok_or_else(unsupported)?,
                kind,
            ))),
            ("cbc", Some(kind), _) => Ok(Self(Mode::CbcPlain(
                AesKey::new(key).ok_or_else(unsupported)?,
                kind,
            ))),
            ("cbc", None, "essiv:sha256") => {
                let data = AesKey::new(key).ok_or_else(unsupported)?;
                let mut salt = Zeroizing::new([0u8; 32]);
                salt.copy_from_slice(&Sha256::digest(key));
                let iv = AesKey::new(&*salt).ok_or_else(unsupported)?;
                Ok(Self(Mode::CbcEssiv { key: data, iv }))
            }
            _ => Err(unsupported()),
        }
    }

    /// AES-CBC whose IV is the IV number (BitLocker passes the sector's byte
    /// offset) encrypted with the data key itself: dm-crypt's `aes-cbc-eboiv`.
    /// `key` is 16 or 32 bytes.
    pub fn cbc_eboiv(key: &[u8]) -> Result<Self> {
        let unsupported = || Error::unsupported("AES-CBC key size");
        Ok(Self(Mode::CbcEssiv {
            key: AesKey::new(key).ok_or_else(unsupported)?,
            iv: AesKey::new(key).ok_or_else(unsupported)?,
        }))
    }

    /// BitLocker AES-CBC with the Elephant diffuser. Both keys are 16 or 32
    /// bytes; the sector number is the sector's byte offset in the volume.
    pub fn bitlocker_elephant(data_key: &[u8], tweak_key: &[u8]) -> Result<Self> {
        let unsupported = || Error::unsupported("BitLocker Elephant diffuser key size");
        Ok(Self(Mode::BitLockerElephant {
            data: AesKey::new(data_key).ok_or_else(unsupported)?,
            tweak: AesKey::new(tweak_key).ok_or_else(unsupported)?,
        }))
    }

    /// Decrypts `data` in place as the sector with IV number `number`. `data`
    /// is a whole number of 16-byte blocks.
    pub fn decrypt_sector(&self, number: u64, data: &mut [u8]) {
        match &self.0 {
            Mode::Xts(xts, iv) => xts.decrypt_sector(iv.apply(number), data),
            Mode::CbcPlain(key, iv) => {
                cbc_decrypt(key, tweak_of(iv.apply(number)), data);
            }
            Mode::CbcEssiv { key, iv } => {
                let mut block = tweak_of(number);
                iv.encrypt(&mut block);
                cbc_decrypt(key, block, data);
            }
            Mode::BitLockerElephant { data: key, tweak } => {
                let mut offset = [0u8; 16];
                offset[..8].copy_from_slice(&number.to_le_bytes());
                let mut iv = offset;
                key.encrypt(&mut iv);
                cbc_decrypt(key, iv, data);
                diffuser_decrypt(data);
                let key_bytes = sector_key(tweak, number);
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= key_bytes[i % 32];
                }
            }
        }
    }

    /// Encrypts `data` in place as the sector with IV number `number`: the
    /// exact inverse of [`SectorCipher::decrypt_sector`]. `data` is a whole
    /// number of 16-byte blocks.
    pub fn encrypt_sector(&self, number: u64, data: &mut [u8]) {
        match &self.0 {
            Mode::Xts(xts, iv) => xts.encrypt_with_tweak(tweak_of(iv.apply(number)), data),
            Mode::CbcPlain(key, iv) => cbc_encrypt(key, tweak_of(iv.apply(number)), data),
            Mode::CbcEssiv { key, iv } => {
                let mut block = tweak_of(number);
                iv.encrypt(&mut block);
                cbc_encrypt(key, block, data);
            }
            Mode::BitLockerElephant { data: key, tweak } => {
                let key_bytes = sector_key(tweak, number);
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= key_bytes[i % 32];
                }
                diffuser_encrypt(data);
                let mut offset = [0u8; 16];
                offset[..8].copy_from_slice(&number.to_le_bytes());
                let mut iv = offset;
                key.encrypt(&mut iv);
                cbc_encrypt(key, iv, data);
            }
        }
    }
}

fn sector_key(tweak: &AesKey, number: u64) -> [u8; 32] {
    let mut offset = [0u8; 16];
    offset[..8].copy_from_slice(&number.to_le_bytes());
    let mut first = offset;
    tweak.encrypt(&mut first);
    let mut second = offset;
    second[15] = 0x80;
    tweak.encrypt(&mut second);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

fn load_words(data: &[u8]) -> Vec<u32> {
    data.as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect()
}

fn store_words(data: &mut [u8], words: &[u32]) {
    for (chunk, word) in data.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
}

fn diffuser_term_a(v: &[u32], p: usize) -> u32 {
    let n = v.len();
    let d2 = v[(p + n - 2) % n];
    let d3 = v[(p + n - 5) % n];
    match p % 4 {
        0 => d2 ^ d3.rotate_left(9),
        1 | 3 => d2 ^ d3,
        _ => d2 ^ d3.rotate_left(13),
    }
}

fn diffuser_term_b(v: &[u32], p: usize) -> u32 {
    let n = v.len();
    let d2 = v[(p + 2) % n];
    let d3 = v[(p + 5) % n];
    match p % 4 {
        1 => d2 ^ d3.rotate_left(10),
        3 => d2 ^ d3.rotate_left(25),
        _ => d2 ^ d3,
    }
}

fn diffuser_decrypt(data: &mut [u8]) {
    if data.len() < 32 || !data.len().is_multiple_of(4) {
        return;
    }
    let mut v = load_words(data);
    let n = v.len();
    for _ in 0..3 {
        for p in 0..n {
            let term = diffuser_term_b(&v, p);
            v[p] = v[p].wrapping_add(term);
        }
    }
    for _ in 0..5 {
        for p in 0..n {
            let term = diffuser_term_a(&v, p);
            v[p] = v[p].wrapping_add(term);
        }
    }
    store_words(data, &v);
}

fn diffuser_encrypt(data: &mut [u8]) {
    if data.len() < 32 || !data.len().is_multiple_of(4) {
        return;
    }
    let mut v = load_words(data);
    let n = v.len();
    for _ in 0..5 {
        for p in (0..n).rev() {
            let term = diffuser_term_a(&v, p);
            v[p] = v[p].wrapping_sub(term);
        }
    }
    for _ in 0..3 {
        for p in (0..n).rev() {
            let term = diffuser_term_b(&v, p);
            v[p] = v[p].wrapping_sub(term);
        }
    }
    store_words(data, &v);
}

impl Iv {
    fn apply(self, number: u64) -> u64 {
        match self {
            Self::Plain64 => number,
            Self::Plain32 => number & 0xFFFF_FFFF,
        }
    }
}

fn cbc_decrypt(key: &AesKey, iv: [u8; 16], data: &mut [u8]) {
    let mut previous = iv;
    for block in data.as_chunks_mut::<16>().0.iter_mut() {
        let mut cipher_block = [0u8; 16];
        cipher_block.copy_from_slice(block);
        key.decrypt(block);
        for (b, p) in block.iter_mut().zip(&previous) {
            *b ^= *p;
        }
        previous = cipher_block;
    }
}

fn cbc_encrypt(key: &AesKey, iv: [u8; 16], data: &mut [u8]) {
    let mut previous = iv;
    for block in data.as_chunks_mut::<16>().0.iter_mut() {
        for (b, p) in block.iter_mut().zip(&previous) {
            *b ^= *p;
        }
        key.encrypt(block);
        previous.copy_from_slice(block);
    }
}

/// An encrypted payload, read as plaintext.
///
/// Reads of any offset and length decrypt the whole sectors they touch. Made
/// with [`Decrypted::with_target`] it is also a [`BlockTarget`]: a write
/// encrypts the whole sectors it touches (a sector it only partly covers is
/// read and decrypted first) and writes them in place, with nothing cached.
/// Without a target a write fails with `Error::ReadOnly`. Nothing outside the
/// payload range is ever written. The key lives inside the cipher and is
/// wiped when the source is dropped.
pub struct Decrypted {
    inner: Arc<dyn BlockSource>,
    /// The same medium as `inner`, writable; `None` for a read-only payload.
    target: Option<Arc<dyn BlockTarget>>,
    cipher: SectorCipher,
    /// Byte offset of the payload in `inner`.
    start: u64,
    /// Payload size, a whole number of sectors.
    len: u64,
    /// Encryption sector size: 512, 1024, 2048 or 4096.
    sector_size: u32,
    /// Added to the IV number of every sector.
    iv_offset: u64,
    /// How much the IV number grows from one sector to the next.
    iv_step: u64,
}

impl Decrypted {
    /// The `len` bytes of `inner` from `start` as plaintext.
    ///
    /// `sector_size` is the encryption sector (512 to 4096, a power of two);
    /// `len` is a multiple of it; the IV number of sector `i` is
    /// `iv_offset + i * iv_step`. Fails with `Error::OutOfBounds` when the
    /// range does not lie inside `inner` and `Error::Unsupported` for a sector
    /// size the format does not allow.
    pub fn new(
        inner: Arc<dyn BlockSource>,
        cipher: SectorCipher,
        start: u64,
        len: u64,
        sector_size: u32,
        iv_offset: u64,
        iv_step: u64,
    ) -> Result<Self> {
        if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
            return Err(Error::unsupported("encryption sector size"));
        }
        let size = inner.len();
        match start.checked_add(len) {
            Some(end) if end <= size && len.is_multiple_of(u64::from(sector_size)) => Ok(Self {
                inner,
                target: None,
                cipher,
                start,
                len,
                sector_size,
                iv_offset,
                iv_step,
            }),
            _ => Err(Error::OutOfBounds {
                offset: start,
                len,
                size,
            }),
        }
    }

    /// The IV number of sector `index`.
    fn iv_number(&self, index: u64) -> u64 {
        self.iv_offset
            .wrapping_add(index.wrapping_mul(self.iv_step))
    }

    /// This payload, writable through `target`, which must be the same
    /// medium the payload was made over (its length is checked again).
    /// Fails with `Error::OutOfBounds` when the payload does not lie inside
    /// `target`.
    pub fn with_target(mut self, target: Arc<dyn BlockTarget>) -> Result<Self> {
        let size = target.len();
        match self.start.checked_add(self.len) {
            Some(end) if end <= size => {
                self.target = Some(target);
                Ok(self)
            }
            _ => Err(Error::OutOfBounds {
                offset: self.start,
                len: self.len,
                size,
            }),
        }
    }

    /// Decrypts `data`, a run of whole sectors starting at sector `first`.
    fn decrypt_run(&self, first: u64, data: &mut [u8]) {
        self.crypt(Way::Decrypt, first, data);
    }

    /// Encrypts `data`, a run of whole sectors starting at sector `first`.
    fn encrypt_run(&self, first: u64, data: &mut [u8]) {
        self.crypt(Way::Encrypt, first, data);
    }

    /// One run through the cipher; runs of [`SPLIT_FROM`] bytes and more are
    /// split over up to [`MAX_THREADS`] threads, each taking whole sectors.
    fn crypt(&self, way: Way, first: u64, data: &mut [u8]) {
        let size = usize::try_from(self.sector_size).unwrap_or(512).max(16);
        if data.len() < SPLIT_FROM {
            self.crypt_part(way, first, size, data);
            return;
        }
        let sectors = data.len().div_ceil(size);
        let threads = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .clamp(1, MAX_THREADS);
        let per_sectors = sectors.div_ceil(threads).max(1);
        let per = per_sectors.saturating_mul(size);
        std::thread::scope(|scope| {
            for (i, part) in data.chunks_mut(per).enumerate() {
                let skip = (i as u64).saturating_mul(per_sectors as u64);
                let start = first.wrapping_add(skip);
                scope.spawn(move || self.crypt_part(way, start, size, part));
            }
        });
    }

    fn crypt_part(&self, way: Way, first: u64, size: usize, data: &mut [u8]) {
        for (n, sector) in data.chunks_exact_mut(size).enumerate() {
            let number = self.iv_number(first.wrapping_add(n as u64));
            match way {
                Way::Decrypt => self.cipher.decrypt_sector(number, sector),
                Way::Encrypt => self.cipher.encrypt_sector(number, sector),
            }
        }
    }
}

fn out_of_bounds(offset: u64, len: usize, size: u64) -> Error {
    Error::OutOfBounds {
        offset,
        len: u64::try_from(len).unwrap_or(u64::MAX),
        size,
    }
}

impl BlockSource for Decrypted {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len)?;
        let total = buf.len();
        let oob = || out_of_bounds(offset, total, self.len);
        let sector = u64::from(self.sector_size);
        let mut bounce: Vec<u8> = Vec::new();
        let mut done = 0usize;
        while done < buf.len() {
            let remaining = buf.len().checked_sub(done).ok_or_else(oob)?;
            let at = offset
                .checked_add(u64::try_from(done).map_err(|_| oob())?)
                .ok_or_else(oob)?;
            let index = at.checked_div(sector).ok_or_else(oob)?;
            let within = at.checked_rem(sector).ok_or_else(oob)?;
            let disk = index
                .checked_mul(sector)
                .and_then(|n| n.checked_add(self.start))
                .ok_or_else(oob)?;
            let whole = u64::try_from(remaining)
                .map_err(|_| oob())?
                .checked_div(sector)
                .ok_or_else(oob)?;
            if within == 0 && whole > 0 {
                // Aligned: read straight into the caller's buffer and decrypt there.
                let run = whole
                    .min(MAX_RUN.checked_div(sector).unwrap_or(1))
                    .max(1)
                    .checked_mul(sector)
                    .ok_or_else(oob)?;
                let run = usize::try_from(run).map_err(|_| oob())?;
                let end = done.checked_add(run).ok_or_else(oob)?;
                let target = buf.get_mut(done..end).ok_or_else(oob)?;
                self.inner.read_at(disk, target)?;
                self.decrypt_run(index, target);
                done = end;
            } else {
                // A partial sector at the start or the end: decrypt it in a side buffer.
                let size = usize::try_from(self.sector_size).map_err(|_| oob())?;
                bounce.resize(size, 0);
                self.inner.read_at(disk, &mut bounce)?;
                self.decrypt_run(index, &mut bounce);
                let skip = usize::try_from(within).map_err(|_| oob())?;
                let avail = size.checked_sub(skip).ok_or_else(oob)?;
                let take = avail.min(remaining);
                let end = done.checked_add(take).ok_or_else(oob)?;
                let from = skip.checked_add(take).ok_or_else(oob)?;
                let src = bounce.get(skip..from).ok_or_else(oob)?;
                buf.get_mut(done..end).ok_or_else(oob)?.copy_from_slice(src);
                done = end;
            }
        }
        Ok(())
    }
}

impl BlockTarget for Decrypted {
    /// Encrypts and writes `buf`. A sector the range covers only in part is read, decrypted, patched and
    /// written back whole, with nothing held between the read and the write: **one writer at a time**
    /// (two threads writing into the same sector could lose one of the writes). The file system writers of
    /// Disk Atlas (ext, FAT, exFAT, NTFS, HFS+) each serialise their device writes behind one lock.
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let Some(target) = &self.target else {
            return Err(Error::ReadOnly {
                reason: "this encrypted volume was opened for reading only".into(),
            });
        };
        check_range(offset, buf.len(), self.len)?;
        let total = buf.len();
        let oob = || out_of_bounds(offset, total, self.len);
        let sector = u64::from(self.sector_size);
        let sector_len = usize::try_from(self.sector_size).map_err(|_| oob())?;
        let max_run = usize::try_from(MAX_RUN).map_err(|_| oob())?;
        // Plaintext, then ciphertext, of the sectors one run covers.
        let mut run: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        let mut done = 0usize;
        while done < total {
            let remaining = total.checked_sub(done).ok_or_else(oob)?;
            let at = offset
                .checked_add(u64::try_from(done).map_err(|_| oob())?)
                .ok_or_else(oob)?;
            let index = at.checked_div(sector).ok_or_else(oob)?;
            let within =
                usize::try_from(at.checked_rem(sector).ok_or_else(oob)?).map_err(|_| oob())?;
            // At most MAX_RUN bytes of sectors per run, starting at `index`.
            let take = remaining.min(max_run.checked_sub(within).ok_or_else(oob)?);
            let end_in_run = within.checked_add(take).ok_or_else(oob)?;
            let span = end_in_run
                .checked_next_multiple_of(sector_len)
                .ok_or_else(oob)?;
            run.clear();
            run.resize(span, 0);
            let disk = index
                .checked_mul(sector)
                .and_then(|n| n.checked_add(self.start))
                .ok_or_else(oob)?;
            // The sectors the write only partly covers keep their other bytes.
            if within != 0 {
                let head = run.get_mut(..sector_len).ok_or_else(oob)?;
                self.inner.read_at(disk, head)?;
                self.decrypt_run(index, head);
            }
            let tail_partial = !end_in_run.is_multiple_of(sector_len);
            if tail_partial && (within == 0 || span > sector_len) {
                let from = span.checked_sub(sector_len).ok_or_else(oob)?;
                let last = index
                    .checked_add(
                        u64::try_from(from.checked_div(sector_len).ok_or_else(oob)?)
                            .map_err(|_| oob())?,
                    )
                    .ok_or_else(oob)?;
                let at_disk = disk
                    .checked_add(u64::try_from(from).map_err(|_| oob())?)
                    .ok_or_else(oob)?;
                let tail = run.get_mut(from..).ok_or_else(oob)?;
                self.inner.read_at(at_disk, tail)?;
                self.decrypt_run(last, tail);
            }
            let src = buf
                .get(done..done.checked_add(take).ok_or_else(oob)?)
                .ok_or_else(oob)?;
            run.get_mut(within..end_in_run)
                .ok_or_else(oob)?
                .copy_from_slice(src);
            self.encrypt_run(index, &mut run);
            target.write_at(disk, &run)?;
            done = done.checked_add(take).ok_or_else(oob)?;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        match &self.target {
            Some(target) => target.flush(),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod diffuser_tests {
    use super::*;

    #[test]
    fn matches_libbde_decrypt_vector_and_inverts() {
        let mut data = [0u8; 32];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let expected_dec = [
            0x34, 0x96, 0x3f, 0x17, 0x74, 0x30, 0x4f, 0xfe, 0xa4, 0x9e, 0x27, 0x2b, 0xcc, 0xef,
            0xf8, 0xd0, 0xb5, 0x71, 0xec, 0x7b, 0x95, 0x43, 0x72, 0xb6, 0xdd, 0x1b, 0x39, 0x74,
            0xa8, 0xb5, 0x80, 0xe2,
        ];
        let mut dec = data;
        diffuser_decrypt(&mut dec);
        assert_eq!(dec, expected_dec, "decrypt vector");
        let mut enc = expected_dec;
        diffuser_encrypt(&mut enc);
        assert_eq!(enc, data, "encrypt must invert decrypt");
    }
}
