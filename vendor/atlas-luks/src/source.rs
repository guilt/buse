// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! [`Decrypted`]: a `BlockSource` that decrypts an encrypted payload as it is
//! read (and, opened over a target, a `BlockTarget` that encrypts as it is
//! written), and the sector ciphers it uses.

use std::sync::Arc;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::clip;
use super::integrity::IntegrityLayout;
use super::kdf::{self, Hash};
use super::xts::{AesKey, Xts, tweak_of};
use atlas_fs_core::error::{CorruptKind, Error, Result};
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
    /// Another 128-bit block cipher in XTS mode (LUKS2 cipher agility).
    XtsDynamic(Box<dyn DynamicXts>, Iv),
    /// Another 128-bit block cipher in CBC mode (plain/plain64 or ESSIV-SHA256).
    CbcDynamic {
        key: Box<dyn DynamicBlock>,
        iv: DynamicCbcIv,
    },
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

trait DynamicXts: Send + Sync {
    fn encrypt(&self, tweak: [u8; 16], data: &mut [u8]);
    fn decrypt(&self, tweak: [u8; 16], data: &mut [u8]);
}

struct XtsCipher<C> {
    xts: xts_mode::Xts128<C>,
}

impl<C> DynamicXts for XtsCipher<C>
where
    C: cipher::BlockSizeUser<BlockSize = cipher::consts::U16>
        + cipher::block::BlockCipherEncrypt
        + cipher::block::BlockCipherDecrypt
        + Send
        + Sync,
{
    fn encrypt(&self, tweak: [u8; 16], data: &mut [u8]) {
        self.xts.encrypt_sector(data, tweak.into());
    }

    fn decrypt(&self, tweak: [u8; 16], data: &mut [u8]) {
        self.xts.decrypt_sector(data, tweak.into());
    }
}

fn make_dynamic_xts<C>(key: &[u8]) -> Option<Box<dyn DynamicXts>>
where
    C: cipher::BlockSizeUser<BlockSize = cipher::consts::U16>
        + cipher::block::BlockCipherEncrypt
        + cipher::block::BlockCipherDecrypt
        + cipher::KeyInit
        + Send
        + Sync
        + 'static,
{
    if key.is_empty() || !key.len().is_multiple_of(2) {
        return None;
    }
    let half = key.len() / 2;
    let cipher_1 = C::new_from_slice(&key[..half]).ok()?;
    let cipher_2 = C::new_from_slice(&key[half..]).ok()?;
    Some(Box::new(XtsCipher {
        xts: xts_mode::Xts128::new(cipher_1, cipher_2),
    }))
}

fn parse_dynamic_xts(cipher: &str, key: &[u8]) -> Result<Option<Box<dyn DynamicXts>>> {
    let half = key.len() / 2;
    let xts = match (cipher, half) {
        ("serpent", 16 | 24 | 32) => make_dynamic_xts::<serpent::Serpent>(key),
        ("twofish", 16 | 24 | 32) => make_dynamic_xts::<twofish::Twofish>(key),
        ("camellia", 16) => make_dynamic_xts::<camellia::Camellia128>(key),
        ("camellia", 24) => make_dynamic_xts::<camellia::Camellia192>(key),
        ("camellia", 32) => make_dynamic_xts::<camellia::Camellia256>(key),
        ("aria", 16) => make_dynamic_xts::<aria::Aria128>(key),
        ("aria", 24) => make_dynamic_xts::<aria::Aria192>(key),
        ("aria", 32) => make_dynamic_xts::<aria::Aria256>(key),
        ("sm4", 16) => make_dynamic_xts::<sm4::Sm4>(key),
        ("kuznyechik", 32) => make_dynamic_xts::<kuznyechik::Kuznyechik>(key),
        ("cast6", 16 | 24 | 32) => make_dynamic_xts::<cast6::Cast6>(key),
        _ => None,
    };
    Ok(xts)
}

trait DynamicBlock: Send + Sync {
    fn encrypt_block(&self, block: &mut [u8; 16]);
    fn decrypt_block(&self, block: &mut [u8; 16]);
}

struct BlockCipherImpl<C> {
    cipher: C,
}

impl<C> DynamicBlock for BlockCipherImpl<C>
where
    C: cipher::BlockSizeUser<BlockSize = cipher::consts::U16>
        + cipher::block::BlockCipherEncrypt
        + cipher::block::BlockCipherDecrypt
        + Send
        + Sync,
{
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        match <&mut cipher::Block<C>>::try_from(block) {
            Ok(b) => cipher::block::BlockCipherEncrypt::encrypt_block(&self.cipher, b),
            Err(_) => {}
        }
    }
    fn decrypt_block(&self, block: &mut [u8; 16]) {
        match <&mut cipher::Block<C>>::try_from(block) {
            Ok(b) => cipher::block::BlockCipherDecrypt::decrypt_block(&self.cipher, b),
            Err(_) => {}
        }
    }
}

fn make_dynamic_block<C>(key: &[u8]) -> Option<Box<dyn DynamicBlock>>
where
    C: cipher::KeyInit
        + cipher::BlockSizeUser<BlockSize = cipher::consts::U16>
        + cipher::block::BlockCipherEncrypt
        + cipher::block::BlockCipherDecrypt
        + Send
        + Sync
        + 'static,
{
    Some(Box::new(BlockCipherImpl {
        cipher: C::new_from_slice(key).ok()?,
    }))
}

fn parse_dynamic_block(cipher: &str, key: &[u8]) -> Result<Option<Box<dyn DynamicBlock>>> {
    let block = match (cipher, key.len()) {
        ("serpent", 16 | 24 | 32) => make_dynamic_block::<serpent::Serpent>(key),
        ("twofish", 16 | 24 | 32) => make_dynamic_block::<twofish::Twofish>(key),
        ("camellia", 16) => make_dynamic_block::<camellia::Camellia128>(key),
        ("camellia", 24) => make_dynamic_block::<camellia::Camellia192>(key),
        ("camellia", 32) => make_dynamic_block::<camellia::Camellia256>(key),
        ("aria", 16) => make_dynamic_block::<aria::Aria128>(key),
        ("aria", 24) => make_dynamic_block::<aria::Aria192>(key),
        ("aria", 32) => make_dynamic_block::<aria::Aria256>(key),
        ("sm4", 16) => make_dynamic_block::<sm4::Sm4>(key),
        ("kuznyechik", 32) => make_dynamic_block::<kuznyechik::Kuznyechik>(key),
        ("cast6", 16 | 24 | 32) => make_dynamic_block::<cast6::Cast6>(key),
        _ => None,
    };
    Ok(block)
}

enum DynamicCbcIv {
    Plain(Iv),
    Essiv(Box<dyn DynamicBlock>),
}

impl SectorCipher {
    /// The cipher `spec` names (`aes-xts-plain64`, `aes-cbc-essiv:sha256`,
    /// ...) keyed with `key`. Another cipher, mode, IV or key size is
    /// `Error::Unsupported` naming it.
    pub fn parse(spec: &str, key: &[u8]) -> Result<Self> {
        let unsupported = || Error::unsupported(format!("cipher {}", clip(spec)));
        let (cipher, rest) = spec.split_once('-').ok_or_else(unsupported)?;
        let (mode, iv) = rest.split_once('-').ok_or_else(unsupported)?;
        let iv_kind = match iv {
            "plain64" => Some(Iv::Plain64),
            "plain" => Some(Iv::Plain32),
            _ => None,
        };
        if cipher != "aes" {
            if mode == "xts" {
                if let Some(kind) = iv_kind {
                    return Ok(Self(Mode::XtsDynamic(
                        parse_dynamic_xts(cipher, key)?.ok_or_else(unsupported)?,
                        kind,
                    )));
                }
            }
            if mode == "cbc" {
                let key_cipher = parse_dynamic_block(cipher, key)?.ok_or_else(unsupported)?;
                let iv = if let Some(kind) = iv_kind {
                    DynamicCbcIv::Plain(kind)
                } else if iv == "essiv:sha256" {
                    let digest = Sha256::digest(key);
                    DynamicCbcIv::Essiv(
                        parse_dynamic_block(cipher, &digest)?.ok_or_else(unsupported)?,
                    )
                } else {
                    return Err(unsupported());
                };
                return Ok(Self(Mode::CbcDynamic { key: key_cipher, iv }));
            }
            return Err(unsupported());
        }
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
            Mode::XtsDynamic(xts, iv) => xts.decrypt(tweak_of(iv.apply(number)), data),
            Mode::CbcDynamic { key, iv } => {
                let mut block = tweak_of(match iv {
                    DynamicCbcIv::Plain(kind) => kind.apply(number),
                    DynamicCbcIv::Essiv(_) => number,
                });
                if let DynamicCbcIv::Essiv(cipher) = iv {
                    cipher.encrypt_block(&mut block);
                }
                cbc_dynamic_decrypt(key.as_ref(), block, data);
            }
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
            Mode::XtsDynamic(xts, iv) => xts.encrypt(tweak_of(iv.apply(number)), data),
            Mode::CbcDynamic { key, iv } => {
                let mut block = tweak_of(match iv {
                    DynamicCbcIv::Plain(kind) => kind.apply(number),
                    DynamicCbcIv::Essiv(_) => number,
                });
                if let DynamicCbcIv::Essiv(cipher) = iv {
                    cipher.encrypt_block(&mut block);
                }
                cbc_dynamic_encrypt(key.as_ref(), block, data);
            }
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

fn cbc_dynamic_decrypt(key: &dyn DynamicBlock, iv: [u8; 16], data: &mut [u8]) {
    let mut previous = iv;
    for block in data.as_chunks_mut::<16>().0.iter_mut() {
        let mut cipher_block = [0u8; 16];
        cipher_block.copy_from_slice(block);
        key.decrypt_block(block);
        for (b, p) in block.iter_mut().zip(&previous) {
            *b ^= *p;
        }
        previous = cipher_block;
    }
}

fn cbc_dynamic_encrypt(key: &dyn DynamicBlock, iv: [u8; 16], data: &mut [u8]) {
    let mut previous = iv;
    for block in data.as_chunks_mut::<16>().0.iter_mut() {
        for (b, p) in block.iter_mut().zip(&previous) {
            *b ^= *p;
        }
        key.encrypt_block(block);
        previous.copy_from_slice(block);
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

/// How a LUKS2 integrity segment authenticates each encrypted sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityAuth {
    /// dm-crypt AEAD GCM with a random 12-byte IV stored with the 16-byte tag.
    Aead,
    /// dm-crypt authenc(hmac(hash), ...): a detached HMAC over the AAD and
    /// ciphertext, with the MAC key at the end of the LUKS2 volume key.
    Hmac(Hash),
    /// dm-crypt authenc(cmac(aes), ...): a detached AES-CMAC over the AAD and
    /// ciphertext, with a 16-byte MAC key at the end of the LUKS2 volume key.
    CmacAes,
    /// dm-crypt rfc7539(chacha20,poly1305): ChaCha20-Poly1305 AEAD.
    Poly1305,
}

impl IntegrityAuth {
    /// Parses a LUKS2 segment `integrity.type` string.
    pub fn parse(kind: &str) -> Result<Self> {
        match kind {
            "aead" => Ok(Self::Aead),
            "hmac(sha1)" => Ok(Self::Hmac(Hash::Sha1)),
            "hmac(sha256)" => Ok(Self::Hmac(Hash::Sha256)),
            "hmac(sha512)" => Ok(Self::Hmac(Hash::Sha512)),
            "cmac(aes)" => Ok(Self::CmacAes),
            "poly1305" => Ok(Self::Poly1305),
            other => Err(Error::unsupported(format!(
                "LUKS2 integrity type {}",
                clip(other)
            ))),
        }
    }

    /// Authentication tag bytes stored per sector by dm-integrity for this
    /// integrity type and segment cipher spec.
    pub fn tag_size_for(self, cipher: &str) -> Result<usize> {
        match (self, cipher) {
            (Self::Aead, "aes-gcm-random") => Ok(28),
            (Self::Aead, "aes-ccm-random") => Ok(24),
            (Self::Aead, other) => Err(Error::unsupported(format!(
                "LUKS2 AEAD cipher {}",
                clip(other)
            ))),
            (Self::Poly1305, "chacha20-plain64") => Ok(16),
            (Self::Poly1305, "chacha20-random") => Ok(28),
            (Self::Poly1305, other) => Err(Error::unsupported(format!(
                "LUKS2 poly1305 cipher {}",
                clip(other)
            ))),
            (Self::Hmac(hash), _) => Ok(hash.output_len()),
            (Self::CmacAes, _) => Ok(16),
        }
    }
}

/// The sector transform plus its optional authentication mode.
pub enum PayloadCipher {
    /// Unauthenticated LUKS1/LUKS2 sector cipher.
    Plain(SectorCipher),
    /// AES-XTS/CBC with a detached HMAC over `AAD || ciphertext`.
    Hmac {
        base: SectorCipher,
        hash: Hash,
        key: Zeroizing<Vec<u8>>,
        tag_len: usize,
    },
    /// AES-GCM with a random 12-byte per-sector IV stored after the tag.
    Gcm {
        key: AesKey,
        tag_len: usize,
        iv_len: usize,
    },
    /// Detached AES-CMAC over `AAD || IV || ciphertext`.
    Cmac {
        base: SectorCipher,
        key: AesKey,
        tag_len: usize,
    },
    /// AES-CCM (RFC 4309): 3-byte key salt plus an 8-byte random IV stored
    /// after the 16-byte authentication tag.
    Ccm { key: AesKey, salt: [u8; 3] },
    /// ChaCha20-Poly1305 (RFC 7539) with a 12-byte nonce, either derived from
    /// the sector number (`chacha20-plain64`) or stored after the tag.
    ChachaPoly {
        key: Zeroizing<[u8; 32]>,
        random_iv: bool,
    },
}

impl PayloadCipher {
    /// Builds the sector cipher for a LUKS2 segment, splitting authenticated
    /// keys as dm-crypt does.
    pub fn parse(spec: &str, auth: Option<IntegrityAuth>, key: &[u8]) -> Result<Self> {
        match auth {
            None => Ok(Self::Plain(SectorCipher::parse(spec, key)?)),
            Some(IntegrityAuth::Aead) => match spec {
                "aes-gcm-random" => {
                    let key = AesKey::new(key)
                        .ok_or_else(|| Error::unsupported("LUKS2 AES-GCM key size"))?;
                    Ok(Self::Gcm {
                        key,
                        tag_len: 16,
                        iv_len: 12,
                    })
                }
                "aes-ccm-random" => {
                    if key.len() <= 3 {
                        return Err(Error::unsupported("LUKS2 AES-CCM key is too short"));
                    }
                    let (aes_key, salt) = key.split_at(key.len() - 3);
                    let key = AesKey::new(aes_key)
                        .ok_or_else(|| Error::unsupported("LUKS2 AES-CCM key size"))?;
                    let mut salt_bytes = [0u8; 3];
                    salt_bytes.copy_from_slice(salt);
                    Ok(Self::Ccm {
                        key,
                        salt: salt_bytes,
                    })
                }
                other => Err(Error::unsupported(format!(
                    "LUKS2 AEAD cipher {}",
                    clip(other)
                ))),
            },
            Some(IntegrityAuth::Poly1305) => match spec {
                "chacha20-plain64" | "chacha20-random" => {
                    if key.len() != 32 {
                        return Err(Error::unsupported("LUKS2 ChaCha20-Poly1305 key size"));
                    }
                    let mut raw = [0u8; 32];
                    raw.copy_from_slice(key);
                    Ok(Self::ChachaPoly {
                        key: Zeroizing::new(raw),
                        random_iv: spec == "chacha20-random",
                    })
                }
                other => Err(Error::unsupported(format!(
                    "LUKS2 poly1305 cipher {}",
                    clip(other)
                ))),
            },
            Some(IntegrityAuth::Hmac(hash)) => {
                let mac_len = hash.output_len();
                if key.len() <= mac_len {
                    return Err(Error::unsupported(
                        "LUKS2 authenticated encryption key is too short",
                    ));
                }
                let (enc_key, mac_key) = key.split_at(key.len() - mac_len);
                let base = SectorCipher::parse(spec, enc_key)?;
                Ok(Self::Hmac {
                    base,
                    hash,
                    key: Zeroizing::new(mac_key.to_vec()),
                    tag_len: mac_len,
                })
            }
            Some(IntegrityAuth::CmacAes) => {
                let mac_len = 16;
                if key.len() <= mac_len {
                    return Err(Error::unsupported(
                        "LUKS2 authenticated encryption key is too short",
                    ));
                }
                let (enc_key, mac_key) = key.split_at(key.len() - mac_len);
                let base = SectorCipher::parse(spec, enc_key)?;
                let key = AesKey::new(mac_key)
                    .ok_or_else(|| Error::unsupported("LUKS2 AES-CMAC key size"))?;
                Ok(Self::Cmac {
                    base,
                    key,
                    tag_len: mac_len,
                })
            }
        }
    }

    /// Authentication bytes stored per sector (0 for unauthenticated ciphers).
    pub fn tag_size(&self) -> usize {
        match self {
            Self::Plain(_) => 0,
            Self::Hmac { tag_len, .. } => *tag_len,
            Self::Gcm {
                tag_len, iv_len, ..
            } => tag_len + iv_len,
            Self::Cmac { tag_len, .. } => *tag_len,
            Self::Ccm { .. } => 16 + 8,
            Self::ChachaPoly { random_iv, .. } => {
                if *random_iv {
                    16 + 12
                } else {
                    16
                }
            }
        }
    }

    fn decrypt_authenticated(
        &self,
        _index: u64,
        iv_number: u64,
        aad_sector: u64,
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<()> {
        match self {
            Self::Plain(cipher) => {
                cipher.decrypt_sector(iv_number, data);
                Ok(())
            }
            Self::Hmac {
                base,
                hash,
                key,
                tag_len,
            } => {
                if tag.len() < *tag_len {
                    return Err(tag_mismatch());
                }
                let aad = aad_sector.to_le_bytes();
                let iv = tweak_of(iv_number);
                let mut computed = [0u8; 64];
                kdf::hmac_into(*hash, key, &[&aad, &iv, data], &mut computed);
                if !kdf::ct_eq(&computed[..*tag_len], &tag[..*tag_len]) {
                    return Err(tag_mismatch());
                }
                base.decrypt_sector(iv_number, data);
                Ok(())
            }
            Self::Gcm {
                key,
                tag_len,
                iv_len,
            } => {
                let need = tag_len
                    .checked_add(*iv_len)
                    .ok_or_else(tag_mismatch)?;
                if tag.len() < need || *iv_len != 12 || *tag_len != 16 {
                    return Err(tag_mismatch());
                }
                let mut expected = [0u8; 16];
                expected.copy_from_slice(&tag[..16]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&tag[16..28]);
                let mut aad = [0u8; 20];
                aad[..8].copy_from_slice(&aad_sector.to_le_bytes());
                aad[8..].copy_from_slice(&nonce);
                gcm_open(key, &nonce, &aad, data, &expected)?;
                Ok(())
            }
            Self::Cmac { base, key, tag_len } => {
                if tag.len() < *tag_len {
                    return Err(tag_mismatch());
                }
                let aad = aad_sector.to_le_bytes();
                let iv = tweak_of(iv_number);
                let mut computed = [0u8; 64];
                cmac_aes_into(key, &[&aad, &iv, data], &mut computed);
                if !kdf::ct_eq(&computed[..*tag_len], &tag[..*tag_len]) {
                    return Err(tag_mismatch());
                }
                base.decrypt_sector(iv_number, data);
                Ok(())
            }
            Self::Ccm { key, salt } => {
                if tag.len() < 24 {
                    return Err(tag_mismatch());
                }
                let mut nonce = [0u8; 11];
                nonce[..3].copy_from_slice(salt);
                nonce[3..].copy_from_slice(&tag[16..24]);
                let aad = aad_sector.to_le_bytes();
                ccm_decrypt(key, &nonce, &aad, data, &tag[..16])
            }
            Self::ChachaPoly { key, random_iv } => {
                if tag.len() < 16 {
                    return Err(tag_mismatch());
                }
                let mut nonce = [0u8; 12];
                if *random_iv {
                    if tag.len() < 28 {
                        return Err(tag_mismatch());
                    }
                    nonce.copy_from_slice(&tag[16..28]);
                } else {
                    nonce[..8].copy_from_slice(&iv_number.to_le_bytes());
                }
                let mut aad = [0u8; 20];
                aad[..8].copy_from_slice(&aad_sector.to_le_bytes());
                aad[8..].copy_from_slice(&nonce);
                chacha_poly_decrypt(key, &nonce, &aad, data, &tag[..16])
            }
        }
    }

    fn encrypt_authenticated(
        &self,
        _index: u64,
        iv_number: u64,
        aad_sector: u64,
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<()> {
        match self {
            Self::Plain(cipher) => {
                cipher.encrypt_sector(iv_number, data);
                Ok(())
            }
            Self::Hmac {
                base,
                hash,
                key,
                tag_len,
            } => {
                if tag.len() < *tag_len {
                    return Err(tag_mismatch());
                }
                base.encrypt_sector(iv_number, data);
                let aad = aad_sector.to_le_bytes();
                let iv = tweak_of(iv_number);
                let mut computed = [0u8; 64];
                kdf::hmac_into(*hash, key, &[&aad, &iv, data], &mut computed);
                tag[..*tag_len].copy_from_slice(&computed[..*tag_len]);
                if tag.len() > *tag_len {
                    tag[*tag_len..].fill(0);
                }
                Ok(())
            }
            Self::Gcm {
                key,
                tag_len,
                iv_len,
            } => {
                let need = tag_len
                    .checked_add(*iv_len)
                    .ok_or_else(tag_mismatch)?;
                if tag.len() < need || *iv_len != 12 || *tag_len != 16 {
                    return Err(tag_mismatch());
                }
                let mut nonce = [0u8; 12];
                getrandom::getrandom(&mut nonce)
                    .map_err(|_| Error::unsupported("no randomness for LUKS2 AES-GCM nonce"))?;
                let mut aad = [0u8; 20];
                aad[..8].copy_from_slice(&aad_sector.to_le_bytes());
                aad[8..].copy_from_slice(&nonce);
                let auth_tag = gcm_seal(key, &nonce, &aad, data);
                tag[..16].copy_from_slice(&auth_tag);
                tag[16..28].copy_from_slice(&nonce);
                if tag.len() > 28 {
                    tag[28..].fill(0);
                }
                Ok(())
            }
            Self::Cmac { base, key, tag_len } => {
                if tag.len() < *tag_len {
                    return Err(tag_mismatch());
                }
                base.encrypt_sector(iv_number, data);
                let aad = aad_sector.to_le_bytes();
                let iv = tweak_of(iv_number);
                let mut computed = [0u8; 64];
                cmac_aes_into(key, &[&aad, &iv, data], &mut computed);
                tag[..*tag_len].copy_from_slice(&computed[..*tag_len]);
                if tag.len() > *tag_len {
                    tag[*tag_len..].fill(0);
                }
                Ok(())
            }
            Self::Ccm { key, salt } => {
                if tag.len() < 24 {
                    return Err(tag_mismatch());
                }
                let mut nonce = [0u8; 11];
                nonce[..3].copy_from_slice(salt);
                getrandom::getrandom(&mut nonce[3..])
                    .map_err(|_| Error::unsupported("no randomness for LUKS2 AES-CCM IV"))?;
                let aad = aad_sector.to_le_bytes();
                let auth_tag = ccm_encrypt(key, &nonce, &aad, data);
                tag[..16].copy_from_slice(&auth_tag);
                tag[16..24].copy_from_slice(&nonce[3..]);
                if tag.len() > 24 {
                    tag[24..].fill(0);
                }
                Ok(())
            }
            Self::ChachaPoly { key, random_iv } => {
                if tag.len() < 16 {
                    return Err(tag_mismatch());
                }
                let mut nonce = [0u8; 12];
                if *random_iv {
                    if tag.len() < 28 {
                        return Err(tag_mismatch());
                    }
                    getrandom::getrandom(&mut nonce)
                        .map_err(|_| Error::unsupported("no randomness for ChaCha20-Poly1305 nonce"))?;
                } else {
                    nonce[..8].copy_from_slice(&iv_number.to_le_bytes());
                }
                let mut aad = [0u8; 20];
                aad[..8].copy_from_slice(&aad_sector.to_le_bytes());
                aad[8..].copy_from_slice(&nonce);
                let auth_tag = chacha_poly_encrypt(key, &nonce, &aad, data);
                tag[..16].copy_from_slice(&auth_tag);
                if *random_iv {
                    tag[16..28].copy_from_slice(&nonce);
                    if tag.len() > 28 {
                        tag[28..].fill(0);
                    }
                } else if tag.len() > 16 {
                    tag[16..].fill(0);
                }
                Ok(())
            }
        }
    }

    fn decrypt_plain(&self, number: u64, data: &mut [u8]) {
        if let Self::Plain(cipher) = self {
            cipher.decrypt_sector(number, data);
        }
    }

    fn encrypt_plain(&self, number: u64, data: &mut [u8]) {
        if let Self::Plain(cipher) = self {
            cipher.encrypt_sector(number, data);
        }
    }
}

/// AES-CMAC (RFC 4493) of the concatenation of `parts`.
fn cmac_aes_into(key: &AesKey, parts: &[&[u8]], out: &mut [u8]) {
    fn double(block: &mut [u8; 16]) {
        let carry = block[0] & 0x80 != 0;
        for i in 0..15 {
            block[i] = (block[i] << 1) | (block[i + 1] >> 7);
        }
        block[15] <<= 1;
        if carry {
            block[15] ^= 0x87;
        }
    }
    fn xor(dst: &mut [u8; 16], src: &[u8; 16]) {
        for (a, b) in dst.iter_mut().zip(src) {
            *a ^= *b;
        }
    }
    struct Cursor<'a> {
        parts: &'a [&'a [u8]],
        part: usize,
        offset: usize,
    }
    impl Cursor<'_> {
        fn read(&mut self, mut dst: &mut [u8]) {
            while !dst.is_empty() {
                let Some(part) = self.parts.get(self.part) else {
                    break;
                };
                let available = &part[self.offset..];
                if available.is_empty() {
                    self.part += 1;
                    self.offset = 0;
                    continue;
                }
                let take = available.len().min(dst.len());
                dst[..take].copy_from_slice(&available[..take]);
                self.offset += take;
                dst = &mut dst[take..];
            }
        }
    }

    let total = parts.iter().map(|part| part.len()).sum::<usize>();
    let mut subkey1 = [0u8; 16];
    key.encrypt(&mut subkey1);
    double(&mut subkey1);
    let mut subkey2 = subkey1;
    double(&mut subkey2);

    let blocks = if total == 0 { 1 } else { total.div_ceil(16) };
    let complete = total != 0 && total % 16 == 0;
    let mut cursor = Cursor {
        parts,
        part: 0,
        offset: 0,
    };
    let mut state = [0u8; 16];
    for index in 0..blocks {
        let mut block = [0u8; 16];
        if index + 1 == blocks {
            if complete {
                cursor.read(&mut block);
                xor(&mut block, &subkey1);
            } else {
                let remainder = total - index * 16;
                cursor.read(&mut block[..remainder]);
                block[remainder] = 0x80;
                xor(&mut block, &subkey2);
            }
        } else {
            cursor.read(&mut block);
        }
        xor(&mut block, &state);
        key.encrypt(&mut block);
        state = block;
    }
    if out.len() >= 16 {
        out[..16].copy_from_slice(&state);
    }
}

/// AES-CCM (RFC 3610, L=4, M=16) of a sector with an 11-byte nonce and
/// 8-byte associated data. Encrypts `data` in place and returns the tag.
fn ccm_encrypt(key: &AesKey, nonce: &[u8; 11], aad: &[u8; 8], data: &mut [u8]) -> [u8; 16] {
    let tag = ccm_tag(key, nonce, aad, data);
    ccm_ctr_xor(key, nonce, data);
    tag
}

/// Decrypts `data` in place and verifies its 16-byte AES-CCM tag.
fn ccm_decrypt(
    key: &AesKey,
    nonce: &[u8; 11],
    aad: &[u8; 8],
    data: &mut [u8],
    expected: &[u8],
) -> Result<()> {
    ccm_ctr_xor(key, nonce, data);
    let tag = ccm_tag(key, nonce, aad, data);
    if !kdf::ct_eq(&tag, expected) {
        data.fill(0);
        return Err(tag_mismatch());
    }
    Ok(())
}

fn ccm_tag(key: &AesKey, nonce: &[u8; 11], aad: &[u8; 8], plaintext: &[u8]) -> [u8; 16] {
    let mut x = [0u8; 16];
    x[0] = 0x7b; // Adata=1, M'=7 (16-byte tag), L'=3 (4-byte length)
    x[1..12].copy_from_slice(nonce);
    let len = u32::try_from(plaintext.len()).unwrap_or(u32::MAX);
    x[12..16].copy_from_slice(&len.to_be_bytes());
    key.encrypt(&mut x);

    let mut block = [0u8; 16];
    block[0..2].copy_from_slice(&(aad.len() as u16).to_be_bytes());
    block[2..10].copy_from_slice(aad);
    for (a, b) in x.iter_mut().zip(&block) {
        *a ^= *b;
    }
    key.encrypt(&mut x);

    for chunk in plaintext.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        for (a, b) in x.iter_mut().zip(&block) {
            *a ^= *b;
        }
        key.encrypt(&mut x);
    }

    let mut s0 = [0u8; 16];
    s0[0] = 0x03; // L'=3
    s0[1..12].copy_from_slice(nonce);
    key.encrypt(&mut s0);
    for (a, b) in x.iter_mut().zip(&s0) {
        *a ^= *b;
    }
    x
}

fn ccm_ctr_xor(key: &AesKey, nonce: &[u8; 11], data: &mut [u8]) {
    for (index, chunk) in data.chunks_mut(16).enumerate() {
        let counter = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let mut block = [0u8; 16];
        block[0] = 0x03;
        block[1..12].copy_from_slice(nonce);
        block[12..16].copy_from_slice(&counter.to_be_bytes());
        key.encrypt(&mut block);
        for (byte, stream) in chunk.iter_mut().zip(&block) {
            *byte ^= *stream;
        }
    }
}

fn chacha20_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[0] = 0x6170_7865;
    initial[1] = 0x3320_646e;
    initial[2] = 0x7962_2d32;
    initial[3] = 0x6b20_6574;
    for i in 0..8 {
        initial[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    initial[12] = counter;
    for i in 0..3 {
        initial[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut state = initial;
    for _ in 0..10 {
        chacha20_quarter_round(&mut state, 0, 4, 8, 12);
        chacha20_quarter_round(&mut state, 1, 5, 9, 13);
        chacha20_quarter_round(&mut state, 2, 6, 10, 14);
        chacha20_quarter_round(&mut state, 3, 7, 11, 15);
        chacha20_quarter_round(&mut state, 0, 5, 10, 15);
        chacha20_quarter_round(&mut state, 1, 6, 11, 12);
        chacha20_quarter_round(&mut state, 2, 7, 8, 13);
        chacha20_quarter_round(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = state[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    for (index, chunk) in data.chunks_mut(64).enumerate() {
        let counter = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let stream = chacha20_block(key, counter, nonce);
        for (byte, mask) in chunk.iter_mut().zip(&stream) {
            *byte ^= *mask;
        }
    }
}

/// Poly1305 (RFC 8439) over a sequence of byte slices.
struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
    buffer: [u8; 16],
    buffered: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let r0 = u32::from_le_bytes(key[0..4].try_into().unwrap()) & 0x03ff_ffff;
        let r1 = (u32::from_le_bytes(key[3..7].try_into().unwrap()) >> 2) & 0x03ff_ff03;
        let r2 = (u32::from_le_bytes(key[6..10].try_into().unwrap()) >> 4) & 0x03ff_c0ff;
        let r3 = (u32::from_le_bytes(key[9..13].try_into().unwrap()) >> 6) & 0x03f0_3fff;
        let r4 = (u32::from_le_bytes(key[12..16].try_into().unwrap()) >> 8) & 0x000f_ffff;
        let mut s = [0u32; 4];
        for (i, slot) in s.iter_mut().enumerate() {
            *slot = u32::from_le_bytes(key[16 + i * 4..20 + i * 4].try_into().unwrap());
        }
        Self {
            r: [r0, r1, r2, r3, r4],
            s,
            h: [0; 5],
            buffer: [0; 16],
            buffered: 0,
        }
    }

    fn blocks(&mut self, data: &[u8], full: bool) {
        let [r0, r1, r2, r3, r4] = self.r.map(u64::from);
        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;
        let hibit = if full { 1u64 << 24 } else { 0 };
        for block in data.as_chunks::<16>().0 {
            let w0 = u32::from_le_bytes(block[0..4].try_into().unwrap());
            let w1 = u32::from_le_bytes(block[3..7].try_into().unwrap());
            let w2 = u32::from_le_bytes(block[6..10].try_into().unwrap());
            let w3 = u32::from_le_bytes(block[9..13].try_into().unwrap());
            let w4 = u32::from_le_bytes(block[12..16].try_into().unwrap());
            let mut h0 = u64::from(self.h[0]) + u64::from(w0 & 0x03ff_ffff);
            let mut h1 = u64::from(self.h[1]) + u64::from((w1 >> 2) & 0x03ff_ffff);
            let mut h2 = u64::from(self.h[2]) + u64::from((w2 >> 4) & 0x03ff_ffff);
            let mut h3 = u64::from(self.h[3]) + u64::from((w3 >> 6) & 0x03ff_ffff);
            let mut h4 = u64::from(self.h[4]) + u64::from((w4 >> 8) | hibit as u32);
            let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
            let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
            let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
            let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
            let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
            let mask = 0x03ff_ffffu64;
            let mut c = d0 >> 26;
            h0 = d0 & mask;
            d1 += c;
            c = d1 >> 26;
            h1 = d1 & mask;
            d2 += c;
            c = d2 >> 26;
            h2 = d2 & mask;
            d3 += c;
            c = d3 >> 26;
            h3 = d3 & mask;
            d4 += c;
            c = d4 >> 26;
            h4 = d4 & mask;
            h0 += c * 5;
            c = h0 >> 26;
            h0 &= mask;
            h1 += c;
            self.h = [h0 as u32, h1 as u32, h2 as u32, h3 as u32, h4 as u32];
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buffered > 0 {
            let take = (16 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 16 {
                let buf = self.buffer;
                self.blocks(&buf, true);
                self.buffered = 0;
            }
        }
        let bulk = data.len() / 16 * 16;
        if bulk > 0 {
            self.blocks(&data[..bulk], true);
            data = &data[bulk..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buffered > 0 {
            let at = self.buffered;
            self.buffer[at] = 1;
            self.buffer[at + 1..].fill(0);
            let buf = self.buffer;
            self.blocks(&buf, false);
        }
        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];
        let mask = 0x03ff_ffffu32;
        let mut c = h1 >> 26;
        h1 &= mask;
        h2 = h2.wrapping_add(c);
        c = h2 >> 26;
        h2 &= mask;
        h3 = h3.wrapping_add(c);
        c = h3 >> 26;
        h3 &= mask;
        h4 = h4.wrapping_add(c);
        c = h4 >> 26;
        h4 &= mask;
        h0 = h0.wrapping_add(c.wrapping_mul(5));
        c = h0 >> 26;
        h0 &= mask;
        h1 = h1.wrapping_add(c);

        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= mask;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= mask;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= mask;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= mask;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);
        let select = (g4 >> 31).wrapping_sub(1);
        g0 &= select;
        g1 &= select;
        g2 &= select;
        g3 &= select;
        let g4 = g4 & select;
        let keep = !select;
        h0 = (h0 & keep) | g0;
        h1 = (h1 & keep) | g1;
        h2 = (h2 & keep) | g2;
        h3 = (h3 & keep) | g3;
        h4 = (h4 & keep) | g4;
        let w0 = h0 | (h1 << 26);
        let w1 = (h1 >> 6) | (h2 << 20);
        let w2 = (h2 >> 12) | (h3 << 14);
        let w3 = (h3 >> 18) | (h4 << 8);
        let f = u64::from(w0) + u64::from(self.s[0]);
        let add0 = f as u32;
        let mut carry = f >> 32;
        let f = u64::from(w1) + u64::from(self.s[1]) + carry;
        let add1 = f as u32;
        carry = f >> 32;
        let f = u64::from(w2) + u64::from(self.s[2]) + carry;
        let add2 = f as u32;
        carry = f >> 32;
        let f = u64::from(w3) + u64::from(self.s[3]) + carry;
        let add3 = f as u32;
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&add0.to_le_bytes());
        out[4..8].copy_from_slice(&add1.to_le_bytes());
        out[8..12].copy_from_slice(&add2.to_le_bytes());
        out[12..16].copy_from_slice(&add3.to_le_bytes());
        out
    }
}

fn chacha_poly_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let block0 = chacha20_block(key, 0, nonce);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block0[..32]);
    let mut mac = Poly1305::new(&poly_key);
    mac.update(aad);
    let aad_pad = (16 - aad.len() % 16) % 16;
    mac.update(&[0u8; 16][..aad_pad]);
    mac.update(ciphertext);
    let data_pad = (16 - ciphertext.len() % 16) % 16;
    mac.update(&[0u8; 16][..data_pad]);
    let mut tail = [0u8; 16];
    tail[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    tail[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(&tail);
    mac.finalize()
}

fn chacha_poly_encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    chacha20_xor(key, nonce, data);
    chacha_poly_tag(key, nonce, aad, data)
}

fn chacha_poly_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    expected: &[u8],
) -> Result<()> {
    let tag = chacha_poly_tag(key, nonce, aad, data);
    if !kdf::ct_eq(&tag, expected) {
        data.fill(0);
        return Err(tag_mismatch());
    }
    chacha20_xor(key, nonce, data);
    Ok(())
}

fn tag_mismatch() -> Error {
    super::corrupt(
        "LUKS2 integrity tag",
        CorruptKind::Other("sector authentication failed"),
    )
}

fn ghash_mul(mut x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for _ in 0..128 {
        if (x >> 127) & 1 != 0 {
            z ^= v;
        }
        x <<= 1;
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash_update(mut state: u128, h: u128, data: &[u8]) -> u128 {
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        state = ghash_mul(state ^ u128::from_be_bytes(block), h);
    }
    state
}

fn gcm_tag(key: &AesKey, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut h_block = [0u8; 16];
    key.encrypt(&mut h_block);
    let h = u128::from_be_bytes(h_block);
    let mut state = ghash_update(0, h, aad);
    state = ghash_update(state, h, ciphertext);
    let mut lengths = [0u8; 16];
    let aad_bits = (aad.len() as u128).wrapping_mul(8);
    let ct_bits = (ciphertext.len() as u128).wrapping_mul(8);
    lengths[..8].copy_from_slice(&(aad_bits as u64).to_be_bytes());
    lengths[8..].copy_from_slice(&(ct_bits as u64).to_be_bytes());
    state = ghash_mul(state ^ u128::from_be_bytes(lengths), h);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    key.encrypt(&mut j0);
    (u128::from_be_bytes(j0) ^ state).to_be_bytes()
}

fn gcm_ctr(key: &AesKey, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(nonce);
    counter[12..].copy_from_slice(&2u32.to_be_bytes());
    for chunk in data.chunks_mut(16) {
        let mut stream = counter;
        key.encrypt(&mut stream);
        for (b, k) in chunk.iter_mut().zip(stream) {
            *b ^= k;
        }
        let n = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
        counter[12..].copy_from_slice(&n.wrapping_add(1).to_be_bytes());
    }
}

fn gcm_seal(key: &AesKey, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    gcm_ctr(key, nonce, data);
    gcm_tag(key, nonce, aad, data)
}

fn gcm_open(
    key: &AesKey,
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    expected: &[u8; 16],
) -> Result<()> {
    let computed = gcm_tag(key, nonce, aad, data);
    if !kdf::ct_eq(&computed, expected) {
        return Err(tag_mismatch());
    }
    gcm_ctr(key, nonce, data);
    Ok(())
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
    cipher: PayloadCipher,
    /// Byte offset of the payload in `inner` (for unauthenticated segments).
    start: u64,
    /// Payload size, a whole number of sectors.
    len: u64,
    /// Encryption sector size: 512, 1024, 2048 or 4096.
    sector_size: u32,
    /// Added to the IV number of every sector.
    iv_offset: u64,
    /// How much the IV number grows from one sector to the next.
    iv_step: u64,
    /// dm-integrity tag/data layout when this segment is authenticated.
    integrity: Option<IntegrityLayout>,
    /// End of every byte this payload may touch in the backing source.
    span_end: u64,
    /// When true the payload length tracks the inner source's current length
    /// (used when an enclosing container grows its backing file).
    growable: bool,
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
        Self::new_with_payload(
            inner,
            PayloadCipher::Plain(cipher),
            None,
            start,
            len,
            sector_size,
            iv_offset,
            iv_step,
        )
    }

    /// A payload with an explicit sector cipher, optionally laid out by a
    /// dm-integrity superblock (authenticated LUKS2 segments).
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_payload(
        inner: Arc<dyn BlockSource>,
        cipher: PayloadCipher,
        integrity: Option<IntegrityLayout>,
        start: u64,
        len: u64,
        sector_size: u32,
        iv_offset: u64,
        iv_step: u64,
    ) -> Result<Self> {
        if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
            return Err(Error::unsupported("encryption sector size"));
        }
        if !len.is_multiple_of(u64::from(sector_size)) {
            return Err(Error::unsupported("encryption payload size is not a sector multiple"));
        }
        let size = inner.len();
        let span_end = if let Some(layout) = &integrity {
            if layout.tag_size() != cipher.tag_size() {
                return Err(Error::unsupported(
                    "LUKS2 integrity tag size does not match the cipher",
                ));
            }
            if len > layout.len() {
                return Err(Error::OutOfBounds {
                    offset: start,
                    len,
                    size: layout.len(),
                });
            }
            if layout.span_end() > size {
                return Err(Error::OutOfBounds {
                    offset: start,
                    len,
                    size,
                });
            }
            layout.span_end()
        } else {
            match start.checked_add(len) {
                Some(end) if end <= size => end,
                _ => {
                    return Err(Error::OutOfBounds {
                        offset: start,
                        len,
                        size,
                    });
                }
            }
        };
        Ok(Self {
            inner,
            target: None,
            cipher,
            start,
            len,
            sector_size,
            iv_offset,
            iv_step,
            integrity,
            span_end,
            growable: false,
        })
    }

    /// A payload over the whole of `inner` whose bounds track the source's
    /// current length as the backing file grows (embedded encryption headers).
    pub fn new_growable(
        inner: Arc<dyn BlockSource>,
        cipher: PayloadCipher,
        sector_size: u32,
        iv_offset: u64,
        iv_step: u64,
    ) -> Result<Self> {
        if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
            return Err(Error::unsupported("encryption sector size"));
        }
        let len = inner.len();
        Ok(Self {
            inner,
            target: None,
            cipher,
            start: 0,
            len,
            sector_size,
            iv_offset,
            iv_step,
            integrity: None,
            span_end: len,
            growable: true,
        })
    }

    fn effective_len(&self) -> u64 {
        if self.growable {
            self.inner.len()
        } else {
            self.len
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
        if self.span_end <= size {
            self.target = Some(target);
            Ok(self)
        } else {
            Err(Error::OutOfBounds {
                offset: self.start,
                len: self.len,
                size,
            })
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
                Way::Decrypt => self.cipher.decrypt_plain(number, sector),
                Way::Encrypt => self.cipher.encrypt_plain(number, sector),
            }
        }
    }

    fn read_integrity_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let Some(layout) = &self.integrity else {
            return Err(Error::unsupported("missing integrity layout"));
        };
        let sector = u64::from(self.sector_size);
        let sector_len = usize::try_from(self.sector_size)
            .map_err(|_| Error::unsupported("encryption sector size"))?;
        let tag_size = self.cipher.tag_size();
        let end_offset = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| Error::unsupported("encryption read overflows"))?;
        let first = offset.checked_div(sector).unwrap_or(0);
        let last = end_offset
            .checked_add(sector - 1)
            .and_then(|n| n.checked_div(sector))
            .ok_or_else(|| Error::unsupported("encryption read overflows"))?;
        let mut data = Zeroizing::new(vec![0u8; sector_len]);
        let mut tag = Zeroizing::new(vec![0u8; tag_size]);
        for index in first..last {
            let data_at = layout.data_offset(index)?;
            let tag_at = layout.tag_offset(index)?;
            self.inner.read_at(data_at, &mut data)?;
            if tag_size != 0 {
                self.inner.read_at(tag_at, &mut tag)?;
            }
            let iv_number = self.iv_number(index);
            let aad_sector = index.wrapping_mul(self.iv_step);
            self.cipher.decrypt_authenticated(
                index,
                iv_number,
                aad_sector,
                &mut data,
                &tag,
            )?;
            let sector_start = index.wrapping_mul(sector);
            let copy_start = offset.max(sector_start);
            let copy_end = end_offset.min(sector_start.wrapping_add(sector));
            if copy_end > copy_start {
                let src_at = usize::try_from(copy_start - sector_start)
                    .map_err(|_| Error::unsupported("encryption offset overflows"))?;
                let dst_at = usize::try_from(copy_start - offset)
                    .map_err(|_| Error::unsupported("encryption offset overflows"))?;
                let n = usize::try_from(copy_end - copy_start)
                    .map_err(|_| Error::unsupported("encryption length overflows"))?;
                let src = data.get(src_at..src_at + n).ok_or_else(|| tag_mismatch())?;
                let dst = buf
                    .get_mut(dst_at..dst_at + n)
                    .ok_or_else(|| tag_mismatch())?;
                dst.copy_from_slice(src);
            }
        }
        Ok(())
    }

    fn write_integrity_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let Some(layout) = &self.integrity else {
            return Err(Error::unsupported("missing integrity layout"));
        };
        let Some(target) = &self.target else {
            return Err(Error::ReadOnly {
                reason: "this encrypted volume was opened for reading only".into(),
            });
        };
        check_range(offset, buf.len(), self.len)?;
        if buf.is_empty() {
            return Ok(());
        }
        let sector = u64::from(self.sector_size);
        let sector_len = usize::try_from(self.sector_size)
            .map_err(|_| Error::unsupported("encryption sector size"))?;
        let tag_size = self.cipher.tag_size();
        let end_offset = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| Error::unsupported("encryption write overflows"))?;
        let first = offset.checked_div(sector).unwrap_or(0);
        let last = end_offset
            .checked_add(sector - 1)
            .and_then(|n| n.checked_div(sector))
            .ok_or_else(|| Error::unsupported("encryption write overflows"))?;
        for index in first..last {
            let data_at = layout.data_offset(index)?;
            let tag_at = layout.tag_offset(index)?;
            let sector_start = index.wrapping_mul(sector);
            let write_start = offset.max(sector_start);
            let write_end = end_offset.min(sector_start.wrapping_add(sector));
            let within = usize::try_from(write_start - sector_start)
                .map_err(|_| Error::unsupported("encryption offset overflows"))?;
            let n = usize::try_from(write_end - write_start)
                .map_err(|_| Error::unsupported("encryption length overflows"))?;
            let src_at = usize::try_from(write_start - offset)
                .map_err(|_| Error::unsupported("encryption offset overflows"))?;
            let mut data = Zeroizing::new(vec![0u8; sector_len]);
            let mut tag = Zeroizing::new(vec![0u8; tag_size]);
            if within != 0 || n != sector_len {
                if tag_size != 0 {
                    self.inner.read_at(tag_at, &mut tag)?;
                }
                self.inner.read_at(data_at, &mut data)?;
                let iv_number = self.iv_number(index);
                let aad_sector = index.wrapping_mul(self.iv_step);
                self.cipher.decrypt_authenticated(
                    index,
                    iv_number,
                    aad_sector,
                    &mut data,
                    &tag,
                )?;
            }
            let src = buf
                .get(src_at..src_at + n)
                .ok_or_else(|| Error::unsupported("encryption write overflows"))?;
            data.get_mut(within..within + n)
                .ok_or_else(|| Error::unsupported("encryption write overflows"))?
                .copy_from_slice(src);
            let iv_number = self.iv_number(index);
            let aad_sector = index.wrapping_mul(self.iv_step);
            self.cipher.encrypt_authenticated(
                index,
                iv_number,
                aad_sector,
                &mut data,
                &mut tag,
            )?;
            target.write_at(data_at, &data)?;
            if tag_size != 0 {
                target.write_at(tag_at, &tag)?;
            }
        }
        Ok(())
    }
}

fn out_of_bounds(offset: u64, len: usize, size: u64) -> Error {
    Error::OutOfBounds {
        offset,
        len: u64::try_from(len).unwrap_or(u64::MAX),
        size,
    }
}

/// Several decrypted LUKS2 segments presented as one contiguous virtual
/// payload. LUKS2 online re-encryption uses multiple active segments (for
/// example processed/new-cipher, in-reencryption and old-cipher ranges).
pub struct Concatenated {
    pieces: Vec<Decrypted>,
    starts: Vec<u64>,
    total: u64,
    sector_size: u32,
}

impl Concatenated {
    /// Concatenate `pieces` in virtual order. At least one piece is required.
    pub fn new(pieces: Vec<Decrypted>) -> Result<Self> {
        if pieces.is_empty() {
            return Err(Error::unsupported("no decrypted LUKS2 segments"));
        }
        let sector_size = pieces
            .iter()
            .map(|piece| piece.sector_size)
            .min()
            .unwrap_or(512);
        let mut starts = Vec::with_capacity(pieces.len());
        let mut total = 0u64;
        for piece in &pieces {
            starts.push(total);
            total = total
                .checked_add(piece.len())
                .ok_or_else(|| Error::unsupported("LUKS2 payload size overflows"))?;
        }
        Ok(Self {
            pieces,
            starts,
            total,
            sector_size,
        })
    }

    fn piece_for(&self, offset: u64) -> Result<(usize, u64)> {
        let index = match self.starts.binary_search(&offset) {
            Ok(index) => index,
            Err(0) => return Err(out_of_bounds(offset, 0, self.total)),
            Err(index) => index - 1,
        };
        let start = *self
            .starts
            .get(index)
            .ok_or_else(|| out_of_bounds(offset, 0, self.total))?;
        Ok((index, offset - start))
    }
}

impl BlockSource for Concatenated {
    fn len(&self) -> u64 {
        self.total
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.total)?;
        if buf.is_empty() {
            return Ok(());
        }
        let mut pos = offset;
        let mut done = 0usize;
        while done < buf.len() {
            let (index, local) = self.piece_for(pos)?;
            let piece = self
                .pieces
                .get(index)
                .ok_or_else(|| out_of_bounds(offset, buf.len(), self.total))?;
            let remaining = usize::try_from(piece.len().saturating_sub(local))
                .map_err(|_| out_of_bounds(offset, buf.len(), self.total))?;
            let take = remaining.min(buf.len() - done);
            if take == 0 {
                return Err(out_of_bounds(offset, buf.len(), self.total));
            }
            piece.read_at(local, &mut buf[done..done + take])?;
            pos = pos
                .checked_add(take as u64)
                .ok_or_else(|| out_of_bounds(offset, buf.len(), self.total))?;
            done += take;
        }
        Ok(())
    }
}

impl BlockTarget for Concatenated {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        check_range(offset, buf.len(), self.total)?;
        if buf.is_empty() {
            return Ok(());
        }
        let mut pos = offset;
        let mut done = 0usize;
        while done < buf.len() {
            let (index, local) = self.piece_for(pos)?;
            let piece = self
                .pieces
                .get(index)
                .ok_or_else(|| out_of_bounds(offset, buf.len(), self.total))?;
            let remaining = usize::try_from(piece.len().saturating_sub(local))
                .map_err(|_| out_of_bounds(offset, buf.len(), self.total))?;
            let take = remaining.min(buf.len() - done);
            if take == 0 {
                return Err(out_of_bounds(offset, buf.len(), self.total));
            }
            piece.write_at(local, &buf[done..done + take])?;
            pos = pos
                .checked_add(take as u64)
                .ok_or_else(|| out_of_bounds(offset, buf.len(), self.total))?;
            done += take;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        if let Some(piece) = self.pieces.first() {
            piece.flush()?;
        }
        Ok(())
    }
}

impl BlockSource for Decrypted {
    fn len(&self) -> u64 {
        self.effective_len()
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let limit = self.effective_len();
        check_range(offset, buf.len(), limit)?;
        if self.integrity.is_some() {
            return self.read_integrity_at(offset, buf);
        }
        let total = buf.len();
        let oob = || out_of_bounds(offset, total, limit);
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
        let limit = self.effective_len();
        if self.integrity.is_some() {
            return self.write_integrity_at(offset, buf);
        }
        check_range(offset, buf.len(), limit)?;
        let total = buf.len();
        let oob = || out_of_bounds(offset, total, limit);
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

#[cfg(test)]
mod cmac_tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn aes_cmac_matches_rfc_4493_vectors() {
        let key = AesKey::new(&[
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ])
        .unwrap();
        let cases: &[(&[u8], &str)] = &[
            (&[], "bb1d6929e95937287fa37d129b756746"),
            (
                b"\x6b\xc1\xbe\xe2\x2e\x40\x9f\x96\xe9\x3d\x7e\x11\x73\x93\x17\x2a",
                "070a16b46b4d4144f79bdd9dd04a287c",
            ),
            (
                b"\x6b\xc1\xbe\xe2\x2e\x40\x9f\x96\xe9\x3d\x7e\x11\x73\x93\x17\x2a\xae\x2d\x8a\x57\x1e\x03\xac\x9c\x9e\xb7\x6f\xac\x45\xaf\x8e\x51\x30\xc8\x1c\x46\xa3\x5c\xe4\x11",
                "dfa66747de9ae63030ca32611497c827",
            ),
            (
                b"\x6b\xc1\xbe\xe2\x2e\x40\x9f\x96\xe9\x3d\x7e\x11\x73\x93\x17\x2a\xae\x2d\x8a\x57\x1e\x03\xac\x9c\x9e\xb7\x6f\xac\x45\xaf\x8e\x51\x30\xc8\x1c\x46\xa3\x5c\xe4\x11\xe5\xfb\xc1\x19\x1a\x0a\x52\xef\xf6\x9f\x24\x45\xdf\x4f\x9b\x17\xad\x2b\x41\x7b\xe6\x6c\x37\x10",
                "51f0bebf7e3b9d92fc49741779363cfe",
            ),
        ];
        for (message, expected) in cases {
            let mut out = [0u8; 64];
            cmac_aes_into(&key, &[message], &mut out);
            assert_eq!(&hex(&out[..16]), expected, "len {}", message.len());
        }
    }
}

#[cfg(test)]
mod aead_tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn chacha20_block_matches_rfc_8439() {
        let key: [u8; 32] = (0u8..32).collect::<Vec<_>>().try_into().unwrap();
        let nonce = hex("000000090000004a00000000");
        let nonce: [u8; 12] = nonce.try_into().unwrap();
        let block = chacha20_block(&key, 1, &nonce);
        assert_eq!(
            hex_of(&block),
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        );
    }

    #[test]
    fn poly1305_matches_rfc_8439() {
        let key: [u8; 32] = hex(
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        )
        .try_into()
        .unwrap();
        let mut mac = Poly1305::new(&key);
        mac.update(b"Cryptographic ");
        mac.update(b"Forum Research Group");
        assert_eq!(
            hex_of(&mac.finalize()),
            "a8061dc1305136c6c22b8baf0c0127a9"
        );
    }

    #[test]
    fn chacha20_poly1305_matches_aead_vector() {
        let key: [u8; 32] = (0u8..32).collect::<Vec<_>>().try_into().unwrap();
        let nonce: [u8; 12] = (0u8..12).collect::<Vec<_>>().try_into().unwrap();
        let aad: [u8; 20] = (0u8..20).collect::<Vec<_>>().try_into().unwrap();
        let plain: Vec<u8> = (0u8..64).collect();
        let mut data = plain.clone();
        let tag = chacha_poly_encrypt(&key, &nonce, &aad, &mut data);
        assert_eq!(
            hex_of(&data),
            "89fa0a032d12a347bf8a35f89410006cd961a0f44561bbaefe8e35de69ddb823cca10ed0c23b97bf1f1b5cf349b9a10c4eb59b47c91d8eac2a81e33cac72a0e9"
        );
        assert_eq!(hex_of(&tag), "521770aa959f0409670728d8d6063de2");
        chacha_poly_decrypt(&key, &nonce, &aad, &mut data, &tag).unwrap();
        assert_eq!(data, plain);
    }

    #[test]
    fn aes_ccm_matches_reference_vector() {
        let key = AesKey::new(&(0u8..16).collect::<Vec<_>>()).unwrap();
        let nonce: [u8; 11] = hex("101112131415161718191a").try_into().unwrap();
        let aad: [u8; 8] = hex("0807060504030201").try_into().unwrap();
        let plain: Vec<u8> = (0u8..32).collect();
        let mut data = plain.clone();
        let tag = ccm_encrypt(&key, &nonce, &aad, &mut data);
        assert_eq!(
            hex_of(&data),
            "4c6e7fd8c4b857ac8605e3682e6e90a13179ca4a5bc86cf8f2599c1881e5ccf5"
        );
        assert_eq!(hex_of(&tag), "05e7fa29eaf858378921a1655307cee1");
        ccm_decrypt(&key, &nonce, &aad, &mut data, &tag).unwrap();
        assert_eq!(data, plain);
    }
}
