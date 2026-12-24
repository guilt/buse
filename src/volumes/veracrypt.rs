//! VeraCrypt volume unlocker (`crypto` feature).
//!
//! Supports standard, hidden, system-encrypted and hidden-system VeraCrypt
//! volumes with primary and backup headers, PBKDF2-HMAC-SHA512/SHA256,
//! BLAKE2s, Whirlpool, Streebog or Argon2id key derivation, any PIM,
//! keyfiles, partial encryption, and the 256-bit XTS cipher list including
//! VeraCrypt's cipher cascades. Hidden headers (ordinary hidden volumes and
//! hidden system volumes) are selected automatically by password or with
//! `hidden=normal` / `hidden=hidden`; system headers sit at 0x7c00 and are
//! detected automatically. Legacy non-XTS modes are rejected.

use super::veracrypt_options::{VeraCryptBackup, VeraCryptHidden, VeraCryptKdf, VeraCryptOptions};
use crate::block::{check_bounds, BlockDevice};
use crate::ciphers::{self, SectorCipher};
use crate::error::{Error, Result};
use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha512};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const SALT_LEN: usize = 64;
const HEADER_LEN: usize = 512;
const ENCRYPTED_HEADER_LEN: usize = HEADER_LEN - SALT_LEN;
const KEY_AREA_OFFSET: usize = 192;
const KEY_AREA_LEN: usize = 256;
const HEADER_CRC_OFFSET: usize = 188;
const HEADER_CRC_VERSION_MIN: u16 = 4;
const MIN_HEADER_VERSION: u16 = 1;
const MAX_HEADER_VERSION: u16 = 5;
const HEADER_AREA_SIZE: u64 = 64 * 1024;
const HEADER_GROUP_SIZE: u64 = 2 * HEADER_AREA_SIZE;
const HEADER_KEY_LEN: usize = 192;
const CIPHER_KEY_LEN: usize = 32;
const DEFAULT_ITERATIONS: u32 = 500_000;
const KEYFILE_POOL_LEGACY_SIZE: usize = 64;
const KEYFILE_POOL_SIZE: usize = 128;
const KEYFILE_MAX_READ_LEN: u64 = 1024 * 1024;
/// Last sector of VeraCrypt's 63-sector boot loader area holds the system
/// encryption header.
const SYSTEM_HEADER_OFFSET: u64 = 62 * 512;

struct Algorithm {
    name: &'static str,
    /// Ciphers in VeraCrypt's internal order (reverse of the display name);
    /// encryption applies them in this order, decryption in reverse.
    ciphers: &'static [&'static str],
}

impl Algorithm {
    fn key_size(&self) -> usize {
        self.ciphers.len() * CIPHER_KEY_LEN
    }

    fn required_key_len(&self) -> usize {
        self.key_size() * 2
    }
}

/// VeraCrypt's available XTS encryption algorithms (including cascades).
const ALGORITHMS: &[Algorithm] = &[
    Algorithm {
        name: "AES",
        ciphers: &["aes-256-xts"],
    },
    Algorithm {
        name: "Serpent",
        ciphers: &["serpent-256-xts"],
    },
    Algorithm {
        name: "Twofish",
        ciphers: &["twofish-256-xts"],
    },
    Algorithm {
        name: "Camellia",
        ciphers: &["camellia-256-xts"],
    },
    Algorithm {
        name: "Kuznyechik",
        ciphers: &["kuznyechik-xts"],
    },
    Algorithm {
        name: "AES-Twofish",
        ciphers: &["twofish-256-xts", "aes-256-xts"],
    },
    Algorithm {
        name: "AES-Twofish-Serpent",
        ciphers: &["serpent-256-xts", "twofish-256-xts", "aes-256-xts"],
    },
    Algorithm {
        name: "Camellia-Kuznyechik",
        ciphers: &["kuznyechik-xts", "camellia-256-xts"],
    },
    Algorithm {
        name: "Camellia-Serpent",
        ciphers: &["serpent-256-xts", "camellia-256-xts"],
    },
    Algorithm {
        name: "Kuznyechik-AES",
        ciphers: &["aes-256-xts", "kuznyechik-xts"],
    },
    Algorithm {
        name: "Kuznyechik-Serpent-Camellia",
        ciphers: &["camellia-256-xts", "serpent-256-xts", "kuznyechik-xts"],
    },
    Algorithm {
        name: "Kuznyechik-Twofish",
        ciphers: &["twofish-256-xts", "kuznyechik-xts"],
    },
    Algorithm {
        name: "Serpent-AES",
        ciphers: &["aes-256-xts", "serpent-256-xts"],
    },
    Algorithm {
        name: "Serpent-Twofish-AES",
        ciphers: &["aes-256-xts", "twofish-256-xts", "serpent-256-xts"],
    },
    Algorithm {
        name: "Twofish-Serpent",
        ciphers: &["serpent-256-xts", "twofish-256-xts"],
    },
];

struct CascadeCipher {
    layers: Vec<Box<dyn SectorCipher>>,
}

impl SectorCipher for CascadeCipher {
    fn encrypt_sector(&self, sector: &mut [u8], sector_index: u64) {
        for layer in &self.layers {
            layer.encrypt_sector(sector, sector_index);
        }
    }

    fn decrypt_sector(&self, sector: &mut [u8], sector_index: u64) {
        for layer in self.layers.iter().rev() {
            layer.decrypt_sector(sector, sector_index);
        }
    }
}

fn build_algorithm_cipher(algorithm: &Algorithm, key_data: &[u8]) -> Result<Box<dyn SectorCipher>> {
    let key_size = algorithm.key_size();
    let required = key_size * 2;
    if key_data.len() < required {
        return Err(Error::invalid(format!(
            "veracrypt: {} needs a {required}-byte data key",
            algorithm.name
        )));
    }
    let primary = &key_data[..key_size];
    let secondary = &key_data[key_size..required];
    let mut layers = Vec::with_capacity(algorithm.ciphers.len());
    for (index, name) in algorithm.ciphers.iter().enumerate() {
        let info = ciphers::normalize(name)?;
        if info.key_len != CIPHER_KEY_LEN * 2 {
            return Err(Error::unsupported(format!(
                "veracrypt: cipher '{}' is not a 256-bit XTS cipher",
                info.name
            )));
        }
        let mut combined = Zeroizing::new(vec![0u8; info.key_len]);
        let start = index * CIPHER_KEY_LEN;
        combined[..CIPHER_KEY_LEN].copy_from_slice(&primary[start..start + CIPHER_KEY_LEN]);
        combined[CIPHER_KEY_LEN..].copy_from_slice(&secondary[start..start + CIPHER_KEY_LEN]);
        layers.push(ciphers::build(info, &combined)?);
    }
    if layers.len() == 1 {
        Ok(layers.into_iter().next().expect("one cipher layer"))
    } else {
        Ok(Box::new(CascadeCipher { layers }))
    }
}

fn crc32_update(mut crc: u32, byte: u8) -> u32 {
    crc ^= u32::from(byte);
    for _ in 0..8 {
        let mask = (crc & 1).wrapping_neg();
        crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
    }
    crc
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc = crc32_update(crc, byte);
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
    volume_size: u64,
    encrypted_len: u64,
    hidden: bool,
    system: bool,
    partial: bool,
    algorithm: &'static Algorithm,
    data_key: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderKind {
    Normal,
    Hidden,
    System,
}

fn parse_decrypted(
    plain: &[u8; ENCRYPTED_HEADER_LEN],
    dev_size: u64,
    algorithm: &'static Algorithm,
    kind: HeaderKind,
) -> Result<Option<HeaderInfo>> {
    if &plain[0..4] != b"VERA" {
        return Ok(None);
    }
    let version = be_u16(&plain[4..6]);
    if version < MIN_HEADER_VERSION {
        return Ok(None);
    }
    if version > MAX_HEADER_VERSION {
        return Err(Error::unsupported(format!(
            "veracrypt: unsupported volume header version {version}"
        )));
    }
    if version >= HEADER_CRC_VERSION_MIN
        && crc32(&plain[0..HEADER_CRC_OFFSET]) != be_u32(&plain[HEADER_CRC_OFFSET..KEY_AREA_OFFSET])
    {
        return Ok(None);
    }
    if crc32(&plain[KEY_AREA_OFFSET..KEY_AREA_OFFSET + KEY_AREA_LEN]) != be_u32(&plain[8..12]) {
        return Ok(None);
    }

    let hidden_size = be_u64(&plain[28..36]);
    let volume_size = be_u64(&plain[36..44]);
    let data_offset = be_u64(&plain[44..52]);
    let data_len = be_u64(&plain[52..60]);
    let flags = be_u32(&plain[60..64]);
    let sector_size = if version < 5 {
        512
    } else {
        be_u32(&plain[64..68])
    };
    let system_flag = flags & 0x1 != 0;
    let is_hidden = hidden_size != 0;
    let system = system_flag;
    match kind {
        HeaderKind::System => {
            if !system_flag || is_hidden {
                return Ok(None);
            }
        }
        HeaderKind::Normal => {
            if system_flag || is_hidden {
                return Ok(None);
            }
        }
        HeaderKind::Hidden => {
            // Hidden headers sit at partition+64 KiB for both ordinary hidden
            // volumes (flags 0) and hidden system volumes (flags 0x1). Both
            // record the hidden data size in the hidden-size field.
            if !is_hidden {
                return Ok(None);
            }
        }
    }
    if is_hidden && hidden_size != volume_size {
        return Err(Error::invalid(
            "veracrypt: hidden-volume size does not match the header volume size",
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
    if volume_size == 0
        || !volume_size.is_multiple_of(sector_size_u64)
        || data_len == 0
        || data_len > volume_size
        || !data_len.is_multiple_of(sector_size_u64)
        || !data_offset.is_multiple_of(sector_size_u64)
    {
        return Err(Error::invalid(
            "veracrypt: invalid data area offset or length",
        ));
    }
    if system && data_offset < SYSTEM_HEADER_OFFSET + HEADER_LEN as u64 {
        return Err(Error::invalid(
            "veracrypt: system-encrypted data area overlaps the boot header area",
        ));
    }
    if data_offset
        .checked_add(volume_size)
        .is_none_or(|end| end > dev_size)
    {
        return Err(Error::invalid(
            "veracrypt: encrypted data area extends past the device",
        ));
    }
    let partial = flags & 0x2 != 0 || data_len != volume_size;
    let required = algorithm.required_key_len();
    if required > KEY_AREA_LEN {
        return Err(Error::invalid(format!(
            "veracrypt: {} key area is too large",
            algorithm.name
        )));
    }
    let data_key = Zeroizing::new(plain[KEY_AREA_OFFSET..KEY_AREA_OFFSET + required].to_vec());
    Ok(Some(HeaderInfo {
        sector_size,
        data_offset,
        volume_size,
        encrypted_len: data_len,
        hidden: is_hidden,
        system,
        partial,
        algorithm,
        data_key,
    }))
}

fn pbkdf2_iterations(pim: u32) -> Result<u32> {
    if pim == 0 {
        Ok(DEFAULT_ITERATIONS)
    } else {
        15_000u32
            .checked_add(
                pim.checked_mul(1000)
                    .ok_or_else(|| Error::invalid("veracrypt: PIM is too large"))?,
            )
            .ok_or_else(|| Error::invalid("veracrypt: PIM is too large"))
    }
}

/// Argon2id time cost and memory cost (KiB) for a VeraCrypt PIM.
fn argon2_params(pim: u32) -> (u32, u32) {
    let pim = if pim == 0 { 12 } else { pim };
    let memory_mib = (64u64 + u64::from(pim.saturating_sub(1)) * 32).min(1024);
    let memory_kib = (memory_mib * 1024) as u32;
    let time_cost = if pim <= 31 {
        3 + (pim - 1) / 3
    } else {
        13 + (pim - 31)
    };
    (time_cost.max(1), memory_kib)
}

#[derive(Clone, Copy)]
enum Kdf {
    Sha512,
    Sha256,
    /// VeraCrypt's pre-boot SHA-256 KDF uses a different iteration formula.
    Sha256Boot,
    Blake2s,
    Blake2sBoot,
    Whirlpool,
    Streebog,
    Argon2,
}

fn kdf_order(mode: VeraCryptKdf, system: bool, hidden: bool) -> &'static [Kdf] {
    if system {
        match mode {
            VeraCryptKdf::Pbkdf2 => &[Kdf::Sha512, Kdf::Sha256Boot],
            VeraCryptKdf::Blake2s => &[Kdf::Blake2sBoot],
            VeraCryptKdf::Whirlpool => &[Kdf::Whirlpool],
            VeraCryptKdf::Streebog => &[Kdf::Streebog],
            VeraCryptKdf::Argon2 => &[Kdf::Argon2],
            VeraCryptKdf::Auto => &[
                Kdf::Sha512,
                Kdf::Sha256Boot,
                Kdf::Blake2sBoot,
                Kdf::Whirlpool,
                Kdf::Streebog,
            ],
        }
    } else if hidden {
        // A hidden header can be an ordinary hidden volume (standard
        // schedule) or a hidden system volume (boot schedule for the
        // SHA-256/BLAKE2s PRFs). Its flags are only visible after decryption.
        match mode {
            VeraCryptKdf::Pbkdf2 => &[Kdf::Sha512, Kdf::Sha256Boot, Kdf::Sha256],
            VeraCryptKdf::Blake2s => &[Kdf::Blake2sBoot, Kdf::Blake2s],
            VeraCryptKdf::Whirlpool => &[Kdf::Whirlpool],
            VeraCryptKdf::Streebog => &[Kdf::Streebog],
            VeraCryptKdf::Argon2 => &[Kdf::Argon2],
            VeraCryptKdf::Auto => &[
                Kdf::Sha512,
                Kdf::Sha256Boot,
                Kdf::Blake2sBoot,
                Kdf::Sha256,
                Kdf::Blake2s,
                Kdf::Whirlpool,
                Kdf::Streebog,
                Kdf::Argon2,
            ],
        }
    } else {
        match mode {
            VeraCryptKdf::Pbkdf2 => &[Kdf::Sha512, Kdf::Sha256],
            VeraCryptKdf::Blake2s => &[Kdf::Blake2s],
            VeraCryptKdf::Whirlpool => &[Kdf::Whirlpool],
            VeraCryptKdf::Streebog => &[Kdf::Streebog],
            VeraCryptKdf::Argon2 => &[Kdf::Argon2],
            VeraCryptKdf::Auto => &[
                Kdf::Sha512,
                Kdf::Sha256,
                Kdf::Blake2s,
                Kdf::Whirlpool,
                Kdf::Streebog,
                Kdf::Argon2,
            ],
        }
    }
}

fn boot_iterations(pim: u32) -> Result<u32> {
    if pim == 0 {
        Ok(200_000)
    } else {
        pim.checked_mul(2048)
            .ok_or_else(|| Error::invalid("veracrypt: PIM is too large"))
    }
}

fn pbkdf2_blake2s(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    use blake2::{Blake2s256, Digest};
    const BLOCK: usize = 64;
    fn mac(ipad: &[u8; BLOCK], opad: &[u8; BLOCK], data: &[u8]) -> [u8; 32] {
        let mut inner = Blake2s256::new();
        inner.update(ipad);
        inner.update(data);
        let digest = inner.finalize();
        let mut outer = Blake2s256::new();
        outer.update(opad);
        outer.update(digest);
        outer.finalize().into()
    }
    let mut key = [0u8; BLOCK];
    if password.len() > BLOCK {
        let digest = Blake2s256::digest(password);
        key[..32].copy_from_slice(&digest);
    } else {
        key[..password.len()].copy_from_slice(password);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut salted = Vec::with_capacity(salt.len() + 4);
    salted.extend_from_slice(salt);
    salted.extend_from_slice(&0u32.to_be_bytes());
    let mut block = 1u32;
    let mut done = 0usize;
    while done < out.len() {
        let last = salted.len();
        salted[last - 4..].copy_from_slice(&block.to_be_bytes());
        let mut u = mac(&ipad, &opad, &salted);
        let mut t = u;
        for _ in 1..iterations.max(1) {
            u = mac(&ipad, &opad, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        let take = (out.len() - done).min(32);
        out[done..done + take].copy_from_slice(&t[..take]);
        done += take;
        block = block.wrapping_add(1);
    }
}

fn derive_header_key(
    kdf: Kdf,
    password: &[u8],
    salt: &[u8],
    pim: u32,
    out: &mut [u8],
) -> Result<()> {
    match kdf {
        Kdf::Sha512 => {
            let iterations = pbkdf2_iterations(pim)?;
            pbkdf2_hmac::<Sha512>(password, salt, iterations, out);
        }
        Kdf::Sha256 => {
            let iterations = pbkdf2_iterations(pim)?;
            pbkdf2_hmac::<Sha256>(password, salt, iterations, out);
        }
        Kdf::Sha256Boot => {
            pbkdf2_hmac::<Sha256>(password, salt, boot_iterations(pim)?, out);
        }
        Kdf::Blake2s => {
            pbkdf2_blake2s(password, salt, pbkdf2_iterations(pim)?, out);
        }
        Kdf::Blake2sBoot => {
            pbkdf2_blake2s(password, salt, boot_iterations(pim)?, out);
        }
        Kdf::Whirlpool => {
            pbkdf2_hmac::<whirlpool::Whirlpool>(password, salt, pbkdf2_iterations(pim)?, out);
        }
        Kdf::Streebog => {
            pbkdf2_hmac::<streebog::Streebog512>(password, salt, pbkdf2_iterations(pim)?, out);
        }
        Kdf::Argon2 => {
            let (time_cost, memory_cost) = argon2_params(pim);
            let params = argon2::Params::new(memory_cost, time_cost, 1, None).map_err(|e| {
                Error::invalid(format!("veracrypt: invalid Argon2 parameters: {e}"))
            })?;
            let hasher =
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
            hasher
                .hash_password_into(password, salt, out)
                .map_err(|e| Error::invalid(format!("veracrypt: Argon2id failed: {e}")))?;
        }
    }
    Ok(())
}

fn keyfile_files(path: &Path, volume_path: Option<&Path>) -> Result<Vec<PathBuf>> {
    let metadata = std::fs::metadata(path).map_err(|e| {
        Error::invalid(format!(
            "veracrypt: cannot read keyfile {}: {e}",
            path.display()
        ))
    })?;
    if !metadata.is_dir() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(path).map_err(|e| {
        Error::invalid(format!(
            "veracrypt: cannot read keyfile directory {}: {e}",
            path.display()
        ))
    })? {
        let entry = entry.map_err(|e| {
            Error::invalid(format!(
                "veracrypt: cannot read keyfile directory {}: {e}",
                path.display()
            ))
        })?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let item = entry.path();
        let meta = std::fs::metadata(&item).map_err(|e| {
            Error::invalid(format!(
                "veracrypt: cannot read keyfile {}: {e}",
                item.display()
            ))
        })?;
        if !meta.is_file() {
            continue;
        }
        if let Some(volume) = volume_path {
            if let (Ok(a), Ok(b)) = (std::fs::canonicalize(&item), std::fs::canonicalize(volume)) {
                if a == b {
                    continue;
                }
            }
        }
        files.push(item);
    }
    files.sort();
    if files.is_empty() {
        return Err(Error::invalid(format!(
            "veracrypt: keyfile directory {} contains no keyfiles",
            path.display()
        )));
    }
    Ok(files)
}

fn process_keyfile(pool: &mut [u8], path: &Path) -> Result<()> {
    let file = File::open(path).map_err(|e| {
        Error::invalid(format!(
            "veracrypt: cannot open keyfile {}: {e}",
            path.display()
        ))
    })?;
    let mut limited = file.take(KEYFILE_MAX_READ_LEN);
    let mut crc = 0xFFFF_FFFFu32;
    let mut write_pos = 0usize;
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = limited.read(&mut buf).map_err(|e| {
            Error::invalid(format!(
                "veracrypt: cannot read keyfile {}: {e}",
                path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        for &byte in &buf[..n] {
            crc = crc32_update(crc, byte);
            for part in crc.to_be_bytes() {
                pool[write_pos] = pool[write_pos].wrapping_add(part);
                write_pos += 1;
                if write_pos >= pool.len() {
                    write_pos = 0;
                }
            }
            total += 1;
        }
    }
    if total == 0 {
        return Err(Error::invalid(format!(
            "veracrypt: keyfile {} is empty",
            path.display()
        )));
    }
    Ok(())
}

fn apply_keyfiles(
    password: &[u8],
    keyfiles: &[PathBuf],
    volume_path: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>> {
    if keyfiles.is_empty() {
        return Ok(Zeroizing::new(password.to_vec()));
    }
    let pool_size = if password.len() <= KEYFILE_POOL_LEGACY_SIZE {
        KEYFILE_POOL_LEGACY_SIZE
    } else {
        KEYFILE_POOL_SIZE
    };
    let mut pool = Zeroizing::new(vec![0u8; pool_size]);
    for keyfile in keyfiles {
        for file in keyfile_files(keyfile, volume_path)? {
            process_keyfile(&mut pool, &file)?;
        }
    }
    let len = password.len().max(pool_size);
    let mut out = Zeroizing::new(vec![0u8; len]);
    for (i, slot) in out.iter_mut().enumerate() {
        let p = password.get(i).copied().unwrap_or(0);
        *slot = p.wrapping_add(pool[i]);
    }
    Ok(out)
}

fn header_candidates(
    dev_size: u64,
    hidden: VeraCryptHidden,
    backup: VeraCryptBackup,
) -> Vec<(u64, HeaderKind)> {
    let mut out = Vec::new();
    let normal = matches!(hidden, VeraCryptHidden::Auto | VeraCryptHidden::Normal);
    let hidden_mode = matches!(hidden, VeraCryptHidden::Auto | VeraCryptHidden::Hidden);
    let primary = matches!(backup, VeraCryptBackup::Primary | VeraCryptBackup::Auto);
    let backups = matches!(backup, VeraCryptBackup::Backup | VeraCryptBackup::Auto);
    let mut push = |offset: u64, kind: HeaderKind| {
        if offset
            .checked_add(HEADER_LEN as u64)
            .is_some_and(|end| end <= dev_size)
            && !out.contains(&(offset, kind))
        {
            out.push((offset, kind));
        }
    };
    if primary {
        if normal {
            push(0, HeaderKind::Normal);
        }
        if hidden_mode {
            push(HEADER_AREA_SIZE, HeaderKind::Hidden);
        }
    }
    if backups {
        if normal {
            if let Some(offset) = dev_size.checked_sub(HEADER_GROUP_SIZE) {
                push(offset, HeaderKind::Normal);
            }
        }
        if hidden_mode {
            if let Some(offset) = dev_size.checked_sub(HEADER_AREA_SIZE) {
                push(offset, HeaderKind::Hidden);
            }
        }
    }
    // System-encrypted volumes have no hidden/backup header; the header sits
    // in the last sector of the 63-sector boot loader area.
    if !matches!(hidden, VeraCryptHidden::Hidden) && !matches!(backup, VeraCryptBackup::Backup) {
        push(SYSTEM_HEADER_OFFSET, HeaderKind::System);
    }
    out
}

fn parse_header(
    dev: &dyn BlockDevice,
    password: &[u8],
    options: &VeraCryptOptions,
) -> Result<HeaderInfo> {
    if dev.size() < HEADER_LEN as u64 {
        return Err(Error::invalid(
            "veracrypt: device is too small for a header",
        ));
    }
    let password = apply_keyfiles(password, &options.keyfiles, dev.path())?;
    if password.is_empty() {
        return Err(Error::invalid("veracrypt: passphrase is empty"));
    }
    let candidates = header_candidates(dev.size(), options.hidden, options.backup);
    if candidates.is_empty() {
        return Err(Error::invalid(
            "veracrypt: device is too small for the selected header type",
        ));
    }
    for (offset, kind) in candidates {
        let mut raw = [0u8; HEADER_LEN];
        dev.read_at(offset, &mut raw)?;
        let salt = &raw[..SALT_LEN];
        let mut encrypted = [0u8; ENCRYPTED_HEADER_LEN];
        encrypted.copy_from_slice(&raw[SALT_LEN..]);
        let system = kind == HeaderKind::System;
        for kdf in kdf_order(options.kdf, system, kind == HeaderKind::Hidden) {
            let mut header_key = Zeroizing::new(vec![0u8; HEADER_KEY_LEN]);
            derive_header_key(*kdf, &password, salt, options.pim, &mut header_key)?;
            for algorithm in ALGORITHMS {
                let required = algorithm.required_key_len();
                if required > header_key.len() {
                    continue;
                }
                let cipher = build_algorithm_cipher(algorithm, &header_key[..required])?;
                let mut plain = encrypted;
                cipher.decrypt_sector(&mut plain, 0);
                if let Some(header) = parse_decrypted(&plain, dev.size(), algorithm, kind)? {
                    return Ok(header);
                }
            }
        }
    }
    Err(Error::invalid(format!(
        "veracrypt: wrong password/keyfiles/PIM or unsupported header (kdf={}, hidden={}, pim={})",
        match options.kdf {
            VeraCryptKdf::Pbkdf2 => "pbkdf2",
            VeraCryptKdf::Blake2s => "blake2s",
            VeraCryptKdf::Whirlpool => "whirlpool",
            VeraCryptKdf::Streebog => "streebog",
            VeraCryptKdf::Argon2 => "argon2",
            VeraCryptKdf::Auto => "auto",
        },
        match options.hidden {
            VeraCryptHidden::Auto => "auto",
            VeraCryptHidden::Normal => "normal",
            VeraCryptHidden::Hidden => "hidden",
        },
        options.pim
    )))
}

struct VeraCryptVolume {
    inner: Arc<dyn BlockDevice>,
    cipher: Box<dyn SectorCipher>,
    data_offset: u64,
    base_unit: u64,
    block_size: u32,
    size: u64,
    encrypted_len: u64,
    protected_range: Option<(u64, u64)>,
    read_only: bool,
    lock: Mutex<()>,
}

impl VeraCryptVolume {
    fn read_unit(&self, unit: u64, buf: &mut [u8; 512]) -> Result<()> {
        let relative = unit
            .checked_mul(512)
            .ok_or_else(|| Error::invalid("veracrypt: offset overflows"))?;
        let off = self
            .data_offset
            .checked_add(relative)
            .ok_or_else(|| Error::invalid("veracrypt: offset overflows"))?;
        self.inner.read_at(off, buf)?;
        if relative < self.encrypted_len {
            self.cipher.decrypt_sector(
                buf,
                self.base_unit
                    .checked_add(unit)
                    .ok_or_else(|| Error::invalid("veracrypt: sector index overflows"))?,
            );
        }
        Ok(())
    }

    fn write_unit(&self, unit: u64, buf: &mut [u8; 512]) -> Result<()> {
        let relative = unit
            .checked_mul(512)
            .ok_or_else(|| Error::invalid("veracrypt: offset overflows"))?;
        if relative < self.encrypted_len {
            let index = self
                .base_unit
                .checked_add(unit)
                .ok_or_else(|| Error::invalid("veracrypt: sector index overflows"))?;
            self.cipher.encrypt_sector(buf, index);
        }
        let off = self
            .data_offset
            .checked_add(relative)
            .ok_or_else(|| Error::invalid("veracrypt: offset overflows"))?;
        self.inner.write_at(off, buf)
    }
}

impl BlockDevice for VeraCryptVolume {
    fn size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        self.block_size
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
            let unit = pos / 512;
            let within = (pos % 512) as usize;
            let n = (512 - within).min(buf.len());
            let mut sec = [0u8; 512];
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
        if let Some((start, end)) = self.protected_range {
            let write_start = self
                .data_offset
                .checked_add(offset)
                .ok_or_else(|| Error::invalid("veracrypt: write range overflows"))?;
            let write_end = write_start
                .checked_add(buf.len() as u64)
                .ok_or_else(|| Error::invalid("veracrypt: write range overflows"))?;
            if write_start < end && write_end > start {
                return Err(Error::invalid(
                    "veracrypt: write overlaps the protected hidden-volume data range",
                ));
            }
        }
        let _guard = self.lock.lock().expect("veracrypt lock poisoned");
        let mut pos = offset;
        while !buf.is_empty() {
            let unit = pos / 512;
            let within = (pos % 512) as usize;
            let n = (512 - within).min(buf.len());
            let mut sec = [0u8; 512];
            if within != 0 || n != 512 {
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
    open_with_options(member, key, read_only, &VeraCryptOptions::default())
}

pub(crate) fn open_with_options(
    member: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
    options: &VeraCryptOptions,
) -> Result<Arc<dyn BlockDevice>> {
    let header = parse_header(&*member, key, options)?;
    if header.system && options.protect.is_some() {
        return Err(Error::invalid(
            "veracrypt: hidden-volume write protection does not apply to system-encrypted volumes",
        ));
    }
    let protected_range = if let Some(protect) = &options.protect {
        if header.hidden {
            return Err(Error::invalid(
                "veracrypt: hidden-volume write protection applies to an outer standard volume",
            ));
        }
        let protect_key = Zeroizing::new(protect.resolve()?);
        let mut protect_options = options.clone();
        protect_options.hidden = VeraCryptHidden::Hidden;
        protect_options.protect = None;
        let hidden = parse_header(&*member, &protect_key, &protect_options)?;
        if !hidden.hidden {
            return Err(Error::invalid(
                "veracrypt: hidden-volume protection header is not a hidden volume",
            ));
        }
        let end = hidden
            .data_offset
            .checked_add(hidden.volume_size)
            .ok_or_else(|| Error::invalid("veracrypt: protected range overflows"))?;
        Some((hidden.data_offset, end))
    } else {
        None
    };
    let cipher = build_algorithm_cipher(header.algorithm, &header.data_key)?;
    let header_overlap = header.partial && !header.system && header.data_offset < HEADER_GROUP_SIZE;
    let read_only = read_only || member.read_only() || header_overlap;
    let base_unit = header.data_offset / 512;
    Ok(Arc::new(VeraCryptVolume {
        inner: member,
        cipher,
        data_offset: header.data_offset,
        base_unit,
        block_size: header.sector_size,
        size: header.volume_size,
        encrypted_len: header.encrypted_len,
        protected_range,
        read_only,
        lock: Mutex::new(()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2s_pbkdf2_matches_hmac_vector() {
        let mut out = [0u8; 32];
        pbkdf2_blake2s(b"password", b"salt", 1, &mut out);
        assert_eq!(
            out.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "ed939d6f351dddb69f591aa693d75eccaab7c8f587384d8ed882d42fe8076474"
        );
        pbkdf2_blake2s(b"password", b"salt", 2, &mut out);
        assert_eq!(
            out.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "7b88e65e6e95a118bc995f681a391cbd7b46e0cf9750a81100f613add62d84be"
        );
    }

    #[test]
    fn keyfile_pool_matches_veracrypt_crc_rotation() {
        // Pool of 64 bytes with one byte of input: CRC32 state after one byte
        // (0x00) is 0xff676e1b; its four big-endian bytes are added to the
        // first four pool slots.
        let mut pool = vec![0u8; 64];
        let path =
            std::env::temp_dir().join(format!("buse-keyfile-test-{}.bin", std::process::id()));
        std::fs::write(&path, [0u8]).unwrap();
        process_keyfile(&mut pool, &path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(&pool[..4], &[0x2d, 0xfd, 0x10, 0x72]);
        assert!(pool[4..].iter().all(|&b| b == 0));
    }

    #[test]
    fn argon2_params_match_veracrypt_formulas() {
        assert_eq!(argon2_params(0), (6, 416 * 1024));
        assert_eq!(argon2_params(1), (3, 64 * 1024));
        assert_eq!(argon2_params(12), (6, 416 * 1024));
        assert_eq!(argon2_params(31), (13, 1024 * 1024));
        assert_eq!(argon2_params(32), (14, 1024 * 1024));
    }

    #[test]
    fn options_parse_and_roundtrip() {
        let opts = VeraCryptOptions::parse(
            "pim=123;hidden=hidden;kdf=argon2;keyfile=/a/b;keyfile=\"my key;file\"",
        )
        .unwrap();
        assert_eq!(opts.pim, 123);
        assert_eq!(opts.hidden, VeraCryptHidden::Hidden);
        assert_eq!(opts.kdf, VeraCryptKdf::Argon2);
        assert_eq!(
            opts.keyfiles,
            vec![PathBuf::from("/a/b"), PathBuf::from("my key;file")]
        );
        let canonical = opts.canonical().unwrap();
        assert_eq!(VeraCryptOptions::parse(&canonical).unwrap(), opts);
    }
}
