//! Cipher registry for the [`enc`](crate::drivers::Enc) driver.
//!
//! All algorithm implementations come from the RustCrypto crates (the generic
//! `cipher` traits). This module only maps canonical cipher names to their key
//! sizes, security metadata, and (with the `crypto` feature) constructors, so
//! the grammar and driver never hard-code algorithm details.
//!
//! # Security tiers
//!
//! * [`AuditStatus::Audited`]: upstream crate has received an independent
//!   security audit and is designed to be constant-time (`aes`, `chacha20`).
//! * [`AuditStatus::Unaudited`]: standard cipher implementation from
//!   RustCrypto that has not been independently audited and is not guaranteed
//!   to be constant-time; use only for compatibility with existing volumes.
//!
//! XTS requires a 128-bit block cipher. Legacy 64-bit block ciphers (DES,
//! Blowfish, CAST5, IDEA, ...) are intentionally not exposed: XTS is not
//! defined for them and they are unsuitable for new disk encryption.

use crate::error::{Error, Result};

/// Upstream security review status of a cipher implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditStatus {
    Audited,
    Unaudited,
}

impl AuditStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditStatus::Audited => "audited",
            AuditStatus::Unaudited => "unaudited",
        }
    }
}

/// Where hardware acceleration can come from for a cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareSupport {
    /// Runtime CPU feature detection with a constant-time software fallback.
    Runtime,
    /// SIMD backend selected when target features are enabled at compile time.
    CompileTime,
    /// Portable software implementation only.
    None,
}

impl HardwareSupport {
    pub fn as_str(self) -> &'static str {
        match self {
            HardwareSupport::Runtime => "runtime",
            HardwareSupport::CompileTime => "compile-time",
            HardwareSupport::None => "none",
        }
    }
}

/// How a cipher turns each 512-byte sector into ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// IEEE 1619 / NIST SP 800-38E XTS over a 128-bit block cipher.
    Xts,
    /// Stream cipher with the sector index as the nonce (unique keystream per
    /// sector, no chaining across sectors).
    StreamSector,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Xts => "xts",
            Mode::StreamSector => "stream-sector",
        }
    }
}

/// Static description of one supported cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherInfo {
    /// Canonical name used in `enc@<name>:...` specs and canonical Display.
    pub name: &'static str,
    /// Alternative spellings accepted by the parser.
    pub aliases: &'static [&'static str],
    /// Required key size in bytes for the full `enc` key.
    pub key_len: usize,
    pub mode: Mode,
    pub audit: AuditStatus,
    pub hardware: HardwareSupport,
}

impl CipherInfo {
    /// Whether this binary was built with the cipher implementation.
    pub fn available(&self) -> bool {
        cfg!(feature = "crypto")
    }
}

macro_rules! cipher {
    ($name:literal, $key_len:expr, $mode:expr, $audit:expr, $hardware:expr $(, $alias:literal)* $(,)?) => {
        CipherInfo {
            name: $name,
            aliases: &[$($alias),*],
            key_len: $key_len,
            mode: $mode,
            audit: $audit,
            hardware: $hardware,
        }
    };
}

use AuditStatus::{Audited, Unaudited};
use HardwareSupport::{CompileTime, None as NoHw, Runtime};
use Mode::{StreamSector, Xts};

/// Registry of all supported ciphers. Add new algorithms here (plus their
/// constructor in [`build`] when the `crypto` feature is enabled).
pub const CIPHERS: &[CipherInfo] = &[
    // Audited, runtime hardware-accelerated defaults.
    cipher!("aes-128-xts", 32, Xts, Audited, Runtime, "aes128-xts"),
    cipher!("aes-256-xts", 64, Xts, Audited, Runtime, "aes256-xts"),
    cipher!("chacha20", 32, StreamSector, Audited, Runtime),
    cipher!("xchacha20", 32, StreamSector, Audited, Runtime),
    // Standardized 128-bit block ciphers (RustCrypto implementations).
    cipher!(
        "camellia-128-xts",
        32,
        Xts,
        Unaudited,
        NoHw,
        "camellia128-xts"
    ),
    cipher!(
        "camellia-192-xts",
        48,
        Xts,
        Unaudited,
        NoHw,
        "camellia192-xts"
    ),
    cipher!(
        "camellia-256-xts",
        64,
        Xts,
        Unaudited,
        NoHw,
        "camellia256-xts"
    ),
    cipher!("aria-128-xts", 32, Xts, Unaudited, NoHw, "aria128-xts"),
    cipher!("aria-192-xts", 48, Xts, Unaudited, NoHw, "aria192-xts"),
    cipher!("aria-256-xts", 64, Xts, Unaudited, NoHw, "aria256-xts"),
    cipher!("sm4-xts", 32, Xts, Unaudited, NoHw, "sm4-128-xts"),
    cipher!(
        "kuznyechik-xts",
        64,
        Xts,
        Unaudited,
        CompileTime,
        "kuznyechik-256-xts"
    ),
    cipher!("belt-xts", 64, Xts, Unaudited, NoHw, "belt-256-xts"),
    cipher!("gift-128-xts", 32, Xts, Unaudited, NoHw, "gift128-xts"),
    // AES finalists / older 128-bit block ciphers.
    cipher!(
        "serpent-128-xts",
        32,
        Xts,
        Unaudited,
        NoHw,
        "serpent128-xts"
    ),
    cipher!(
        "serpent-192-xts",
        48,
        Xts,
        Unaudited,
        NoHw,
        "serpent192-xts"
    ),
    cipher!(
        "serpent-256-xts",
        64,
        Xts,
        Unaudited,
        NoHw,
        "serpent256-xts"
    ),
    cipher!(
        "twofish-128-xts",
        32,
        Xts,
        Unaudited,
        NoHw,
        "twofish128-xts"
    ),
    cipher!(
        "twofish-192-xts",
        48,
        Xts,
        Unaudited,
        NoHw,
        "twofish192-xts"
    ),
    cipher!(
        "twofish-256-xts",
        64,
        Xts,
        Unaudited,
        NoHw,
        "twofish256-xts"
    ),
    cipher!("cast6-128-xts", 32, Xts, Unaudited, NoHw, "cast6-128"),
    cipher!("cast6-192-xts", 48, Xts, Unaudited, NoHw, "cast6-192"),
    cipher!("cast6-256-xts", 64, Xts, Unaudited, NoHw, "cast6-256"),
    cipher!("rc6-128-xts", 32, Xts, Unaudited, NoHw, "rc6-128"),
    cipher!("rc6-192-xts", 48, Xts, Unaudited, NoHw, "rc6-192"),
    cipher!("rc6-256-xts", 64, Xts, Unaudited, NoHw, "rc6-256"),
];

/// Find a cipher by canonical name or alias (case-insensitive).
pub fn find(name: &str) -> Option<&'static CipherInfo> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    CIPHERS.iter().find(|c| {
        c.name.eq_ignore_ascii_case(name) || c.aliases.iter().any(|a| a.eq_ignore_ascii_case(name))
    })
}

/// Validate and canonicalize a cipher name.
pub fn normalize(name: &str) -> Result<&'static CipherInfo> {
    find(name).ok_or_else(|| {
        Error::invalid(format!(
            "enc: unknown cipher '{}' (use `buse ciphers` to list supported ciphers)",
            name.trim().to_ascii_lowercase()
        ))
    })
}

/// Sector cipher abstraction used by [`crate::drivers::Enc`].
#[cfg(feature = "crypto")]
pub trait SectorCipher: Send + Sync {
    fn encrypt_sector(&self, sector: &mut [u8], sector_index: u64);
    fn decrypt_sector(&self, sector: &mut [u8], sector_index: u64);
}

#[cfg(feature = "crypto")]
use cipher::block::{BlockCipherDecrypt, BlockCipherEncrypt};
#[cfg(feature = "crypto")]
use cipher::consts::U16;
#[cfg(feature = "crypto")]
use cipher::{BlockSizeUser, KeyInit};
#[cfg(feature = "crypto")]
use xts_mode::{get_tweak_default, Xts128};

/// Generic XTS wrapper for any 128-bit block cipher from RustCrypto.
#[cfg(feature = "crypto")]
struct XtsSector<C> {
    xts: Xts128<C>,
}

#[cfg(feature = "crypto")]
impl<C> SectorCipher for XtsSector<C>
where
    C: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt + Send + Sync,
{
    fn encrypt_sector(&self, sector: &mut [u8], sector_index: u64) {
        let tweak = get_tweak_default(sector_index as u128);
        self.xts.encrypt_sector(sector, tweak);
    }

    fn decrypt_sector(&self, sector: &mut [u8], sector_index: u64) {
        let tweak = get_tweak_default(sector_index as u128);
        self.xts.decrypt_sector(sector, tweak);
    }
}

#[cfg(feature = "crypto")]
fn make_xts<C>(key: &[u8]) -> Result<Box<dyn SectorCipher>>
where
    C: BlockSizeUser<BlockSize = U16>
        + BlockCipherEncrypt
        + BlockCipherDecrypt
        + KeyInit
        + Send
        + Sync
        + 'static,
{
    let half = key.len() / 2;
    let cipher_1 = C::new_from_slice(&key[..half])
        .map_err(|_| Error::invalid("enc: invalid key length for XTS cipher"))?;
    let cipher_2 = C::new_from_slice(&key[half..])
        .map_err(|_| Error::invalid("enc: invalid key length for XTS cipher"))?;
    Ok(Box::new(XtsSector {
        xts: Xts128::new(cipher_1, cipher_2),
    }))
}

#[cfg(feature = "crypto")]
struct ChaChaSector {
    key: [u8; 32],
    xchacha: bool,
}

#[cfg(feature = "crypto")]
impl ChaChaSector {
    fn crypt(&self, data: &mut [u8], sector_index: u64) {
        use chacha20::cipher::{KeyIvInit, StreamCipher};
        let index = sector_index.to_le_bytes();
        if self.xchacha {
            let mut nonce = [0u8; 24];
            nonce[..8].copy_from_slice(&index);
            let mut cipher = chacha20::XChaCha20::new_from_slices(&self.key, &nonce)
                .expect("fixed-size XChaCha20 key and nonce");
            cipher.apply_keystream(data);
        } else {
            let mut nonce = [0u8; 12];
            nonce[..8].copy_from_slice(&index);
            let mut cipher = chacha20::ChaCha20::new_from_slices(&self.key, &nonce)
                .expect("fixed-size ChaCha20 key and nonce");
            cipher.apply_keystream(data);
        }
    }
}

#[cfg(feature = "crypto")]
impl SectorCipher for ChaChaSector {
    fn encrypt_sector(&self, sector: &mut [u8], sector_index: u64) {
        self.crypt(sector, sector_index);
    }

    fn decrypt_sector(&self, sector: &mut [u8], sector_index: u64) {
        self.crypt(sector, sector_index);
    }
}

#[cfg(feature = "crypto")]
impl Drop for ChaChaSector {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
    }
}

/// Construct a sector cipher by registry entry, checking the key length.
#[cfg(feature = "crypto")]
pub fn build(info: &CipherInfo, key: &[u8]) -> Result<Box<dyn SectorCipher>> {
    if key.len() != info.key_len {
        return Err(Error::invalid(format!(
            "enc: {} requires a {}-byte key (got {} bytes)",
            info.name,
            info.key_len,
            key.len()
        )));
    }
    let cipher: Box<dyn SectorCipher> = match info.name {
        "aes-128-xts" => make_xts::<aes::Aes128>(key)?,
        "aes-256-xts" => make_xts::<aes::Aes256>(key)?,
        "chacha20" => Box::new(ChaChaSector {
            key: key.try_into().expect("checked key length"),
            xchacha: false,
        }),
        "xchacha20" => Box::new(ChaChaSector {
            key: key.try_into().expect("checked key length"),
            xchacha: true,
        }),
        "camellia-128-xts" => make_xts::<camellia::Camellia128>(key)?,
        "camellia-192-xts" => make_xts::<camellia::Camellia192>(key)?,
        "camellia-256-xts" => make_xts::<camellia::Camellia256>(key)?,
        "aria-128-xts" => make_xts::<aria::Aria128>(key)?,
        "aria-192-xts" => make_xts::<aria::Aria192>(key)?,
        "aria-256-xts" => make_xts::<aria::Aria256>(key)?,
        "sm4-xts" => make_xts::<sm4::Sm4>(key)?,
        "kuznyechik-xts" => make_xts::<kuznyechik::Kuznyechik>(key)?,
        "belt-xts" => make_xts::<belt_block::BeltBlock>(key)?,
        "gift-128-xts" => make_xts::<gift_cipher::Gift128>(key)?,
        "serpent-128-xts" | "serpent-192-xts" | "serpent-256-xts" => {
            make_xts::<serpent::Serpent>(key)?
        }
        "twofish-128-xts" | "twofish-192-xts" | "twofish-256-xts" => {
            make_xts::<twofish::Twofish>(key)?
        }
        "cast6-128-xts" | "cast6-192-xts" | "cast6-256-xts" => make_xts::<cast6::Cast6>(key)?,
        "rc6-128-xts" => make_xts::<rc6::RC6<u32, cipher::consts::U20, cipher::consts::U16>>(key)?,
        "rc6-192-xts" => make_xts::<rc6::RC6<u32, cipher::consts::U20, cipher::consts::U24>>(key)?,
        "rc6-256-xts" => make_xts::<rc6::RC6<u32, cipher::consts::U20, cipher::consts::U32>>(key)?,
        other => {
            return Err(Error::unsupported(format!(
                "enc: cipher '{other}' is not available in this build"
            )));
        }
    };
    Ok(cipher)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_aliases_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for c in CIPHERS {
            assert!(
                seen.insert(c.name.to_ascii_lowercase()),
                "duplicate {}",
                c.name
            );
            for alias in c.aliases {
                assert!(
                    seen.insert(alias.to_ascii_lowercase()),
                    "duplicate alias {alias}"
                );
            }
            assert_eq!(find(c.name).unwrap().name, c.name);
            for alias in c.aliases {
                assert_eq!(find(alias).unwrap().name, c.name);
            }
        }
    }

    #[test]
    fn normalize_is_case_insensitive_and_rejects_unknown() {
        assert_eq!(normalize("AES-256-XTS").unwrap().name, "aes-256-xts");
        assert_eq!(normalize("aes256-xts").unwrap().name, "aes-256-xts");
        assert!(normalize("rot13").is_err());
        assert!(normalize("des-xts").is_err());
    }
}
