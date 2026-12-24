//! Authenticated cipher registry and per-sector record layout for `aead@`.
//!
//! `aead@<cipher>:<key-spec>:(member)` wraps a fixed-newstyle record stream:
//! each 512-byte logical sector is stored on the member as
//! `nonce[12] || ciphertext[512] || tag[16]` (540 bytes). A fresh random
//! nonce is generated for every encrypted write, and the sector index is
//! authenticated as associated data, binding ciphertext to its location.

use crate::ciphers::{AuditStatus, HardwareSupport};
use crate::error::{Error, Result};

/// Plaintext bytes per authenticated record (one logical sector).
pub const AEAD_SECTOR_SIZE: usize = 512;
/// Nonce bytes prepended to each record.
pub const AEAD_NONCE_LEN: usize = 12;
/// Authentication tag bytes appended by the cipher.
pub const AEAD_TAG_LEN: usize = 16;
/// Physical bytes consumed on the member per logical sector.
pub const AEAD_RECORD_SIZE: usize = AEAD_SECTOR_SIZE + AEAD_NONCE_LEN + AEAD_TAG_LEN;

/// Static metadata for one authenticated cipher (`aead@`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadInfo {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub key_len: usize,
    pub audit: AuditStatus,
    pub hardware: HardwareSupport,
}

impl AeadInfo {
    pub fn available(&self) -> bool {
        cfg!(feature = "crypto")
    }
}

use AuditStatus::Audited;
use HardwareSupport::Runtime;

/// Registered AEAD ciphers. Both use 256-bit keys, 96-bit nonces and 128-bit
/// tags, so the record layout is identical.
pub const AEAD_CIPHERS: &[AeadInfo] = &[
    AeadInfo {
        name: "aes-256-gcm",
        aliases: &["aes256-gcm"],
        key_len: 32,
        audit: Audited,
        hardware: Runtime,
    },
    AeadInfo {
        name: "chacha20-poly1305",
        aliases: &["chacha20poly1305"],
        key_len: 32,
        audit: Audited,
        hardware: Runtime,
    },
];

/// Find an AEAD cipher by canonical name or alias (case-insensitive).
pub fn find(name: &str) -> Option<&'static AeadInfo> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    AEAD_CIPHERS.iter().find(|c| {
        c.name.eq_ignore_ascii_case(name) || c.aliases.iter().any(|a| a.eq_ignore_ascii_case(name))
    })
}

/// Validate and canonicalize an AEAD cipher name.
pub fn normalize(name: &str) -> Result<&'static AeadInfo> {
    find(name).ok_or_else(|| {
        Error::invalid(format!(
            "aead: unknown cipher '{}' (use aes-256-gcm or chacha20-poly1305)",
            name.trim().to_ascii_lowercase()
        ))
    })
}

/// Authenticated cipher abstraction used by the `aead@` driver.
#[cfg(feature = "crypto")]
pub trait AeadCipher: Send + Sync {
    /// Encrypt `plaintext` with `nonce` and `aad`, returning ciphertext || tag.
    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>>;
    /// Verify and decrypt ciphertext || tag with `nonce` and `aad`.
    fn open(&self, nonce: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>>;
}

#[cfg(feature = "crypto")]
struct AesGcm(aes_gcm::Aes256Gcm);

#[cfg(feature = "crypto")]
impl AeadCipher for AesGcm {
    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::{Aead, Payload};
        let bytes: [u8; AEAD_NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| Error::invalid("aead: invalid nonce length"))?;
        let nonce = aes_gcm::aead::Nonce::<aes_gcm::Aes256Gcm>::from(bytes);
        self.0
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::invalid("aead: encryption failed"))
    }

    fn open(&self, nonce: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::{Aead, Payload};
        let bytes: [u8; AEAD_NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| Error::invalid("aead: invalid nonce length"))?;
        let nonce = aes_gcm::aead::Nonce::<aes_gcm::Aes256Gcm>::from(bytes);
        self.0
            .decrypt(&nonce, Payload { msg: sealed, aad })
            .map_err(|_| Error::invalid("aead: authentication failed"))
    }
}

#[cfg(feature = "crypto")]
struct ChaCha20Poly1305(chacha20poly1305::ChaCha20Poly1305);

#[cfg(feature = "crypto")]
impl AeadCipher for ChaCha20Poly1305 {
    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, Payload};
        let bytes: [u8; AEAD_NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| Error::invalid("aead: invalid nonce length"))?;
        let nonce =
            chacha20poly1305::aead::Nonce::<chacha20poly1305::ChaCha20Poly1305>::from(bytes);
        self.0
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::invalid("aead: encryption failed"))
    }

    fn open(&self, nonce: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, Payload};
        let bytes: [u8; AEAD_NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| Error::invalid("aead: invalid nonce length"))?;
        let nonce =
            chacha20poly1305::aead::Nonce::<chacha20poly1305::ChaCha20Poly1305>::from(bytes);
        self.0
            .decrypt(&nonce, Payload { msg: sealed, aad })
            .map_err(|_| Error::invalid("aead: authentication failed"))
    }
}

/// Construct an authenticated cipher by registry entry, checking key length.
#[cfg(feature = "crypto")]
pub fn build(info: &AeadInfo, key: &[u8]) -> Result<Box<dyn AeadCipher>> {
    if key.len() != info.key_len {
        return Err(Error::invalid(format!(
            "aead: {} requires a {}-byte key (got {} bytes)",
            info.name,
            info.key_len,
            key.len()
        )));
    }
    use aes_gcm::aead::KeyInit;
    let cipher: Box<dyn AeadCipher> = match info.name {
        "aes-256-gcm" => Box::new(AesGcm(
            aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|_| Error::invalid("aead: invalid AES-GCM key length"))?,
        )),
        "chacha20-poly1305" => Box::new(ChaCha20Poly1305(
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| Error::invalid("aead: invalid ChaCha20-Poly1305 key length"))?,
        )),
        other => {
            return Err(Error::unsupported(format!(
                "aead: cipher '{other}' is not available in this build"
            )))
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
        for c in AEAD_CIPHERS {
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
        assert_eq!(normalize("AES-256-GCM").unwrap().name, "aes-256-gcm");
        assert_eq!(normalize("aes256-gcm").unwrap().name, "aes-256-gcm");
        assert_eq!(
            normalize("ChaCha20Poly1305").unwrap().name,
            "chacha20-poly1305"
        );
        assert!(normalize("aes-256-xts").is_err());
        assert!(normalize("rot13").is_err());
    }

    #[cfg(feature = "crypto")]
    #[test]
    fn seal_open_binds_aad_and_rejects_tampering() {
        let key = [0x5au8; 32];
        for info in AEAD_CIPHERS {
            let cipher = build(info, &key).unwrap();
            let sealed = cipher.seal(&[7u8; 12], b"aad", b"payload").unwrap();
            assert_eq!(sealed.len(), 7 + AEAD_TAG_LEN);
            assert_eq!(
                cipher.open(&[7u8; 12], b"aad", &sealed).unwrap(),
                b"payload"
            );
            assert!(cipher.open(&[7u8; 12], b"other", &sealed).is_err());
            let mut bad = sealed.clone();
            bad[0] ^= 1;
            assert!(cipher.open(&[7u8; 12], b"aad", &bad).is_err());
        }
    }
}
