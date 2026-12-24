//! Self-contained native encrypted volume (`vault@`).
//!
//! `vault@<cipher>:<pass|mlkem768>:"<key-spec>":(member)` wraps a backing
//! device with a 4 KiB authenticated header followed by AEAD sector records.
//!
//! Header prefix (64 bytes): magic, version, data cipher id, slot count.
//! Up to three 1280-byte key slots follow (unused bytes zero):
//!
//! * type 1 (`pass`): Argon2id-derived KEK (version 1 default params), salt,
//!   slot nonce, and the data key wrapped with the selected AEAD cipher.
//! * type 2 (`mlkem768`): an ML-KEM-768 encapsulation ciphertext; the shared
//!   secret from decapsulation wraps the data key with the selected AEAD.
//!
//! The slot's wrapped data key authenticates the prefix, slot type and slot
//! parameters as AAD, so a wrong key/passphrase or header tampering is
//! rejected. The data area after the header is exactly the [`Aead`] record
//! layout (`540` bytes per `512`-byte logical sector); run `buse init` to
//! authenticate zero plaintext before reading, as with `aead@`.

use super::aead::Aead;
use crate::aead;
use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use crate::volumes::SliceDevice;
use std::sync::Arc;
use zeroize::Zeroizing;

const HEADER_SIZE: usize = 4096;
const PREFIX_SIZE: usize = 64;
const SLOT_SIZE: usize = 1280;
const MAX_SLOTS: usize = 3;
const MAGIC: &[u8; 8] = b"BUSEVLT1";
const VERSION: u8 = 1;
const SLOT_TYPE: usize = 0;
const SLOT_NONCE: usize = 1;
const SLOT_NONCE_LEN: usize = 12;
const SLOT_WRAPPED: usize = 13;
const SLOT_WRAPPED_LEN: usize = 32 + 16;
const SLOT_PARAMS: usize = 61;
const SLOT_TYPE_PASS: u8 = 1;
const SLOT_TYPE_MLKEM768: u8 = 2;
const KDF_ARGON2ID: u8 = 1;
const SLOT_PASS_SALT: usize = 62;
const SLOT_PASS_SALT_LEN: usize = 16;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Passphrase,
    MlKem768,
}

impl KeyKind {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "pass" => Ok(Self::Passphrase),
            "mlkem768" => Ok(Self::MlKem768),
            other => Err(Error::invalid(format!(
                "vault: unknown key kind '{other}' (use pass or mlkem768)"
            ))),
        }
    }

    fn slot_type(self) -> u8 {
        match self {
            Self::Passphrase => SLOT_TYPE_PASS,
            Self::MlKem768 => SLOT_TYPE_MLKEM768,
        }
    }
}

fn cipher_id(name: &str) -> Result<u8> {
    match name {
        "aes-256-gcm" => Ok(1),
        "chacha20-poly1305" => Ok(2),
        other => Err(Error::invalid(format!(
            "vault: unsupported data cipher '{other}'"
        ))),
    }
}

fn cipher_name(id: u8) -> Result<&'static str> {
    match id {
        1 => Ok("aes-256-gcm"),
        2 => Ok("chacha20-poly1305"),
        other => Err(Error::unsupported(format!(
            "vault: unsupported header cipher id {other}"
        ))),
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| Error::invalid(format!("vault: OS randomness unavailable: {e}")))?;
    Ok(bytes)
}

fn derive_passphrase_kek(passphrase: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    let argon = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::DEFAULT,
    );
    argon
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(|e| Error::invalid(format!("vault: Argon2id failed: {e}")))?;
    Ok(key)
}

fn mlkem_decapsulation_key(seed_bytes: &[u8]) -> Result<ml_kem::ml_kem_768::DecapsulationKey> {
    let seed_bytes: [u8; 64] = seed_bytes
        .try_into()
        .map_err(|_| Error::invalid("vault: mlkem768 requires a 64-byte decapsulation-key seed"))?;
    let mut seed = ml_kem::Seed::default();
    seed.copy_from_slice(&seed_bytes);
    Ok(ml_kem::ml_kem_768::DecapsulationKey::from_seed(seed))
}

fn slot_aad(prefix: &[u8], slot_index: usize, slot: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PREFIX_SIZE + 2 + (SLOT_SIZE - SLOT_PARAMS));
    aad.extend_from_slice(&prefix[..PREFIX_SIZE]);
    aad.push(slot_index as u8);
    aad.push(slot[SLOT_TYPE]);
    aad.extend_from_slice(&slot[SLOT_PARAMS..]);
    aad
}

fn create_slot(
    cipher: &aead::AeadInfo,
    prefix: &[u8; PREFIX_SIZE],
    key_kind: KeyKind,
    key_material: &[u8],
    data_key: &[u8; 32],
) -> Result<[u8; SLOT_SIZE]> {
    let mut slot = [0u8; SLOT_SIZE];
    slot[SLOT_TYPE] = key_kind.slot_type();
    let nonce = random_bytes::<SLOT_NONCE_LEN>()?;
    slot[SLOT_NONCE..SLOT_NONCE + SLOT_NONCE_LEN].copy_from_slice(&nonce);
    let kek: Zeroizing<[u8; 32]> = match key_kind {
        KeyKind::Passphrase => {
            let salt = random_bytes::<SLOT_PASS_SALT_LEN>()?;
            slot[SLOT_PASS_SALT..SLOT_PASS_SALT + SLOT_PASS_SALT_LEN].copy_from_slice(&salt);
            slot[SLOT_PARAMS] = KDF_ARGON2ID;
            derive_passphrase_kek(key_material, &salt)?
        }
        KeyKind::MlKem768 => {
            let dk = mlkem_decapsulation_key(key_material)?;
            use ml_kem::kem::Encapsulate;
            let (ciphertext, shared) = dk.encapsulation_key().encapsulate();
            let bytes = ciphertext.as_slice();
            if bytes.len() != MLKEM768_CIPHERTEXT_LEN {
                return Err(Error::invalid(
                    "vault: unexpected ML-KEM-768 ciphertext size",
                ));
            }
            slot[SLOT_PARAMS..SLOT_PARAMS + MLKEM768_CIPHERTEXT_LEN].copy_from_slice(bytes);
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(shared.as_slice());
            key
        }
    };
    let aad = slot_aad(prefix, 0, &slot);
    let cipher_obj = aead::build(cipher, &*kek)?;
    let wrapped = cipher_obj.seal(&nonce, &aad, data_key)?;
    if wrapped.len() != SLOT_WRAPPED_LEN {
        return Err(Error::invalid("vault: unexpected wrapped-key length"));
    }
    slot[SLOT_WRAPPED..SLOT_WRAPPED + SLOT_WRAPPED_LEN].copy_from_slice(&wrapped);
    Ok(slot)
}

fn open_slot_key(
    cipher: &aead::AeadInfo,
    prefix: &[u8],
    slot_index: usize,
    slot: &[u8],
    key_kind: KeyKind,
    key_material: &[u8],
) -> Option<Zeroizing<[u8; 32]>> {
    if slot[SLOT_TYPE] != key_kind.slot_type() {
        return None;
    }
    let kek = match key_kind {
        KeyKind::Passphrase => {
            if slot[SLOT_PARAMS] != KDF_ARGON2ID {
                return None;
            }
            let salt = &slot[SLOT_PASS_SALT..SLOT_PASS_SALT + SLOT_PASS_SALT_LEN];
            derive_passphrase_kek(key_material, salt).ok()?
        }
        KeyKind::MlKem768 => {
            let dk = mlkem_decapsulation_key(key_material).ok()?;
            use ml_kem::kem::Decapsulate;
            let ct = &slot[SLOT_PARAMS..SLOT_PARAMS + MLKEM768_CIPHERTEXT_LEN];
            let shared = dk.decapsulate_slice(ct).ok()?;
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(shared.as_slice());
            key
        }
    };
    let nonce = &slot[SLOT_NONCE..SLOT_NONCE + SLOT_NONCE_LEN];
    let wrapped = &slot[SLOT_WRAPPED..SLOT_WRAPPED + SLOT_WRAPPED_LEN];
    let aad = slot_aad(prefix, slot_index, slot);
    let cipher_obj = aead::build(cipher, &*kek).ok()?;
    let plain = cipher_obj.open(nonce, &aad, wrapped).ok()?;
    if plain.len() != 32 {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&plain);
    Some(key)
}

/// Native encrypted volume with an authenticated header and key slot.
pub struct Vault {
    data: Aead,
}

impl Vault {
    /// Open an existing vault with `key_material`, or format a fresh all-zero
    /// writable member with a single key slot.
    pub fn new(
        member: Arc<dyn BlockDevice>,
        cipher: &str,
        key_kind: &str,
        key_material: &[u8],
    ) -> Result<Self> {
        let info = aead::normalize(cipher)?;
        let expected_cipher = cipher_id(info.name)?;
        let key_kind = KeyKind::parse(key_kind)?;
        let data_bytes = member
            .size()
            .checked_sub(HEADER_SIZE as u64)
            .filter(|&bytes| bytes >= aead::AEAD_RECORD_SIZE as u64)
            .ok_or_else(|| {
                Error::invalid(format!(
                    "vault: backing device size {} is too small for a 4 KiB header and one data record",
                    member.size()
                ))
            })?;
        let data_bytes =
            (data_bytes / aead::AEAD_RECORD_SIZE as u64) * aead::AEAD_RECORD_SIZE as u64;
        let mut header = vec![0u8; HEADER_SIZE];
        member.read_at(0, &mut header)?;
        let data_key = if header.iter().all(|&b| b == 0) {
            if member.read_only() {
                return Err(Error::invalid(
                    "vault: backing store is unformatted; initialize it with a writable open or `buse init`",
                ));
            }
            let data_key = Zeroizing::new(random_bytes::<32>()?);
            let mut prefix = [0u8; PREFIX_SIZE];
            prefix[..8].copy_from_slice(MAGIC);
            prefix[8] = VERSION;
            prefix[9] = expected_cipher;
            prefix[10] = 1;
            let slot = create_slot(info, &prefix, key_kind, key_material, &data_key)?;
            header[..PREFIX_SIZE].copy_from_slice(&prefix);
            header[PREFIX_SIZE..PREFIX_SIZE + SLOT_SIZE].copy_from_slice(&slot);
            member.write_at(0, &header)?;
            member.flush()?;
            data_key
        } else {
            if &header[..8] != MAGIC {
                return Err(Error::invalid("vault: bad header magic"));
            }
            if header[8] != VERSION {
                return Err(Error::unsupported(format!(
                    "vault: unsupported header version {}",
                    header[8]
                )));
            }
            let header_cipher = cipher_name(header[9])?;
            if header[9] != expected_cipher {
                return Err(Error::invalid(format!(
                    "vault: header uses {header_cipher}, but spec requested {}",
                    info.name
                )));
            }
            let slot_count = usize::from(header[10]);
            if slot_count == 0 || slot_count > MAX_SLOTS {
                return Err(Error::invalid(format!(
                    "vault: invalid header slot count {slot_count}"
                )));
            }
            let mut found = None;
            for index in 0..slot_count {
                let start = PREFIX_SIZE + index * SLOT_SIZE;
                let slot = &header[start..start + SLOT_SIZE];
                if let Some(key) = open_slot_key(
                    info,
                    &header[..PREFIX_SIZE],
                    index,
                    slot,
                    key_kind,
                    key_material,
                ) {
                    found = Some(key);
                    break;
                }
            }
            found
                .ok_or_else(|| Error::invalid("vault: wrong passphrase/key or corrupted header"))?
        };
        let slice = SliceDevice::new(member, HEADER_SIZE as u64, data_bytes)?;
        let data = Aead::new(Arc::new(slice), info.name, &*data_key)?;
        Ok(Self { data })
    }
}

impl BlockDevice for Vault {
    fn size(&self) -> u64 {
        self.data.size()
    }

    fn block_size(&self) -> u32 {
        self.data.block_size()
    }

    fn read_only(&self) -> bool {
        self.data.read_only()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.data.read_at(offset, buf)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.data.write_at(offset, buf)
    }

    fn flush(&self) -> Result<()> {
        self.data.flush()
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        check_bounds(self.size(), offset, len)?;
        self.data.discard(offset, len)
    }

    fn initialize(&self) -> Result<()> {
        self.data.initialize()
    }
}
