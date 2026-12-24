//! Self-contained native encrypted volume (`vault@`).
//!
//! `vault@<cipher>:<pass|mlkem768|x25519-mlkem768>:"<key-spec>":(member)`
//! wraps a backing device with an 8 KiB authenticated header followed by AEAD
//! sector records.
//!
//! Header prefix (64 bytes): magic, version, data cipher id, slot count.
//! Up to three 1280-byte key slots follow (unused bytes zero):
//!
//! * type 1 (`pass`): Argon2id-derived KEK (version 1 default params), salt,
//!   slot nonce, and the data key wrapped with the selected AEAD cipher.
//! * type 2 (`mlkem768`): an ML-KEM-768 encapsulation ciphertext; the shared
//!   secret from decapsulation wraps the data key with the selected AEAD.
//! * type 3 (`x25519-mlkem768`): hybrid slot storing an ML-KEM-768 ciphertext
//!   and ephemeral X25519 public key; HKDF-SHA256 combines both shared secrets.
//!   Its key-spec seed is 96 bytes: 64-byte ML-KEM seed || 32-byte X25519 secret.
//!
//! After the slots is a 4288-byte signature region holding an optional
//! ML-DSA-65 signature over the prefix and slot area (`buse vault sign` /
//! `vault verify`; adding/removing slots clears the signature).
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
use ml_dsa::{Keypair, Signer, Verifier};
use std::sync::Arc;
use zeroize::Zeroizing;

const HEADER_SIZE: usize = 8192;
const PREFIX_SIZE: usize = 64;
const SLOT_SIZE: usize = 1280;
const MAX_SLOTS: usize = 3;
const SIGNATURE_OFFSET: usize = PREFIX_SIZE + MAX_SLOTS * SLOT_SIZE;
const SIG_TYPE_OFFSET: usize = SIGNATURE_OFFSET;
const SIG_LEN_OFFSET: usize = SIGNATURE_OFFSET + 1;
const SIG_BYTES_OFFSET: usize = SIGNATURE_OFFSET + 8;
const SIG_TYPE_MLDSA65: u8 = 1;
const MLDSA65_SIGNATURE_MAX: usize = 4096;
const MAGIC: &[u8; 8] = b"BUSEVLT1";
const VERSION: u8 = 1;
const SIGNATURE_DOMAIN: &[u8] = b"buse vault ml-dsa-65 signature v1\0";
const SLOT_TYPE: usize = 0;
const SLOT_NONCE: usize = 1;
const SLOT_NONCE_LEN: usize = 12;
const SLOT_WRAPPED: usize = 13;
const SLOT_WRAPPED_LEN: usize = 32 + 16;
const SLOT_PARAMS: usize = 61;
const SLOT_TYPE_PASS: u8 = 1;
const SLOT_TYPE_MLKEM768: u8 = 2;
const SLOT_TYPE_HYBRID: u8 = 3;
const KDF_ARGON2ID: u8 = 1;
const SLOT_PASS_SALT: usize = 62;
const SLOT_PASS_SALT_LEN: usize = 16;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const HYBRID_X25519_OFFSET: usize = SLOT_PARAMS + MLKEM768_CIPHERTEXT_LEN;
const HYBRID_X25519_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Passphrase,
    MlKem768,
    HybridX25519MlKem768,
}

impl KeyKind {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "pass" => Ok(Self::Passphrase),
            "mlkem768" => Ok(Self::MlKem768),
            "x25519-mlkem768" => Ok(Self::HybridX25519MlKem768),
            other => Err(Error::invalid(format!(
                "vault: unknown key kind '{other}' (use pass, mlkem768 or x25519-mlkem768)"
            ))),
        }
    }

    fn slot_type(self) -> u8 {
        match self {
            Self::Passphrase => SLOT_TYPE_PASS,
            Self::MlKem768 => SLOT_TYPE_MLKEM768,
            Self::HybridX25519MlKem768 => SLOT_TYPE_HYBRID,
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
    // Byte 10 is the mutable slot count; the rest of the prefix is stable.
    aad.extend_from_slice(&prefix[..10]);
    aad.extend_from_slice(&prefix[11..PREFIX_SIZE]);
    aad.push(slot_index as u8);
    aad.push(slot[SLOT_TYPE]);
    aad.extend_from_slice(&slot[SLOT_PARAMS..]);
    aad
}

fn hybrid_kek(mlkem_shared: &[u8], x25519_shared: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let hkdf = Hkdf::<Sha256>::new(Some(b"buse vault hybrid x25519-mlkem768 v1"), x25519_shared);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(mlkem_shared, &mut *key)
        .map_err(|_| Error::invalid("vault: hybrid key derivation failed"))?;
    Ok(key)
}

fn x25519_secret(bytes: &[u8], offset: usize) -> Result<x25519_dalek::StaticSecret> {
    let raw: [u8; 32] = bytes
        .get(offset..offset + 32)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| {
            Error::invalid("vault: x25519-mlkem768 requires 96 bytes (64 ML-KEM + 32 X25519)")
        })?;
    Ok(x25519_dalek::StaticSecret::from(raw))
}

fn create_slot(
    cipher: &aead::AeadInfo,
    prefix: &[u8; PREFIX_SIZE],
    slot_index: usize,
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
        KeyKind::HybridX25519MlKem768 => {
            if key_material.len() != 96 {
                return Err(Error::invalid(
                    "vault: x25519-mlkem768 requires 96 bytes (64 ML-KEM + 32 X25519)",
                ));
            }
            let dk = mlkem_decapsulation_key(&key_material[..64])?;
            use ml_kem::kem::Encapsulate;
            let (ciphertext, ml_shared) = dk.encapsulation_key().encapsulate();
            let bytes = ciphertext.as_slice();
            if bytes.len() != MLKEM768_CIPHERTEXT_LEN {
                return Err(Error::invalid(
                    "vault: unexpected ML-KEM-768 ciphertext size",
                ));
            }
            slot[SLOT_PARAMS..SLOT_PARAMS + MLKEM768_CIPHERTEXT_LEN].copy_from_slice(bytes);
            let recipient = x25519_secret(key_material, 64)?;
            let recipient_public = x25519_dalek::PublicKey::from(&recipient);
            let ephemeral = x25519_dalek::StaticSecret::from(random_bytes::<32>()?);
            let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral);
            let x_shared = ephemeral.diffie_hellman(&recipient_public);
            slot[HYBRID_X25519_OFFSET..HYBRID_X25519_OFFSET + HYBRID_X25519_LEN]
                .copy_from_slice(ephemeral_public.as_bytes());
            hybrid_kek(ml_shared.as_slice(), x_shared.as_bytes())?
        }
    };
    let aad = slot_aad(prefix, slot_index, &slot);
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
        KeyKind::HybridX25519MlKem768 => {
            if key_material.len() != 96 {
                return None;
            }
            let dk = mlkem_decapsulation_key(&key_material[..64]).ok()?;
            use ml_kem::kem::Decapsulate;
            let ct = &slot[SLOT_PARAMS..SLOT_PARAMS + MLKEM768_CIPHERTEXT_LEN];
            let ml_shared = dk.decapsulate_slice(ct).ok()?;
            let recipient = x25519_secret(key_material, 64).ok()?;
            let eph_bytes: [u8; 32] = slot
                [HYBRID_X25519_OFFSET..HYBRID_X25519_OFFSET + HYBRID_X25519_LEN]
                .try_into()
                .ok()?;
            let ephemeral_public = x25519_dalek::PublicKey::from(eph_bytes);
            let x_shared = recipient.diffie_hellman(&ephemeral_public);
            hybrid_kek(ml_shared.as_slice(), x_shared.as_bytes()).ok()?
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

/// Validate a raw vault header blob (magic, version, cipher id and slot count).
pub fn validate_vault_header(header: &[u8]) -> Result<()> {
    if header.len() != HEADER_SIZE {
        return Err(Error::invalid(format!(
            "vault: header must be exactly {HEADER_SIZE} bytes (got {})",
            header.len()
        )));
    }
    if &header[..8] != MAGIC {
        return Err(Error::invalid("vault: bad header magic"));
    }
    if header[8] != VERSION {
        return Err(Error::unsupported(format!(
            "vault: unsupported header version {}",
            header[8]
        )));
    }
    cipher_name(header[9])?;
    let slot_count = usize::from(header[10]);
    if slot_count == 0 || slot_count > MAX_SLOTS {
        return Err(Error::invalid(format!(
            "vault: invalid header slot count {slot_count}"
        )));
    }
    Ok(())
}

/// Native encrypted volume with an authenticated header and key slot.
pub struct Vault {
    member: Arc<dyn BlockDevice>,
    data: Aead,
    data_key: Zeroizing<[u8; 32]>,
    cipher_id: u8,
    slot_index: usize,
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
                    "vault: backing device size {} is too small for an 8 KiB header and one data record",
                    member.size()
                ))
            })?;
        let data_bytes =
            (data_bytes / aead::AEAD_RECORD_SIZE as u64) * aead::AEAD_RECORD_SIZE as u64;
        let mut header = vec![0u8; HEADER_SIZE];
        member.read_at(0, &mut header)?;
        let (data_key, slot_index) = if header.iter().all(|&b| b == 0) {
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
            let slot = create_slot(info, &prefix, 0, key_kind, key_material, &data_key)?;
            header[..PREFIX_SIZE].copy_from_slice(&prefix);
            header[PREFIX_SIZE..PREFIX_SIZE + SLOT_SIZE].copy_from_slice(&slot);
            member.write_at(0, &header)?;
            member.flush()?;
            (data_key, 0)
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
                    found = Some((key, index));
                    break;
                }
            }
            found
                .ok_or_else(|| Error::invalid("vault: wrong passphrase/key or corrupted header"))?
        };
        let slice = SliceDevice::new(Arc::clone(&member), HEADER_SIZE as u64, data_bytes)?;
        let data = Aead::new(Arc::new(slice), info.name, &*data_key)?;
        Ok(Self {
            member,
            data,
            data_key,
            cipher_id: expected_cipher,
            slot_index,
        })
    }

    /// Return the raw 8 KiB header (including slots and signature region).
    pub fn export_header(&self) -> Result<Vec<u8>> {
        self.header()
    }

    fn header(&self) -> Result<Vec<u8>> {
        let mut header = vec![0u8; HEADER_SIZE];
        self.member.read_at(0, &mut header)?;
        if &header[..8] != MAGIC || header[8] != VERSION {
            return Err(Error::invalid("vault: bad header magic/version"));
        }
        if header[9] != self.cipher_id {
            return Err(Error::invalid("vault: header cipher changed"));
        }
        let slot_count = usize::from(header[10]);
        if slot_count == 0 || slot_count > MAX_SLOTS {
            return Err(Error::invalid(format!(
                "vault: invalid header slot count {slot_count}"
            )));
        }
        Ok(header)
    }

    /// Add a key slot for a new `pass`, `mlkem768` or `x25519-mlkem768` key.
    /// Returns the allocated slot index.
    pub fn add_slot(&self, key_kind: &str, key_material: &[u8]) -> Result<usize> {
        if self.data.read_only() {
            return Err(Error::ReadOnly);
        }
        let key_kind = KeyKind::parse(key_kind)?;
        let cipher = aead::normalize(cipher_name(self.cipher_id)?)?;
        let mut header = self.header()?;
        let slot_index = (0..MAX_SLOTS)
            .find(|&index| header[PREFIX_SIZE + index * SLOT_SIZE + SLOT_TYPE] == 0)
            .ok_or_else(|| Error::invalid("vault: no free key slot"))?;
        let prefix: [u8; PREFIX_SIZE] =
            header[..PREFIX_SIZE].try_into().expect("fixed prefix size");
        let slot = create_slot(
            cipher,
            &prefix,
            slot_index,
            key_kind,
            key_material,
            &self.data_key,
        )?;
        let start = PREFIX_SIZE + slot_index * SLOT_SIZE;
        header[start..start + SLOT_SIZE].copy_from_slice(&slot);
        header[10] = header[10].max((slot_index + 1) as u8);
        header[SIGNATURE_OFFSET..].fill(0);
        self.member.write_at(0, &header)?;
        self.member.flush()?;
        Ok(slot_index)
    }

    /// Remove the slot selected when this vault was opened, refusing to
    /// remove the last remaining slot.
    pub fn remove_current_slot(&self) -> Result<()> {
        if self.data.read_only() {
            return Err(Error::ReadOnly);
        }
        let mut header = self.header()?;
        let active = (0..MAX_SLOTS)
            .filter(|&index| header[PREFIX_SIZE + index * SLOT_SIZE + SLOT_TYPE] != 0)
            .count();
        if active <= 1 {
            return Err(Error::invalid(
                "vault: refusing to remove the last key slot",
            ));
        }
        let start = PREFIX_SIZE + self.slot_index * SLOT_SIZE;
        if header[start + SLOT_TYPE] == 0 {
            return Err(Error::invalid("vault: current key slot is already empty"));
        }
        header[start..start + SLOT_SIZE].fill(0);
        let max_active = (0..MAX_SLOTS)
            .filter(|&index| header[PREFIX_SIZE + index * SLOT_SIZE + SLOT_TYPE] != 0)
            .map(|index| index + 1)
            .max()
            .unwrap_or(1);
        header[10] = max_active as u8;
        header[SIGNATURE_OFFSET..].fill(0);
        self.member.write_at(0, &header)?;
        self.member.flush()
    }

    /// Sign the header prefix and key-slot area with ML-DSA-65 using a
    /// 32-byte signing-key seed, storing the signature field in the header.
    pub fn sign_header(&self, seed: &[u8]) -> Result<()> {
        if self.data.read_only() {
            return Err(Error::ReadOnly);
        }
        let seed_bytes: [u8; 32] = seed
            .try_into()
            .map_err(|_| Error::invalid("vault: ML-DSA-65 signing key must be 32 bytes"))?;
        let mut dsa_seed = ml_dsa::Seed::default();
        dsa_seed.copy_from_slice(&seed_bytes);
        let signing_key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&dsa_seed);
        let mut message = SIGNATURE_DOMAIN.to_vec();
        let mut header = self.header()?;
        message.extend_from_slice(&header[..SIGNATURE_OFFSET]);
        let signature = signing_key.sign(&message);
        let encoded = signature.encode();
        let sig_bytes = encoded.as_slice();
        if sig_bytes.len() > MLDSA65_SIGNATURE_MAX
            || SIG_BYTES_OFFSET + sig_bytes.len() > HEADER_SIZE
        {
            return Err(Error::invalid(
                "vault: ML-DSA-65 signature does not fit header",
            ));
        }
        header[SIGNATURE_OFFSET..].fill(0);
        header[SIG_TYPE_OFFSET] = SIG_TYPE_MLDSA65;
        header[SIG_LEN_OFFSET..SIG_LEN_OFFSET + 4]
            .copy_from_slice(&(sig_bytes.len() as u32).to_le_bytes());
        header[SIG_BYTES_OFFSET..SIG_BYTES_OFFSET + sig_bytes.len()].copy_from_slice(sig_bytes);
        self.member.write_at(0, &header)?;
        self.member.flush()
    }

    /// Verify the header's ML-DSA-65 signature. `key_material` is a 32-byte
    /// signing seed (its public key is derived) or a 1952-byte encoded
    /// ML-DSA-65 verifying key.
    pub fn verify_signature(&self, key_material: &[u8]) -> Result<()> {
        let header = self.header()?;
        if header[SIG_TYPE_OFFSET] != SIG_TYPE_MLDSA65 {
            return Err(Error::invalid(
                "vault: no ML-DSA-65 header signature present",
            ));
        }
        let sig_len = u32::from_le_bytes(
            header[SIG_LEN_OFFSET..SIG_LEN_OFFSET + 4]
                .try_into()
                .expect("fixed slice"),
        ) as usize;
        if sig_len == 0 || SIG_BYTES_OFFSET + sig_len > HEADER_SIZE {
            return Err(Error::invalid("vault: malformed signature length"));
        }
        let signature = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(
            &header[SIG_BYTES_OFFSET..SIG_BYTES_OFFSET + sig_len],
        )
        .map_err(|_| Error::invalid("vault: malformed ML-DSA-65 signature"))?;
        let verifying_key = if key_material.len() == 32 {
            let mut dsa_seed = ml_dsa::Seed::default();
            dsa_seed.copy_from_slice(key_material);
            ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&dsa_seed).verifying_key()
        } else {
            use ml_dsa::KeyInit;
            ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::new_from_slice(key_material)
                .map_err(|_| Error::invalid("vault: invalid ML-DSA-65 verifying key"))?
        };
        let mut message = SIGNATURE_DOMAIN.to_vec();
        message.extend_from_slice(&header[..SIGNATURE_OFFSET]);
        if verifying_key.verify(&message, &signature).is_err() {
            return Err(Error::invalid(
                "vault: ML-DSA-65 header signature verification failed",
            ));
        }
        Ok(())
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

    fn add_key_slot(&self, kind: &str, key_material: &[u8]) -> Result<()> {
        self.add_slot(kind, key_material).map(|_| ())
    }

    fn remove_key_slot(&self) -> Result<()> {
        self.remove_current_slot()
    }

    fn sign_header(&self, key_material: &[u8]) -> Result<()> {
        self.sign_header(key_material)
    }

    fn verify_signature(&self, key_material: &[u8]) -> Result<()> {
        self.verify_signature(key_material)
    }

    fn vault_header(&self) -> Result<Vec<u8>> {
        self.export_header()
    }
}
