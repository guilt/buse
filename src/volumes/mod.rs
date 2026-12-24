//! Partition table readers, encrypted-volume unlockers and volume slicing.
//!
//! Volume parsers read metadata from a block device and expose child
//! [`BlockDevice`]s: partition slices (GPT, MBR with extended/logical
//! partitions, Apple Partition Map, BSD disklabel, Sun VTOC), Linux LVM2
//! linear logical volumes, Linux md RAID arrays, and decrypted LUKS /
//! BitLocker / Apple CoreStorage (FileVault 2) / VeraCrypt volumes.

mod apm;
mod disklabel;
mod disklabel64;
mod gpt;
mod lvm;
mod mbr;
mod md;
mod slice;
#[cfg(feature = "crypto")]
mod unlock;
#[cfg(feature = "crypto")]
pub(crate) use unlock::open_embedded_luks_payload;
#[cfg(feature = "crypto")]
mod veracrypt;
mod veracrypt_options;
mod vtoc;

pub use lvm::LvmDevice;
pub use md::MdDevice;
pub use slice::SliceDevice;
pub use veracrypt_options::{VeraCryptBackup, VeraCryptHidden, VeraCryptKdf, VeraCryptOptions};

use crate::block::BlockDevice;
use crate::error::{Error, Result};
use std::sync::Arc;

/// Supported on-disk partition table formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionScheme {
    Gpt,
    Mbr,
    Apm,
    Disklabel,
    Disklabel64,
    Vtoc,
}

impl PartitionScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            PartitionScheme::Gpt => "gpt",
            PartitionScheme::Mbr => "mbr",
            PartitionScheme::Apm => "apm",
            PartitionScheme::Disklabel => "disklabel",
            PartitionScheme::Disklabel64 => "disklabel64",
            PartitionScheme::Vtoc => "vtoc",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "gpt" => Some(PartitionScheme::Gpt),
            "mbr" | "msdos" | "dos" => Some(PartitionScheme::Mbr),
            "apm" | "apple" => Some(PartitionScheme::Apm),
            "disklabel" | "bsdlabel" | "bsd" => Some(PartitionScheme::Disklabel),
            "disklabel64" | "bsdlabel64" | "bsd64" => Some(PartitionScheme::Disklabel64),
            "vtoc" | "sun" => Some(PartitionScheme::Vtoc),
            _ => None,
        }
    }
}

/// One partition entry exposed as a slice of the parent device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    /// Scheme-specific partition number (MBR primaries 1-4, logicals 5+;
    /// GPT/APM/disklabel/VTOC 1-based entry numbers).
    pub index: usize,
    /// Byte offset from the start of the disk.
    pub start: u64,
    /// Length in bytes.
    pub len: u64,
    /// Raw type identifier (MBR hex, GPT/APM GUID/type string).
    pub type_id: String,
    /// Human-readable type name when known.
    pub type_name: Option<String>,
    /// Partition label/name when present.
    pub name: Option<String>,
    pub bootable: bool,
    /// Scheme-specific raw flags/attributes (GPT attributes, MBR status byte,
    /// APM status, Sun VTOC permission flags).
    pub flags: u64,
}

/// Parsed partition table metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionTable {
    pub scheme: PartitionScheme,
    pub sector_size: u32,
    pub disk_id: Option<String>,
    pub partitions: Vec<Partition>,
}

impl PartitionTable {
    pub fn find(&self, index: usize) -> Option<&Partition> {
        self.partitions.iter().find(|p| p.index == index)
    }
}

pub fn parse_gpt(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    gpt::parse(dev)
}

pub fn parse_mbr(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    mbr::parse(dev)
}

pub fn parse_apm(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    apm::parse(dev)
}

pub fn parse_disklabel(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    disklabel::parse(dev)
}

pub fn parse_disklabel64(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    disklabel64::parse(dev)
}

pub fn parse_vtoc(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    vtoc::parse(dev)
}

/// Auto-detect the partition table: GPT, BSD disklabel/disklabel64, Sun VTOC,
/// MBR, APM.
pub fn probe(dev: &dyn BlockDevice) -> Result<PartitionTable> {
    if let Some(table) = parse_gpt(dev)? {
        return Ok(table);
    }
    if let Some(table) = parse_disklabel(dev)? {
        return Ok(table);
    }
    if let Some(table) = parse_disklabel64(dev)? {
        return Ok(table);
    }
    if let Some(table) = parse_vtoc(dev)? {
        return Ok(table);
    }
    if let Some(table) = parse_mbr(dev)? {
        return Ok(table);
    }
    if let Some(table) = parse_apm(dev)? {
        return Ok(table);
    }
    Err(Error::invalid(
        "no supported partition table found (tried GPT, disklabel, VTOC, MBR and APM)",
    ))
}

/// Parse the requested scheme and return a bounded slice for partition `index`.
pub fn open_partition(
    dev: Arc<dyn BlockDevice>,
    scheme: PartitionScheme,
    index: usize,
) -> Result<SliceDevice> {
    let table = match scheme {
        PartitionScheme::Gpt => parse_gpt(&*dev)?,
        PartitionScheme::Mbr => parse_mbr(&*dev)?,
        PartitionScheme::Apm => parse_apm(&*dev)?,
        PartitionScheme::Disklabel => parse_disklabel(&*dev)?,
        PartitionScheme::Disklabel64 => parse_disklabel64(&*dev)?,
        PartitionScheme::Vtoc => parse_vtoc(&*dev)?,
    }
    .ok_or_else(|| {
        Error::invalid(format!(
            "{}: no {} partition table found",
            scheme.as_str(),
            scheme.as_str()
        ))
    })?;
    let part = table.find(index).ok_or_else(|| {
        let available: Vec<String> = table
            .partitions
            .iter()
            .map(|p| p.index.to_string())
            .collect();
        Error::invalid(format!(
            "{}: partition {index} not found (available: {})",
            scheme.as_str(),
            if available.is_empty() {
                "none".to_string()
            } else {
                available.join(", ")
            }
        ))
    })?;
    SliceDevice::new(dev, part.start, part.len)
}

/// Probe a device and return a bounded slice for partition `index`.
pub fn open_auto_partition(dev: Arc<dyn BlockDevice>, index: usize) -> Result<SliceDevice> {
    let table = probe(&*dev)?;
    let part = table.find(index).ok_or_else(|| {
        Error::invalid(format!(
            "partition {index} not found in {} table",
            table.scheme.as_str()
        ))
    })?;
    SliceDevice::new(dev, part.start, part.len)
}

/// Unlock a LUKS1/LUKS2 volume using a UTF-8 passphrase.
#[cfg(feature = "crypto")]
pub fn open_luks(
    dev: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
    unlock::open_luks(dev, key, read_only)
}

/// Unlock a LUKS1/LUKS2 volume with several UTF-8 passphrases, for active
/// LUKS2 re-encryption segments whose keyslots use different passphrases.
#[cfg(feature = "crypto")]
pub fn open_luks_multi(
    dev: Arc<dyn BlockDevice>,
    keys: &[&[u8]],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
    unlock::open_luks_multi(dev, keys, read_only)
}

/// Unlock a BitLocker volume using a password or 48-digit recovery password.
#[cfg(feature = "crypto")]
pub fn open_bitlocker(
    dev: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
    unlock::open_bitlocker(dev, key, read_only)
}

/// Unlock an Apple CoreStorage / FileVault 2 logical volume.
#[cfg(feature = "crypto")]
pub fn open_filevault(
    dev: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
    unlock::open_filevault(dev, key, read_only)
}

/// Unlock a VeraCrypt standard, hidden or system volume with default options
/// (PBKDF2 SHA-512/SHA-256, PIM 0, single XTS cipher, no keyfiles).
#[cfg(feature = "crypto")]
pub fn open_veracrypt(
    dev: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
    veracrypt::open(dev, key, read_only)
}

/// Unlock a VeraCrypt volume with explicit PIM, KDF, hidden-volume and
/// keyfile options.
#[cfg(feature = "crypto")]
pub fn open_veracrypt_with_options(
    dev: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
    options: &VeraCryptOptions,
) -> Result<Arc<dyn BlockDevice>> {
    veracrypt::open_with_options(dev, key, read_only, options)
}

pub(crate) fn le_u16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

pub(crate) fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

pub(crate) fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

pub(crate) fn be_u16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

pub(crate) fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

pub(crate) fn be_u64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}
