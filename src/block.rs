use crate::error::{Error, Result};
use std::path::Path;

/// Standard sector size in bytes.
pub const SECTOR_SIZE: u64 = 512;

/// A userspace block device: a fixed-size, randomly addressable byte store.
///
/// Implementations must be thread-safe (`Send + Sync`) because the NBD server
/// may service multiple connections concurrently.
pub trait BlockDevice: Send + Sync {
    /// Size of the device in bytes.
    fn size(&self) -> u64;

    /// Logical block size in bytes (default 512).
    fn block_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    /// Whether writes should be rejected.
    fn read_only(&self) -> bool {
        false
    }

    /// Read exactly `buf.len()` bytes starting at `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;

    /// Write all bytes in `buf` starting at `offset`.
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()>;

    /// Flush any buffered writes to stable storage.
    fn flush(&self) -> Result<()> {
        Ok(())
    }

    /// Hint that a range is no longer needed. Advisory; may be a no-op.
    fn discard(&self, _offset: u64, _len: u64) -> Result<()> {
        Ok(())
    }

    /// Change the backing store size. Only implemented by growable stores
    /// (raw files, memory); container formats use this to allocate blocks.
    fn resize(&self, _new_size: u64) -> Result<()> {
        Err(Error::unsupported(
            "resize is not supported by this block device",
        ))
    }

    /// Filesystem path of the underlying raw image, when this device is a
    /// file-backed leaf. Container formats use this to resolve relative
    /// backing/parent paths.
    fn path(&self) -> Option<&Path> {
        None
    }

    /// Initialize driver-owned metadata or authenticated records on a
    /// writable device. Default: no-op. Used by `buse init`.
    fn initialize(&self) -> Result<()> {
        Ok(())
    }

    /// Add a key slot to a native `vault@` device (opened with an existing
    /// key). Default: unsupported.
    fn add_key_slot(&self, _kind: &str, _key_material: &[u8]) -> Result<()> {
        Err(Error::unsupported(
            "key slots are not supported by this block device",
        ))
    }

    /// Remove the key slot matched when opening a native `vault@` device.
    /// Default: unsupported.
    fn remove_key_slot(&self) -> Result<()> {
        Err(Error::unsupported(
            "key slots are not supported by this block device",
        ))
    }

    /// Attach an ML-DSA-65 signature to a native `vault@` header.
    /// Default: unsupported.
    fn sign_header(&self, _key_material: &[u8]) -> Result<()> {
        Err(Error::unsupported(
            "header signing is not supported by this block device",
        ))
    }

    /// Verify the ML-DSA-65 signature on a native `vault@` header.
    /// Default: unsupported.
    fn verify_signature(&self, _key_material: &[u8]) -> Result<()> {
        Err(Error::unsupported(
            "signature verification is not supported by this block device",
        ))
    }

    /// Export the raw header blob from a native `vault@` volume for offline
    /// backup. Default: unsupported.
    fn vault_header(&self) -> Result<Vec<u8>> {
        Err(Error::unsupported(
            "header export is not supported by this block device",
        ))
    }
}

/// Validate that `offset..offset+len` lies within `size`.
pub fn check_bounds(size: u64, offset: u64, len: u64) -> Result<()> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| Error::invalid("offset + length overflows u64"))?;
    if end > size {
        return Err(Error::invalid(format!(
            "range {offset}..{end} exceeds device size {size}"
        )));
    }
    Ok(())
}
