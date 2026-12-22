//! Fixed VHD image helpers (for the Windows Virtual Disk API frontend).
//!
//! A fixed VHD is simply raw disk data followed by a 512-byte footer with the
//! "conectix" cookie and a one's-complement checksum.

use crate::error::{Error, Result};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const VHD_FOOTER_SIZE: usize = 512;
pub const VHD_DISK_TYPE_FIXED: u32 = 2;

/// Round a byte size up to a 512-byte sector boundary.
pub fn round_up_sector(size: u64) -> Result<u64> {
    let rem = size % 512;
    if rem == 0 {
        Ok(size)
    } else {
        size.checked_add(512 - rem)
            .ok_or_else(|| Error::invalid("size overflows u64 while rounding to sector"))
    }
}

fn chs_geometry(disk_size: u64) -> (u16, u8, u8) {
    let total_sectors = disk_size / 512;
    let spt = 63u64;
    let mut heads = 16u64;
    let mut cyl = total_sectors / (heads * spt);
    if cyl > 65535 {
        heads = 255;
        cyl = total_sectors / (heads * spt);
        if cyl > 65535 {
            cyl = 65535;
        }
    }
    (cyl as u16, heads as u8, spt as u8)
}

fn vhd_timestamp() -> u32 {
    // VHD timestamps count seconds since 2000-01-01 00:00:00 UTC.
    const EPOCH_2000: u64 = 946_684_800;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now.saturating_sub(EPOCH_2000).min(u32::MAX as u64) as u32
}

fn unique_id(disk_size: u64) -> [u8; 16] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = std::process::id() as u64;
    let mut state = nanos ^ pid.rotate_left(17) ^ disk_size.rotate_left(31);
    let mut out = [0u8; 16];
    for chunk in out.chunks_mut(8) {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let v = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        chunk.copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// Build a 512-byte fixed-VHD footer for a disk of `disk_size` bytes.
pub fn fixed_vhd_footer(disk_size: u64, unique: [u8; 16]) -> [u8; VHD_FOOTER_SIZE] {
    let mut f = [0u8; VHD_FOOTER_SIZE];
    f[0..8].copy_from_slice(b"conectix");
    f[8..12].copy_from_slice(&0x0000_0002u32.to_be_bytes()); // features: reserved
    f[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // format version 1.0
    f[16..24].copy_from_slice(&0xFFFF_FFFF_FFFF_FFFFu64.to_be_bytes()); // data offset (fixed)
    f[24..28].copy_from_slice(&vhd_timestamp().to_be_bytes());
    f[28..32].copy_from_slice(b"buse"); // creator application
    f[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // creator version
    f[36..40].copy_from_slice(b"Wi2k"); // creator host OS
    f[40..48].copy_from_slice(&disk_size.to_be_bytes()); // original size
    f[48..56].copy_from_slice(&disk_size.to_be_bytes()); // current size
    let (cyl, heads, spt) = chs_geometry(disk_size);
    f[56..58].copy_from_slice(&cyl.to_be_bytes());
    f[58] = heads;
    f[59] = spt;
    f[60..64].copy_from_slice(&VHD_DISK_TYPE_FIXED.to_be_bytes());
    // checksum at 64..68, filled below
    f[68..84].copy_from_slice(&unique);
    f[84] = 0; // saved state
               // bytes 85..512 are reserved zeros

    let checksum = footer_checksum(&f);
    f[64..68].copy_from_slice(&checksum.to_be_bytes());
    f
}

/// One's-complement checksum of a VHD footer (checksum field ignored).
pub fn footer_checksum(footer: &[u8; VHD_FOOTER_SIZE]) -> u32 {
    let mut sum = 0u32;
    for (i, b) in footer.iter().enumerate() {
        if (64..68).contains(&i) {
            continue;
        }
        sum = sum.wrapping_add(*b as u32);
    }
    !sum
}

/// Validate a fixed-VHD footer and return the disk size it describes.
pub fn parse_fixed_vhd_footer(footer: &[u8; VHD_FOOTER_SIZE]) -> Result<u64> {
    if &footer[0..8] != b"conectix" {
        return Err(Error::invalid("missing VHD 'conectix' cookie"));
    }
    let stored = u32::from_be_bytes(footer[64..68].try_into().unwrap());
    let computed = footer_checksum(footer);
    if stored != computed {
        return Err(Error::invalid(format!(
            "VHD footer checksum mismatch (stored {stored:#010x}, computed {computed:#010x})"
        )));
    }
    let disk_type = u32::from_be_bytes(footer[60..64].try_into().unwrap());
    if disk_type != VHD_DISK_TYPE_FIXED {
        return Err(Error::unsupported(format!(
            "only fixed VHD images are supported (disk type {disk_type})"
        )));
    }
    let original = u64::from_be_bytes(footer[40..48].try_into().unwrap());
    let current = u64::from_be_bytes(footer[48..56].try_into().unwrap());
    if original != current {
        return Err(Error::invalid("VHD original size and current size differ"));
    }
    Ok(current)
}

fn write_footer(file: &mut File, disk_size: u64) -> Result<()> {
    let footer = fixed_vhd_footer(disk_size, unique_id(disk_size));
    file.write_all(&footer)?;
    file.flush()?;
    Ok(())
}

/// Create a new sparse fixed-VHD file of `size` bytes (rounded up to a sector).
/// Returns the actual disk size (without the 512-byte footer).
pub fn create_empty_fixed_vhd(path: impl AsRef<Path>, size: u64) -> Result<u64> {
    let path = path.as_ref();
    if size == 0 {
        return Err(Error::invalid("VHD size must be greater than zero"));
    }
    let disk_size = round_up_sector(size)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.set_len(disk_size)?;
    file.seek(SeekFrom::Start(disk_size))?;
    write_footer(&mut file, disk_size)?;
    Ok(disk_size)
}

/// Wrap a raw image file in a fixed VHD at `out`.
///
/// If `raw` and `out` refer to the same file, the 512-byte footer is appended
/// in place; otherwise the data is copied and padded to a sector boundary.
/// Returns the disk size (excluding the footer).
pub fn create_fixed_vhd_from_raw(raw: impl AsRef<Path>, out: impl AsRef<Path>) -> Result<u64> {
    let raw = raw.as_ref();
    let out = out.as_ref();
    let raw_size = std::fs::metadata(raw)?.len();
    if raw_size == 0 {
        return Err(Error::invalid("raw image is empty"));
    }
    let disk_size = round_up_sector(raw_size)?;
    let same_file = raw == out
        || match (std::fs::canonicalize(raw), std::fs::canonicalize(out)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };

    if same_file {
        let mut file = OpenOptions::new().read(true).write(true).open(raw)?;
        file.seek(SeekFrom::Start(raw_size))?;
        if raw_size < disk_size {
            let pad = vec![0u8; (disk_size - raw_size) as usize];
            file.write_all(&pad)?;
        }
        write_footer(&mut file, disk_size)?;
        return Ok(disk_size);
    }

    let mut src = File::open(raw)?;
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut dst = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(out)?;
    let mut buf = vec![0u8; 1024 * 1024];
    let mut copied = 0u64;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])?;
        copied += n as u64;
    }
    if copied < disk_size {
        let pad = vec![0u8; (disk_size - copied) as usize];
        dst.write_all(&pad)?;
    }
    write_footer(&mut dst, disk_size)?;
    Ok(disk_size)
}
