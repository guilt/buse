//! Sun VTOC / Sun disklabel partition table parser.
//!
//! Supports both on-disk layouts:
//!
//! * SPARC (`_SUNOS_VTOC_8`): 512-byte big-endian label in sector 0, 8
//!   slices, start offsets in cylinders and sizes in sectors.
//! * x86/illumos (`_SUNOS_VTOC_16`): 512-byte little-endian label in sector 1
//!   (after the MBR), 16 slices, start offsets and sizes in sectors.
//!
//! Both carry magic `0xDABE` at offset 508, an XOR checksum over the label,
//! and (for VTOC labels) sanity `0x600DDEEE`. Partition numbers are 1-based
//! slots corresponding to slices `s0`..`s7` (or `s0`..`s15` on x86).

use super::{be_u16, be_u32, le_u16, le_u32, Partition, PartitionScheme, PartitionTable};
use crate::block::BlockDevice;
use crate::error::{Error, Result};

const SUN_LABEL_MAGIC: u16 = 0xDABE;
const SUN_VTOC_SANITY: u32 = 0x600D_DEEE;
const SECTOR_SIZE: u64 = 512;
const LABEL_OFFSETS: [u64; 2] = [0, 512];

fn c_string(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let text = String::from_utf8_lossy(&bytes[..end]).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn type_name(tag: u16) -> Option<&'static str> {
    Some(match tag {
        0 => "unused",
        1 => "boot",
        2 => "root",
        3 => "swap",
        4 => "usr",
        5 => "backup (whole disk)",
        6 => "stand",
        7 => "var",
        8 => "home",
        9 => "alternates",
        10 => "cache",
        11 => "reserved",
        12 => "system",
        14 => "vxvm public",
        15 => "vxvm private",
        24 => "BIOS boot",
        0x0900 => "FreeBSD boot",
        0x0901 => "FreeBSD swap",
        0x0902 => "FreeBSD UFS",
        0x0903 => "FreeBSD vinum",
        0x0904 => "FreeBSD ZFS",
        0x0905 => "FreeBSD nandfs",
        0xffff => "unknown",
        _ => return None,
    })
}

fn partition(
    index: usize,
    start: u64,
    len: u64,
    tag: u16,
    flags: u16,
    dev_size: u64,
) -> Result<Option<Partition>> {
    if len == 0 {
        return Ok(None);
    }
    let end = start
        .checked_add(len)
        .ok_or_else(|| Error::invalid("Sun VTOC: partition end overflows"))?;
    if end > dev_size {
        return Err(Error::invalid(format!(
            "Sun VTOC: partition {index} ({start}..{end}) exceeds device size {dev_size}"
        )));
    }
    Ok(Some(Partition {
        index,
        start,
        len,
        type_id: format!("0x{tag:04x}"),
        type_name: type_name(tag).map(str::to_string),
        name: Some(format!("s{}", index - 1)),
        bootable: tag == 1,
        flags: u64::from(flags),
    }))
}

/// SPARC-style label (`_SUNOS_VTOC_8`), located at sector 0.
fn parse_vtoc8(dev_size: u64, label: &[u8; 512]) -> Result<Option<PartitionTable>> {
    let version = be_u32(&label[128..132]);
    let nparts_raw = be_u16(&label[140..142]);
    let sanity = be_u32(&label[188..192]);
    let (use_vtoc, nparts) = if sanity == SUN_VTOC_SANITY {
        if version != 1 || nparts_raw == 0 || nparts_raw > 8 {
            return Err(Error::invalid(format!(
                "Sun VTOC: unsupported version {version} / partition count {nparts_raw}"
            )));
        }
        (true, usize::from(nparts_raw))
    } else if sanity == 0 && version == 0 && nparts_raw == 0 {
        // Older Sun disklabels without a VTOC use all eight slots.
        (false, 8)
    } else {
        return Err(Error::invalid("Sun VTOC: invalid VTOC header"));
    };

    let nhead = u64::from(be_u16(&label[436..438]));
    let nsect = u64::from(be_u16(&label[438..440]));
    let spc = nhead
        .checked_mul(nsect)
        .ok_or_else(|| Error::invalid("Sun VTOC: sectors per cylinder overflows"))?;
    if spc == 0 {
        return Err(Error::invalid("Sun VTOC: zero heads or sectors per track"));
    }
    let volume = c_string(&label[132..140]);
    let mut partitions = Vec::new();
    for i in 0..nparts {
        let base = 444 + i * 8;
        let start_cylinder = u64::from(be_u32(&label[base..base + 4]));
        let num_sectors = u64::from(be_u32(&label[base + 4..base + 8]));
        let (tag, flags) = if use_vtoc {
            (
                be_u16(&label[142 + i * 4..144 + i * 4]),
                be_u16(&label[144 + i * 4..146 + i * 4]),
            )
        } else {
            (0, 0)
        };
        let start = start_cylinder
            .checked_mul(spc)
            .and_then(|v| v.checked_mul(SECTOR_SIZE))
            .ok_or_else(|| Error::invalid("Sun VTOC: partition start overflows"))?;
        let len = num_sectors
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| Error::invalid("Sun VTOC: partition length overflows"))?;
        if let Some(p) = partition(i + 1, start, len, tag, flags, dev_size)? {
            partitions.push(p);
        }
    }
    Ok(Some(PartitionTable {
        scheme: PartitionScheme::Vtoc,
        sector_size: SECTOR_SIZE as u32,
        disk_id: volume,
        partitions,
    }))
}

/// x86/illumos label (`_SUNOS_VTOC_16`), located at sector 1 after the MBR.
/// The label is stored in the host's (little-endian) byte order.
fn parse_vtoc16(dev_size: u64, label: &[u8; 512]) -> Result<Option<PartitionTable>> {
    let sanity = le_u32(&label[12..16]);
    let version = le_u32(&label[16..20]);
    let nparts_raw = le_u16(&label[30..32]);
    let (use_vtoc, nparts) = if sanity == SUN_VTOC_SANITY {
        if version != 1 || nparts_raw == 0 || nparts_raw > 16 {
            return Err(Error::invalid(format!(
                "Sun VTOC: unsupported x86 version {version} / partition count {nparts_raw}"
            )));
        }
        (true, usize::from(nparts_raw))
    } else if sanity == 0 && version == 0 && nparts_raw == 0 {
        (false, 16)
    } else {
        return Err(Error::invalid("Sun VTOC: invalid x86 VTOC header"));
    };

    let raw_sector_size = u32::from(le_u16(&label[28..30]));
    let sector_size = if use_vtoc {
        if !(512..=65536).contains(&raw_sector_size) || !raw_sector_size.is_power_of_two() {
            return Err(Error::invalid(format!(
                "Sun VTOC: invalid x86 sector size {raw_sector_size}"
            )));
        }
        u64::from(raw_sector_size)
    } else {
        SECTOR_SIZE
    };
    let volume = c_string(&label[20..28]);
    let mut partitions = Vec::new();
    for i in 0..nparts {
        let base = 72 + i * 12;
        let (tag, flags) = if use_vtoc {
            (
                le_u16(&label[base..base + 2]),
                le_u16(&label[base + 2..base + 4]),
            )
        } else {
            (0, 0)
        };
        let start_sector = u64::from(le_u32(&label[base + 4..base + 8]));
        let num_sectors = u64::from(le_u32(&label[base + 8..base + 12]));
        let start = start_sector
            .checked_mul(sector_size)
            .ok_or_else(|| Error::invalid("Sun VTOC: partition start overflows"))?;
        let len = num_sectors
            .checked_mul(sector_size)
            .ok_or_else(|| Error::invalid("Sun VTOC: partition length overflows"))?;
        if let Some(p) = partition(i + 1, start, len, tag, flags, dev_size)? {
            partitions.push(p);
        }
    }
    Ok(Some(PartitionTable {
        scheme: PartitionScheme::Vtoc,
        sector_size: sector_size as u32,
        disk_id: volume,
        partitions,
    }))
}

pub(super) fn parse(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    for offset in LABEL_OFFSETS {
        if offset + SECTOR_SIZE > dev.size() {
            continue;
        }
        let mut label = [0u8; 512];
        dev.read_at(offset, &mut label)?;
        // Sector 0 labels (SPARC) are big-endian; sector 1 labels (x86) are
        // little-endian.
        let (is_vtoc16, csum) = if offset == 0 {
            if be_u16(&label[508..510]) != SUN_LABEL_MAGIC {
                continue;
            }
            let mut csum = 0u16;
            for chunk in label.as_chunks::<2>().0 {
                csum ^= u16::from_be_bytes(*chunk);
            }
            let is_vtoc16 = le_u32(&label[12..16]) == SUN_VTOC_SANITY
                && be_u32(&label[188..192]) != SUN_VTOC_SANITY;
            (is_vtoc16, csum)
        } else {
            if le_u16(&label[508..510]) != SUN_LABEL_MAGIC {
                continue;
            }
            let mut csum = 0u16;
            for chunk in label.as_chunks::<2>().0 {
                csum ^= u16::from_le_bytes(*chunk);
            }
            (true, csum)
        };
        if csum != 0 {
            return Err(Error::invalid("Sun VTOC: bad label checksum"));
        }
        return if is_vtoc16 {
            parse_vtoc16(dev.size(), &label)
        } else {
            parse_vtoc8(dev.size(), &label)
        };
    }
    Ok(None)
}
