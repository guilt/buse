//! BSD disklabel partition table parser.
//!
//! Supports the classic 32-bit BSD disklabel (magic `0x82564557`), in either
//! byte order, at the common label offsets in the first few sectors. Partition
//! numbers are 1-based entry slots (slot 1 is BSD partition `a`, slot 2 is
//! `b`, ...).

use super::{be_u32, le_u32, Partition, PartitionScheme, PartitionTable};
use crate::block::BlockDevice;
use crate::error::{Error, Result};

const DISKMAGIC: u32 = 0x8256_4557;
const LABEL_OFFSETS: [u64; 4] = [0, 512, 1024, 2048];
const LABEL_MIN_SIZE: usize = 404;

fn c_string(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let text = String::from_utf8_lossy(&bytes[..end]).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

pub(super) fn type_name(fstype: u8) -> Option<&'static str> {
    Some(match fstype {
        0 => "unused",
        1 => "swap",
        2 => "Version 6",
        3 => "Version 7",
        4 => "System V",
        5 => "4.1BSD",
        6 => "4.2BSD",
        7 => "4.3BSD",
        8 => "4.4BSD",
        9 => "4.4BSD-LFS",
        10 => "EFS",
        11 => "MSDOS",
        12 => "HPFS",
        13 => "HFS",
        14 => "ISO9660",
        15 => "boot",
        16 => "ADOS",
        17 => "HFS",
        18 => "ADFS",
        19 => "LFS",
        20 => "EXT2",
        21 => "CCD",
        22 => "JFS2",
        23 => "UFS2",
        24 => "Apple UFS",
        25 => "RAID",
        26 => "ZFS",
        27 => "NANDFS",
        28 => "Linux",
        _ => return None,
    })
}

fn u16_at(buf: &[u8], off: usize, big_endian: bool) -> u16 {
    let b = [buf[off], buf[off + 1]];
    if big_endian {
        u16::from_be_bytes(b)
    } else {
        u16::from_le_bytes(b)
    }
}

fn u32_at(buf: &[u8], off: usize, big_endian: bool) -> u32 {
    let b = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
    if big_endian {
        be_u32(&b)
    } else {
        le_u32(&b)
    }
}

pub(super) fn parse(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    for offset in LABEL_OFFSETS {
        if offset + LABEL_MIN_SIZE as u64 > dev.size() {
            continue;
        }
        let mut buf = [0u8; LABEL_MIN_SIZE];
        dev.read_at(offset, &mut buf)?;
        let big_endian = if u32_at(&buf, 0, false) == DISKMAGIC {
            false
        } else if u32_at(&buf, 0, true) == DISKMAGIC {
            true
        } else {
            continue;
        };
        if u32_at(&buf, 132, big_endian) != DISKMAGIC {
            return Err(Error::invalid(format!(
                "BSD disklabel at offset {offset}: bad second magic"
            )));
        }
        let sector_size = u32_at(&buf, 40, big_endian);
        if !(512..=65536).contains(&sector_size) || !sector_size.is_power_of_two() {
            return Err(Error::invalid(format!(
                "BSD disklabel: invalid sector size {sector_size}"
            )));
        }
        let npartitions = usize::from(u16_at(&buf, 138, big_endian));
        if npartitions == 0 || npartitions > 16 {
            return Err(Error::invalid(format!(
                "BSD disklabel: invalid partition count {npartitions}"
            )));
        }
        let sector_size = u64::from(sector_size);
        let disk_id = c_string(&buf[24..40]);
        let mut partitions = Vec::new();
        for i in 0..npartitions {
            let base = 148 + i * 16;
            let size_sectors = u64::from(u32_at(&buf, base, big_endian));
            let offset_sectors = u64::from(u32_at(&buf, base + 4, big_endian));
            if size_sectors == 0 {
                continue;
            }
            let start = offset_sectors
                .checked_mul(sector_size)
                .ok_or_else(|| Error::invalid("BSD disklabel: partition start overflows"))?;
            let len = size_sectors
                .checked_mul(sector_size)
                .ok_or_else(|| Error::invalid("BSD disklabel: partition length overflows"))?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| Error::invalid("BSD disklabel: partition end overflows"))?;
            if end > dev.size() {
                return Err(Error::invalid(format!(
                    "BSD disklabel: partition {} ({start}..{end}) exceeds device size {}",
                    i + 1,
                    dev.size()
                )));
            }
            let fstype = buf[base + 12];
            let letter = char::from(b'a' + i as u8).to_string();
            partitions.push(Partition {
                index: i + 1,
                start,
                len,
                type_id: format!("0x{fstype:02x}"),
                type_name: type_name(fstype).map(str::to_string),
                name: Some(letter),
                bootable: false,
                flags: 0,
            });
        }
        return Ok(Some(PartitionTable {
            scheme: PartitionScheme::Disklabel,
            sector_size: sector_size as u32,
            disk_id,
            partitions,
        }));
    }
    Ok(None)
}
