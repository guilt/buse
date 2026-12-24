//! Master Boot Record (MBR) partition table parser, including extended EBR
//! logical partitions.

use super::{le_u32, Partition, PartitionScheme, PartitionTable};
use crate::block::BlockDevice;
use crate::error::{Error, Result};

const MBR_SIZE: usize = 512;
const EXTENDED_TYPES: [u8; 3] = [0x05, 0x0F, 0x85];

fn type_name(part_type: u8) -> Option<&'static str> {
    Some(match part_type {
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0E => "FAT16",
        0x07 => "NTFS/exFAT/HPFS",
        0x0B | 0x0C => "FAT32",
        0x0F | 0x05 => "Extended",
        0x82 => "Linux swap / Solaris",
        0x83 => "Linux",
        0x85 => "Linux extended",
        0x8E => "Linux LVM",
        0x93 => "Amoeba",
        0x9F => "BSD/OS",
        0xA5 => "FreeBSD",
        0xA6 => "OpenBSD",
        0xA8 => "Mac OS X",
        0xA9 => "NetBSD",
        0xAB => "Mac OS X boot",
        0xAF => "HFS/HFS+",
        0xBE => "Solaris boot",
        0xBF => "Solaris",
        0xEE => "GPT protective",
        0xEF => "EFI System",
        0xFD => "Linux RAID autodetect",
        0xFE => "IBM PS/2 recovery",
        _ => return None,
    })
}

fn parse_entry(entry: &[u8]) -> (u8, u8, u32, u32) {
    let status = entry[0];
    let part_type = entry[4];
    let start = le_u32(&entry[8..12]);
    let sectors = le_u32(&entry[12..16]);
    (status, part_type, start, sectors)
}

fn validate_range(
    dev: &dyn BlockDevice,
    unit: u64,
    start: u32,
    sectors: u32,
    index: usize,
) -> Result<(u64, u64)> {
    if sectors == 0 {
        return Err(Error::invalid(format!(
            "MBR: partition {index} has zero sectors"
        )));
    }
    let start_byte = (start as u64)
        .checked_mul(unit)
        .ok_or_else(|| Error::invalid("MBR: partition start overflows"))?;
    let len = (sectors as u64)
        .checked_mul(unit)
        .ok_or_else(|| Error::invalid("MBR: partition length overflows"))?;
    let end = start_byte
        .checked_add(len)
        .ok_or_else(|| Error::invalid("MBR: partition end overflows"))?;
    if end > dev.size() {
        return Err(Error::invalid(format!(
            "MBR: partition {index} ({start_byte}..{end}) exceeds device size {}",
            dev.size()
        )));
    }
    Ok((start_byte, len))
}

fn read_sector(dev: &dyn BlockDevice, unit: u64, lba: u64) -> Result<Option<[u8; MBR_SIZE]>> {
    let offset = lba
        .checked_mul(unit)
        .ok_or_else(|| Error::invalid("MBR: sector LBA overflows"))?;
    if offset
        .checked_add(MBR_SIZE as u64)
        .is_none_or(|e| e > dev.size())
    {
        return Ok(None);
    }
    let mut sector = [0u8; MBR_SIZE];
    dev.read_at(offset, &mut sector)?;
    Ok(Some(sector))
}

pub(super) fn parse(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    if dev.size() < MBR_SIZE as u64 {
        return Ok(None);
    }
    let mut mbr = [0u8; MBR_SIZE];
    dev.read_at(0, &mut mbr)?;
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        return Ok(None);
    }
    let entries = mbr[446..510].as_chunks::<16>().0;
    if entries.iter().any(|e| e[4] == 0xEE) {
        // Protective MBR: the real table is GPT.
        return Ok(None);
    }
    if entries.iter().all(|e| e[4] == 0) {
        return Ok(None);
    }

    // MBR LBAs are in device logical sectors (usually 512 bytes).
    let unit = u64::from(dev.block_size().max(512));
    let disk_sig = le_u32(&mbr[440..444]);
    let disk_id = if disk_sig != 0 {
        Some(format!("0x{disk_sig:08x}"))
    } else {
        None
    };

    let mut partitions = Vec::new();
    let mut extended: Option<u32> = None;
    for (slot, entry) in entries.iter().enumerate() {
        let (status, part_type, start, sectors) = parse_entry(entry);
        if part_type == 0 || sectors == 0 {
            continue;
        }
        let index = slot + 1;
        let (start_byte, len) = validate_range(dev, unit, start, sectors, index)?;
        partitions.push(Partition {
            index,
            start: start_byte,
            len,
            type_id: format!("0x{part_type:02x}"),
            type_name: type_name(part_type).map(str::to_string),
            name: None,
            bootable: status & 0x80 != 0,
            flags: u64::from(status),
        });
        if EXTENDED_TYPES.contains(&part_type) && extended.is_none() {
            extended = Some(start);
        }
    }

    if let Some(ext_base) = extended {
        let mut ebr_lba = Some(u64::from(ext_base));
        let mut next_index = 5usize;
        let mut visited = Vec::new();
        while let Some(current) = ebr_lba {
            if visited.contains(&current) || visited.len() >= 128 || next_index >= 128 {
                return Err(Error::invalid(
                    "MBR: extended partition chain loops or is too long",
                ));
            }
            visited.push(current);
            let Some(ebr) = read_sector(dev, unit, current)? else {
                break;
            };
            if ebr[510] != 0x55 || ebr[511] != 0xAA {
                return Err(Error::invalid(format!(
                    "MBR: extended boot record at LBA {current} has no 0x55AA signature"
                )));
            }
            let (status, part_type, start, sectors) = parse_entry(&ebr[446..462]);
            if part_type != 0 && sectors != 0 {
                let logical_start = current
                    .checked_add(u64::from(start))
                    .ok_or_else(|| Error::invalid("MBR: logical partition LBA overflows"))?;
                if logical_start > u32::MAX as u64 {
                    return Err(Error::invalid("MBR: logical partition LBA out of range"));
                }
                let (start_byte, len) =
                    validate_range(dev, unit, logical_start as u32, sectors, next_index)?;
                partitions.push(Partition {
                    index: next_index,
                    start: start_byte,
                    len,
                    type_id: format!("0x{part_type:02x}"),
                    type_name: type_name(part_type).map(str::to_string),
                    name: None,
                    bootable: status & 0x80 != 0,
                    flags: u64::from(status),
                });
                next_index += 1;
            }
            let (_, link_type, link_start, link_sectors) = parse_entry(&ebr[462..478]);
            if link_type != 0 && link_sectors != 0 {
                let next = u64::from(ext_base)
                    .checked_add(u64::from(link_start))
                    .ok_or_else(|| Error::invalid("MBR: next EBR LBA overflows"))?;
                ebr_lba = Some(next);
            } else {
                ebr_lba = None;
            }
        }
    }

    Ok(Some(PartitionTable {
        scheme: PartitionScheme::Mbr,
        sector_size: unit as u32,
        disk_id,
        partitions,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_parsing() {
        let mut e = [0u8; 16];
        e[0] = 0x80;
        e[4] = 0x83;
        e[8..12].copy_from_slice(&2048u32.to_le_bytes());
        e[12..16].copy_from_slice(&4096u32.to_le_bytes());
        let (status, typ, start, sectors) = parse_entry(&e);
        assert_eq!((status, typ, start, sectors), (0x80, 0x83, 2048, 4096));
    }
}
