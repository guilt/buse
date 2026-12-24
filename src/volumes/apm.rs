//! Apple Partition Map (APM) parser.

use super::{be_u16, be_u32, Partition, PartitionScheme, PartitionTable};
use crate::block::BlockDevice;
use crate::error::{Error, Result};

fn c_string(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let text = String::from_utf8_lossy(&bytes[..end]).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn type_name(part_type: &str) -> Option<&'static str> {
    Some(match part_type {
        "Apple_partition_map" => "Apple partition map",
        "Apple_Driver" | "Apple_Driver43" => "Apple driver",
        "Apple_Free" => "free space",
        "Apple_HFS" => "HFS/HFS+",
        "Apple_HFSX" => "HFSX",
        "Apple_APFS" => "APFS",
        "Apple_UFS" => "UFS",
        "Apple_RAID" => "Apple RAID",
        "Apple_Boot" => "boot partition",
        "Apple_Bootstrap" => "bootstrap",
        "Apple_Scratch" => "scratch",
        "Apple_Void" => "void",
        "DOS_FAT_12" => "FAT12",
        "DOS_FAT_16" => "FAT16",
        "DOS_FAT_32" => "FAT32",
        "Linux" => "Linux",
        "Linux_Swap" => "Linux swap",
        _ => return None,
    })
}

pub(super) fn parse(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    if dev.size() < 512 {
        return Ok(None);
    }
    let mut ddm = [0u8; 512];
    dev.read_at(0, &mut ddm)?;
    if &ddm[0..2] != b"ER" {
        return Ok(None);
    }
    // Driver descriptor block size; default to 512 if zero/invalid.
    let mut block_size = u64::from(be_u16(&ddm[2..4]));
    if !(512..=65536).contains(&block_size) || !block_size.is_power_of_two() {
        block_size = 512;
    }

    let mut first: Option<[u8; 512]> = None;
    if block_size + 512 <= dev.size() {
        let mut buf = [0u8; 512];
        dev.read_at(block_size, &mut buf)?;
        if &buf[0..2] == b"PM" {
            first = Some(buf);
        }
    }
    let Some(first) = first else {
        return Ok(None);
    };
    let map_count = be_u32(&first[4..8]) as usize;
    if map_count == 0 || map_count > 256 {
        return Err(Error::invalid(format!(
            "APM: invalid partition map entry count {map_count}"
        )));
    }

    let mut partitions = Vec::new();
    for i in 1..=map_count {
        let block = i as u64;
        let offset = block
            .checked_mul(block_size)
            .ok_or_else(|| Error::invalid("APM: map offset overflows"))?;
        if offset + 512 > dev.size() {
            return Err(Error::invalid(format!(
                "APM: partition map entry {i} extends beyond the device"
            )));
        }
        let mut entry = [0u8; 512];
        dev.read_at(offset, &mut entry)?;
        if &entry[0..2] != b"PM" {
            return Err(Error::invalid(format!(
                "APM: partition map entry {i} has no PM signature"
            )));
        }
        let start_block = u64::from(be_u32(&entry[8..12]));
        let block_count = u64::from(be_u32(&entry[12..16]));
        if block_count == 0 {
            continue;
        }
        let start = start_block
            .checked_mul(block_size)
            .ok_or_else(|| Error::invalid("APM: partition start overflows"))?;
        let len = block_count
            .checked_mul(block_size)
            .ok_or_else(|| Error::invalid("APM: partition length overflows"))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| Error::invalid("APM: partition end overflows"))?;
        if end > dev.size() {
            return Err(Error::invalid(format!(
                "APM: partition {i} ({start}..{end}) exceeds device size {}",
                dev.size()
            )));
        }
        let name = c_string(&entry[16..48]);
        let part_type = c_string(&entry[48..80]).unwrap_or_else(|| "Apple_Unknown".to_string());
        let flags = u64::from(be_u32(&entry[88..92]));
        partitions.push(Partition {
            index: i,
            start,
            len,
            type_name: type_name(&part_type).map(str::to_string),
            type_id: part_type,
            name,
            bootable: false,
            flags,
        });
    }

    Ok(Some(PartitionTable {
        scheme: PartitionScheme::Apm,
        sector_size: block_size as u32,
        disk_id: None,
        partitions,
    }))
}
