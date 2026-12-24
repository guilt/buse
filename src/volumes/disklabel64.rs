//! BSD disklabel64 partition table parser (DragonFly BSD).
//!
//! The label starts at slice-relative offset 0; `d_magic` is at byte 512
//! within the slice, so the format is sector-size agnostic. Partition
//! numbers are 1-based entry slots (`a`=1, `b`=2, ...).

use super::disklabel::type_name;
use super::{le_u32, le_u64, Partition, PartitionScheme, PartitionTable};
use crate::block::BlockDevice;
use crate::error::{Error, Result};

const DISKMAGIC64: u32 = 0xc446_4c59;
const MAX_PARTITIONS64: usize = 16;
const PARTITIONS_OFFSET: usize = 712;
const PARTITION_SIZE: usize = 64;
const MAX_LABEL_BYTES: usize = 2048;

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn c_string(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let text = String::from_utf8_lossy(&bytes[..end]).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

pub(super) fn parse(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    if dev.size() < (PARTITIONS_OFFSET + 16) as u64 {
        return Ok(None);
    }
    let read_len = dev.size().min(MAX_LABEL_BYTES as u64) as usize;
    let mut buf = vec![0u8; read_len];
    dev.read_at(0, &mut buf)?;
    if buf.len() < 520 || le_u32(&buf[512..516]) != DISKMAGIC64 {
        return Ok(None);
    }
    let npartitions = le_u32(&buf[524..528]) as usize;
    if npartitions == 0 || npartitions > MAX_PARTITIONS64 {
        return Err(Error::invalid(format!(
            "BSD disklabel64: invalid partition count {npartitions}"
        )));
    }
    let needed = PARTITIONS_OFFSET + npartitions * PARTITION_SIZE;
    if buf.len() < needed {
        return Err(Error::invalid(
            "BSD disklabel64: label extends past the device",
        ));
    }
    let stored_crc = le_u32(&buf[516..520]);
    let mut crc_buf = buf[512..needed].to_vec();
    crc_buf[4..8].fill(0);
    let actual_crc = crc32(&crc_buf);
    if actual_crc != stored_crc {
        return Err(Error::invalid("BSD disklabel64: bad label CRC32"));
    }
    let align = le_u32(&buf[520..524]);
    if align < 512 || !align.is_power_of_two() {
        return Err(Error::invalid(format!(
            "BSD disklabel64: invalid alignment {align}"
        )));
    }
    let total_size = le_u64(&buf[544..552]);
    let bbase = le_u64(&buf[552..560]);
    let pbase = le_u64(&buf[560..568]);
    let pstop = le_u64(&buf[568..576]);
    let abase = le_u64(&buf[576..584]);
    if total_size == 0 || total_size > dev.size() {
        return Err(Error::invalid(format!(
            "BSD disklabel64: invalid total size {total_size}"
        )));
    }
    if bbase > pbase || pbase > pstop || pstop > dev.size() {
        return Err(Error::invalid(
            "BSD disklabel64: invalid boot/partition area bounds",
        ));
    }
    if abase != 0 && abase > dev.size() {
        return Err(Error::invalid(
            "BSD disklabel64: backup label lies past the device",
        ));
    }
    let disk_id = c_string(&buf[584..648]);
    let mut partitions = Vec::new();
    for i in 0..npartitions {
        let base = PARTITIONS_OFFSET + i * PARTITION_SIZE;
        let offset = le_u64(&buf[base..base + 8]);
        let size = le_u64(&buf[base + 8..base + 16]);
        if offset == 0 && size == 0 {
            continue;
        }
        if size == 0 {
            return Err(Error::invalid(format!(
                "BSD disklabel64: partition {} has zero size",
                i + 1
            )));
        }
        let end = offset
            .checked_add(size)
            .ok_or_else(|| Error::invalid("BSD disklabel64: partition end overflows"))?;
        if offset < pbase || end > dev.size() {
            return Err(Error::invalid(format!(
                "BSD disklabel64: partition {} ({offset}..{end}) lies outside the device",
                i + 1
            )));
        }
        let fstype = buf[base + 16];
        partitions.push(Partition {
            index: i + 1,
            start: offset,
            len: size,
            type_id: format!("0x{fstype:02x}"),
            type_name: type_name(fstype).map(str::to_string),
            name: Some(char::from(b'a' + i as u8).to_string()),
            bootable: false,
            flags: 0,
        });
    }
    Ok(Some(PartitionTable {
        scheme: PartitionScheme::Disklabel64,
        sector_size: 512,
        disk_id,
        partitions,
    }))
}
