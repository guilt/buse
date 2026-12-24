//! GUID Partition Table (GPT) parser.

use super::{le_u16, le_u32, le_u64, Partition, PartitionScheme, PartitionTable};
use crate::block::BlockDevice;
use crate::error::{Error, Result};

const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// GPT GUIDs are stored as mixed-endian: first three fields little-endian.
fn format_guid(bytes: &[u8]) -> String {
    let d1 = le_u32(&bytes[0..4]);
    let d2 = le_u16(&bytes[4..6]);
    let d3 = le_u16(&bytes[6..8]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn type_name(guid: &str) -> Option<&'static str> {
    Some(match guid {
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" => "EFI System",
        "0fc63daf-8483-4772-8e79-3d69d8477de4" => "Linux filesystem",
        "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f" => "Linux swap",
        "e6d6d379-f507-44c2-a23c-238f2a3df928" => "Linux LVM",
        "a19d880f-05fc-4d3b-a006-743f0f84911e" => "Linux RAID",
        "21686148-6449-6e6f-744e-656564454649" => "BIOS boot",
        "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7" => "Microsoft basic data",
        "e3c9e316-0b5c-4db8-817d-f92df00215ae" => "Microsoft reserved",
        "de94bba4-06d1-4d40-a16a-bfd50179d6ac" => "Windows recovery",
        "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3" => "Windows LDM metadata",
        "af9b60a0-1431-4f62-bc68-3311714a69ad" => "Windows LDM data",
        "7c3457ef-0000-11aa-aa11-00306543ecac" => "Apple APFS",
        "48465300-0000-11aa-aa11-00306543ecac" => "Apple HFS+",
        "55465300-0000-11aa-aa11-00306543ecac" => "Apple UFS",
        "426f6f74-0000-11aa-aa11-00306543ecac" => "Apple boot",
        "52414944-0000-11aa-aa11-00306543ecac" => "Apple RAID",
        "6a898cc3-1dd2-11b2-99a6-080020736631" => "Solaris root",
        "6a82cb45-1dd2-11b2-99a6-080020736631" => "Solaris boot",
        "6a85cf4d-1dd2-11b2-99a6-080020736631" => "Solaris /usr",
        "6a87c46f-1dd2-11b2-99a6-080020736631" => "Solaris swap",
        "49f48d5a-b10e-11dc-b99b-0019d1879648" => "FreeBSD UFS",
        "49f48d82-b10e-11dc-b99b-0019d1879648" => "FreeBSD ZFS",
        "49f48daa-b10e-11dc-b99b-0019d1879648" => "FreeBSD swap",
        "516e7cb4-6ecf-11d6-8ff8-00022d09712b" => "FreeBSD UFS",
        "516e7cb5-6ecf-11d6-8ff8-00022d09712b" => "FreeBSD swap",
        "516e7cb6-6ecf-11d6-8ff8-00022d09712b" => "FreeBSD UFS2",
        "516e7cba-6ecf-11d6-8ff8-00022d09712b" => "FreeBSD ZFS",
        "824cc7a0-36a8-11e3-890a-952519ad3f61" => "OpenBSD data",
        "49f48d32-b10e-11dc-b99b-0019d1879648" => "NetBSD swap",
        _ => return None,
    })
}

fn decode_name(bytes: &[u8]) -> Option<String> {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| le_u16(c))
        .take_while(|&u| u != 0)
        .collect();
    if units.is_empty() {
        return None;
    }
    let name = String::from_utf16_lossy(&units);
    let trimmed = name.trim_matches('\0').trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(super) fn parse(dev: &dyn BlockDevice) -> Result<Option<PartitionTable>> {
    let mut candidates = vec![512u64, 4096];
    let bs = dev.block_size() as u64;
    if !candidates.contains(&bs) {
        candidates.insert(0, bs);
    }

    for sector_size in candidates {
        if !(512..=65536).contains(&sector_size) {
            continue;
        }
        let header_offset = sector_size;
        if header_offset + 92 > dev.size() {
            continue;
        }
        let mut header = vec![0u8; sector_size as usize];
        dev.read_at(header_offset, &mut header)?;
        if &header[0..8] != GPT_SIGNATURE {
            continue;
        }
        return parse_header(dev, &header, sector_size).map(Some);
    }
    Ok(None)
}

fn parse_header(dev: &dyn BlockDevice, header: &[u8], sector_size: u64) -> Result<PartitionTable> {
    let revision = le_u32(&header[8..12]);
    if revision != 0x0001_0000 {
        return Err(Error::invalid(format!(
            "GPT: unsupported header revision {revision:#010x}"
        )));
    }
    let header_size = le_u32(&header[12..16]) as usize;
    if !(92..=sector_size as usize).contains(&header_size) {
        return Err(Error::invalid(format!(
            "GPT: invalid header size {header_size}"
        )));
    }
    let stored_crc = le_u32(&header[16..20]);
    let mut crc_buf = header[..header_size].to_vec();
    crc_buf[16..20].fill(0);
    let computed_crc = crc32(&crc_buf);
    if stored_crc != computed_crc {
        return Err(Error::invalid(format!(
            "GPT: header CRC mismatch (stored {stored_crc:#010x}, computed {computed_crc:#010x})"
        )));
    }

    let current_lba = le_u64(&header[24..32]);
    if current_lba != 1 {
        return Err(Error::invalid(format!(
            "GPT: primary header current LBA is {current_lba}, expected 1"
        )));
    }
    let disk_guid = format_guid(&header[56..72]);
    let entry_lba = le_u64(&header[72..80]);
    let num_entries = le_u32(&header[80..84]) as usize;
    let entry_size = le_u32(&header[84..88]) as usize;
    let entries_crc = le_u32(&header[88..92]);
    if num_entries == 0 || num_entries > 4096 {
        return Err(Error::invalid(format!(
            "GPT: invalid partition entry count {num_entries}"
        )));
    }
    if entry_size < 128 || !entry_size.is_multiple_of(8) || entry_size > 4096 {
        return Err(Error::invalid(format!(
            "GPT: invalid partition entry size {entry_size}"
        )));
    }
    let table_len = num_entries
        .checked_mul(entry_size)
        .ok_or_else(|| Error::invalid("GPT: partition table size overflows"))?;
    if table_len > 16 * 1024 * 1024 {
        return Err(Error::invalid("GPT: partition table is too large"));
    }
    let table_offset = entry_lba
        .checked_mul(sector_size)
        .ok_or_else(|| Error::invalid("GPT: entry LBA overflows"))?;
    let end = table_offset
        .checked_add(table_len as u64)
        .ok_or_else(|| Error::invalid("GPT: partition table offset overflows"))?;
    if end > dev.size() {
        return Err(Error::invalid(
            "GPT: partition entry array extends beyond the device",
        ));
    }
    let mut entries = vec![0u8; table_len];
    dev.read_at(table_offset, &mut entries)?;
    let computed_entries_crc = crc32(&entries);
    if entries_crc != computed_entries_crc {
        return Err(Error::invalid(format!(
            "GPT: entry array CRC mismatch (stored {entries_crc:#010x}, computed {computed_entries_crc:#010x})"
        )));
    }

    let mut partitions = Vec::new();
    for i in 0..num_entries {
        let entry = &entries[i * entry_size..(i + 1) * entry_size];
        let type_guid = format_guid(&entry[0..16]);
        if entry[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = le_u64(&entry[32..40]);
        let last_lba = le_u64(&entry[40..48]);
        if last_lba < first_lba {
            return Err(Error::invalid(format!(
                "GPT: partition {} has end LBA before start LBA",
                i + 1
            )));
        }
        let sectors = last_lba - first_lba + 1;
        let start = first_lba
            .checked_mul(sector_size)
            .ok_or_else(|| Error::invalid("GPT: partition start overflows"))?;
        let len = sectors
            .checked_mul(sector_size)
            .ok_or_else(|| Error::invalid("GPT: partition length overflows"))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| Error::invalid("GPT: partition end overflows"))?;
        if end > dev.size() {
            return Err(Error::invalid(format!(
                "GPT: partition {} ({start}..{end}) exceeds device size {}",
                i + 1,
                dev.size()
            )));
        }
        let name = decode_name(&entry[56..128]);
        partitions.push(Partition {
            index: i + 1,
            start,
            len,
            type_name: type_name(&type_guid).map(str::to_string),
            type_id: type_guid,
            name,
            bootable: (le_u64(&entry[48..56]) & (1 << 2)) != 0, // legacy BIOS bootable
            flags: le_u64(&entry[48..56]),
        });
    }

    Ok(PartitionTable {
        scheme: PartitionScheme::Gpt,
        sector_size: sector_size as u32,
        disk_id: Some(disk_guid),
        partitions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_endianness() {
        let bytes = [
            0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47,
            0x7d, 0xe4,
        ];
        assert_eq!(format_guid(&bytes), "0fc63daf-8483-4772-8e79-3d69d8477de4");
    }
}
