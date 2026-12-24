//! Linux md RAID superblock parser and array assembly.
//!
//! Assembles an array from its member [`BlockDevice`]s by reading the on-disk
//! md metadata (version 0.90 and 1.0/1.1/1.2). Supported personalities are
//! linear, RAID-0, RAID-1, RAID-4, RAID-5, RAID-6 and RAID-10 (near, far,
//! offset and far-sets layouts); writes to parity levels update parity in place. Missing members are
//! tolerated for RAID-1/4/5/6/10 when the remaining members can still serve
//! or reconstruct the data. Clustered-array metadata is accepted for
//! single-host access (no cluster locking).

use crate::block::{check_bounds, BlockDevice, SECTOR_SIZE};
use crate::error::{Error, Result};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const MD_MAGIC: u32 = 0xa92b_4efc;
const SECTOR: u64 = SECTOR_SIZE;
const ROLE_SPARE: u16 = 0xffff;
const ROLE_FAULTY: u16 = 0xfffe;
const ROLE_JOURNAL: u16 = 0xfffd;
const ROLE_MAX: u16 = 0xff00;
const MD_SUPER_BYTES: usize = 4096;

const FEATURE_RESHAPE_ACTIVE: u32 = 1 << 2;
const FEATURE_RESHAPE_BACKWARDS: u32 = 1 << 5;
const FEATURE_NEW_OFFSET: u32 = 1 << 6;
const FEATURE_JOURNAL: u32 = 1 << 9;
const MAX_SECTOR: u64 = u64::MAX;
const JOURNAL_BLOCK_SECTORS: u64 = 8;
const R5LOG_MAGIC: u32 = 0x6433_c509;
const R5LOG_VERSION: u8 = 1;
const R5LOG_PAYLOAD_DATA: u16 = 0;
const R5LOG_PAYLOAD_PARITY: u16 = 1;
const R5LOG_PAYLOAD_FLUSH: u16 = 2;

fn le_u16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn fold_checksum(sum: u64) -> u32 {
    ((sum & 0xffff_ffff) + (sum >> 32)) as u32
}

fn checksum_v1(buf: &[u8], max_dev: usize) -> Result<u32> {
    let needed = 256usize
        .checked_add(
            max_dev
                .checked_mul(2)
                .ok_or_else(|| Error::invalid("md: max_dev overflows"))?,
        )
        .ok_or_else(|| Error::invalid("md: superblock size overflows"))?;
    if needed > buf.len() {
        return Err(Error::invalid(format!(
            "md: superblock needs {needed} bytes, only {} available",
            buf.len()
        )));
    }
    let mut sum = 0u64;
    let mut i = 0usize;
    while i + 4 <= needed {
        let word = if i == 216 { 0 } else { le_u32(&buf[i..i + 4]) };
        sum = sum.wrapping_add(u64::from(word));
        i += 4;
    }
    if needed - i == 2 {
        sum = sum.wrapping_add(u64::from(le_u16(&buf[i..i + 2])));
    }
    Ok(fold_checksum(sum))
}

fn checksum_v0(buf: &[u8]) -> u32 {
    let mut sum = 0u64;
    let mut i = 0usize;
    while i + 4 <= MD_SUPER_BYTES {
        let word = if i == 152 { 0 } else { le_u32(&buf[i..i + 4]) };
        sum = sum.wrapping_add(u64::from(word));
        i += 4;
    }
    fold_checksum(sum)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Reshape {
    position: u64,
    delta_disks: i32,
    new_level: i32,
    new_layout: u32,
    new_chunk_sectors: u64,
    backwards: bool,
}

#[derive(Debug, Clone)]
struct Superblock {
    major: u8,
    uuid: [u8; 16],
    feature_map: u32,
    level: i32,
    layout: u32,
    chunk_sectors: u64,
    raid_disks: usize,
    data_offset_sectors: u64,
    data_size_sectors: u64,
    new_data_offset_sectors: u64,
    component_sectors: u64,
    journal_tail: u64,
    superblock_offset: u64,
    role: usize,
    reshape: Option<Reshape>,
}

fn parse_superblock(buf: &[u8], offset: u64) -> Result<Option<Superblock>> {
    if buf.len() < 8 || le_u32(&buf[0..4]) != MD_MAGIC {
        return Ok(None);
    }
    match le_u32(&buf[4..8]) {
        1 => parse_v1(buf, offset).map(Some),
        0 => parse_v0(buf, offset).map(Some),
        other => Err(Error::unsupported(format!(
            "md: unsupported superblock major version {other}"
        ))),
    }
}

fn parse_v1(buf: &[u8], offset: u64) -> Result<Superblock> {
    let max_dev = le_u32(&buf[220..224]) as usize;
    if max_dev == 0 || max_dev > (MD_SUPER_BYTES - 256) / 2 {
        return Err(Error::invalid(format!(
            "md: invalid max_dev {max_dev} in superblock"
        )));
    }
    let stored = le_u32(&buf[216..220]);
    let computed = checksum_v1(buf, max_dev)?;
    if stored != computed {
        return Err(Error::invalid(format!(
            "md: superblock checksum mismatch (stored {stored:#010x}, computed {computed:#010x})"
        )));
    }
    let super_offset = le_u64(&buf[144..152]);
    if super_offset.saturating_mul(SECTOR) != offset {
        return Err(Error::invalid(format!(
            "md: superblock at byte {offset} claims super_offset {super_offset} sectors"
        )));
    }
    let feature_map = le_u32(&buf[8..12]);
    let level = le_u32(&buf[72..76]) as i32;
    let layout = le_u32(&buf[76..80]);
    let size = le_u64(&buf[80..88]);
    let chunk_sectors = u64::from(le_u32(&buf[88..92]));
    let raid_disks = le_u32(&buf[92..96]) as usize;
    if raid_disks == 0 || raid_disks > max_dev {
        return Err(Error::invalid(format!(
            "md: invalid raid_disks {raid_disks} (max_dev {max_dev})"
        )));
    }
    let dev_number = le_u32(&buf[160..164]) as usize;
    if dev_number >= max_dev {
        return Err(Error::invalid(format!(
            "md: dev_number {dev_number} exceeds max_dev {max_dev}"
        )));
    }
    let reshape_active = feature_map & FEATURE_RESHAPE_ACTIVE != 0;
    let reshape_position = le_u64(&buf[104..112]);
    let new_level = le_u32(&buf[100..104]) as i32;
    let delta_disks = le_u32(&buf[112..116]) as i32;
    let new_layout = le_u32(&buf[116..120]);
    let new_chunk_sectors = u64::from(le_u32(&buf[120..124]));
    let new_offset = le_u32(&buf[124..128]) as i32;
    let backwards_flag = feature_map & FEATURE_RESHAPE_BACKWARDS != 0;
    if reshape_active
        && reshape_position == MAX_SECTOR
        && (delta_disks != 0
            || new_level != level
            || new_layout != layout
            || new_chunk_sectors != chunk_sectors
            || (feature_map & (FEATURE_NEW_OFFSET | FEATURE_RESHAPE_BACKWARDS)) != 0)
    {
        return Err(Error::invalid(
            "md: inconsistent reshape state in superblock",
        ));
    }
    let reshape = if reshape_active && reshape_position != MAX_SECTOR {
        let old_disks_i64 = i64::try_from(raid_disks)
            .ok()
            .and_then(|n| n.checked_sub(i64::from(delta_disks)))
            .filter(|&n| n > 0 && usize::try_from(n).is_ok_and(|n| n <= max_dev))
            .ok_or_else(|| {
                Error::invalid("md: reshape delta_disks produces invalid old disk count")
            })?;
        let old_disks = old_disks_i64 as usize;
        let backwards = delta_disks < 0 || (delta_disks == 0 && backwards_flag);
        validate_level(level, old_disks, chunk_sectors, layout)?;
        validate_level(new_level, raid_disks, new_chunk_sectors, new_layout)?;
        Some(Reshape {
            position: reshape_position,
            delta_disks,
            new_level,
            new_layout,
            new_chunk_sectors,
            backwards,
        })
    } else {
        None
    };
    let data_offset_sectors = le_u64(&buf[128..136]);
    let new_data_offset_sectors = if reshape.is_some() && feature_map & FEATURE_NEW_OFFSET != 0 {
        let base = i64::try_from(data_offset_sectors)
            .map_err(|_| Error::invalid("md: data_offset is too large"))?;
        base.checked_add(i64::from(new_offset))
            .and_then(|n| u64::try_from(n).ok())
            .ok_or_else(|| Error::invalid("md: new data offset is invalid"))?
    } else {
        data_offset_sectors
    };
    let role_limit = if let Some(reshape) = &reshape {
        let old_disks = i64::try_from(raid_disks)
            .ok()
            .and_then(|n| n.checked_sub(i64::from(reshape.delta_disks)))
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(raid_disks);
        raid_disks.max(old_disks)
    } else {
        raid_disks
    };
    let role_raw = le_u16(&buf[256 + dev_number * 2..258 + dev_number * 2]);
    let role = if role_raw == ROLE_JOURNAL {
        usize::MAX
    } else {
        if role_raw >= ROLE_MAX {
            let kind = match role_raw {
                ROLE_SPARE => "spare",
                ROLE_FAULTY => "faulty",
                _ => "inactive",
            };
            return Err(Error::invalid(format!(
                "md: member is a {kind} device, not an active array member"
            )));
        }
        let role = role_raw as usize;
        if role >= role_limit {
            return Err(Error::invalid(format!(
                "md: member role {role} is outside raid_disks {role_limit}"
            )));
        }
        role
    };
    if reshape.is_none() {
        validate_level(level, raid_disks, chunk_sectors, layout)?;
    }

    let data_size = le_u64(&buf[136..144]);
    let component_sectors = if level <= 0 {
        if data_size > 0 {
            data_size
        } else {
            size
        }
    } else {
        size
    };
    if component_sectors == 0 {
        return Err(Error::invalid("md: member has zero usable size"));
    }

    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[16..32]);
    Ok(Superblock {
        major: 1,
        uuid,
        feature_map,
        level,
        layout,
        chunk_sectors,
        raid_disks,
        data_offset_sectors,
        data_size_sectors: le_u64(&buf[136..144]),
        new_data_offset_sectors,
        component_sectors,
        journal_tail: le_u64(&buf[152..160]),
        superblock_offset: offset,
        role,
        reshape,
    })
}

fn parse_v0(buf: &[u8], offset: u64) -> Result<Superblock> {
    if buf.len() < MD_SUPER_BYTES {
        return Err(Error::invalid("md: 0.90 superblock is truncated"));
    }
    let stored = le_u32(&buf[152..156]);
    let computed = checksum_v0(buf);
    if stored != computed {
        return Err(Error::invalid(format!(
            "md: 0.90 superblock checksum mismatch (stored {stored:#010x}, computed {computed:#010x})"
        )));
    }
    let level = le_u32(&buf[28..32]) as i32;
    let size_kib = u64::from(le_u32(&buf[32..36]));
    let component_sectors = size_kib
        .checked_mul(2)
        .ok_or_else(|| Error::invalid("md: 0.90 component size overflows"))?;
    if component_sectors == 0 {
        return Err(Error::invalid("md: member has zero usable size"));
    }
    let raid_disks = le_u32(&buf[40..44]) as usize;
    if raid_disks == 0 || raid_disks > 27 {
        return Err(Error::invalid(format!(
            "md: invalid 0.90 raid_disks {raid_disks}"
        )));
    }
    let layout = le_u32(&buf[256..260]);
    let chunk_bytes = u64::from(le_u32(&buf[260..264]));
    let chunk_sectors = if chunk_bytes == 0 {
        0
    } else if chunk_bytes.is_multiple_of(SECTOR) {
        chunk_bytes / SECTOR
    } else {
        return Err(Error::invalid(format!(
            "md: 0.90 chunk size {chunk_bytes} is not a multiple of {SECTOR}"
        )));
    };
    validate_level(level, raid_disks, chunk_sectors, layout)?;

    let this_disk = 3968usize;
    let state = le_u32(&buf[this_disk + 16..this_disk + 20]);
    let role = le_u32(&buf[this_disk + 12..this_disk + 16]) as usize;
    if state & (1 << 0) != 0 {
        return Err(Error::invalid("md: member is marked faulty"));
    }
    if role >= raid_disks {
        return Err(Error::invalid(format!(
            "md: member role {role} is outside raid_disks {raid_disks} (spare/faulty)"
        )));
    }
    let mut uuid = [0u8; 16];
    uuid[0..4].copy_from_slice(&buf[20..24]);
    uuid[4..8].copy_from_slice(&buf[52..56]);
    uuid[8..12].copy_from_slice(&buf[56..60]);
    uuid[12..16].copy_from_slice(&buf[60..64]);
    Ok(Superblock {
        major: 0,
        uuid,
        feature_map: 0,
        level,
        layout,
        chunk_sectors,
        raid_disks,
        data_offset_sectors: 0,
        data_size_sectors: 0,
        new_data_offset_sectors: 0,
        component_sectors,
        journal_tail: 0,
        superblock_offset: offset,
        role,
        reshape: None,
    })
}

fn validate_level(level: i32, raid_disks: usize, chunk_sectors: u64, layout: u32) -> Result<()> {
    match level {
        -1 => {}
        0 | 4 | 5 | 6 => {
            if chunk_sectors == 0 {
                return Err(Error::invalid(format!(
                    "md: RAID level {level} has zero chunk size"
                )));
            }
            let need = if level == 6 { 3 } else { 2 };
            if raid_disks < need {
                return Err(Error::invalid(format!(
                    "md: RAID level {level} needs at least {need} devices"
                )));
            }
        }
        1 => {
            if raid_disks == 0 {
                return Err(Error::invalid("md: RAID1 needs at least one device"));
            }
        }
        10 => {
            if chunk_sectors == 0 {
                return Err(Error::invalid("md: RAID10 has zero chunk size"));
            }
            if layout >> 19 != 0 {
                return Err(Error::unsupported(format!(
                    "md: RAID10 layout {layout:#x} has unsupported high bits"
                )));
            }
            let near = u64::from(layout & 0xff);
            let far = u64::from((layout >> 8) & 0xff);
            let far_sets = layout >> 17;
            let copies = near.checked_mul(far).unwrap_or(0);
            if near == 0 || far == 0 || copies < 2 || copies > raid_disks as u64 || raid_disks < 2 {
                return Err(Error::invalid(format!(
                    "md: invalid RAID10 layout {layout:#x} for {raid_disks} devices"
                )));
            }
            if !(0..=2).contains(&far_sets) {
                return Err(Error::unsupported(format!(
                    "md: RAID10 far-sets mode {far_sets} is not supported"
                )));
            }
        }
        other => {
            return Err(Error::unsupported(format!(
                "md: unsupported RAID level {other}"
            )));
        }
    }
    Ok(())
}

fn find_superblock(dev: &dyn BlockDevice) -> Result<Superblock> {
    let size = dev.size();
    let sectors = size / SECTOR;
    let mut candidates = vec![0u64, 4096];
    if sectors >= 16 {
        let off = ((sectors - 16) & !7) * SECTOR;
        candidates.push(off);
    }
    if sectors >= 128 {
        let off = ((sectors & !127) - 128) * SECTOR;
        candidates.push(off);
    }
    candidates.sort_unstable();
    candidates.dedup();

    for offset in candidates {
        if offset + MD_SUPER_BYTES as u64 > size {
            continue;
        }
        let mut buf = vec![0u8; MD_SUPER_BYTES];
        dev.read_at(offset, &mut buf)?;
        if let Some(sb) = parse_superblock(&buf, offset)? {
            return Ok(sb);
        }
    }
    Err(Error::invalid(
        "md: no supported md superblock found (expected 0.90 or 1.x metadata)",
    ))
}

#[derive(Clone)]
struct Member {
    dev: Arc<dyn BlockDevice>,
    data_offset_sectors: u64,
    new_data_offset_sectors: u64,
    component_sectors: u64,
}

#[derive(Clone, Copy, Default)]
struct Raid10Geom {
    near: u32,
    far: u32,
    far_offset: bool,
    far_set_size: usize,
    last_far_set_start: usize,
    last_far_set_size: usize,
    stride_sectors: u64,
}

#[derive(Clone)]
struct Geometry {
    level: i32,
    layout: u32,
    chunk_sectors: u64,
    raid_disks: usize,
    raid10: Raid10Geom,
}

fn build_geometry(
    level: i32,
    layout: u32,
    chunk_sectors: u64,
    raid_disks: usize,
    component_sectors: u64,
) -> Result<(Geometry, u64)> {
    validate_level(level, raid_disks, chunk_sectors, layout)?;
    let raid10 = if level == 10 {
        let near = u64::from(layout & 0xff);
        let far = u64::from((layout >> 8) & 0xff);
        let far_offset = layout & (1 << 16) != 0;
        let far_sets = layout >> 17;
        let far_set_size = match far_sets {
            0 => raid_disks,
            1 => usize::try_from((raid_disks as u64) / far)
                .map_err(|_| Error::invalid("md: RAID10 far-set size overflows"))?,
            2 => usize::try_from(near * far)
                .map_err(|_| Error::invalid("md: RAID10 far-set size overflows"))?,
            _ => unreachable!("validated"),
        };
        if far_set_size == 0 || far_set_size > raid_disks {
            return Err(Error::invalid("md: invalid RAID10 far-set geometry"));
        }
        let last_far_set_start = (raid_disks / far_set_size - 1) * far_set_size;
        let last_far_set_size = far_set_size + (raid_disks % far_set_size);
        let component_chunks = component_sectors / chunk_sectors;
        let mut chunks = component_chunks / far;
        chunks = chunks
            .checked_mul(raid_disks as u64)
            .ok_or_else(|| Error::invalid("md: array size overflows"))?;
        chunks /= near;
        chunks = chunks
            .checked_mul(near * far)
            .ok_or_else(|| Error::invalid("md: array size overflows"))?;
        chunks = chunks
            .checked_add(raid_disks as u64 - 1)
            .ok_or_else(|| Error::invalid("md: array size overflows"))?
            / raid_disks as u64;
        let stride_sectors = if far_offset {
            chunk_sectors
        } else {
            (chunks / far)
                .checked_mul(chunk_sectors)
                .ok_or_else(|| Error::invalid("md: RAID10 stride overflows"))?
        };
        Raid10Geom {
            near: near as u32,
            far: far as u32,
            far_offset,
            far_set_size,
            last_far_set_start,
            last_far_set_size,
            stride_sectors,
        }
    } else {
        Raid10Geom::default()
    };

    let array_sectors = match level {
        -1 => component_sectors,
        0 => (raid_disks as u64)
            .checked_mul(component_sectors)
            .ok_or_else(|| Error::invalid("md: array size overflows"))?,
        1 => component_sectors,
        4 | 5 => ((raid_disks as u64) - 1)
            .checked_mul(component_sectors)
            .ok_or_else(|| Error::invalid("md: array size overflows"))?,
        6 => ((raid_disks as u64) - 2)
            .checked_mul(component_sectors)
            .ok_or_else(|| Error::invalid("md: array size overflows"))?,
        10 => {
            let near = u64::from(layout & 0xff);
            let far = u64::from((layout >> 8) & 0xff);
            let chunks = component_sectors / chunk_sectors;
            let array_chunks = chunks
                .checked_div(far)
                .and_then(|value| value.checked_mul(raid_disks as u64))
                .and_then(|value| value.checked_div(near))
                .ok_or_else(|| Error::invalid("md: array size overflows"))?;
            array_chunks
                .checked_mul(chunk_sectors)
                .ok_or_else(|| Error::invalid("md: array size overflows"))?
        }
        _ => unreachable!(),
    };
    Ok((
        Geometry {
            level,
            layout,
            chunk_sectors,
            raid_disks,
            raid10,
        },
        array_sectors,
    ))
}

type JournalEntry = BTreeMap<usize, Box<[u8; 4096]>>;
type JournalPages = BTreeMap<u64, JournalEntry>;
type StripeLayout = (usize, usize, Vec<(usize, u64)>);

enum JournalOp {
    Data {
        location: u64,
        page: Box<[u8; 4096]>,
    },
    Parity {
        location: u64,
        pages: Vec<Box<[u8; 4096]>>,
    },
    Flush(Vec<u64>),
}

fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
        }
    }
    crc
}

fn journal_ring_add(start: u64, delta: u64, size: u64) -> Result<u64> {
    if size == 0 {
        return Err(Error::invalid("md: empty journal ring"));
    }
    Ok(((start % size) + (delta % size)) % size)
}

fn journal_read_page(dev: &dyn BlockDevice, data_offset: u64, pos: u64) -> Result<[u8; 4096]> {
    let offset = data_offset
        .checked_add(pos)
        .and_then(|sector| sector.checked_mul(SECTOR))
        .ok_or_else(|| Error::invalid("md: journal page offset overflows"))?;
    let end = offset
        .checked_add(4096)
        .ok_or_else(|| Error::invalid("md: journal page offset overflows"))?;
    if end > dev.size() {
        return Err(Error::invalid(
            "md: journal page extends past the journal device",
        ));
    }
    let mut page = [0u8; 4096];
    dev.read_at(offset, &mut page)?;
    Ok(page)
}

fn journal_rw(value: &[u8], bytes: &mut [u8]) {
    bytes.copy_from_slice(value);
}

fn update_v1_superblock(
    dev: &dyn BlockDevice,
    offset: u64,
    journal_tail: Option<u64>,
) -> Result<()> {
    let mut buf = vec![0u8; 4096];
    dev.read_at(offset, &mut buf)?;
    if le_u32(&buf[0..4]) != MD_MAGIC || le_u32(&buf[4..8]) != 1 {
        return Err(Error::invalid(
            "md: member superblock changed while replaying journal",
        ));
    }
    let max_dev = le_u32(&buf[220..224]) as usize;
    if max_dev == 0 || max_dev > (MD_SUPER_BYTES - 256) / 2 {
        return Err(Error::invalid("md: invalid max_dev in member superblock"));
    }
    let events = le_u64(&buf[200..208]).wrapping_add(1);
    journal_rw(&events.to_le_bytes(), &mut buf[200..208]);
    if let Some(tail) = journal_tail {
        journal_rw(&tail.to_le_bytes(), &mut buf[152..160]);
    }
    buf[216..220].fill(0);
    let checksum = checksum_v1(&buf, max_dev)?;
    journal_rw(&checksum.to_le_bytes(), &mut buf[216..220]);
    dev.write_at(offset, &buf)?;
    dev.flush()
}

/// An assembled Linux md array exposed as a [`BlockDevice`].
pub struct MdDevice {
    members: Vec<Option<Member>>,
    /// Geometry currently used behind the reshape position, or the only
    /// geometry for an array that is not reshaping.
    old: Geometry,
    /// New geometry for sectors behind the reshape position.
    new_geometry: Option<Geometry>,
    reshape: Option<Reshape>,
    size: u64,
    read_only: bool,
    /// Replayed journal pages exposed in memory on read-only opens, keyed by
    /// 4 KiB page sector and then member role.
    journal_pages: Option<JournalPages>,
    /// Version-1 superblocks of all supplied members (for writable journal
    /// invalidation).
    superblocks: Vec<(Arc<dyn BlockDevice>, u64)>,
    io_lock: Mutex<()>,
}

impl MdDevice {
    /// Assemble an md array from its member devices (any order).
    pub fn assemble(members: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        if members.is_empty() {
            return Err(Error::invalid("md: at least one member device is required"));
        }
        let mut infos = Vec::with_capacity(members.len());
        let mut journal: Option<(usize, Superblock)> = None;
        let mut superblocks = Vec::new();
        for (idx, dev) in members.iter().enumerate() {
            let sb = find_superblock(&**dev)?;
            if sb.major == 1 {
                superblocks.push((members[idx].clone(), sb.superblock_offset));
            }
            if sb.role == usize::MAX {
                // Write-intent journal member: the data mapping does not
                // depend on it, but a valid log is replayed below.
                if sb.major == 1 && sb.feature_map & FEATURE_JOURNAL != 0 {
                    if journal.is_some() {
                        return Err(Error::invalid("md: duplicate journal member"));
                    }
                    journal = Some((idx, sb));
                }
                continue;
            }
            let dev_sectors = dev.size() / SECTOR;
            let end = sb
                .data_offset_sectors
                .checked_add(sb.component_sectors)
                .ok_or_else(|| Error::invalid("md: member data range overflows"))?;
            if end > dev_sectors {
                return Err(Error::invalid(format!(
                    "md: member {idx} data range {}..{} sectors exceeds device size {dev_sectors} sectors",
                    sb.data_offset_sectors, end
                )));
            }
            let new_end = sb
                .new_data_offset_sectors
                .checked_add(sb.component_sectors)
                .ok_or_else(|| Error::invalid("md: member new data range overflows"))?;
            if new_end > dev_sectors {
                return Err(Error::invalid(format!(
                    "md: member {idx} new data range {}..{} sectors exceeds device size {dev_sectors} sectors",
                    sb.new_data_offset_sectors, new_end
                )));
            }
            infos.push((idx, sb));
        }
        if infos.is_empty() {
            return Err(Error::invalid(
                "md: at least one active data member is required",
            ));
        }
        let first = infos[0].1.clone();
        if let Some((idx, sb)) = &journal {
            if sb.major != first.major
                || sb.uuid != first.uuid
                || sb.level != first.level
                || sb.layout != first.layout
                || sb.chunk_sectors != first.chunk_sectors
                || sb.raid_disks != first.raid_disks
                || sb.reshape != first.reshape
            {
                return Err(Error::invalid(format!(
                    "md: journal member {idx} metadata does not match the array metadata"
                )));
            }
        }
        for (idx, sb) in &infos[1..] {
            if sb.major != first.major
                || sb.uuid != first.uuid
                || sb.level != first.level
                || sb.layout != first.layout
                || sb.chunk_sectors != first.chunk_sectors
                || sb.raid_disks != first.raid_disks
                || sb.reshape != first.reshape
            {
                return Err(Error::invalid(format!(
                    "md: member {idx} metadata does not match the array metadata"
                )));
            }
        }
        if first.reshape.is_some() && first.level == -1 {
            return Err(Error::unsupported(
                "md: active reshape of a linear array is not supported",
            ));
        }
        validate_level(
            first.level,
            first.raid_disks,
            first.chunk_sectors,
            first.layout,
        )?;
        let old_disks = first
            .reshape
            .as_ref()
            .map(|reshape| {
                i64::try_from(first.raid_disks)
                    .ok()
                    .and_then(|n| n.checked_sub(i64::from(reshape.delta_disks)))
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or_else(|| Error::invalid("md: invalid old raid_disks in reshape"))
            })
            .transpose()?
            .unwrap_or(first.raid_disks);

        let mut roles: Vec<Option<Member>> = vec![None; first.raid_disks.max(old_disks)];
        for (idx, sb) in infos {
            if roles[sb.role].is_some() {
                return Err(Error::invalid(format!(
                    "md: duplicate member for role {}",
                    sb.role
                )));
            }
            roles[sb.role] = Some(Member {
                dev: members[idx].clone(),
                data_offset_sectors: sb.data_offset_sectors,
                new_data_offset_sectors: sb.new_data_offset_sectors,
                component_sectors: sb.component_sectors,
            });
        }
        let missing: Vec<String> = roles
            .iter()
            .enumerate()
            .filter(|(_, m)| m.is_none())
            .map(|(r, _)| r.to_string())
            .collect();
        let present = roles.iter().filter(|m| m.is_some()).count();
        let max_missing = match first.level {
            -1 | 0 => 0,
            1 | 10 => roles.len().saturating_sub(1),
            4 | 5 => 1,
            6 => 2,
            _ => 0,
        };
        if present == 0 || missing.len() > max_missing {
            return Err(Error::invalid(format!(
                "md: missing member role(s) {} (RAID level {} cannot assemble with {} missing)",
                missing.join(", "),
                first.level,
                missing.len()
            )));
        }

        let component_sectors = if first.level == -1 {
            roles
                .iter()
                .flatten()
                .try_fold(0u64, |acc, m| acc.checked_add(m.component_sectors))
                .ok_or_else(|| Error::invalid("md: linear array size overflows"))?
        } else if first.level == 1 {
            roles
                .iter()
                .flatten()
                .map(|m| m.component_sectors)
                .min()
                .unwrap_or(0)
        } else {
            let mut sizes = roles.iter().flatten().map(|m| m.component_sectors);
            let common = sizes
                .next()
                .ok_or_else(|| Error::invalid("md: array has no present members"))?;
            if sizes.any(|size| size != common) {
                return Err(Error::unsupported(format!(
                    "md: unequal member sizes are not supported for RAID level {}",
                    first.level
                )));
            }
            match common.checked_div(first.chunk_sectors) {
                Some(chunks) => chunks * first.chunk_sectors,
                None => common,
            }
        };
        if first.level != -1 && component_sectors == 0 {
            return Err(Error::invalid(
                "md: array has zero usable member size after chunk alignment",
            ));
        }

        let (old, old_array_sectors) = build_geometry(
            first.level,
            first.layout,
            first.chunk_sectors,
            old_disks,
            component_sectors,
        )?;
        let new_geometry = if let Some(reshape) = &first.reshape {
            let (new, new_array_sectors) = build_geometry(
                reshape.new_level,
                reshape.new_layout,
                reshape.new_chunk_sectors,
                first.raid_disks,
                component_sectors,
            )?;
            if new_array_sectors == 0 {
                return Err(Error::invalid("md: new array geometry has zero size"));
            }
            Some(new)
        } else {
            None
        };
        let size = old_array_sectors
            .checked_mul(SECTOR)
            .ok_or_else(|| Error::invalid("md: array byte size overflows"))?;
        if size == 0 {
            return Err(Error::invalid("md: array has zero size"));
        }
        let read_only = roles.iter().flatten().any(|member| member.dev.read_only())
            || journal
                .as_ref()
                .is_some_and(|(idx, _)| members[*idx].read_only());
        let mut device = Self {
            members: roles,
            old,
            new_geometry,
            reshape: first.reshape.clone(),
            size,
            read_only,
            journal_pages: None,
            superblocks,
            io_lock: Mutex::new(()),
        };
        if let Some((idx, sb)) = journal {
            let journal_dev = members[idx].clone();
            device.load_journal(journal_dev, &sb)?;
        }
        Ok(device)
    }

    fn has_member(&self, role: usize) -> bool {
        self.members
            .get(role)
            .and_then(|member| member.as_ref())
            .is_some()
    }

    fn member_offset(&self, role: usize, member_sector: u64, new_offset: bool) -> Result<u64> {
        let member = self
            .members
            .get(role)
            .and_then(|member| member.as_ref())
            .ok_or_else(|| Error::invalid(format!("md: member role {role} is missing")))?;
        let data_offset = if new_offset {
            member.new_data_offset_sectors
        } else {
            member.data_offset_sectors
        };
        let base = data_offset
            .checked_mul(SECTOR)
            .ok_or_else(|| Error::invalid("md: member data offset overflows"))?;
        let off = member_sector
            .checked_mul(SECTOR)
            .ok_or_else(|| Error::invalid("md: member offset overflows"))?;
        base.checked_add(off)
            .ok_or_else(|| Error::invalid("md: member byte offset overflows"))
    }

    fn read_member(
        &self,
        role: usize,
        member_sector: u64,
        buf: &mut [u8; 512],
        new_offset: bool,
    ) -> Result<()> {
        if !new_offset {
            if let Some(page) = self.journal_page(role, member_sector) {
                let within = ((member_sector & 7) * SECTOR) as usize;
                buf.copy_from_slice(&page[within..within + 512]);
                return Ok(());
            }
        }
        let off = self.member_offset(role, member_sector, new_offset)?;
        let member = self
            .members
            .get(role)
            .and_then(|member| member.as_ref())
            .ok_or_else(|| Error::invalid(format!("md: member role {role} is missing")))?;
        member.dev.read_at(off, buf)
    }

    fn journal_page(&self, role: usize, member_sector: u64) -> Option<&[u8; 4096]> {
        let pages = self.journal_pages.as_ref()?;
        pages
            .get(&(member_sector & !7))
            .and_then(|roles| roles.get(&role))
            .map(|page| &**page)
    }

    fn effective_member_page(
        &self,
        pending: &JournalPages,
        role: usize,
        page_sector: u64,
    ) -> Result<Box<[u8; 4096]>> {
        if let Some(page) = pending.get(&page_sector).and_then(|roles| roles.get(&role)) {
            return Ok(page.clone());
        }
        let off = self.member_offset(role, page_sector, false)?;
        let member = self
            .members
            .get(role)
            .and_then(|member| member.as_ref())
            .ok_or_else(|| Error::invalid(format!("md: member role {role} is missing")))?;
        let end = off
            .checked_add(4096)
            .ok_or_else(|| Error::invalid("md: journal member page offset overflows"))?;
        if end > member.dev.size() {
            return Err(Error::invalid(
                "md: journal member page extends past the member device",
            ));
        }
        let mut page = Box::new([0u8; 4096]);
        member.dev.read_at(off, &mut page[..])?;
        Ok(page)
    }

    fn journal_stripe_layout(&self, geom: &Geometry, page_sector: u64) -> Result<StripeLayout> {
        let data_disks = match geom.level {
            4 | 5 => geom.raid_disks - 1,
            6 => geom.raid_disks - 2,
            level => {
                return Err(Error::unsupported(format!(
                    "md: journal replay is not supported for RAID level {level}"
                )))
            }
        };
        let chunk = geom.chunk_sectors;
        if chunk == 0 {
            return Err(Error::invalid("md: journal stripe has zero chunk size"));
        }
        let stripe = page_sector / chunk;
        let within = page_sector % chunk;
        let mut data_roles = Vec::with_capacity(data_disks);
        let mut pd_idx = None;
        let mut qd_idx = 0usize;
        for dd0 in 0..data_disks as u64 {
            let logical = stripe
                .checked_mul(data_disks as u64)
                .and_then(|value| value.checked_add(dd0))
                .and_then(|value| value.checked_mul(chunk))
                .and_then(|value| value.checked_add(within))
                .ok_or_else(|| Error::invalid("md: journal logical sector overflows"))?;
            let (dd, pd, qd, member_sector) = self.raid56_map(geom, logical)?;
            if member_sector != page_sector {
                return Err(Error::invalid("md: journal stripe mapping mismatch"));
            }
            if let Some(previous) = pd_idx {
                if previous != pd {
                    return Err(Error::invalid("md: journal parity role mismatch"));
                }
            } else {
                pd_idx = Some(pd);
            }
            qd_idx = qd;
            data_roles.push((dd, logical));
        }
        Ok((
            pd_idx.ok_or_else(|| Error::invalid("md: empty journal stripe"))?,
            qd_idx,
            data_roles,
        ))
    }

    fn complete_journal_parity(&self, pending: &mut JournalPages) -> Result<()> {
        let keys: Vec<u64> = pending.keys().copied().collect();
        for key in keys {
            let (pd_idx, qd_idx, data_roles) = self.journal_stripe_layout(&self.old, key)?;
            let (has_data, has_p, has_q) = {
                let Some(entry) = pending.get(&key) else {
                    continue;
                };
                let has_data = entry
                    .keys()
                    .any(|role| *role != pd_idx && (self.old.level != 6 || *role != qd_idx));
                let has_p = entry.contains_key(&pd_idx);
                let has_q = self.old.level != 6 || entry.contains_key(&qd_idx);
                (has_data, has_p, has_q)
            };
            if !has_data || (has_p && has_q) {
                continue;
            }
            let mut p = Box::new([0u8; 4096]);
            let mut q = Box::new([0u8; 4096]);
            for (role, _) in data_roles {
                let page = self.effective_member_page(pending, role, key)?;
                let coeff = if self.old.level == 6 {
                    self.raid6_coeff(&self.old, role, pd_idx, qd_idx)
                } else {
                    0
                };
                for i in 0..4096 {
                    p[i] ^= page[i];
                    if self.old.level == 6 {
                        q[i] ^= gf_mul(page[i], coeff);
                    }
                }
            }
            let entry = pending
                .get_mut(&key)
                .ok_or_else(|| Error::invalid("md: journal stripe disappeared"))?;
            if !has_p {
                entry.insert(pd_idx, p);
            }
            if self.old.level == 6 && !has_q {
                entry.insert(qd_idx, q);
            }
        }
        Ok(())
    }

    fn load_journal(&mut self, journal_dev: Arc<dyn BlockDevice>, sb: &Superblock) -> Result<()> {
        if !(4..=6).contains(&self.old.level) {
            return Ok(());
        }
        if self.reshape.is_some() {
            return Err(Error::unsupported(
                "md: journal replay with an active reshape is not supported",
            ));
        }
        let data_offset = sb.data_offset_sectors;
        let device_size = sb
            .data_size_sectors
            .checked_sub(sb.data_size_sectors % JOURNAL_BLOCK_SECTORS)
            .ok_or_else(|| Error::invalid("md: invalid journal size"))?;
        if device_size < JOURNAL_BLOCK_SECTORS {
            return Ok(());
        }
        let tail = sb.journal_tail;
        if tail >= device_size || !tail.is_multiple_of(JOURNAL_BLOCK_SECTORS) {
            return Ok(());
        }
        let seed = crc32c_update(0xFFFF_FFFF, &sb.uuid);
        let mut pending: JournalPages = BTreeMap::new();
        let mut pos = tail;
        let mut expected_seq: Option<u64> = None;
        let mut next_pos = tail;
        let mut next_seq = 0u64;
        let mut scanned = false;
        let max_blocks = device_size / JOURNAL_BLOCK_SECTORS;
        let mut iterations = 0u64;
        loop {
            iterations += 1;
            if iterations > max_blocks {
                break;
            }
            let page = match journal_read_page(&*journal_dev, data_offset, pos) {
                Ok(page) => page,
                Err(_) => break,
            };
            if le_u32(&page[0..4]) != R5LOG_MAGIC || page[8] != R5LOG_VERSION {
                break;
            }
            let meta_size = le_u32(&page[12..16]) as usize;
            let seq = le_u64(&page[16..24]);
            let meta_pos = le_u64(&page[24..32]);
            if !(32..=4096).contains(&meta_size) || meta_pos != pos {
                break;
            }
            if let Some(expected) = expected_seq {
                if seq != expected {
                    break;
                }
            }
            let stored_crc = le_u32(&page[4..8]);
            let mut check = page;
            check[4..8].fill(0);
            if crc32c_update(seed, &check) != stored_crc {
                break;
            }
            let mut ops = Vec::new();
            let mut offset = 32usize;
            let mut payload_sectors = JOURNAL_BLOCK_SECTORS;
            let mut valid = true;
            while offset < meta_size {
                if offset + 4 > meta_size {
                    valid = false;
                    break;
                }
                let kind = le_u16(&page[offset..offset + 2]);
                let flags = le_u16(&page[offset + 2..offset + 4]);
                if flags != 0 {
                    return Err(Error::unsupported(
                        "md: unsupported write-intent journal payload flags",
                    ));
                }
                match kind {
                    R5LOG_PAYLOAD_DATA | R5LOG_PAYLOAD_PARITY => {
                        if offset + 16 > meta_size {
                            valid = false;
                            break;
                        }
                        let size = u64::from(le_u32(&page[offset + 4..offset + 8]));
                        let location = le_u64(&page[offset + 8..offset + 16]);
                        if size == 0 || size % JOURNAL_BLOCK_SECTORS != 0 {
                            valid = false;
                            break;
                        }
                        let pages = usize::try_from(size / JOURNAL_BLOCK_SECTORS)
                            .map_err(|_| Error::invalid("md: journal payload size overflows"))?;
                        let expected_pages = if kind == R5LOG_PAYLOAD_DATA {
                            1
                        } else if self.old.level == 6 {
                            2
                        } else {
                            1
                        };
                        if pages != expected_pages || offset + 16 + pages * 4 > meta_size {
                            return Err(Error::unsupported(
                                "md: unsupported write-intent journal payload size",
                            ));
                        }
                        let mut payload_pages = Vec::with_capacity(pages);
                        for index in 0..pages {
                            let checksum_offset = offset + 16 + index * 4;
                            let stored = le_u32(&page[checksum_offset..checksum_offset + 4]);
                            let page_pos = journal_ring_add(
                                pos,
                                payload_sectors + index as u64 * JOURNAL_BLOCK_SECTORS,
                                device_size,
                            )?;
                            let payload_page =
                                match journal_read_page(&*journal_dev, data_offset, page_pos) {
                                    Ok(page) => page,
                                    Err(_) => {
                                        valid = false;
                                        break;
                                    }
                                };
                            if crc32c_update(seed, &payload_page) != stored {
                                valid = false;
                                break;
                            }
                            payload_pages.push(Box::new(payload_page));
                        }
                        if !valid {
                            break;
                        }
                        payload_sectors = payload_sectors
                            .checked_add(size)
                            .ok_or_else(|| Error::invalid("md: journal payload overflows"))?;
                        if payload_sectors >= device_size {
                            return Err(Error::invalid(
                                "md: journal meta block payload exceeds the log",
                            ));
                        }
                        if kind == R5LOG_PAYLOAD_DATA {
                            ops.push(JournalOp::Data {
                                location,
                                page: payload_pages.pop().ok_or_else(|| {
                                    Error::invalid("md: empty journal data payload")
                                })?,
                            });
                        } else {
                            ops.push(JournalOp::Parity {
                                location,
                                pages: payload_pages,
                            });
                        }
                        offset += 16 + pages * 4;
                    }
                    R5LOG_PAYLOAD_FLUSH => {
                        if offset + 8 > meta_size {
                            valid = false;
                            break;
                        }
                        let size = le_u32(&page[offset + 4..offset + 8]) as usize;
                        if size == 0 || !size.is_multiple_of(8) || offset + 8 + size > meta_size {
                            valid = false;
                            break;
                        }
                        let mut stripes = Vec::with_capacity(size / 8);
                        for index in 0..size / 8 {
                            let at = offset + 8 + index * 8;
                            stripes.push(le_u64(&page[at..at + 8]));
                        }
                        ops.push(JournalOp::Flush(stripes));
                        offset += 8 + size;
                    }
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
            if !valid || offset != meta_size {
                break;
            }
            for op in ops {
                match op {
                    JournalOp::Data { location, page } => {
                        if location % JOURNAL_BLOCK_SECTORS != 0 {
                            return Err(Error::invalid(
                                "md: journal data location is not page aligned",
                            ));
                        }
                        let array_sectors = self.size / SECTOR;
                        if location
                            .checked_add(JOURNAL_BLOCK_SECTORS)
                            .is_none_or(|end| end > array_sectors)
                        {
                            return Err(Error::invalid(
                                "md: journal data payload is outside the array",
                            ));
                        }
                        let (dd_idx, _, _, member_sector) = self.raid56_map(&self.old, location)?;
                        pending
                            .entry(member_sector)
                            .or_default()
                            .insert(dd_idx, page);
                    }
                    JournalOp::Parity { location, pages } => {
                        if location % JOURNAL_BLOCK_SECTORS != 0 {
                            return Err(Error::invalid(
                                "md: journal parity location is not page aligned",
                            ));
                        }
                        let (pd_idx, qd_idx, _) =
                            self.journal_stripe_layout(&self.old, location)?;
                        let entry = pending.entry(location).or_default();
                        entry.insert(pd_idx, pages[0].clone());
                        if self.old.level == 6 {
                            entry.insert(qd_idx, pages[1].clone());
                        }
                    }
                    JournalOp::Flush(stripes) => {
                        for stripe in stripes {
                            pending.remove(&stripe);
                        }
                    }
                }
            }
            scanned = true;
            next_pos = journal_ring_add(pos, payload_sectors, device_size)?;
            next_seq = seq.wrapping_add(1);
            expected_seq = Some(next_seq);
            pos = next_pos;
        }
        if !scanned || pending.is_empty() {
            return Ok(());
        }
        self.complete_journal_parity(&mut pending)?;
        if self.read_only {
            self.journal_pages = Some(pending);
            return Ok(());
        }
        for (member_sector, roles) in &pending {
            for (role, page) in roles {
                if self.has_member(*role) {
                    let offset = self.member_offset(*role, *member_sector, false)?;
                    let member = self
                        .members
                        .get(*role)
                        .and_then(|member| member.as_ref())
                        .ok_or_else(|| Error::invalid("md: journal member disappeared"))?;
                    member.dev.write_at(offset, &page[..])?;
                }
            }
        }
        for member in self.members.iter().flatten() {
            member.dev.flush()?;
        }
        let mut empty = [0u8; 4096];
        empty[0..4].copy_from_slice(&R5LOG_MAGIC.to_le_bytes());
        empty[8] = R5LOG_VERSION;
        empty[12..16].copy_from_slice(&32u32.to_le_bytes());
        let empty_seq = next_seq.wrapping_add(10_000);
        empty[16..24].copy_from_slice(&empty_seq.to_le_bytes());
        empty[24..32].copy_from_slice(&next_pos.to_le_bytes());
        let crc = crc32c_update(seed, &empty);
        empty[4..8].copy_from_slice(&crc.to_le_bytes());
        let empty_offset = data_offset
            .checked_add(next_pos)
            .and_then(|sector| sector.checked_mul(SECTOR))
            .ok_or_else(|| Error::invalid("md: journal tail offset overflows"))?;
        if empty_offset
            .checked_add(4096)
            .is_none_or(|end| end > journal_dev.size())
        {
            return Err(Error::invalid(
                "md: journal tail extends past the journal device",
            ));
        }
        journal_dev.write_at(empty_offset, &empty)?;
        journal_dev.flush()?;
        for (dev, offset) in &self.superblocks {
            let is_journal = Arc::ptr_eq(dev, &journal_dev) && *offset == sb.superblock_offset;
            update_v1_superblock(&**dev, *offset, is_journal.then_some(next_pos))?;
        }
        self.journal_pages = None;
        Ok(())
    }

    fn write_member(
        &self,
        role: usize,
        member_sector: u64,
        buf: &[u8; 512],
        new_offset: bool,
    ) -> Result<()> {
        let off = self.member_offset(role, member_sector, new_offset)?;
        let member = self
            .members
            .get(role)
            .and_then(|member| member.as_ref())
            .ok_or_else(|| Error::invalid(format!("md: member role {role} is missing")))?;
        member.dev.write_at(off, buf)
    }

    fn geometry_for(&self, sector: u64) -> (&Geometry, bool) {
        if let (Some(reshape), Some(new_geometry)) = (&self.reshape, &self.new_geometry) {
            let previous = if reshape.backwards {
                sector < reshape.position
            } else {
                sector >= reshape.position
            };
            if previous {
                (&self.old, false)
            } else {
                (new_geometry, true)
            }
        } else {
            (&self.old, false)
        }
    }

    fn map_raid56(&self, geom: &Geometry, sector: u64) -> Result<(usize, usize, usize, u64)> {
        let chunk = sector / geom.chunk_sectors;
        let within = sector % geom.chunk_sectors;
        let n = geom.raid_disks;
        if geom.level == 5 {
            let data_disks = n - 1;
            let stripe = chunk / data_disks as u64;
            let dd0 = (chunk % data_disks as u64) as usize;
            let s_mod = (stripe % n as u64) as usize;
            let (pd_idx, dd_idx) = match geom.layout {
                0 => {
                    let pd = data_disks - s_mod;
                    let dd = if dd0 >= pd { dd0 + 1 } else { dd0 };
                    (pd, dd)
                }
                1 => {
                    let pd = s_mod;
                    let dd = if dd0 >= pd { dd0 + 1 } else { dd0 };
                    (pd, dd)
                }
                2 => {
                    let pd = data_disks - s_mod;
                    let dd = (pd + 1 + dd0) % n;
                    (pd, dd)
                }
                3 => {
                    let pd = s_mod;
                    let dd = (pd + 1 + dd0) % n;
                    (pd, dd)
                }
                4 => (0, dd0 + 1),
                5 => (data_disks, dd0),
                other => {
                    return Err(Error::unsupported(format!(
                        "md: unsupported RAID5 layout {other}"
                    )))
                }
            };
            let member_sector = stripe * geom.chunk_sectors + within;
            Ok((dd_idx, pd_idx, 0, member_sector))
        } else {
            let data_disks = n - 2;
            let stripe = chunk / data_disks as u64;
            let dd0 = (chunk % data_disks as u64) as usize;
            let s_mod = (stripe % n as u64) as usize;
            let (pd_idx, qd_idx, dd_idx) = match geom.layout {
                0 => {
                    let pd = n - 1 - s_mod;
                    let mut qd = pd + 1;
                    let dd = if pd == n - 1 {
                        qd = 0;
                        dd0 + 1
                    } else if dd0 >= pd {
                        dd0 + 2
                    } else {
                        dd0
                    };
                    (pd, qd, dd)
                }
                1 => {
                    let pd = s_mod;
                    let mut qd = pd + 1;
                    let dd = if pd == n - 1 {
                        qd = 0;
                        dd0 + 1
                    } else if dd0 >= pd {
                        dd0 + 2
                    } else {
                        dd0
                    };
                    (pd, qd, dd)
                }
                2 => {
                    let pd = n - 1 - s_mod;
                    let qd = (pd + 1) % n;
                    let dd = (pd + 2 + dd0) % n;
                    (pd, qd, dd)
                }
                3 => {
                    let pd = s_mod;
                    let qd = (pd + 1) % n;
                    let dd = (pd + 2 + dd0) % n;
                    (pd, qd, dd)
                }
                4 => (0, 1, dd0 + 2),
                5 => (data_disks, data_disks + 1, dd0),
                other => {
                    return Err(Error::unsupported(format!(
                        "md: unsupported RAID6 layout {other}"
                    )))
                }
            };
            let member_sector = stripe * geom.chunk_sectors + within;
            Ok((dd_idx, pd_idx, qd_idx, member_sector))
        }
    }

    fn raid56_map(&self, geom: &Geometry, sector: u64) -> Result<(usize, usize, usize, u64)> {
        if geom.level == 4 {
            let chunk = sector / geom.chunk_sectors;
            let within = sector % geom.chunk_sectors;
            let data_disks = (geom.raid_disks - 1) as u64;
            let role = (chunk % data_disks) as usize;
            let stripe = chunk / data_disks;
            Ok((
                role,
                geom.raid_disks - 1,
                0usize,
                stripe * geom.chunk_sectors + within,
            ))
        } else {
            self.map_raid56(geom, sector)
        }
    }

    fn read_raid56_data(
        &self,
        geom: &Geometry,
        sector: u64,
        out: &mut [u8; 512],
        new_offset: bool,
    ) -> Result<()> {
        let (dd_idx, pd_idx, qd_idx, member_sector) = self.raid56_map(geom, sector)?;
        if self.has_member(dd_idx) {
            return self.read_member(dd_idx, member_sector, out, new_offset);
        }
        if geom.level == 4 || geom.level == 5 {
            if !self.has_member(pd_idx) {
                return Err(Error::invalid(
                    "md: cannot reconstruct data with both the data disk and parity missing",
                ));
            }
            let mut acc = [0u8; 512];
            self.read_member(pd_idx, member_sector, &mut acc, new_offset)?;
            for role in 0..geom.raid_disks {
                if role == pd_idx || role == dd_idx {
                    continue;
                }
                if !self.has_member(role) {
                    return Err(Error::invalid(format!(
                        "md: cannot reconstruct data with member role {role} missing"
                    )));
                }
                let mut buf = [0u8; 512];
                self.read_member(role, member_sector, &mut buf, new_offset)?;
                for i in 0..512 {
                    acc[i] ^= buf[i];
                }
            }
            *out = acc;
            return Ok(());
        }

        let mut missing_data = Vec::new();
        let mut p_avail = [0u8; 512];
        let mut q_avail = [0u8; 512];
        for role in 0..geom.raid_disks {
            if role == pd_idx || role == qd_idx {
                continue;
            }
            if !self.has_member(role) {
                missing_data.push(role);
                continue;
            }
            let mut buf = [0u8; 512];
            self.read_member(role, member_sector, &mut buf, new_offset)?;
            let coeff = self.raid6_coeff(geom, role, pd_idx, qd_idx);
            for i in 0..512 {
                p_avail[i] ^= buf[i];
                q_avail[i] ^= gf_mul(buf[i], coeff);
            }
        }
        match missing_data.len() {
            1 => {
                let missing = missing_data[0];
                if self.has_member(pd_idx) {
                    let mut p = [0u8; 512];
                    self.read_member(pd_idx, member_sector, &mut p, new_offset)?;
                    for i in 0..512 {
                        out[i] = p[i] ^ p_avail[i];
                    }
                    Ok(())
                } else if self.has_member(qd_idx) {
                    let mut q = [0u8; 512];
                    self.read_member(qd_idx, member_sector, &mut q, new_offset)?;
                    let coeff = self.raid6_coeff(geom, missing, pd_idx, qd_idx);
                    let inv = gf_inv(coeff)?;
                    for i in 0..512 {
                        out[i] = gf_mul(q[i] ^ q_avail[i], inv);
                    }
                    Ok(())
                } else {
                    Err(Error::invalid(
                        "md: cannot reconstruct RAID6 data without either parity disk",
                    ))
                }
            }
            2 => {
                if !self.has_member(pd_idx) || !self.has_member(qd_idx) {
                    return Err(Error::invalid(
                        "md: cannot reconstruct two missing RAID6 data disks without both parities",
                    ));
                }
                let a = missing_data[0];
                let b = missing_data[1];
                let ca = self.raid6_coeff(geom, a, pd_idx, qd_idx);
                let cb = self.raid6_coeff(geom, b, pd_idx, qd_idx);
                let denom = ca ^ cb;
                if denom == 0 {
                    return Err(Error::invalid("md: degenerate RAID6 reconstruction"));
                }
                let inv = gf_inv(denom)?;
                let mut p = [0u8; 512];
                let mut q = [0u8; 512];
                self.read_member(pd_idx, member_sector, &mut p, new_offset)?;
                self.read_member(qd_idx, member_sector, &mut q, new_offset)?;
                let mut da = [0u8; 512];
                let mut db = [0u8; 512];
                for i in 0..512 {
                    let pp = p[i] ^ p_avail[i];
                    let qq = q[i] ^ q_avail[i];
                    da[i] = gf_mul(qq ^ gf_mul(cb, pp), inv);
                    db[i] = pp ^ da[i];
                }
                *out = if dd_idx == a { da } else { db };
                Ok(())
            }
            _ => Err(Error::invalid(
                "md: too many missing RAID6 data disks for this stripe",
            )),
        }
    }

    fn raid10_each_copy<F>(&self, geom: &Geometry, sector: u64, mut f: F) -> Result<()>
    where
        F: FnMut(usize, u64) -> Result<()>,
    {
        let r10 = &geom.raid10;
        let near = u64::from(r10.near);
        let far = r10.far as usize;
        let chunk = sector / geom.chunk_sectors;
        let within = sector % geom.chunk_sectors;
        let expanded = chunk
            .checked_mul(near)
            .ok_or_else(|| Error::invalid("md: RAID10 mapping overflows"))?;
        let mut stripe = expanded / geom.raid_disks as u64;
        let mut dev = (expanded % geom.raid_disks as u64) as usize;
        if r10.far_offset {
            stripe = stripe
                .checked_mul(far as u64)
                .ok_or_else(|| Error::invalid("md: RAID10 mapping overflows"))?;
        }
        let mut member_sector = stripe
            .checked_mul(geom.chunk_sectors)
            .and_then(|value| value.checked_add(within))
            .ok_or_else(|| Error::invalid("md: RAID10 mapping overflows"))?;
        for _ in 0..r10.near {
            let mut d = dev;
            let mut s = member_sector;
            f(d, s)?;
            for _ in 1..far {
                let set = d / r10.far_set_size;
                d += near as usize;
                if !geom.raid_disks.is_multiple_of(r10.far_set_size) && d > r10.last_far_set_start {
                    d -= r10.last_far_set_start;
                    d %= r10.last_far_set_size;
                    d += r10.last_far_set_start;
                } else {
                    d %= r10.far_set_size;
                    d += r10.far_set_size * set;
                }
                s = s
                    .checked_add(r10.stride_sectors)
                    .ok_or_else(|| Error::invalid("md: RAID10 mapping overflows"))?;
                f(d, s)?;
            }
            dev += 1;
            if dev >= geom.raid_disks {
                dev = 0;
                member_sector = member_sector
                    .checked_add(geom.chunk_sectors)
                    .ok_or_else(|| Error::invalid("md: RAID10 mapping overflows"))?;
            }
        }
        Ok(())
    }

    fn read_sector(&self, sector: u64, out: &mut [u8; 512]) -> Result<()> {
        let (geom, new_offset) = self.geometry_for(sector);
        match geom.level {
            -1 => {
                let mut start = 0u64;
                for (role, member) in self.members.iter().enumerate() {
                    let Some(member) = member else { continue };
                    let end = start + member.component_sectors;
                    if sector < end {
                        return self.read_member(role, sector - start, out, new_offset);
                    }
                    start = end;
                }
                Err(Error::invalid("md: linear sector out of range"))
            }
            0 => {
                let chunk = sector / geom.chunk_sectors;
                let within = sector % geom.chunk_sectors;
                let role = (chunk % geom.raid_disks as u64) as usize;
                let member_sector = (chunk / geom.raid_disks as u64) * geom.chunk_sectors + within;
                self.read_member(role, member_sector, out, new_offset)
            }
            1 => {
                let mut last_err = None;
                for role in 0..geom.raid_disks {
                    if !self.has_member(role) {
                        continue;
                    }
                    match self.read_member(role, sector, out, new_offset) {
                        Ok(()) => return Ok(()),
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(last_err.unwrap_or_else(|| Error::invalid("md: no readable mirror member")))
            }
            4..=6 => self.read_raid56_data(geom, sector, out, new_offset),
            10 => {
                let mut ok = false;
                let mut last_err = None;
                self.raid10_each_copy(geom, sector, |role, member_sector| {
                    if !ok && self.has_member(role) {
                        match self.read_member(role, member_sector, out, new_offset) {
                            Ok(()) => ok = true,
                            Err(e) => last_err = Some(e),
                        }
                    }
                    Ok(())
                })?;
                if ok {
                    Ok(())
                } else {
                    Err(last_err.unwrap_or_else(|| {
                        Error::invalid("md: no readable RAID10 copy for sector")
                    }))
                }
            }
            _ => unreachable!(),
        }
    }

    fn raid6_coeff(&self, geom: &Geometry, dd_idx: usize, pd_idx: usize, qd_idx: usize) -> u8 {
        let n = geom.raid_disks;
        let d0 = if qd_idx == n - 1 { 0 } else { qd_idx + 1 };
        let mut disk = d0;
        let mut slot = 0usize;
        for _ in 0..n {
            if disk == pd_idx || disk == qd_idx {
                // skip parity disks
            } else if disk == dd_idx {
                let mut coeff = 1u8;
                for _ in 0..slot {
                    coeff = gf_mul(coeff, 2);
                }
                return coeff;
            } else {
                slot += 1;
            }
            disk = (disk + 1) % n;
        }
        0
    }

    fn write_sector(&self, sector: u64, data: &[u8; 512]) -> Result<()> {
        let (geom, new_offset) = self.geometry_for(sector);
        match geom.level {
            -1 => {
                let mut start = 0u64;
                for (role, member) in self.members.iter().enumerate() {
                    let Some(member) = member else { continue };
                    let end = start + member.component_sectors;
                    if sector < end {
                        return self.write_member(role, sector - start, data, new_offset);
                    }
                    start = end;
                }
                Err(Error::invalid("md: linear sector out of range"))
            }
            0 => {
                let chunk = sector / geom.chunk_sectors;
                let within = sector % geom.chunk_sectors;
                let role = (chunk % geom.raid_disks as u64) as usize;
                let member_sector = (chunk / geom.raid_disks as u64) * geom.chunk_sectors + within;
                self.write_member(role, member_sector, data, new_offset)
            }
            1 => {
                let mut wrote = false;
                for role in 0..geom.raid_disks {
                    if !self.has_member(role) {
                        continue;
                    }
                    self.write_member(role, sector, data, new_offset)?;
                    wrote = true;
                }
                if wrote {
                    Ok(())
                } else {
                    Err(Error::invalid("md: no writable mirror member"))
                }
            }
            4..=6 => {
                let (dd_idx, pd_idx, qd_idx, member_sector) = self.raid56_map(geom, sector)?;
                let mut old = [0u8; 512];
                if self.has_member(dd_idx) {
                    self.read_member(dd_idx, member_sector, &mut old, new_offset)?;
                } else {
                    self.read_raid56_data(geom, sector, &mut old, new_offset)?;
                }
                let mut delta = [0u8; 512];
                for i in 0..512 {
                    delta[i] = old[i] ^ data[i];
                }
                if self.has_member(dd_idx) {
                    self.write_member(dd_idx, member_sector, data, new_offset)?;
                }
                if self.has_member(pd_idx) {
                    let mut p = [0u8; 512];
                    self.read_member(pd_idx, member_sector, &mut p, new_offset)?;
                    for i in 0..512 {
                        p[i] ^= delta[i];
                    }
                    self.write_member(pd_idx, member_sector, &p, new_offset)?;
                }
                if geom.level == 6 && self.has_member(qd_idx) {
                    let coeff = self.raid6_coeff(geom, dd_idx, pd_idx, qd_idx);
                    let mut q = [0u8; 512];
                    self.read_member(qd_idx, member_sector, &mut q, new_offset)?;
                    for i in 0..512 {
                        q[i] ^= gf_mul(delta[i], coeff);
                    }
                    self.write_member(qd_idx, member_sector, &q, new_offset)?;
                }
                Ok(())
            }
            10 => {
                let mut wrote = false;
                self.raid10_each_copy(geom, sector, |role, member_sector| {
                    if self.has_member(role) {
                        self.write_member(role, member_sector, data, new_offset)?;
                        wrote = true;
                    }
                    Ok(())
                })?;
                if wrote {
                    Ok(())
                } else {
                    Err(Error::invalid("md: no writable RAID10 copy for sector"))
                }
            }
            _ => unreachable!(),
        }
    }
}

fn gf_inv(a: u8) -> Result<u8> {
    if a == 0 {
        return Err(Error::invalid("md: division by zero in GF(2^8)"));
    }
    let mut base = a;
    let mut exp = 254u8;
    let mut result = 1u8;
    while exp > 0 {
        if exp & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    Ok(result)
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    p
}

impl BlockDevice for MdDevice {
    fn size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.io_lock.lock().expect("md lock poisoned");
        let mut pos = offset;
        let mut dst = buf;
        while !dst.is_empty() {
            let sector = pos / SECTOR;
            let within = (pos % SECTOR) as usize;
            let n = (SECTOR as usize - within).min(dst.len());
            let mut sec = [0u8; 512];
            self.read_sector(sector, &mut sec)?;
            dst[..n].copy_from_slice(&sec[within..within + n]);
            pos += n as u64;
            dst = &mut dst[n..];
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.io_lock.lock().expect("md lock poisoned");
        let mut pos = offset;
        let mut src = buf;
        while !src.is_empty() {
            let sector = pos / SECTOR;
            let within = (pos % SECTOR) as usize;
            let n = (SECTOR as usize - within).min(src.len());
            let mut sec = [0u8; 512];
            if within != 0 || n != SECTOR as usize {
                self.read_sector(sector, &mut sec)?;
            }
            sec[within..within + n].copy_from_slice(&src[..n]);
            self.write_sector(sector, &sec)?;
            pos += n as u64;
            src = &src[n..];
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        let _guard = self.io_lock.lock().expect("md lock poisoned");
        for member in self.members.iter().flatten() {
            member.dev.flush()?;
        }
        Ok(())
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        Ok(())
    }
}
