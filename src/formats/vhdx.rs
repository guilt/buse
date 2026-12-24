//! VHDX image backend (basic dynamic disks).
//!
//! Reads the VHDX headers, region table, metadata items and BAT, and supports
//! full-block payload allocation on write (states 0/2/3 read as zero, state 6
//! is fully present and writable). Partially present blocks (state 7) are read
//! through their chunk sector bitmap (LSB-first) and materialized to state 6 on
//! write. Differencing disks resolve their parent through the parent locator
//! metadata item and inherit parent blocks/sectors for unallocated ranges.
//! Active VHDX logs are validated and replayed: writable opens apply the log
//! and clear its GUID, while read-only opens expose the replayed view through
//! an in-memory overlay without modifying the image.

use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use crate::volumes::{le_u16, le_u32, le_u64};
use std::sync::{Arc, Mutex};

const HEADER_SECTION_SIZE: usize = 4096;
const REGION_TABLE_SIZE: usize = 64 * 1024;
const ONE_MB: u64 = 1024 * 1024;

// GUIDs are stored as on-disk little-endian fields; these are the raw bytes.
const BAT_REGION_GUID: [u8; 16] = [
    0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08,
];
const METADATA_REGION_GUID: [u8; 16] = [
    0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e,
];
const FILE_PARAMETERS_GUID: [u8; 16] = [
    0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b,
];
const VIRTUAL_DISK_SIZE_GUID: [u8; 16] = [
    0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8,
];
const LOGICAL_SECTOR_SIZE_GUID: [u8; 16] = [
    0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f,
];
const PHYSICAL_SECTOR_SIZE_GUID: [u8; 16] = [
    0xc7, 0x48, 0xa3, 0xcd, 0x5d, 0x44, 0x71, 0x44, 0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5, 0x56,
];
const PARENT_LOCATOR_GUID: [u8; 16] = [
    0x2d, 0x5f, 0xd3, 0xa8, 0x0b, 0xb3, 0x4d, 0x45, 0xab, 0xf7, 0xd3, 0xd8, 0x48, 0x34, 0xab, 0x0c,
];
const PARENT_LOCATOR_TYPE_GUID: [u8; 16] = [
    0xb7, 0xef, 0x4a, 0xb0, 0x9e, 0xd1, 0x81, 0x4a, 0xb7, 0x89, 0x25, 0xb8, 0xe9, 0x44, 0x59, 0x13,
];

fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    crc
}

fn crc32c(data: &[u8]) -> u32 {
    !crc32c_update(0xFFFF_FFFF, data)
}

const LOG_SECTOR: usize = 4096;
const LOG_SECTOR_U64: u64 = 4096;
const LOG_SIGNATURE: u32 = 0x6567_6f6c; // "loge"
const LOG_DESC_SIGNATURE: u32 = 0x6373_6564; // "desc"
const LOG_ZERO_SIGNATURE: u32 = 0x6f72_657a; // "zero"
const LOG_DATA_SIGNATURE: u32 = 0x6174_6164; // "data"

#[derive(Clone)]
enum LogOp {
    Write {
        offset: u64,
        data: Box<[u8; LOG_SECTOR]>,
    },
    Zero {
        offset: u64,
        len: u64,
    },
}

struct LogEntry {
    sequence: u64,
    flushed_file_offset: u64,
    last_file_offset: u64,
    ops: Vec<LogOp>,
}

struct LogReplay {
    entries: Vec<LogEntry>,
}

struct LogHeader {
    entry_length: usize,
    sequence: u64,
    descriptor_count: usize,
    log_guid: [u8; 16],
    flushed_file_offset: u64,
    last_file_offset: u64,
}

fn parse_log_header(raw: &[u8]) -> Option<LogHeader> {
    if raw.len() < 64 || le_u32(&raw[0..4]) != LOG_SIGNATURE {
        return None;
    }
    let entry_length = le_u32(&raw[8..12]) as usize;
    let sequence = le_u64(&raw[16..24]);
    let descriptor_count = le_u32(&raw[24..28]) as usize;
    let mut log_guid = [0u8; 16];
    log_guid.copy_from_slice(&raw[32..48]);
    Some(LogHeader {
        entry_length,
        sequence,
        descriptor_count,
        log_guid,
        flushed_file_offset: le_u64(&raw[48..56]),
        last_file_offset: le_u64(&raw[56..64]),
    })
}

fn read_log_ring(
    inner: &dyn BlockDevice,
    log_offset: u64,
    log_length: u64,
    mut position: u64,
    buf: &mut [u8],
) -> Result<()> {
    let mut done = 0usize;
    while done < buf.len() {
        let remaining_in_ring = log_length - position;
        let take = usize::try_from(remaining_in_ring.min((buf.len() - done) as u64))
            .map_err(|_| Error::invalid("VHDX: log range is too large"))?;
        inner.read_at(log_offset + position, &mut buf[done..done + take])?;
        done += take;
        position = (position + take as u64) % log_length;
    }
    Ok(())
}

fn parse_log_entry(
    entry: &[u8],
    log_length: u64,
    active_header: &[u8; HEADER_SECTION_SIZE],
    expected_sequence: Option<u64>,
) -> Option<LogEntry> {
    let hdr = parse_log_header(entry)?;
    if hdr.entry_length == 0
        || hdr.entry_length as u64 > log_length
        || hdr.entry_length % LOG_SECTOR != 0
        || hdr.sequence == 0
        || expected_sequence.is_some_and(|expected| hdr.sequence != expected)
        || hdr.log_guid != active_header[48..64]
        || hdr.descriptor_count > hdr.entry_length / 32
    {
        return None;
    }
    if entry.len() < hdr.entry_length {
        return None;
    }
    let entry = &entry[..hdr.entry_length];
    let stored_crc = le_u32(&entry[4..8]);
    let mut crc = crc32c_update(0xFFFF_FFFF, &entry[0..4]);
    crc = crc32c_update(crc, &[0, 0, 0, 0]);
    crc = crc32c_update(crc, &entry[8..]);
    if !crc != stored_crc {
        return None;
    }
    let total_sectors = hdr.entry_length / LOG_SECTOR;
    let desc_sectors = hdr.descriptor_count.saturating_add(2).div_ceil(128);
    if desc_sectors == 0 || desc_sectors > total_sectors {
        return None;
    }
    let desc_area = &entry[..desc_sectors * LOG_SECTOR];
    if 64 + hdr.descriptor_count * 32 > desc_area.len() {
        return None;
    }
    let mut data_position = desc_sectors * LOG_SECTOR;
    let mut ops = Vec::with_capacity(hdr.descriptor_count);
    for index in 0..hdr.descriptor_count {
        let at = 64 + index * 32;
        let desc = &desc_area[at..at + 32];
        let signature = le_u32(&desc[0..4]);
        let file_offset = le_u64(&desc[16..24]);
        let sequence = le_u64(&desc[24..32]);
        if sequence != hdr.sequence || !file_offset.is_multiple_of(LOG_SECTOR_U64) {
            return None;
        }
        match signature {
            LOG_DESC_SIGNATURE => {
                if data_position + LOG_SECTOR > hdr.entry_length {
                    return None;
                }
                let data = &entry[data_position..data_position + LOG_SECTOR];
                data_position += LOG_SECTOR;
                if le_u32(&data[0..4]) != LOG_DATA_SIGNATURE {
                    return None;
                }
                let seq_high = le_u32(&data[4..8]);
                let seq_low = le_u32(&data[LOG_SECTOR - 4..]);
                let data_sequence = (u64::from(seq_high) << 32) | u64::from(seq_low);
                if data_sequence != hdr.sequence {
                    return None;
                }
                let mut sector = [0u8; LOG_SECTOR];
                sector[0..8].copy_from_slice(&desc[8..16]);
                sector[8..4092].copy_from_slice(&data[8..4092]);
                sector[4092..4096].copy_from_slice(&desc[4..8]);
                ops.push(LogOp::Write {
                    offset: file_offset,
                    data: Box::new(sector),
                });
            }
            LOG_ZERO_SIGNATURE => {
                let len = le_u64(&desc[8..16]);
                if len == 0 || !len.is_multiple_of(LOG_SECTOR_U64) {
                    return None;
                }
                file_offset.checked_add(len)?;
                ops.push(LogOp::Zero {
                    offset: file_offset,
                    len,
                });
            }
            _ => return None,
        }
    }
    Some(LogEntry {
        sequence: hdr.sequence,
        flushed_file_offset: hdr.flushed_file_offset,
        last_file_offset: hdr.last_file_offset,
        ops,
    })
}

fn parse_log_replay(
    inner: &dyn BlockDevice,
    header: &[u8; HEADER_SECTION_SIZE],
) -> Result<Option<LogReplay>> {
    let log_length = u64::from(le_u32(&header[68..72]));
    let log_offset = le_u64(&header[72..80]);
    if header[48..64].iter().all(|&b| b == 0) || log_length == 0 {
        return Ok(None);
    }
    if le_u16(&header[64..66]) != 0 {
        return Err(Error::invalid("VHDX: unsupported log version"));
    }
    if log_offset < ONE_MB
        || !log_offset.is_multiple_of(ONE_MB)
        || !log_length.is_multiple_of(ONE_MB)
        || log_offset
            .checked_add(log_length)
            .is_none_or(|end| end > inner.size())
    {
        return Err(Error::invalid("VHDX: invalid log location or length"));
    }
    let log_sectors = usize::try_from(log_length / LOG_SECTOR_U64)
        .map_err(|_| Error::invalid("VHDX: log is too large"))?;
    let mut best: Option<(u64, Vec<LogEntry>)> = None;
    let mut sector = 0usize;
    while sector < log_sectors {
        let position = sector as u64 * LOG_SECTOR_U64;
        let mut header_bytes = [0u8; 64];
        read_log_ring(inner, log_offset, log_length, position, &mut header_bytes)?;
        let Some(first_header) = parse_log_header(&header_bytes) else {
            sector += 1;
            continue;
        };
        if first_header.entry_length == 0
            || first_header.entry_length as u64 > log_length
            || first_header.entry_length % LOG_SECTOR != 0
            || first_header.sequence == 0
            || first_header.log_guid != header[48..64]
            || first_header.descriptor_count > first_header.entry_length / 32
        {
            sector += 1;
            continue;
        }
        let mut entries = Vec::new();
        let mut consumed = 0usize;
        let mut cursor = position;
        let mut expected = None;
        let mut last_sequence = 0u64;
        while consumed < log_sectors {
            let mut peek = [0u8; 64];
            read_log_ring(inner, log_offset, log_length, cursor, &mut peek)?;
            let Some(hdr) = parse_log_header(&peek) else {
                break;
            };
            if hdr.entry_length == 0
                || hdr.entry_length as u64 > log_length
                || hdr.entry_length % LOG_SECTOR != 0
                || hdr.sequence == 0
                || hdr.log_guid != header[48..64]
                || hdr.descriptor_count > hdr.entry_length / 32
                || expected.is_some_and(|value| hdr.sequence != value)
            {
                break;
            }
            let sectors_for_entry = hdr.entry_length / LOG_SECTOR;
            if consumed + sectors_for_entry > log_sectors {
                break;
            }
            let mut raw = vec![0u8; hdr.entry_length];
            read_log_ring(inner, log_offset, log_length, cursor, &mut raw)?;
            let Some(entry) = parse_log_entry(&raw, log_length, header, expected) else {
                break;
            };
            last_sequence = entry.sequence;
            entries.push(entry);
            consumed += sectors_for_entry;
            cursor = (cursor + hdr.entry_length as u64) % log_length;
            expected = Some(last_sequence + 1);
        }
        if !entries.is_empty() {
            if best
                .as_ref()
                .is_none_or(|(best_seq, _)| last_sequence > *best_seq)
            {
                best = Some((last_sequence, entries));
            }
            sector += consumed.max(1);
        } else {
            sector += 1;
        }
    }
    Ok(best.map(|(_, entries)| LogReplay { entries }))
}

/// Read-only view of a VHDX image with a validated log replayed in memory.
/// It never writes to the backing image.
struct LogOverlay {
    base: Arc<dyn BlockDevice>,
    ops: Vec<LogOp>,
    size: u64,
}

impl BlockDevice for LogOverlay {
    fn size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        self.base.block_size()
    }

    fn read_only(&self) -> bool {
        true
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        buf.fill(0);
        let base_size = self.base.size();
        if offset < base_size {
            let take = usize::try_from((base_size - offset).min(buf.len() as u64)).unwrap_or(0);
            self.base.read_at(offset, &mut buf[..take])?;
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| Error::invalid("VHDX: overlay read overflows"))?;
        for op in &self.ops {
            match op {
                LogOp::Write {
                    offset: op_offset,
                    data,
                } => {
                    let start = offset.max(*op_offset);
                    let op_end = op_offset.saturating_add(LOG_SECTOR_U64);
                    let stop = end.min(op_end);
                    if start < stop {
                        let dst = (start - offset) as usize;
                        let src = (start - op_offset) as usize;
                        let n = (stop - start) as usize;
                        buf[dst..dst + n].copy_from_slice(&data[src..src + n]);
                    }
                }
                LogOp::Zero {
                    offset: op_offset,
                    len,
                } => {
                    let start = offset.max(*op_offset);
                    let op_end = op_offset.saturating_add(*len);
                    let stop = end.min(op_end);
                    if start < stop {
                        let dst = (start - offset) as usize;
                        let n = (stop - start) as usize;
                        buf[dst..dst + n].fill(0);
                    }
                }
            }
        }
        Ok(())
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<()> {
        Err(Error::ReadOnly)
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }

    fn discard(&self, _offset: u64, _len: u64) -> Result<()> {
        Err(Error::ReadOnly)
    }

    fn path(&self) -> Option<&std::path::Path> {
        self.base.path()
    }
}

fn apply_log_to_disk(
    inner: &dyn BlockDevice,
    replay: &LogReplay,
    header: &[u8; HEADER_SECTION_SIZE],
    active_offset: u64,
    active_sequence: u64,
) -> Result<()> {
    let base_size = inner.size();
    let mut required_size = base_size;
    for entry in &replay.entries {
        if entry.flushed_file_offset > base_size {
            return Err(Error::invalid(
                "VHDX: log flushed file offset exceeds image size",
            ));
        }
        required_size = required_size.max(entry.last_file_offset);
    }
    let new_size = if required_size > base_size {
        required_size.div_ceil(ONE_MB) * ONE_MB
    } else {
        base_size
    };
    if new_size > inner.size() {
        inner.resize(new_size)?;
    }
    for entry in &replay.entries {
        for op in &entry.ops {
            match op {
                LogOp::Write { offset, data } => inner.write_at(*offset, &data[..])?,
                LogOp::Zero { offset, len } => {
                    let zeros = [0u8; LOG_SECTOR];
                    let mut at = *offset;
                    let end = offset
                        .checked_add(*len)
                        .ok_or_else(|| Error::invalid("VHDX: log zero range overflows"))?;
                    while at < end {
                        inner.write_at(at, &zeros)?;
                        at += LOG_SECTOR_U64;
                    }
                }
            }
        }
    }
    // Mark the log empty in both header copies, using increasing sequence
    // numbers so either active header carries a zero log GUID.
    let inactive_offset = if active_offset == 64 * 1024 {
        128 * 1024
    } else {
        64 * 1024
    };
    for (offset, sequence) in [
        (inactive_offset, active_sequence + 1),
        (active_offset, active_sequence + 2),
    ] {
        let mut section = *header;
        section[8..16].copy_from_slice(&sequence.to_le_bytes());
        section[48..64].fill(0);
        section[4..8].fill(0);
        let crc = crc32c(&section);
        section[4..8].copy_from_slice(&crc.to_le_bytes());
        inner.write_at(offset, &section)?;
    }
    inner.flush()
}

fn validate_checksum(section: &[u8], checksum_at: usize) -> bool {
    if checksum_at + 4 > section.len() {
        return false;
    }
    let stored = le_u32(&section[checksum_at..checksum_at + 4]);
    let mut copy = section.to_vec();
    copy[checksum_at..checksum_at + 4].fill(0);
    stored == crc32c(&copy)
}

struct Region {
    offset: u64,
    length: u32,
}

struct State {
    virtual_size: u64,
    logical_sector_size: u32,
    block_size: u64,
    chunk_ratio: u64,
    bat_offset: u64,
    bat: Vec<u64>,
}

/// VHDX image exposed as a [`BlockDevice`].
pub struct VhdxBackend {
    inner: Arc<dyn BlockDevice>,
    parent: Option<Box<dyn BlockDevice>>,
    read_only: bool,
    state: Mutex<State>,
}

fn decode_utf16le(raw: &[u8]) -> String {
    let mut end = raw.len();
    while end >= 2 && raw[end - 2] == 0 && raw[end - 1] == 0 {
        end -= 2;
    }
    let units: Vec<u16> = raw[..end - end % 2]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    String::from_utf16_lossy(&units)
}

fn parse_parent_locator(data: &[u8]) -> Result<Option<String>> {
    if data.len() < 20 || data[0..16] != PARENT_LOCATOR_TYPE_GUID {
        return Err(Error::invalid("VHDX: invalid parent locator metadata item"));
    }
    let count = le_u16(&data[18..20]) as usize;
    if 20 + count * 12 > data.len() {
        return Err(Error::invalid(
            "VHDX: parent locator entry count is invalid",
        ));
    }
    let mut relative = None;
    let mut absolute = None;
    for i in 0..count {
        let entry = &data[20 + i * 12..32 + i * 12];
        let key_off = le_u32(&entry[0..4]) as usize;
        let val_off = le_u32(&entry[4..8]) as usize;
        let key_len = le_u16(&entry[8..10]) as usize;
        let val_len = le_u16(&entry[10..12]) as usize;
        let key_end = key_off
            .checked_add(key_len)
            .ok_or_else(|| Error::invalid("VHDX: parent locator key overflows"))?;
        let val_end = val_off
            .checked_add(val_len)
            .ok_or_else(|| Error::invalid("VHDX: parent locator value overflows"))?;
        if key_end > data.len() || val_end > data.len() {
            return Err(Error::invalid(
                "VHDX: parent locator entry extends beyond metadata",
            ));
        }
        let key = decode_utf16le(&data[key_off..key_end]);
        let value = decode_utf16le(&data[val_off..val_end]);
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if value.is_empty() {
            continue;
        }
        if key == "relative_path" {
            relative = Some(value);
        } else if key == "absolute_win32_path" || key == "volume_path" {
            absolute = Some(value);
        }
    }
    Ok(relative.or(absolute))
}

impl VhdxBackend {
    pub fn open(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        Self::open_depth(inner, 0)
    }

    pub(crate) fn open_depth(inner: Arc<dyn BlockDevice>, depth: usize) -> Result<Self> {
        let mut inner = inner;
        if inner.size() < 2 * ONE_MB {
            return Err(Error::invalid("VHDX: image is too small"));
        }
        let mut ident = [0u8; 8];
        inner.read_at(0, &mut ident)?;
        if &ident != b"vhdxfile" {
            return Err(Error::invalid("VHDX: missing 'vhdxfile' signature"));
        }

        // Pick the valid header with the highest sequence number.
        let mut best_header: Option<(u64, u64, [u8; HEADER_SECTION_SIZE])> = None;
        for offset in [64 * 1024u64, 128 * 1024] {
            if offset + HEADER_SECTION_SIZE as u64 > inner.size() {
                continue;
            }
            let mut hdr = [0u8; HEADER_SECTION_SIZE];
            inner.read_at(offset, &mut hdr)?;
            if &hdr[0..4] != b"head" || !validate_checksum(&hdr, 4) {
                continue;
            }
            if le_u16(&hdr[66..68]) != 1 {
                continue;
            }
            let seq = le_u64(&hdr[8..16]);
            if best_header.as_ref().is_none_or(|(best, _, _)| seq > *best) {
                best_header = Some((seq, offset, hdr));
            }
        }
        let Some((active_sequence, active_offset, header)) = best_header else {
            return Err(Error::invalid("VHDX: no valid header found"));
        };
        // Version must be 1; log fields indicate active log replay need.
        let log_length = le_u32(&header[68..72]);
        if log_length != 0 && u64::from(log_length) > inner.size() {
            return Err(Error::invalid("VHDX: invalid log length"));
        }
        let read_only = inner.read_only();
        if let Some(replay) = parse_log_replay(&*inner, &header)? {
            if read_only {
                // Forensics/read-only: never write to the image. Present the
                // logged state through an overlay instead.
                let mut ops = Vec::new();
                let mut virtual_size = inner.size();
                for entry in &replay.entries {
                    if entry.flushed_file_offset > inner.size() {
                        return Err(Error::invalid(
                            "VHDX: log flushed file offset exceeds image size",
                        ));
                    }
                    if entry.last_file_offset > virtual_size {
                        virtual_size = entry.last_file_offset;
                    }
                    for op in &entry.ops {
                        ops.push(op.clone());
                    }
                }
                if virtual_size > inner.size() {
                    virtual_size = virtual_size.div_ceil(ONE_MB) * ONE_MB;
                }
                inner = Arc::new(LogOverlay {
                    base: inner,
                    ops,
                    size: virtual_size,
                });
            } else {
                apply_log_to_disk(&*inner, &replay, &header, active_offset, active_sequence)?;
            }
        }

        // Parse a valid region table (primary at 192KiB, backup at 256KiB).
        let mut regions: Option<(Region, Region)> = None;
        for offset in [192 * 1024u64, 256 * 1024] {
            if offset + REGION_TABLE_SIZE as u64 > inner.size() {
                continue;
            }
            let mut table = vec![0u8; REGION_TABLE_SIZE];
            inner.read_at(offset, &mut table)?;
            if &table[0..4] != b"regi" || !validate_checksum(&table, 4) {
                continue;
            }
            let count = le_u32(&table[8..12]) as usize;
            if count > 2048 || 16 + count * 32 > REGION_TABLE_SIZE {
                return Err(Error::invalid("VHDX: invalid region table entry count"));
            }
            let mut bat = None;
            let mut metadata = None;
            for i in 0..count {
                let entry = &table[16 + i * 32..16 + (i + 1) * 32];
                let guid = &entry[0..16];
                let file_offset = le_u64(&entry[16..24]);
                let length = le_u32(&entry[24..28]);
                let region = Region {
                    offset: file_offset,
                    length,
                };
                if guid == BAT_REGION_GUID {
                    bat = Some(region);
                } else if guid == METADATA_REGION_GUID {
                    metadata = Some(region);
                }
            }
            if let (Some(bat), Some(metadata)) = (bat, metadata) {
                regions = Some((bat, metadata));
                break;
            }
        }
        let Some((bat_region, metadata_region)) = regions else {
            return Err(Error::invalid("VHDX: missing BAT or metadata region"));
        };

        // Parse metadata items.
        let md_len = u64::from(metadata_region.length);
        let md_end = metadata_region
            .offset
            .checked_add(md_len)
            .ok_or_else(|| Error::invalid("VHDX: metadata region offset overflows"))?;
        if md_end > inner.size() || !(64 * 1024..=64 * 1024 * 1024).contains(&md_len) {
            return Err(Error::invalid("VHDX: invalid metadata region"));
        }
        let md_len = usize::try_from(md_len)
            .map_err(|_| Error::invalid("VHDX: metadata region is too large"))?;
        let mut md = vec![0u8; md_len];
        inner.read_at(metadata_region.offset, &mut md)?;
        if &md[0..8] != b"metadata" {
            return Err(Error::invalid("VHDX: missing metadata signature"));
        }
        let item_count = le_u16(&md[10..12]) as usize;
        if item_count > 2048 || 32 + item_count * 32 > md.len() {
            return Err(Error::invalid("VHDX: invalid metadata item count"));
        }
        let mut block_size = None;
        let mut virtual_size = None;
        let mut logical_sector_size = None;
        let mut has_parent = false;
        let mut parent_hint: Option<String> = None;
        for i in 0..item_count {
            let entry = &md[32 + i * 32..32 + (i + 1) * 32];
            let guid = &entry[0..16];
            let offset = le_u32(&entry[16..20]) as usize;
            let length = le_u32(&entry[20..24]) as usize;
            if offset.checked_add(length).is_none_or(|end| end > md.len()) {
                return Err(Error::invalid("VHDX: metadata item out of range"));
            }
            let data = &md[offset..offset + length];
            if guid == FILE_PARAMETERS_GUID && length >= 8 {
                block_size = Some(u64::from(le_u32(&data[0..4])));
                has_parent = le_u32(&data[4..8]) & 2 != 0;
            } else if guid == PARENT_LOCATOR_GUID {
                parent_hint = parse_parent_locator(data)?;
            } else if guid == VIRTUAL_DISK_SIZE_GUID && length >= 8 {
                virtual_size = Some(le_u64(&data[0..8]));
            } else if guid == LOGICAL_SECTOR_SIZE_GUID && length >= 4 {
                logical_sector_size = Some(le_u32(&data[0..4]));
            } else if guid == PHYSICAL_SECTOR_SIZE_GUID && length >= 4 {
                let physical = le_u32(&data[0..4]);
                if physical != 512 && physical != 4096 {
                    return Err(Error::invalid(format!(
                        "VHDX: invalid physical sector size {physical}"
                    )));
                }
            }
        }
        let block_size =
            block_size.ok_or_else(|| Error::invalid("VHDX: missing file parameters"))?;
        let virtual_size =
            virtual_size.ok_or_else(|| Error::invalid("VHDX: missing virtual disk size"))?;
        let logical_sector_size = logical_sector_size
            .ok_or_else(|| Error::invalid("VHDX: missing logical sector size"))?;
        if logical_sector_size != 512 && logical_sector_size != 4096 {
            return Err(Error::invalid(format!(
                "VHDX: unsupported logical sector size {logical_sector_size}"
            )));
        }
        if block_size == 0
            || !block_size.is_power_of_two()
            || !(ONE_MB..=256 * ONE_MB).contains(&block_size)
            || !block_size.is_multiple_of(ONE_MB)
        {
            return Err(Error::invalid(format!(
                "VHDX: invalid payload block size {block_size}"
            )));
        }
        let parent = if has_parent {
            let hint = parent_hint
                .ok_or_else(|| Error::invalid("VHDX: differencing disk has no parent locator"))?;
            let image_path = inner.path().ok_or_else(|| {
                Error::unsupported(
                    "VHDX: differencing disks require the image to be opened from a file path",
                )
            })?;
            let cleaned = if cfg!(windows) {
                hint.clone()
            } else {
                hint.replace('\\', "/")
            };
            let path = if std::path::Path::new(&cleaned).is_absolute() {
                std::path::PathBuf::from(&cleaned)
            } else {
                image_path
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .join(&cleaned)
            };
            Some(super::open_backing(&path, depth + 1)?)
        } else {
            None
        };
        let chunk_ratio = (1u64 << 23) * u64::from(logical_sector_size) / block_size;
        if chunk_ratio == 0 || !chunk_ratio.is_power_of_two() {
            return Err(Error::invalid(format!(
                "VHDX: invalid chunk ratio {chunk_ratio}"
            )));
        }
        if virtual_size == 0 || virtual_size % u64::from(logical_sector_size) != 0 {
            return Err(Error::invalid(format!(
                "VHDX: invalid virtual size {virtual_size}"
            )));
        }
        let bat_end = bat_region
            .offset
            .checked_add(u64::from(bat_region.length))
            .ok_or_else(|| Error::invalid("VHDX: BAT region offset overflows"))?;
        if bat_end > inner.size() {
            return Err(Error::invalid("VHDX: BAT region out of range"));
        }
        let payload_blocks = virtual_size.div_ceil(block_size);
        let chunks = payload_blocks.div_ceil(chunk_ratio).max(1);
        let bat_entries = chunks
            .checked_mul(
                chunk_ratio
                    .checked_add(1)
                    .ok_or_else(|| Error::invalid("VHDX: chunk ratio overflows"))?,
            )
            .ok_or_else(|| Error::invalid("VHDX: BAT entry count overflows"))?;
        let bat_entries_bytes = bat_entries
            .checked_mul(8)
            .ok_or_else(|| Error::invalid("VHDX: BAT size overflows"))?;
        if bat_entries_bytes > u64::from(bat_region.length) {
            return Err(Error::invalid("VHDX: BAT region is too small"));
        }
        let bat_len = usize::try_from(bat_entries_bytes)
            .map_err(|_| Error::invalid("VHDX: BAT is too large for this platform"))?;
        let mut raw_bat = vec![0u8; bat_len];
        inner.read_at(bat_region.offset, &mut raw_bat)?;
        let bat: Vec<u64> = raw_bat
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| le_u64(c))
            .collect();
        let read_only = inner.read_only();
        Ok(Self {
            inner,
            parent,
            read_only,
            state: Mutex::new(State {
                virtual_size,
                logical_sector_size,
                block_size,
                chunk_ratio,
                bat_offset: bat_region.offset,
                bat,
            }),
        })
    }

    fn bat_entry_index(state: &State, payload_block: u64) -> usize {
        (payload_block + payload_block / state.chunk_ratio) as usize
    }

    fn entry_data_offset(entry: u64) -> u64 {
        (entry >> 20) << 20
    }

    fn sector_bitmap_entry_index(state: &State, payload_block: u64) -> Result<usize> {
        let chunk = payload_block / state.chunk_ratio;
        let entries_per_chunk = state
            .chunk_ratio
            .checked_add(1)
            .ok_or_else(|| Error::invalid("VHDX: chunk ratio overflows"))?;
        let idx = chunk
            .checked_mul(entries_per_chunk)
            .and_then(|v| v.checked_add(state.chunk_ratio))
            .ok_or_else(|| Error::invalid("VHDX: sector bitmap index overflows"))?;
        usize::try_from(idx).map_err(|_| Error::invalid("VHDX: sector bitmap index is too large"))
    }

    /// Returns the file offset of the sector bitmap block for `payload_block`'s
    /// chunk, or `None` if no bitmap is allocated (all sectors absent).
    fn sector_bitmap_offset(&self, state: &State, payload_block: u64) -> Result<Option<u64>> {
        let idx = Self::sector_bitmap_entry_index(state, payload_block)?;
        let entry = *state
            .bat
            .get(idx)
            .ok_or_else(|| Error::invalid("VHDX: sector bitmap BAT entry out of range"))?;
        match entry & 0x7 {
            0 | 2 | 3 => Ok(None),
            6 => {
                let offset = Self::entry_data_offset(entry);
                let end = offset
                    .checked_add(ONE_MB)
                    .ok_or_else(|| Error::invalid("VHDX: sector bitmap offset overflows"))?;
                if end > self.inner.size() {
                    return Err(Error::invalid(
                        "VHDX: sector bitmap block exceeds image size",
                    ));
                }
                Ok(Some(offset))
            }
            state => Err(Error::invalid(format!(
                "VHDX: invalid sector bitmap BAT entry state {state}"
            ))),
        }
    }

    fn sector_present(
        &self,
        bitmap_offset: Option<u64>,
        sectors_per_block: u64,
        payload_block: u64,
        sector_in_block: u64,
        chunk_ratio: u64,
    ) -> Result<bool> {
        let Some(bitmap_offset) = bitmap_offset else {
            return Ok(false);
        };
        let block_in_chunk = payload_block % chunk_ratio;
        let bit = block_in_chunk
            .checked_mul(sectors_per_block)
            .and_then(|v| v.checked_add(sector_in_block))
            .ok_or_else(|| Error::invalid("VHDX: sector bitmap bit index overflows"))?;
        if bit >= ONE_MB * 8 {
            return Err(Error::invalid("VHDX: sector bitmap bit index out of range"));
        }
        let mut byte = [0u8; 1];
        self.inner.read_at(bitmap_offset + bit / 8, &mut byte)?;
        Ok(byte[0] & (1 << (bit % 8)) != 0)
    }

    fn read_parent_range(
        parent: Option<&dyn BlockDevice>,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        buf.fill(0);
        let Some(parent) = parent else {
            return Ok(());
        };
        let size = parent.size();
        if offset >= size {
            return Ok(());
        }
        let take = ((size - offset) as usize).min(buf.len());
        parent.read_at(offset, &mut buf[..take])
    }

    fn read_bytes(&self, offset: u64, buf: &mut [u8], state: &State) -> Result<()> {
        let mut pos = offset;
        let mut out = buf;
        while !out.is_empty() {
            let block = pos / state.block_size;
            let in_block = pos % state.block_size;
            let n = ((state.block_size - in_block) as usize).min(out.len());
            let idx = Self::bat_entry_index(state, block);
            let entry = *state
                .bat
                .get(idx)
                .ok_or_else(|| Error::invalid("VHDX: BAT index out of range"))?;
            let entry_state = entry & 0x7;
            match entry_state {
                0 => {
                    let virtual_block = block * state.block_size + in_block;
                    Self::read_parent_range(self.parent.as_deref(), virtual_block, &mut out[..n])?;
                }
                2 | 3 => out[..n].fill(0),
                6 => {
                    let abs = Self::entry_data_offset(entry) + in_block;
                    if abs + n as u64 > self.inner.size() {
                        return Err(Error::invalid("VHDX: payload block exceeds image size"));
                    }
                    self.inner.read_at(abs, &mut out[..n])?;
                }
                7 => {
                    let data_offset = Self::entry_data_offset(entry);
                    if data_offset
                        .checked_add(state.block_size)
                        .is_none_or(|end| end > self.inner.size())
                    {
                        return Err(Error::invalid(
                            "VHDX: partially present payload block exceeds image size",
                        ));
                    }
                    let bitmap_offset = self.sector_bitmap_offset(state, block)?;
                    let sector_size = u64::from(state.logical_sector_size);
                    let sectors_per_block = state.block_size / sector_size;
                    let mut done = 0usize;
                    while done < n {
                        let abs_in_block = in_block + done as u64;
                        let sector_in_block = abs_in_block / sector_size;
                        let sector_off = (abs_in_block % sector_size) as usize;
                        let take = (sector_size as usize - sector_off).min(n - done);
                        let mut sector = vec![0u8; sector_size as usize];
                        if self.sector_present(
                            bitmap_offset,
                            sectors_per_block,
                            block,
                            sector_in_block,
                            state.chunk_ratio,
                        )? {
                            self.inner.read_at(
                                data_offset + sector_in_block * sector_size,
                                &mut sector,
                            )?;
                        } else {
                            let virtual_sector =
                                block * state.block_size + sector_in_block * sector_size;
                            Self::read_parent_range(
                                self.parent.as_deref(),
                                virtual_sector,
                                &mut sector,
                            )?;
                        }
                        out[done..done + take]
                            .copy_from_slice(&sector[sector_off..sector_off + take]);
                        done += take;
                    }
                }
                1 | 4 | 5 => {
                    return Err(Error::invalid(format!(
                        "VHDX: invalid BAT entry state {entry_state}"
                    )));
                }
                _ => unreachable!(),
            }
            pos += n as u64;
            out = &mut out[n..];
        }
        Ok(())
    }

    fn materialize_partial_block(&self, state: &mut State, payload_block: u64) -> Result<u64> {
        let idx = Self::bat_entry_index(state, payload_block);
        let entry = *state
            .bat
            .get(idx)
            .ok_or_else(|| Error::invalid("VHDX: BAT index out of range"))?;
        let data_offset = Self::entry_data_offset(entry);
        let block_len = usize::try_from(state.block_size)
            .map_err(|_| Error::invalid("VHDX: payload block is too large for this platform"))?;
        if data_offset
            .checked_add(state.block_size)
            .is_none_or(|end| end > self.inner.size())
        {
            return Err(Error::invalid(
                "VHDX: partially present payload block exceeds image size",
            ));
        }
        let bitmap_offset = self.sector_bitmap_offset(state, payload_block)?;
        let bitmap = match bitmap_offset {
            Some(offset) => {
                let len = usize::try_from(ONE_MB)
                    .map_err(|_| Error::invalid("VHDX: sector bitmap is too large"))?;
                let mut bitmap = vec![0u8; len];
                self.inner.read_at(offset, &mut bitmap)?;
                bitmap
            }
            None => Vec::new(),
        };
        let mut child = vec![0u8; block_len];
        self.inner.read_at(data_offset, &mut child)?;
        let mut data = vec![0u8; block_len];
        if let Some(parent) = self.parent.as_deref() {
            let virtual_block = payload_block
                .checked_mul(state.block_size)
                .ok_or_else(|| Error::invalid("VHDX: payload block offset overflows"))?;
            Self::read_parent_range(Some(parent), virtual_block, &mut data)?;
        }
        let sector_size = u64::from(state.logical_sector_size) as usize;
        let sectors_per_block = (state.block_size / state.logical_sector_size as u64) as usize;
        let block_in_chunk = (payload_block % state.chunk_ratio) as usize;
        let base_bit = block_in_chunk * sectors_per_block;
        if !bitmap.is_empty() {
            for sector in 0..sectors_per_block {
                let bit = base_bit + sector;
                let present = bitmap
                    .get(bit / 8)
                    .is_some_and(|byte| byte & (1 << (bit % 8)) != 0);
                if present {
                    let start = sector * sector_size;
                    data[start..start + sector_size]
                        .copy_from_slice(&child[start..start + sector_size]);
                }
            }
        }
        self.inner.write_at(data_offset, &data)?;
        let new_entry = (entry & !0x7) | 6;
        state.bat[idx] = new_entry;
        self.inner
            .write_at(state.bat_offset + idx as u64 * 8, &new_entry.to_le_bytes())?;
        Ok(data_offset)
    }

    fn ensure_full_block(&self, state: &mut State, payload_block: u64) -> Result<u64> {
        let idx = Self::bat_entry_index(state, payload_block);
        let entry = *state
            .bat
            .get(idx)
            .ok_or_else(|| Error::invalid("VHDX: BAT index out of range"))?;
        let entry_state = entry & 0x7;
        match entry_state {
            6 => Ok(Self::entry_data_offset(entry)),
            7 => self.materialize_partial_block(state, payload_block),
            0 | 2 | 3 => {
                let current = self.inner.size();
                let aligned = current.div_ceil(ONE_MB) * ONE_MB;
                let end = aligned
                    .checked_add(state.block_size)
                    .ok_or_else(|| Error::invalid("VHDX: image size overflows"))?;
                self.inner.resize(end)?;
                if entry_state == 0 {
                    if let Some(parent) = self.parent.as_deref() {
                        let len = usize::try_from(state.block_size).map_err(|_| {
                            Error::invalid("VHDX: payload block is too large for this platform")
                        })?;
                        let mut data = vec![0u8; len];
                        let virtual_block =
                            payload_block.checked_mul(state.block_size).ok_or_else(|| {
                                Error::invalid("VHDX: payload block offset overflows")
                            })?;
                        Self::read_parent_range(Some(parent), virtual_block, &mut data)?;
                        self.inner.write_at(aligned, &data)?;
                    }
                }
                let offset_mb = aligned / ONE_MB;
                if offset_mb > (u64::MAX >> 20) {
                    return Err(Error::invalid("VHDX: file offset too large"));
                }
                let new_entry = (offset_mb << 20) | 6;
                state.bat[idx] = new_entry;
                self.inner
                    .write_at(state.bat_offset + idx as u64 * 8, &new_entry.to_le_bytes())?;
                Ok(aligned)
            }
            other => Err(Error::invalid(format!(
                "VHDX: invalid BAT entry state {other}"
            ))),
        }
    }

    fn write_bytes(&self, offset: u64, buf: &[u8], state: &mut State) -> Result<()> {
        let mut pos = offset;
        let mut input = buf;
        while !input.is_empty() {
            let block = pos / state.block_size;
            let in_block = pos % state.block_size;
            let n = ((state.block_size - in_block) as usize).min(input.len());
            let data_offset = self.ensure_full_block(state, block)?;
            self.inner.write_at(data_offset + in_block, &input[..n])?;
            pos += n as u64;
            input = &input[n..];
        }
        Ok(())
    }
}

impl BlockDevice for VhdxBackend {
    fn size(&self) -> u64 {
        self.state.lock().expect("VHDX state poisoned").virtual_size
    }

    fn block_size(&self) -> u32 {
        self.state
            .lock()
            .expect("VHDX state poisoned")
            .logical_sector_size
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let guard = self.state.lock().expect("VHDX state poisoned");
        check_bounds(guard.virtual_size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        self.read_bytes(offset, buf, &guard)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let mut guard = self.state.lock().expect("VHDX state poisoned");
        check_bounds(guard.virtual_size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        self.write_bytes(offset, buf, &mut guard)
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let guard = self.state.lock().expect("VHDX state poisoned");
        check_bounds(guard.virtual_size, offset, len)?;
        // Advisory: container payload blocks stay allocated.
        Ok(())
    }
}
