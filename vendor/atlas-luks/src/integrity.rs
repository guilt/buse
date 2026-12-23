// SPDX-License-Identifier: MIT OR Apache-2.0
//! dm-integrity superblock and tag layout used by LUKS2 authenticated
//! encryption segments.
//!
//! A LUKS2 segment with an `integrity` object points at a dm-integrity
//! formatted region: its 4 KiB superblock at the segment start is followed by
//! optional journal space and then alternating tag areas and data areas. The
//! tags are produced by dm-crypt's AEAD sector transform and are stored in
//! the tag area before the data area they cover.

use atlas_fs_core::error::{CorruptKind, Error, Result};

use super::{bad_field, corrupt, out_of_range};
use atlas_fs_core::io::block::BlockSource;

const STRUCTURE: &str = "LUKS2 integrity superblock";
const SB_MAGIC: &[u8; 8] = b"integrt\0";
const SB_SECTORS: u64 = 8;
const SB_SIZE: usize = (SB_SECTORS as usize) * 512;
const SB_FLAG_HAVE_JOURNAL_MAC: u32 = 0x1;
const SB_FLAG_FIXED_PADDING: u32 = 0x8;
const SB_FLAG_INLINE: u32 = 0x20;
const SB_FLAG_DISCARD_KEYED: u32 = 0x40;
const JOURNAL_BLOCK_SECTORS: u64 = 8;
const JOURNAL_SECTOR_DATA: u64 = 512 - 8;
const METADATA_PADDING_SECTORS: u64 = 8;
const DEFAULT_METADATA_PADDING: u64 = 1 << (9 + 8);

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        b[at], b[at + 1], b[at + 2], b[at + 3], b[at + 4], b[at + 5], b[at + 6], b[at + 7],
    ])
}

fn round_up(n: u64, unit: u64) -> Option<u64> {
    n.checked_add(unit.checked_sub(1)?)?
        .checked_div(unit)?
        .checked_mul(unit)
}

/// Where the encrypted sectors and their authentication tags live inside a
/// LUKS2 data segment.
#[derive(Debug, Clone)]
pub struct IntegrityLayout {
    /// Byte offset of the dm-integrity superblock in the source.
    start: u64,
    /// Sectors (512-byte units) before the first tag area: superblock plus
    /// reserved journal space.
    initial_sectors: u64,
    /// Logical data sectors in one interleave area.
    data_run_sectors: u64,
    /// Tag area size in 512-byte sectors (before each data area).
    metadata_run_sectors: u64,
    /// 512-byte sectors per encryption/data block.
    sectors_per_block: u64,
    /// Authentication tag bytes per data block.
    tag_size: usize,
    /// Usable payload length in bytes.
    len: u64,
    /// End (exclusive) of all superblock, tag and data areas in the source.
    span_end: u64,
}

impl IntegrityLayout {
    /// Reads and validates the dm-integrity superblock at `start` for a LUKS2
    /// segment whose encryption sector size is `sector_size` and whose
    /// dm-crypt integrity tag occupies `expected_tag_size` bytes per sector.
    pub fn parse(
        source: &dyn BlockSource,
        start: u64,
        sector_size: u32,
        expected_tag_size: u32,
    ) -> Result<Self> {
        let size = source.len();
        let end = start
            .checked_add(SB_SIZE as u64)
            .filter(|&end| end <= size)
            .ok_or_else(|| out_of_range(STRUCTURE, "superblock", start, "source size", size))?;
        let _ = end;
        let mut sb = vec![0u8; SB_SIZE];
        source.read_at(start, &mut sb)?;
        if sb.get(..8) != Some(&SB_MAGIC[..]) {
            return Err(corrupt(
                STRUCTURE,
                CorruptKind::Other("bad dm-integrity magic"),
            ));
        }
        let version = sb[8];
        if !(1..=7).contains(&version) {
            return Err(Error::unsupported(format!(
                "dm-integrity superblock version {version}"
            )));
        }
        let log2_interleave = sb[9];
        let tag_size = le16(&sb, 10) as u32;
        let journal_sections = le32(&sb, 12) as u64;
        let provided = le64(&sb, 16);
        let flags = le32(&sb, 24);
        let log2_spb = sb[28];
        if flags & SB_FLAG_INLINE != 0 {
            return Err(Error::unsupported(
                "dm-integrity inline mode (tags stored outside the volume)",
            ));
        }
        if flags & SB_FLAG_DISCARD_KEYED != 0 {
            return Err(Error::unsupported(
                "dm-integrity keyed discard mode",
            ));
        }
        if tag_size == 0 || tag_size > 255 {
            return Err(bad_field(STRUCTURE, "integrity_tag_size", tag_size as u64));
        }
        if tag_size != expected_tag_size {
            return Err(corrupt(
                STRUCTURE,
                CorruptKind::Other("dm-integrity tag size does not match the LUKS2 integrity type"),
            ));
        }
        if u32::from(log2_spb) != sector_size.trailing_zeros().saturating_sub(9) {
            return Err(corrupt(
                STRUCTURE,
                CorruptKind::Other("dm-integrity block size does not match the LUKS2 sector size"),
            ));
        }
        if !(3..=31).contains(&log2_interleave) {
            return Err(out_of_range(
                STRUCTURE,
                "log2_interleave_sectors",
                u64::from(log2_interleave),
                "limit",
                31,
            ));
        }
        if log2_spb > log2_interleave || !(0..=3).contains(&log2_spb) {
            return Err(bad_field(STRUCTURE, "log2_sectors_per_block", u64::from(log2_spb)));
        }
        if journal_sections == 0 {
            return Err(Error::unsupported(
                "dm-integrity inline mode (zero journal sections)",
            ));
        }
        let spb_shift = u32::from(log2_spb);
        let sectors_per_block = 1u64 << spb_shift;
        if provided == 0 || !provided.is_multiple_of(sectors_per_block) {
            return Err(bad_field(STRUCTURE, "provided_data_sectors", provided));
        }
        if journal_sections > 1 << 24 {
            return Err(out_of_range(
                STRUCTURE,
                "journal_sections",
                journal_sections,
                "limit",
                1 << 24,
            ));
        }

        // dm-integrity's journal section sizing (calculate_journal_section_size).
        let entry_raw = 8u64
            .checked_add(sectors_per_block.checked_mul(8).ok_or_else(|| {
                bad_field(STRUCTURE, "log2_sectors_per_block", u64::from(log2_spb))
            })?)
            .and_then(|n| n.checked_add(u64::from(tag_size)))
            .ok_or_else(|| bad_field(STRUCTURE, "integrity_tag_size", u64::from(tag_size)))?;
        let entry_size = round_up(entry_raw, 8)
            .ok_or_else(|| bad_field(STRUCTURE, "integrity_tag_size", u64::from(tag_size)))?;
        let mut sector_space = JOURNAL_SECTOR_DATA;
        if flags & SB_FLAG_HAVE_JOURNAL_MAC != 0 {
            sector_space = sector_space.saturating_sub(8);
        }
        let entries_per_sector = sector_space / entry_size;
        if entries_per_sector == 0 {
            return Err(corrupt(
                STRUCTURE,
                CorruptKind::Other("invalid dm-integrity journal entry size"),
            ));
        }
        let section_entries = entries_per_sector
            .checked_mul(JOURNAL_BLOCK_SECTORS)
            .ok_or_else(|| bad_field(STRUCTURE, "journal_sections", journal_sections))?;
        let section_sectors = section_entries
            .checked_shl(spb_shift)
            .and_then(|n| n.checked_add(JOURNAL_BLOCK_SECTORS))
            .ok_or_else(|| bad_field(STRUCTURE, "journal_sections", journal_sections))?;
        let journal_total = section_sectors
            .checked_mul(journal_sections)
            .ok_or_else(|| bad_field(STRUCTURE, "journal_sections", journal_sections))?;
        let initial_sectors = SB_SECTORS
            .checked_add(journal_total)
            .ok_or_else(|| bad_field(STRUCTURE, "journal_sections", journal_sections))?;

        let data_run_sectors = 1u64 << u32::from(log2_interleave);
        let tag_bits = u64::from(tag_size)
            .checked_shl(u32::from(log2_interleave) - spb_shift)
            .ok_or_else(|| bad_field(STRUCTURE, "integrity_tag_size", u64::from(tag_size)))?;
        let padding = if flags & SB_FLAG_FIXED_PADDING != 0 {
            METADATA_PADDING_SECTORS << 9
        } else {
            DEFAULT_METADATA_PADDING
        };
        let metadata_bytes = round_up(tag_bits, padding)
            .ok_or_else(|| bad_field(STRUCTURE, "integrity_tag_size", u64::from(tag_size)))?;
        if metadata_bytes % 512 != 0 {
            return Err(corrupt(
                STRUCTURE,
                CorruptKind::Other("dm-integrity metadata run is not sector aligned"),
            ));
        }
        let metadata_run_sectors = metadata_bytes / 512;
        if metadata_run_sectors == 0 {
            return Err(bad_field(STRUCTURE, "integrity_tag_size", u64::from(tag_size)));
        }
        let blocks_per_area = data_run_sectors / sectors_per_block;
        if metadata_bytes
            < blocks_per_area
                .checked_mul(u64::from(tag_size))
                .ok_or_else(|| bad_field(STRUCTURE, "integrity_tag_size", u64::from(tag_size)))?
        {
            return Err(corrupt(
                STRUCTURE,
                CorruptKind::Other("dm-integrity metadata area is too small for its tags"),
            ));
        }

        let areas = provided
            .checked_add(data_run_sectors - 1)
            .map(|n| n / data_run_sectors)
            .filter(|&n| n > 0)
            .ok_or_else(|| bad_field(STRUCTURE, "provided_data_sectors", provided))?;
        let metadata_total = areas
            .checked_mul(metadata_run_sectors)
            .ok_or_else(|| bad_field(STRUCTURE, "provided_data_sectors", provided))?;
        let required_sectors = initial_sectors
            .checked_add(metadata_total)
            .and_then(|n| n.checked_add(provided))
            .ok_or_else(|| bad_field(STRUCTURE, "provided_data_sectors", provided))?;
        let required_bytes = required_sectors
            .checked_mul(512)
            .ok_or_else(|| bad_field(STRUCTURE, "provided_data_sectors", provided))?;
        let available = size.saturating_sub(start);
        if required_bytes > available {
            return Err(out_of_range(
                STRUCTURE,
                "provided_data_sectors",
                required_bytes,
                "segment space",
                available,
            ));
        }
        let len = provided
            .checked_mul(512)
            .ok_or_else(|| bad_field(STRUCTURE, "provided_data_sectors", provided))?;
        let span_end = start
            .checked_add(required_bytes)
            .ok_or_else(|| bad_field(STRUCTURE, "provided_data_sectors", provided))?;
        Ok(Self {
            start,
            initial_sectors,
            data_run_sectors,
            metadata_run_sectors,
            sectors_per_block,
            tag_size: tag_size as usize,
            len,
            span_end,
        })
    }

    /// Usable payload size in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the payload is empty (never true for a valid layout).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Authentication tag size in bytes per block.
    pub fn tag_size(&self) -> usize {
        self.tag_size
    }

    /// End (exclusive) of the complete on-disk integrity region.
    pub fn span_end(&self) -> u64 {
        self.span_end
    }

    fn area_parts(&self, sector_index: u64) -> Result<(u64, u64)> {
        let blocks_per_area = self
            .data_run_sectors
            .checked_div(self.sectors_per_block)
            .filter(|&n| n != 0)
            .ok_or_else(|| corrupt(STRUCTURE, CorruptKind::Other("invalid interleave geometry")))?;
        let area = sector_index / blocks_per_area;
        let block_in_area = sector_index % blocks_per_area;
        let area_start = self
            .initial_sectors
            .checked_add(
                area.checked_mul(
                    self.data_run_sectors
                        .checked_add(self.metadata_run_sectors)
                        .ok_or_else(|| {
                            corrupt(STRUCTURE, CorruptKind::Other("data area overflows"))
                        })?,
                )
                .ok_or_else(|| corrupt(STRUCTURE, CorruptKind::Other("data area overflows")))?,
            )
            .ok_or_else(|| corrupt(STRUCTURE, CorruptKind::Other("data area overflows")))?;
        Ok((area_start, block_in_area))
    }

    /// Absolute byte offset of the ciphertext for logical encryption sector
    /// `sector_index` (one `sector_size` unit, i.e. one dm-integrity block).
    pub fn data_offset(&self, sector_index: u64) -> Result<u64> {
        let (area_start, block_in_area) = self.area_parts(sector_index)?;
        let sector_offset = block_in_area
            .checked_mul(self.sectors_per_block)
            .ok_or_else(|| corrupt(STRUCTURE, CorruptKind::Other("data offset overflows")))?;
        let sector = area_start
            .checked_add(self.metadata_run_sectors)
            .and_then(|n| n.checked_add(sector_offset))
            .ok_or_else(|| corrupt(STRUCTURE, CorruptKind::Other("data offset overflows")))?;
        self.start
            .checked_add(
                sector
                    .checked_mul(512)
                    .ok_or_else(|| corrupt(STRUCTURE, CorruptKind::Other("data offset overflows")))?,
            )
            .ok_or_else(|| corrupt(STRUCTURE, CorruptKind::Other("data offset overflows")))
    }

    /// Absolute byte offset of the authentication tag for logical encryption
    /// sector `sector_index`.
    pub fn tag_offset(&self, sector_index: u64) -> Result<u64> {
        let (area_start, block_in_area) = self.area_parts(sector_index)?;
        let area_byte = area_start
            .checked_mul(512)
            .ok_or_else(|| corrupt(STRUCTURE, CorruptKind::Other("tag offset overflows")))?;
        let tag_byte = block_in_area
            .checked_mul(self.tag_size as u64)
            .ok_or_else(|| corrupt(STRUCTURE, CorruptKind::Other("tag offset overflows")))?;
        self.start
            .checked_add(area_byte)
            .and_then(|n| n.checked_add(tag_byte))
            .ok_or_else(|| corrupt(STRUCTURE, CorruptKind::Other("tag offset overflows")))
    }
}
