//! VMware VMDK extent backend (monolithic sparse, flat/split descriptors,
//! split sparse extents, stream-optimized compressed images and differencing
//! disks).
//!
//! Supports:
//!
//! * monolithic sparse / hosted sparse extents with a grain directory and
//!   grain tables (the default produced by `qemu-img create -f vmdk`),
//! * text descriptors (`# Disk DescriptorFile`) with `FLAT`/`VMFS`, `ZERO`
//!   and `SPARSE` extents (monolithicFlat, twoGbMaxExtentFlat,
//!   twoGbMaxExtentSparse),
//! * stream-optimized deflate-compressed sparse images (read-only; marker and
//!   footer-based grain directories),
//! * differencing disks with `parentFileNameHint` (unallocated grains read
//!   from the parent and are seeded from it on write),
//! * read-only SESPARSE extents (64-bit grain directory/tables with their
//!   index-based 4 KiB grain layout).
//!
//! Writes to SESPARSE extents are rejected; the containing disk opens
//! read-only, and no journal replay or metadata mutation is performed.

use crate::backends::FileBackend;
use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAGIC: &[u8; 4] = b"KDMV";
const DESCRIPTOR_MAGIC: &[u8] = b"# Disk DescriptorFile";
const SECTOR_SIZE: u64 = 512;
const NONE_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
const FLAG_ZERO_GRAIN: u32 = 1 << 2;
const FLAG_COMPRESS: u32 = 1 << 16;
const FLAG_MARKER: u32 = 1 << 17;

#[derive(Debug)]
struct SparseState {
    grain_bytes: u64,
    num_gtes_per_gt: usize,
    gd_offset: u64,
    dir: Vec<u32>,
    compressed: bool,
    has_marker: bool,
    has_zero_grain: bool,
}

enum Grain {
    Unallocated,
    Zero,
    Allocated(u64),
}

#[derive(Debug)]
struct SesparseState {
    grain_bytes: u64,
    grain_sectors: u64,
    l2_entries: u64,
    dir_entries: u64,
    dir_offset: u64,
    l2_base_sector: u64,
    clusters_base_sector: u64,
}

struct SesparseExtent {
    inner: Arc<dyn BlockDevice>,
    state: SesparseState,
    size: u64,
}

impl SesparseExtent {
    fn open(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        const SECTOR: u64 = 512;
        if inner.size() < SECTOR {
            return Err(Error::invalid("VMDK: SESPARSE image is too small"));
        }
        let mut header = [0u8; 512];
        inner.read_at(0, &mut header)?;
        if le_u64(&header[0..8]) != 0xcafe_babe {
            return Err(Error::invalid(
                "VMDK: invalid SESPARSE constant header magic",
            ));
        }
        if le_u64(&header[8..16]) != 0x0000_0002_0000_0001 {
            return Err(Error::unsupported(format!(
                "VMDK: unsupported SESPARSE version {:#x}",
                le_u64(&header[8..16])
            )));
        }
        let capacity = le_u64(&header[16..24]);
        let grain_sectors = le_u64(&header[24..32]);
        let grain_table_sectors = le_u64(&header[32..40]);
        let flags = le_u64(&header[40..48]);
        if grain_sectors != 8 || grain_table_sectors != 64 || flags != 0 {
            return Err(Error::unsupported(format!(
                "VMDK: unsupported SESPARSE geometry (grain {grain_sectors} sectors, table {grain_table_sectors} sectors, flags {flags:#x})"
            )));
        }
        if header[48..80].iter().any(|&b| b != 0) || header[208..512].iter().any(|&b| b != 0) {
            return Err(Error::unsupported(
                "VMDK: unsupported non-zero SESPARSE reserved fields",
            ));
        }
        let volatile_offset = le_u64(&header[80..88]);
        let volatile_size = le_u64(&header[88..96]);
        let grain_dir_offset = le_u64(&header[128..136]);
        let grain_dir_size = le_u64(&header[136..144]);
        let grain_tables_offset = le_u64(&header[144..152]);
        let grain_tables_size = le_u64(&header[152..160]);
        let grains_offset = le_u64(&header[192..200]);
        let grains_size = le_u64(&header[200..208]);
        if volatile_size != 1 {
            return Err(Error::invalid(
                "VMDK: invalid SESPARSE volatile header size",
            ));
        }
        let volatile_end = volatile_offset
            .checked_mul(SECTOR)
            .and_then(|off| off.checked_add(SECTOR))
            .ok_or_else(|| Error::invalid("VMDK: SESPARSE volatile header overflows"))?;
        if volatile_end > inner.size() {
            return Err(Error::invalid(
                "VMDK: SESPARSE volatile header out of range",
            ));
        }
        let mut volatile = [0u8; 512];
        inner.read_at(volatile_offset * SECTOR, &mut volatile)?;
        if le_u64(&volatile[0..8]) != 0xcafe_cafe {
            return Err(Error::invalid(
                "VMDK: invalid SESPARSE volatile header magic",
            ));
        }
        if le_u64(&volatile[24..32]) != 0 {
            return Err(Error::unsupported(
                "VMDK: SESPARSE journal replay is not supported",
            ));
        }
        if volatile[32..512].iter().any(|&b| b != 0) {
            return Err(Error::unsupported(
                "VMDK: unsupported non-zero SESPARSE volatile header fields",
            ));
        }
        let dir_entries = grain_dir_size
            .checked_mul(SECTOR / 8)
            .ok_or_else(|| Error::invalid("VMDK: SESPARSE grain directory size overflows"))?;
        let l2_entries = grain_table_sectors
            .checked_mul(SECTOR / 8)
            .ok_or_else(|| Error::invalid("VMDK: SESPARSE grain table size overflows"))?;
        if capacity == 0 || dir_entries == 0 || l2_entries == 0 {
            return Err(Error::invalid("VMDK: invalid SESPARSE capacity"));
        }
        let check_region = |offset: u64, size: u64, what: &str| -> Result<()> {
            let end = offset
                .checked_mul(SECTOR)
                .and_then(|off| {
                    size.checked_mul(SECTOR)
                        .and_then(|len| off.checked_add(len))
                })
                .ok_or_else(|| Error::invalid(format!("VMDK: SESPARSE {what} overflows")))?;
            if end > inner.size() {
                return Err(Error::invalid(format!(
                    "VMDK: SESPARSE {what} extends beyond image"
                )));
            }
            Ok(())
        };
        check_region(grain_dir_offset, grain_dir_size, "grain directory")?;
        check_region(grain_tables_offset, grain_tables_size, "grain tables")?;
        check_region(grains_offset, grains_size, "grains")?;
        let size = capacity
            .checked_mul(SECTOR)
            .ok_or_else(|| Error::invalid("VMDK: SESPARSE virtual size overflows"))?;
        Ok(Self {
            inner,
            state: SesparseState {
                grain_bytes: grain_sectors * SECTOR,
                grain_sectors,
                l2_entries,
                dir_entries,
                dir_offset: grain_dir_offset * SECTOR,
                l2_base_sector: grain_tables_offset,
                clusters_base_sector: grains_offset,
            },
            size,
        })
    }

    fn grain(&self, grain_index: u64) -> Result<Grain> {
        let l1 = grain_index / self.state.l2_entries;
        let l2 = grain_index % self.state.l2_entries;
        if l1 >= self.state.dir_entries {
            return Err(Error::invalid(
                "VMDK: SESPARSE grain directory index out of range",
            ));
        }
        let mut raw = [0u8; 8];
        let dir_at = self
            .state
            .dir_offset
            .checked_add(l1 * 8)
            .ok_or_else(|| Error::invalid("VMDK: SESPARSE grain directory offset overflows"))?;
        self.inner.read_at(dir_at, &mut raw)?;
        let gd_entry = le_u64(&raw);
        if gd_entry == 0 {
            return Ok(Grain::Unallocated);
        }
        if gd_entry & 0xffff_ffff_0000_0000 != 0x1000_0000_0000_0000 {
            return Err(Error::invalid(
                "VMDK: invalid SESPARSE grain directory entry",
            ));
        }
        let l2_table_index = gd_entry & 0x0000_0000_ffff_ffff;
        let l2_sector = self
            .state
            .l2_base_sector
            .checked_add(
                l2_table_index
                    .checked_mul(self.state.l2_entries * 8 / SECTOR_SIZE)
                    .ok_or_else(|| Error::invalid("VMDK: SESPARSE grain table offset overflows"))?,
            )
            .ok_or_else(|| Error::invalid("VMDK: SESPARSE grain table offset overflows"))?;
        let gte_at = l2_sector
            .checked_mul(SECTOR_SIZE)
            .and_then(|base| base.checked_add(l2 * 8))
            .ok_or_else(|| Error::invalid("VMDK: SESPARSE grain table entry overflows"))?;
        if gte_at + 8 > self.inner.size() {
            return Err(Error::invalid(
                "VMDK: SESPARSE grain table entry out of range",
            ));
        }
        self.inner.read_at(gte_at, &mut raw)?;
        let gte = le_u64(&raw);
        match gte & 0xf000_0000_0000_0000 {
            0x0000_0000_0000_0000 => {
                if gte != 0 {
                    return Err(Error::invalid(
                        "VMDK: invalid SESPARSE unallocated grain entry",
                    ));
                }
                Ok(Grain::Unallocated)
            }
            0x1000_0000_0000_0000 | 0x2000_0000_0000_0000 => Ok(Grain::Zero),
            0x3000_0000_0000_0000 => {
                let grain_number =
                    ((gte & 0x0fff_0000_0000_0000) >> 48) | ((gte & 0x0000_ffff_ffff_ffff) << 12);
                let sector = self
                    .state
                    .clusters_base_sector
                    .checked_add(
                        grain_number
                            .checked_mul(self.state.grain_sectors)
                            .ok_or_else(|| {
                                Error::invalid("VMDK: SESPARSE grain offset overflows")
                            })?,
                    )
                    .ok_or_else(|| Error::invalid("VMDK: SESPARSE grain offset overflows"))?;
                let offset = sector
                    .checked_mul(SECTOR_SIZE)
                    .ok_or_else(|| Error::invalid("VMDK: SESPARSE grain byte offset overflows"))?;
                Ok(Grain::Allocated(offset))
            }
            _ => Err(Error::invalid("VMDK: invalid SESPARSE grain table entry")),
        }
    }
}

enum ExtentKind {
    Flat {
        dev: Arc<dyn BlockDevice>,
        offset: u64,
    },
    Zero,
    Sparse(Arc<VmdkBackend>),
    Sesparse(Arc<SesparseExtent>),
}

struct Extent {
    start: u64,
    len: u64,
    kind: ExtentKind,
}

enum VmdkKind {
    Sparse(Mutex<SparseState>),
    Descriptor(Vec<Extent>),
}

/// VMDK disk exposed as a [`BlockDevice`].
pub struct VmdkBackend {
    inner: Arc<dyn BlockDevice>,
    parent: Option<Box<dyn BlockDevice>>,
    size: u64,
    read_only: bool,
    kind: VmdkKind,
}

fn le_u16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn split_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut has = false;
    for c in line.chars() {
        if c == '"' {
            in_quote = !in_quote;
            has = true;
            continue;
        }
        if c.is_whitespace() && !in_quote {
            if has {
                out.push(std::mem::take(&mut cur));
                has = false;
            }
        } else {
            cur.push(c);
            has = true;
        }
    }
    if has {
        out.push(cur);
    }
    out
}

fn descriptor_parent_hint(text: &str) -> Result<Option<String>> {
    let mut has_parent = false;
    let mut hint: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if key.eq_ignore_ascii_case("parentCID") {
            has_parent = !value.is_empty() && !value.eq_ignore_ascii_case("ffffffff");
        } else if key.eq_ignore_ascii_case("parentFileNameHint") {
            let name = value.trim_matches('"');
            if !name.is_empty() {
                hint = Some(name.to_string());
            }
        }
    }
    if has_parent {
        match hint {
            Some(hint) => Ok(Some(hint)),
            None => Err(Error::invalid(
                "VMDK: differencing descriptor is missing parentFileNameHint",
            )),
        }
    } else {
        Ok(None)
    }
}

fn parent_path(base_dir: &Path, hint: &str) -> PathBuf {
    let cleaned = if cfg!(windows) {
        hint.to_string()
    } else {
        hint.replace('\\', "/")
    };
    resolve_extent(base_dir, &cleaned)
}

fn open_parent(inner: &dyn BlockDevice, hint: &str, depth: usize) -> Result<Box<dyn BlockDevice>> {
    let image_path = inner.path().ok_or_else(|| {
        Error::unsupported(
            "VMDK: differencing disks require the image to be opened from a file path",
        )
    })?;
    let base_dir = image_path.parent().unwrap_or_else(|| Path::new("."));
    let path = parent_path(base_dir, hint);
    super::open_backing(&path, depth + 1)
}

impl VmdkBackend {
    pub fn open(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        Self::open_depth(inner, 0)
    }

    pub(crate) fn open_depth(inner: Arc<dyn BlockDevice>, depth: usize) -> Result<Self> {
        if inner.size() < DESCRIPTOR_MAGIC.len() as u64 {
            return Err(Error::invalid(
                "VMDK: image is too small for a sparse header or descriptor",
            ));
        }
        let mut header = [0u8; 512];
        let read_len = header.len().min(inner.size() as usize);
        inner.read_at(0, &mut header[..read_len])?;
        if header.starts_with(DESCRIPTOR_MAGIC) {
            return Self::open_descriptor(inner, depth);
        }
        if inner.size() < SECTOR_SIZE {
            return Err(Error::invalid(
                "VMDK: image is too small for a sparse header",
            ));
        }
        Self::open_sparse(inner, header, depth)
    }

    fn open_descriptor(inner: Arc<dyn BlockDevice>, depth: usize) -> Result<Self> {
        if inner.size() > 1024 * 1024 {
            return Err(Error::invalid("VMDK: descriptor is too large"));
        }
        let path = inner
            .path()
            .ok_or_else(|| Error::unsupported("VMDK: descriptor requires a file path"))?
            .to_path_buf();
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut raw = vec![0u8; inner.size() as usize];
        inner.read_at(0, &mut raw)?;
        let text = String::from_utf8_lossy(&raw);
        let parent_hint = descriptor_parent_hint(&text)?;
        let parent = match parent_hint {
            Some(hint) => Some(open_parent(&*inner, &hint, depth)?),
            None => None,
        };
        let mut extents = Vec::new();
        let mut start = 0u64;
        let mut read_only = inner.read_only();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.contains('=')
                && !line.starts_with("RW ")
                && !line.starts_with("RDONLY ")
                && !line.starts_with("NOACCESS ")
            {
                continue;
            }
            let tokens = split_tokens(line);
            if tokens.len() < 3 {
                continue;
            }
            let access = tokens[0].to_ascii_uppercase();
            if !matches!(access.as_str(), "RW" | "RDONLY" | "NOACCESS") {
                continue;
            }
            let sectors = tokens[1].parse::<u64>().map_err(|_| {
                Error::invalid(format!("VMDK: invalid extent size '{}'", tokens[1]))
            })?;
            let len = sectors
                .checked_mul(SECTOR_SIZE)
                .ok_or_else(|| Error::invalid("VMDK: extent size overflows"))?;
            if len == 0 {
                continue;
            }
            let etype = tokens[2].to_ascii_uppercase();
            let kind = match etype.as_str() {
                "ZERO" => ExtentKind::Zero,
                "FLAT" | "VMFS" => {
                    let name = tokens.get(3).ok_or_else(|| {
                        Error::invalid(format!("VMDK: {etype} extent has no file name"))
                    })?;
                    let file_sector = tokens
                        .get(4)
                        .map(|s| s.parse::<u64>())
                        .transpose()
                        .map_err(|_| {
                            Error::invalid(format!("VMDK: invalid {etype} extent offset"))
                        })?
                        .unwrap_or(0);
                    let file_path = resolve_extent(base_dir, name);
                    let dev: Arc<dyn BlockDevice> =
                        Arc::new(FileBackend::open(&file_path, inner.read_only())?);
                    let offset = file_sector.checked_mul(SECTOR_SIZE).ok_or_else(|| {
                        Error::invalid(format!("VMDK: {etype} extent offset overflows"))
                    })?;
                    let end = offset.checked_add(len).ok_or_else(|| {
                        Error::invalid(format!("VMDK: {etype} extent range overflows"))
                    })?;
                    if end > dev.size() {
                        return Err(Error::invalid(format!(
                            "VMDK: {etype} extent {} exceeds file size",
                            file_path.display()
                        )));
                    }
                    ExtentKind::Flat { dev, offset }
                }
                "SPARSE" => {
                    let name = tokens
                        .get(3)
                        .ok_or_else(|| Error::invalid("VMDK: SPARSE extent has no file name"))?;
                    let file_path = resolve_extent(base_dir, name);
                    let dev: Arc<dyn BlockDevice> =
                        Arc::new(FileBackend::open(&file_path, inner.read_only())?);
                    let sparse = VmdkBackend::open_depth(dev, depth + 1)?;
                    if sparse.size() < len {
                        return Err(Error::invalid(format!(
                            "VMDK: SPARSE extent {} is smaller than its descriptor entry",
                            file_path.display()
                        )));
                    }
                    ExtentKind::Sparse(Arc::new(sparse))
                }
                "SESPARSE" => {
                    let name = tokens
                        .get(3)
                        .ok_or_else(|| Error::invalid("VMDK: SESPARSE extent has no file name"))?;
                    let file_path = resolve_extent(base_dir, name);
                    let dev: Arc<dyn BlockDevice> = Arc::new(FileBackend::open(&file_path, true)?);
                    let sesparse = SesparseExtent::open(dev)?;
                    if sesparse.size < len {
                        return Err(Error::invalid(format!(
                            "VMDK: SESPARSE extent {} is smaller than its descriptor entry",
                            file_path.display()
                        )));
                    }
                    read_only = true;
                    ExtentKind::Sesparse(Arc::new(sesparse))
                }
                other => {
                    return Err(Error::unsupported(format!(
                        "VMDK: extent type '{other}' is not supported"
                    )))
                }
            };
            if access == "NOACCESS" {
                return Err(Error::unsupported(
                    "VMDK: NOACCESS extents are not supported",
                ));
            }
            if access == "RDONLY" {
                read_only = true;
            }
            let end = start
                .checked_add(len)
                .ok_or_else(|| Error::invalid("VMDK: virtual size overflows"))?;
            extents.push(Extent { start, len, kind });
            start = end;
        }
        if extents.is_empty() {
            return Err(Error::invalid("VMDK: descriptor contains no extents"));
        }
        Ok(Self {
            inner,
            parent,
            size: start,
            read_only,
            kind: VmdkKind::Descriptor(extents),
        })
    }

    fn open_sparse(
        inner: Arc<dyn BlockDevice>,
        mut header: [u8; 512],
        depth: usize,
    ) -> Result<Self> {
        if &header[0..4] != MAGIC {
            return Err(Error::invalid(
                "VMDK: missing KDMV sparse header magic or descriptor cookie",
            ));
        }
        let version = le_u32(&header[4..8]);
        if !(1..=3).contains(&version) {
            return Err(Error::unsupported(format!(
                "VMDK: unsupported sparse version {version} (expected 1, 2 or 3)"
            )));
        }
        if le_u64(&header[56..64]) == NONE_64 {
            if inner.size() < 1536 {
                return Err(Error::invalid(
                    "VMDK: stream image is too small for a footer header",
                ));
            }
            let mut footer = [0u8; 512];
            inner.read_at(inner.size() - 1024, &mut footer)?;
            if &footer[0..4] != MAGIC {
                return Err(Error::invalid(
                    "VMDK: missing KDMV magic in stream footer header",
                ));
            }
            header = footer;
        }
        let flags = le_u32(&header[8..12]);
        let capacity_sectors = le_u64(&header[12..20]);
        let grain_sectors = le_u64(&header[20..28]);
        let descriptor_offset = le_u64(&header[28..36]);
        let descriptor_size = le_u64(&header[36..44]);
        let num_gtes_per_gt = le_u32(&header[44..48]) as usize;
        let gd_offset = le_u64(&header[56..64]);
        let overhead = le_u64(&header[64..72]);
        let compress_algorithm = le_u16(&header[77..79]);
        let compressed = compress_algorithm != 0 || flags & FLAG_COMPRESS != 0;
        if compressed && compress_algorithm != 1 {
            return Err(Error::unsupported(format!(
                "VMDK: unsupported compression algorithm {compress_algorithm}"
            )));
        }
        if !compressed && compress_algorithm != 0 {
            return Err(Error::unsupported(format!(
                "VMDK: unsupported compression algorithm {compress_algorithm}"
            )));
        }
        if capacity_sectors == 0
            || grain_sectors == 0
            || grain_sectors > 1 << 20
            || !grain_sectors.is_power_of_two()
        {
            return Err(Error::invalid(format!(
                "VMDK: invalid geometry (capacity {capacity_sectors} sectors, grain {grain_sectors} sectors)"
            )));
        }
        if num_gtes_per_gt == 0 || !num_gtes_per_gt.is_power_of_two() {
            return Err(Error::invalid(format!(
                "VMDK: invalid grain table size {num_gtes_per_gt}"
            )));
        }
        if gd_offset == NONE_64 || gd_offset == 0 || (!compressed && gd_offset >= overhead) {
            return Err(Error::unsupported(
                "VMDK: invalid or unsupported grain directory offset",
            ));
        }
        let mut parent_hint: Option<String> = None;
        if descriptor_offset != 0 && descriptor_size != 0 {
            if descriptor_size > 2048 {
                return Err(Error::invalid(format!(
                    "VMDK: descriptor size {descriptor_size} sectors is too large"
                )));
            }
            let desc_len = descriptor_size
                .checked_mul(SECTOR_SIZE)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| Error::invalid("VMDK: descriptor size overflows"))?;
            let off = descriptor_offset
                .checked_mul(SECTOR_SIZE)
                .ok_or_else(|| Error::invalid("VMDK: descriptor offset overflows"))?;
            let desc_end = off
                .checked_add(desc_len as u64)
                .ok_or_else(|| Error::invalid("VMDK: descriptor range overflows"))?;
            if desc_end <= inner.size() {
                let mut desc = vec![0u8; desc_len];
                inner.read_at(off, &mut desc)?;
                let text = String::from_utf8_lossy(&desc);
                parent_hint = descriptor_parent_hint(&text)?;
            }
        }
        let parent = match parent_hint {
            Some(hint) => Some(open_parent(&*inner, &hint, depth)?),
            None => None,
        };
        let grain_bytes = grain_sectors
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| Error::invalid("VMDK: grain size overflows"))?;
        let num_grains_u64 = capacity_sectors.div_ceil(grain_sectors);
        let num_grains = usize::try_from(num_grains_u64)
            .map_err(|_| Error::invalid("VMDK: virtual disk is too large for this platform"))?;
        let num_gt_entries = num_grains.div_ceil(num_gtes_per_gt);
        let gd_bytes = (num_gt_entries as u64)
            .checked_mul(4)
            .ok_or_else(|| Error::invalid("VMDK: grain directory size overflows"))?;
        let gd_off = gd_offset
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| Error::invalid("VMDK: grain directory offset overflows"))?;
        let gd_end = gd_off
            .checked_add(gd_bytes)
            .ok_or_else(|| Error::invalid("VMDK: grain directory range overflows"))?;
        if gd_end > inner.size() {
            return Err(Error::invalid("VMDK: grain directory extends beyond image"));
        }
        let gd_len = usize::try_from(gd_bytes)
            .map_err(|_| Error::invalid("VMDK: grain directory is too large"))?;
        let mut raw = vec![0u8; gd_len];
        inner.read_at(gd_off, &mut raw)?;
        let dir: Vec<u32> = raw.as_chunks::<4>().0.iter().map(|c| le_u32(c)).collect();
        let size = capacity_sectors
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| Error::invalid("VMDK: virtual size overflows"))?;
        let read_only = inner.read_only() || compressed || version >= 3;
        Ok(Self {
            inner,
            parent,
            size,
            read_only,
            kind: VmdkKind::Sparse(Mutex::new(SparseState {
                grain_bytes,
                num_gtes_per_gt,
                gd_offset: gd_off,
                dir,
                compressed,
                has_marker: flags & FLAG_MARKER != 0,
                has_zero_grain: flags & FLAG_ZERO_GRAIN != 0,
            })),
        })
    }

    fn alloc_sectors(&self, inner: &dyn BlockDevice, bytes: u64) -> Result<u64> {
        let current = inner.size();
        let sectors_needed = bytes.div_ceil(SECTOR_SIZE);
        let aligned = current.div_ceil(SECTOR_SIZE) * SECTOR_SIZE;
        let new_size = aligned
            .checked_add(sectors_needed * SECTOR_SIZE)
            .ok_or_else(|| Error::invalid("VMDK: image size overflows"))?;
        inner.resize(new_size)?;
        Ok(aligned / SECTOR_SIZE)
    }

    fn grain_lookup(
        &self,
        inner: &dyn BlockDevice,
        state: &SparseState,
        grain_index: usize,
    ) -> Result<Grain> {
        let gt_index = grain_index / state.num_gtes_per_gt;
        let gte_index = grain_index % state.num_gtes_per_gt;
        let Some(&gt_sector) = state.dir.get(gt_index) else {
            return Ok(Grain::Unallocated);
        };
        if gt_sector == 0 {
            return Ok(Grain::Unallocated);
        }
        let mut raw = [0u8; 4];
        let off = u64::from(gt_sector) * SECTOR_SIZE + gte_index as u64 * 4;
        if off + 4 > inner.size() {
            return Err(Error::invalid("VMDK: grain table entry out of range"));
        }
        inner.read_at(off, &mut raw)?;
        let grain_sector = le_u32(&raw);
        if grain_sector == 0 {
            Ok(Grain::Unallocated)
        } else if state.has_zero_grain && grain_sector == 1 {
            Ok(Grain::Zero)
        } else {
            Ok(Grain::Allocated(u64::from(grain_sector) * SECTOR_SIZE))
        }
    }

    fn read_parent_range(parent: &dyn BlockDevice, offset: u64, buf: &mut [u8]) -> Result<()> {
        buf.fill(0);
        let size = parent.size();
        if offset >= size {
            return Ok(());
        }
        let take = ((size - offset) as usize).min(buf.len());
        parent.read_at(offset, &mut buf[..take])
    }

    fn read_compressed_grain(
        inner: &dyn BlockDevice,
        state: &SparseState,
        grain_offset: u64,
    ) -> Result<Vec<u8>> {
        let grain_bytes = state.grain_bytes as usize;
        let raw = if state.has_marker {
            let end = grain_offset
                .checked_add(12)
                .ok_or_else(|| Error::invalid("VMDK: grain marker offset overflows"))?;
            if end > inner.size() {
                return Err(Error::invalid(
                    "VMDK: compressed grain marker exceeds image size",
                ));
            }
            let mut marker = [0u8; 12];
            inner.read_at(grain_offset, &mut marker)?;
            let size = u64::from(le_u32(&marker[8..12]));
            if size == 0 || size > grain_bytes as u64 * 2 {
                return Err(Error::invalid(
                    "VMDK: invalid compressed grain size in marker",
                ));
            }
            let data_end = end
                .checked_add(size)
                .ok_or_else(|| Error::invalid("VMDK: compressed grain range overflows"))?;
            if data_end > inner.size() {
                return Err(Error::invalid("VMDK: compressed grain exceeds image size"));
            }
            let mut raw = vec![0u8; size as usize];
            inner.read_at(end, &mut raw)?;
            raw
        } else {
            if grain_offset >= inner.size() {
                return Err(Error::invalid(
                    "VMDK: compressed grain offset exceeds image size",
                ));
            }
            let max = grain_bytes as u64 * 2;
            let len = max.min(inner.size() - grain_offset) as usize;
            let mut raw = vec![0u8; len];
            inner.read_at(grain_offset, &mut raw)?;
            raw
        };
        let data = super::deflate::inflate_zlib(&raw, grain_bytes)?;
        if data.len() != grain_bytes {
            return Err(Error::invalid(
                "VMDK: compressed grain did not decompress to a full grain",
            ));
        }
        Ok(data)
    }

    fn read_sparse_bytes(
        &self,
        inner: &dyn BlockDevice,
        offset: u64,
        buf: &mut [u8],
        state: &SparseState,
        parent: Option<&dyn BlockDevice>,
        base_offset: u64,
    ) -> Result<()> {
        let mut pos = offset;
        let mut out = buf;
        while !out.is_empty() {
            let grain_index = (pos / state.grain_bytes) as usize;
            let in_grain = pos % state.grain_bytes;
            let n = ((state.grain_bytes - in_grain) as usize).min(out.len());
            match self.grain_lookup(inner, state, grain_index)? {
                Grain::Allocated(grain_off) => {
                    if state.compressed {
                        let data = Self::read_compressed_grain(inner, state, grain_off)?;
                        let start = in_grain as usize;
                        out[..n].copy_from_slice(&data[start..start + n]);
                    } else {
                        let abs = grain_off + in_grain;
                        if abs + n as u64 > inner.size() {
                            return Err(Error::invalid("VMDK: grain data exceeds image size"));
                        }
                        inner.read_at(abs, &mut out[..n])?;
                    }
                }
                Grain::Zero => out[..n].fill(0),
                Grain::Unallocated => match parent {
                    Some(parent) => {
                        Self::read_parent_range(parent, base_offset + pos, &mut out[..n])?
                    }
                    None => out[..n].fill(0),
                },
            }
            pos += n as u64;
            out = &mut out[n..];
        }
        Ok(())
    }

    fn ensure_grain(
        &self,
        state: &mut SparseState,
        grain_index: usize,
        parent: Option<&dyn BlockDevice>,
        base_offset: u64,
    ) -> Result<u64> {
        if state.compressed {
            return Err(Error::ReadOnly);
        }
        if let Grain::Allocated(off) = self.grain_lookup(&*self.inner, state, grain_index)? {
            return Ok(off);
        }
        let gt_index = grain_index / state.num_gtes_per_gt;
        let gte_index = grain_index % state.num_gtes_per_gt;
        if state.dir.len() <= gt_index {
            let new_len = gt_index + 1;
            let gd_bytes = new_len as u64 * 4;
            let gd_off = state.gd_offset;
            let needed = gd_off + gd_bytes;
            if needed > self.inner.size() {
                self.inner.resize(needed)?;
            }
            state.dir.resize(new_len, 0);
        }
        let mut gt_sector = state.dir[gt_index];
        if gt_sector == 0 {
            let gt_bytes = state.num_gtes_per_gt as u64 * 4;
            let sector = self.alloc_sectors(&*self.inner, gt_bytes)?;
            let zeros = vec![0u8; gt_bytes as usize];
            self.inner.write_at(sector * SECTOR_SIZE, &zeros)?;
            gt_sector = u32::try_from(sector)
                .map_err(|_| Error::invalid("VMDK: grain table offset exceeds 32-bit sector"))?;
            state.dir[gt_index] = gt_sector;
            self.inner.write_at(
                state.gd_offset + gt_index as u64 * 4,
                &gt_sector.to_le_bytes(),
            )?;
        }
        let grain_sector = self.alloc_sectors(&*self.inner, state.grain_bytes)?;
        if let Some(parent) = parent {
            let grain_virtual = base_offset
                .checked_add(grain_index as u64 * state.grain_bytes)
                .ok_or_else(|| Error::invalid("VMDK: grain virtual offset overflows"))?;
            let grain_bytes = state.grain_bytes as usize;
            let mut data = vec![0u8; grain_bytes];
            Self::read_parent_range(parent, grain_virtual, &mut data)?;
            self.inner.write_at(grain_sector * SECTOR_SIZE, &data)?;
        }
        let gte_off = u64::from(gt_sector) * SECTOR_SIZE + gte_index as u64 * 4;
        let gte = u32::try_from(grain_sector)
            .map_err(|_| Error::invalid("VMDK: grain offset exceeds 32-bit sector"))?;
        self.inner.write_at(gte_off, &gte.to_le_bytes())?;
        Ok(grain_sector * SECTOR_SIZE)
    }

    fn write_sparse_bytes(
        &self,
        offset: u64,
        buf: &[u8],
        state: &mut SparseState,
        parent: Option<&dyn BlockDevice>,
        base_offset: u64,
    ) -> Result<()> {
        if state.compressed {
            return Err(Error::ReadOnly);
        }
        let mut pos = offset;
        let mut input = buf;
        while !input.is_empty() {
            let grain_index = (pos / state.grain_bytes) as usize;
            let in_grain = pos % state.grain_bytes;
            let n = ((state.grain_bytes - in_grain) as usize).min(input.len());
            let grain_off = self.ensure_grain(state, grain_index, parent, base_offset)?;
            self.inner.write_at(grain_off + in_grain, &input[..n])?;
            pos += n as u64;
            input = &input[n..];
        }
        Ok(())
    }

    fn read_sesparse(
        &self,
        extent: &SesparseExtent,
        offset: u64,
        buf: &mut [u8],
        base_offset: u64,
    ) -> Result<()> {
        let mut pos = offset;
        let mut out = buf;
        while !out.is_empty() {
            let grain_index = pos / extent.state.grain_bytes;
            let in_grain = pos % extent.state.grain_bytes;
            let n = ((extent.state.grain_bytes - in_grain) as usize).min(out.len());
            match extent.grain(grain_index)? {
                Grain::Allocated(grain_off) => {
                    let abs = grain_off + in_grain;
                    if abs + n as u64 > extent.inner.size() {
                        return Err(Error::invalid("VMDK: SESPARSE grain exceeds image size"));
                    }
                    extent.inner.read_at(abs, &mut out[..n])?;
                }
                Grain::Zero => out[..n].fill(0),
                Grain::Unallocated => match self.parent.as_deref() {
                    Some(parent) => {
                        Self::read_parent_range(parent, base_offset + pos, &mut out[..n])?
                    }
                    None => out[..n].fill(0),
                },
            }
            pos += n as u64;
            out = &mut out[n..];
        }
        Ok(())
    }

    fn read_extent(&self, extents: &[Extent], offset: u64, buf: &mut [u8]) -> Result<()> {
        let mut pos = offset;
        let mut out = buf;
        while !out.is_empty() {
            let extent = extents
                .iter()
                .find(|e| pos >= e.start && pos < e.start + e.len)
                .ok_or_else(|| Error::invalid("VMDK: offset is outside the virtual disk"))?;
            let within = pos - extent.start;
            let n = ((extent.len - within) as usize).min(out.len());
            match &extent.kind {
                ExtentKind::Flat { dev, offset } => dev.read_at(offset + within, &mut out[..n])?,
                ExtentKind::Zero => out[..n].fill(0),
                ExtentKind::Sparse(sparse) => match &sparse.kind {
                    VmdkKind::Sparse(state) => {
                        let guard = state.lock().expect("VMDK state poisoned");
                        sparse.read_sparse_bytes(
                            &*sparse.inner,
                            within,
                            &mut out[..n],
                            &guard,
                            self.parent.as_deref(),
                            extent.start,
                        )?;
                    }
                    VmdkKind::Descriptor(_) => {
                        return Err(Error::invalid("VMDK: nested descriptor extent"))
                    }
                },
                ExtentKind::Sesparse(sesparse) => {
                    self.read_sesparse(sesparse, within, &mut out[..n], extent.start)?;
                }
            }
            pos += n as u64;
            out = &mut out[n..];
        }
        Ok(())
    }

    fn write_extent(&self, extents: &[Extent], offset: u64, buf: &[u8]) -> Result<()> {
        let mut pos = offset;
        let mut input = buf;
        while !input.is_empty() {
            let extent = extents
                .iter()
                .find(|e| pos >= e.start && pos < e.start + e.len)
                .ok_or_else(|| Error::invalid("VMDK: offset is outside the virtual disk"))?;
            let within = pos - extent.start;
            let n = ((extent.len - within) as usize).min(input.len());
            match &extent.kind {
                ExtentKind::Flat { dev, offset } => dev.write_at(offset + within, &input[..n])?,
                ExtentKind::Zero => {
                    return Err(Error::unsupported("VMDK: cannot write to a ZERO extent"))
                }
                ExtentKind::Sparse(sparse) => {
                    if sparse.read_only {
                        return Err(Error::ReadOnly);
                    }
                    match &sparse.kind {
                        VmdkKind::Sparse(state) => {
                            let mut guard = state.lock().expect("VMDK state poisoned");
                            sparse.write_sparse_bytes(
                                within,
                                &input[..n],
                                &mut guard,
                                self.parent.as_deref(),
                                extent.start,
                            )?;
                        }
                        VmdkKind::Descriptor(_) => {
                            return Err(Error::invalid("VMDK: nested descriptor extent"))
                        }
                    }
                }
                ExtentKind::Sesparse(_) => {
                    return Err(Error::ReadOnly);
                }
            }
            pos += n as u64;
            input = &input[n..];
        }
        Ok(())
    }
}

fn resolve_extent(base_dir: &Path, name: &str) -> PathBuf {
    let path = Path::new(name);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

impl BlockDevice for VmdkBackend {
    fn size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        512
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        match &self.kind {
            VmdkKind::Sparse(state) => {
                let guard = state.lock().expect("VMDK state poisoned");
                self.read_sparse_bytes(&*self.inner, offset, buf, &guard, self.parent.as_deref(), 0)
            }
            VmdkKind::Descriptor(extents) => self.read_extent(extents, offset, buf),
        }
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        match &self.kind {
            VmdkKind::Sparse(state) => {
                let mut guard = state.lock().expect("VMDK state poisoned");
                self.write_sparse_bytes(offset, buf, &mut guard, self.parent.as_deref(), 0)
            }
            VmdkKind::Descriptor(extents) => self.write_extent(extents, offset, buf),
        }
    }

    fn flush(&self) -> Result<()> {
        match &self.kind {
            VmdkKind::Sparse(_) => self.inner.flush(),
            VmdkKind::Descriptor(extents) => {
                for extent in extents {
                    match &extent.kind {
                        ExtentKind::Flat { dev, .. } => dev.flush()?,
                        ExtentKind::Sparse(sparse) => sparse.flush()?,
                        ExtentKind::Sesparse(sesparse) => sesparse.inner.flush()?,
                        ExtentKind::Zero => {}
                    }
                }
                self.inner.flush()
            }
        }
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        // Advisory: container grains stay allocated.
        Ok(())
    }
}
