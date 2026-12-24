//! VHD (Virtual Hard Disk) image format backend: fixed, dynamic and
//! differencing disks.
//!
//! Differencing disks resolve their parent through W2ru/W2ku parent locators
//! (falling back to the dynamic header parent name). Unwritten blocks and
//! sectors read from the parent; writes allocate whole blocks and inherit the
//! parent's data for untouched sectors. Dynamic VHDs allocate whole 2 MiB
//! blocks on first write and mark all sectors present, matching common VM
//! implementations.

use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use crate::volumes::{be_u32, be_u64};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const FOOTER_SIZE: u64 = 512;
const DYN_HEADER_SIZE: usize = 1024;
const DISK_TYPE_FIXED: u32 = 2;
const DISK_TYPE_DYNAMIC: u32 = 3;
const DISK_TYPE_DIFFERENCING: u32 = 4;

#[derive(Debug, Clone)]
struct Footer {
    disk_type: u32,
    current_size: u64,
    data_offset: u64,
}

fn checksum(bytes: &[u8], skip_at: usize, skip_len: usize) -> u32 {
    let mut sum = 0u32;
    for (i, &b) in bytes.iter().enumerate() {
        if i >= skip_at && i < skip_at + skip_len {
            continue;
        }
        sum = sum.wrapping_add(b as u32);
    }
    !sum
}

fn parse_footer(footer: &[u8; 512]) -> Result<Footer> {
    if &footer[0..8] != b"conectix" {
        return Err(Error::invalid("VHD: missing 'conectix' footer cookie"));
    }
    let stored = be_u32(&footer[64..68]);
    let computed = checksum(footer, 64, 4);
    if stored != computed {
        return Err(Error::invalid(format!(
            "VHD: footer checksum mismatch (stored {stored:#010x}, computed {computed:#010x})"
        )));
    }
    let disk_type = be_u32(&footer[60..64]);
    match disk_type {
        DISK_TYPE_FIXED | DISK_TYPE_DYNAMIC | DISK_TYPE_DIFFERENCING => {}
        other => {
            return Err(Error::invalid(format!("VHD: unknown disk type {other}")));
        }
    }
    let original_size = be_u64(&footer[40..48]);
    let current_size = be_u64(&footer[48..56]);
    if current_size == 0 || !current_size.is_multiple_of(512) {
        return Err(Error::invalid(format!(
            "VHD: invalid virtual disk size {current_size}"
        )));
    }
    let data_offset = be_u64(&footer[16..24]);
    if disk_type == DISK_TYPE_FIXED && original_size != current_size {
        // Some writers leave original size zero; only reject a non-zero mismatch.
        if original_size != 0 {
            return Err(Error::invalid("VHD: original size and current size differ"));
        }
    }
    Ok(Footer {
        disk_type,
        current_size,
        data_offset,
    })
}

struct DynamicState {
    block_size: u64,
    bitmap_size: u64,
    block_stride: u64,
    table_offset: u64,
    table: Vec<u32>,
}

/// VHD image backend exposing the virtual disk as a [`BlockDevice`].
pub struct VhdBackend {
    inner: Arc<dyn BlockDevice>,
    parent: Option<Box<dyn BlockDevice>>,
    size: u64,
    read_only: bool,
    fixed: bool,
    dynamic: Option<Mutex<DynamicState>>,
}

impl VhdBackend {
    pub fn open(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        Self::open_depth(inner, 0)
    }

    pub(crate) fn open_depth(inner: Arc<dyn BlockDevice>, depth: usize) -> Result<Self> {
        if inner.size() < FOOTER_SIZE {
            return Err(Error::invalid("VHD: image is too small for a footer"));
        }
        let mut footer_bytes = [0u8; 512];
        inner.read_at(inner.size() - FOOTER_SIZE, &mut footer_bytes)?;
        let footer = parse_footer(&footer_bytes)?;
        let read_only = inner.read_only();
        match footer.disk_type {
            DISK_TYPE_FIXED => {
                if footer.current_size > inner.size() - FOOTER_SIZE {
                    return Err(Error::invalid(
                        "VHD: fixed disk size exceeds image data before footer",
                    ));
                }
                Ok(Self {
                    inner,
                    parent: None,
                    size: footer.current_size,
                    read_only,
                    fixed: true,
                    dynamic: None,
                })
            }
            DISK_TYPE_DYNAMIC | DISK_TYPE_DIFFERENCING => {
                let differencing = footer.disk_type == DISK_TYPE_DIFFERENCING;
                let data_offset = footer.data_offset;
                if data_offset
                    .checked_add(DYN_HEADER_SIZE as u64)
                    .is_none_or(|e| e > inner.size() - FOOTER_SIZE)
                {
                    return Err(Error::invalid("VHD: dynamic header offset is invalid"));
                }
                let mut header = vec![0u8; DYN_HEADER_SIZE];
                inner.read_at(data_offset, &mut header)?;
                if &header[0..8] != b"cxsparse" {
                    return Err(Error::invalid(
                        "VHD: missing 'cxsparse' dynamic header cookie",
                    ));
                }
                let stored = be_u32(&header[36..40]);
                let computed = checksum(&header, 36, 4);
                if stored != computed {
                    return Err(Error::invalid(format!(
                        "VHD: dynamic header checksum mismatch (stored {stored:#010x}, computed {computed:#010x})"
                    )));
                }
                let parent = if differencing {
                    let parent_path = resolve_parent_path(&header, &*inner)?;
                    Some(super::open_backing(&parent_path, depth + 1)?)
                } else {
                    None
                };
                let table_offset = be_u64(&header[16..24]);
                let max_entries = be_u32(&header[28..32]) as usize;
                let block_size = u64::from(be_u32(&header[32..36]));
                if max_entries == 0 || max_entries > 1 << 24 {
                    return Err(Error::invalid(format!(
                        "VHD: invalid BAT entry count {max_entries}"
                    )));
                }
                if block_size == 0
                    || !block_size.is_multiple_of(512)
                    || block_size > 256 * 1024 * 1024
                {
                    return Err(Error::invalid(format!(
                        "VHD: invalid block size {block_size}"
                    )));
                }
                let table_bytes = (max_entries as u64)
                    .checked_mul(4)
                    .ok_or_else(|| Error::invalid("VHD: BAT size overflows"))?;
                let table_end = table_offset
                    .checked_add(table_bytes)
                    .ok_or_else(|| Error::invalid("VHD: BAT offset overflows"))?;
                if table_end > inner.size() - FOOTER_SIZE {
                    return Err(Error::invalid("VHD: BAT extends beyond the image"));
                }
                let mut raw_table = vec![0u8; table_bytes as usize];
                inner.read_at(table_offset, &mut raw_table)?;
                let table: Vec<u32> = raw_table
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| be_u32(c))
                    .collect();
                let sectors_per_block = block_size / 512;
                let bitmap_bytes = sectors_per_block.div_ceil(8);
                let bitmap_size = bitmap_bytes.div_ceil(512) * 512;
                let block_stride = bitmap_size
                    .checked_add(block_size)
                    .ok_or_else(|| Error::invalid("VHD: block stride overflows"))?;
                let needed_blocks = footer.current_size.div_ceil(block_size) as usize;
                if needed_blocks > max_entries {
                    return Err(Error::invalid(
                        "VHD: virtual disk size exceeds BAT coverage",
                    ));
                }
                Ok(Self {
                    inner,
                    parent,
                    size: footer.current_size,
                    read_only,
                    fixed: false,
                    dynamic: Some(Mutex::new(DynamicState {
                        block_size,
                        bitmap_size,
                        block_stride,
                        table_offset,
                        table,
                    })),
                })
            }
            _ => unreachable!("validated in parse_footer"),
        }
    }
}

fn decode_utf16(raw: &[u8], prefer_little_endian: bool) -> String {
    let mut end = raw.len();
    while end >= 2 && raw[end - 2] == 0 && raw[end - 1] == 0 {
        end -= 2;
    }
    let pairs = &raw[..end - end % 2];
    let mut be_hits = 0usize;
    let mut le_hits = 0usize;
    for pair in pairs.as_chunks::<2>().0 {
        if pair[0] == 0 && pair[1] != 0 {
            be_hits += 1;
        } else if pair[1] == 0 && pair[0] != 0 {
            le_hits += 1;
        }
    }
    let little = if be_hits == 0 && le_hits == 0 {
        prefer_little_endian
    } else {
        le_hits > be_hits
    };
    let units: Vec<u16> = pairs
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            if little {
                u16::from_le_bytes(*p)
            } else {
                u16::from_be_bytes(*p)
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
}

fn normalize_vhd_path(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('\0').trim();
    #[cfg(not(windows))]
    let converted = trimmed.replace('\\', "/");
    #[cfg(windows)]
    let converted = trimmed.to_string();
    converted
}

fn percent_decode_url_path(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hex = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            let hi = hex(bytes[i + 1])?;
            let lo = hex(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Decode a `MacX` parent locator: a UTF-8 file URL conforming to RFC 2396,
/// for example `file:///Users/me/disks/parent%20disk.vhd`.
fn decode_macx_locator(raw: &[u8]) -> Option<String> {
    let mut end = raw.len();
    while end > 0 && raw[end - 1] == 0 {
        end -= 1;
    }
    let text = std::str::from_utf8(&raw[..end]).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    let path = if let Some(rest) = text.strip_prefix("file://") {
        let (authority, path) = match rest.find('/') {
            Some(slash) => (&rest[..slash], &rest[slash..]),
            None => (rest, ""),
        };
        if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
            return None;
        }
        path
    } else if let Some(rest) = text.strip_prefix("file:") {
        rest
    } else {
        text
    };
    if path.is_empty() {
        return None;
    }
    percent_decode_url_path(path)
}

/// Decode a `Max ` parent locator, which stores a classic Mac OS alias blob
/// (or a newer `book`/`alis` bookmark blob). Returns the target's absolute
/// POSIX path when one can be recovered.
fn decode_max_locator(raw: &[u8]) -> Option<String> {
    if raw.starts_with(b"book") || raw.starts_with(b"alis") {
        decode_bookmark_locator(raw)
    } else {
        decode_alias_locator(raw)
    }
}

fn le_u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn join_posix_path(base: &str, components: &[String]) -> Option<String> {
    let base = base.trim_end_matches('/');
    let mut out = if base.is_empty() {
        String::new()
    } else {
        base.to_string()
    };
    for component in components {
        let piece = component.trim_matches('/');
        if piece.is_empty() || piece == "." {
            continue;
        }
        if out.is_empty() {
            out.push('/');
        } else {
            out.push('/');
        }
        out.push_str(piece);
    }
    if out.is_empty() {
        Some("/".to_string())
    } else if out.starts_with('/') {
        Some(out)
    } else {
        Some(format!("/{out}"))
    }
}

/// Minimal reader for one bookmark item; offsets are relative to the header.
struct BookmarkItems<'a> {
    data: &'a [u8],
    header_size: usize,
}

impl<'a> BookmarkItems<'a> {
    fn item(&self, offset: usize) -> Option<(u32, &'a [u8])> {
        let at = self.header_size.checked_add(offset)?;
        let len = le_u32_at(self.data, at)? as usize;
        let typecode = le_u32_at(self.data, at + 4)?;
        let start = at.checked_add(8)?;
        let end = start.checked_add(len)?;
        Some((typecode, self.data.get(start..end)?))
    }

    fn string(&self, offset: usize) -> Option<String> {
        let (typecode, bytes) = self.item(offset)?;
        if typecode & 0xFFFF_FF00 != 0x0100 {
            return None;
        }
        std::str::from_utf8(bytes).ok().map(|s| s.to_string())
    }

    fn bool(&self, offset: usize) -> Option<bool> {
        let (typecode, _) = self.item(offset)?;
        (typecode & 0xFFFF_FF00 == 0x0500).then_some(typecode & 0xFF == 1)
    }

    fn string_array(&self, offset: usize) -> Option<Vec<String>> {
        let (typecode, bytes) = self.item(offset)?;
        if typecode & 0xFFFF_FF00 != 0x0600 {
            return None;
        }
        let mut out = Vec::new();
        for chunk in bytes.chunks_exact(4) {
            let child = u32::from_le_bytes(chunk.try_into().ok()?) as usize;
            out.push(self.string(child)?);
        }
        Some(out)
    }

    fn url(&self, offset: usize, depth: usize) -> Option<String> {
        if depth > 8 {
            return None;
        }
        let (typecode, bytes) = self.item(offset)?;
        if typecode & 0xFFFF_FF00 != 0x0900 {
            return None;
        }
        match typecode & 0xFF {
            1 => std::str::from_utf8(bytes).ok().map(|s| s.to_string()),
            2 => {
                if bytes.len() < 8 {
                    return None;
                }
                let base_off = u32::from_le_bytes(bytes[0..4].try_into().ok()?) as usize;
                let rel_off = u32::from_le_bytes(bytes[4..8].try_into().ok()?) as usize;
                let base = self.url(base_off, depth + 1)?;
                let rel = self.string(rel_off)?;
                join_url(&base, &rel)
            }
            _ => None,
        }
    }
}

fn join_url(base: &str, relative: &str) -> Option<String> {
    if relative.contains("://") {
        return Some(relative.to_string());
    }
    if relative.starts_with('/') {
        let scheme_end = base.find("://")? + 3;
        let authority_end = base[scheme_end..]
            .find('/')
            .map_or(base.len(), |n| scheme_end + n);
        return Some(format!("{}{}", &base[..authority_end], relative));
    }
    if let Some(rest) = base.strip_prefix("file://") {
        let (authority, path) = match rest.find('/') {
            Some(slash) => (&rest[..slash], &rest[slash..]),
            None => (rest, "/"),
        };
        let joined = join_posix_path(path, &[relative.to_string()])?;
        if authority.is_empty() {
            return Some(format!("file://{joined}"));
        }
        return Some(format!("file://{authority}{joined}"));
    }
    None
}

fn decode_bookmark_locator(raw: &[u8]) -> Option<String> {
    if raw.len() < 16 {
        return None;
    }
    let size = le_u32_at(raw, 4)? as usize;
    let header_size = le_u32_at(raw, 12)? as usize;
    if header_size < 16
        || header_size > size
        || size > raw.len()
        || size.saturating_sub(header_size) < 4
    {
        return None;
    }
    let reader = BookmarkItems {
        data: raw,
        header_size,
    };
    let mut toc_offset = le_u32_at(raw, header_size)? as usize;
    let mut url_value: Option<String> = None;
    let mut volume_url: Option<String> = None;
    let mut target_path: Option<Vec<String>> = None;
    let mut volume_path: Option<String> = None;
    let mut volume_name: Option<String> = None;
    let mut volume_is_root = false;
    for _ in 0..16 {
        if toc_offset == 0 {
            break;
        }
        let toc_base = header_size.checked_add(toc_offset)?;
        let toc_size = le_u32_at(raw, toc_base)? as usize;
        if le_u32_at(raw, toc_base + 4)? != 0xFFFF_FFFE {
            break;
        }
        let next_toc = le_u32_at(raw, toc_base + 12)? as usize;
        let toc_count = le_u32_at(raw, toc_base + 16)? as usize;
        let entries_start = toc_base.checked_add(20)?;
        let entries_bytes = toc_count.checked_mul(12)?;
        if entries_bytes > toc_size.checked_add(8)?
            || entries_start.checked_add(entries_bytes)? > raw.len()
        {
            break;
        }
        for index in 0..toc_count {
            let entry = entries_start + index * 12;
            let entry_id = le_u32_at(raw, entry)?;
            let entry_offset = le_u32_at(raw, entry + 4)? as usize;
            if entry_id & 0x8000_0000 != 0 {
                continue;
            }
            match entry_id {
                0x1003 => url_value = reader.url(entry_offset, 0),
                0x1004 => target_path = reader.string_array(entry_offset),
                0x2002 => volume_path = reader.string(entry_offset),
                0x2005 => volume_url = reader.url(entry_offset, 0),
                0x2010 => volume_name = reader.string(entry_offset),
                0x2030 => volume_is_root = reader.bool(entry_offset).unwrap_or(false),
                _ => {}
            }
        }
        toc_offset = next_toc;
    }
    if let Some(url) = url_value {
        if let Some(path) = decode_url_path(&url) {
            return Some(path);
        }
    }
    let base = if let Some(path) = volume_path {
        normalize_vhd_path(&path)
    } else if let Some(url) = volume_url.as_deref().and_then(decode_url_path) {
        normalize_vhd_path(&url)
    } else if volume_is_root {
        "/".to_string()
    } else if let Some(name) = volume_name {
        let clean = normalize_vhd_path(&name).replace(':', "/");
        let clean = clean.trim_matches('/');
        if clean.is_empty() {
            "/".to_string()
        } else {
            format!("/Volumes/{clean}")
        }
    } else {
        "/".to_string()
    };
    let components = target_path.unwrap_or_default();
    join_posix_path(&base, &components)
}

fn decode_url_path(text: &str) -> Option<String> {
    let text = text.trim();
    let path = if let Some(rest) = text.strip_prefix("file://") {
        let (authority, path) = match rest.find('/') {
            Some(slash) => (&rest[..slash], &rest[slash..]),
            None => (rest, ""),
        };
        if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
            return None;
        }
        path
    } else if let Some(rest) = text.strip_prefix("file:") {
        rest
    } else {
        text
    };
    if path.is_empty() {
        return None;
    }
    let decoded = percent_decode_url_path(path)?;
    Some(normalize_vhd_path(&decoded))
}

fn decode_alias_locator(raw: &[u8]) -> Option<String> {
    if raw.len() < 8 {
        return None;
    }
    let rec_size = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    let version = u16::from_be_bytes([raw[6], raw[7]]);
    let fixed_len = match version {
        2 => 142usize,
        3 => 50usize,
        _ => return None,
    };
    if rec_size < 150 || raw.len() < rec_size {
        return None;
    }
    let mut pos = 8usize.checked_add(fixed_len)?;
    if pos > rec_size {
        return None;
    }
    let mut target_posix: Option<String> = None;
    let mut volume_posix: Option<String> = None;
    let mut folder_name: Option<String> = None;
    let mut unicode_name: Option<String> = None;
    let mut fixed_name: Option<String> = None;
    if version == 2 {
        let pascal = raw.get(8 + 2 + 28 + 4 + 2 + 2 + 4..8 + 2 + 28 + 4 + 2 + 2 + 4 + 64)?;
        let len = pascal[0] as usize;
        if len > 0 && len < pascal.len() {
            fixed_name = std::str::from_utf8(&pascal[1..1 + len])
                .ok()
                .map(str::to_string);
        }
    }
    loop {
        if pos + 4 > rec_size {
            break;
        }
        let tag = i16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let len = i16::from_be_bytes([raw[pos + 2], raw[pos + 3]]);
        pos += 4;
        if tag == -1 {
            break;
        }
        if len < 0 {
            break;
        }
        let len = len as usize;
        if pos + len > rec_size {
            break;
        }
        let value = &raw[pos..pos + len];
        match tag {
            0 => folder_name = std::str::from_utf8(value).ok().map(str::to_string),
            14 => {
                if value.len() >= 2 {
                    let units = &value[2..];
                    if units.len().is_multiple_of(2) {
                        let words: Vec<u16> = units
                            .chunks_exact(2)
                            .map(|c| u16::from_be_bytes([c[0], c[1]]))
                            .collect();
                        unicode_name = String::from_utf16(&words).ok();
                    }
                }
            }
            18 => target_posix = std::str::from_utf8(value).ok().map(str::to_string),
            19 => volume_posix = std::str::from_utf8(value).ok().map(str::to_string),
            _ => {}
        }
        pos += len;
        if len & 1 != 0 {
            pos += 1;
        }
    }
    if let Some(target) = target_posix {
        if let Some(volume) = volume_posix.as_deref() {
            let base = normalize_vhd_path(volume);
            let joined = join_posix_path(&base, &[target])?;
            return Some(normalize_vhd_path(&joined));
        }
        let target = normalize_vhd_path(&target);
        if target.starts_with('/') {
            return Some(target);
        }
    }
    let volume = normalize_vhd_path(volume_posix.as_deref()?);
    let mut parts = Vec::new();
    if let Some(folder) = folder_name {
        let folder = folder.trim_matches('/');
        if !folder.is_empty() {
            parts.push(folder.to_string());
        }
    }
    if let Some(name) = unicode_name.or(fixed_name) {
        let name = name.trim_matches('/');
        if !name.is_empty() {
            parts.push(name.to_string());
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(normalize_vhd_path(&join_posix_path(&volume, &parts)?))
}

fn resolve_parent_path(header: &[u8], inner: &dyn BlockDevice) -> Result<PathBuf> {
    let image_path = inner.path().ok_or_else(|| {
        Error::unsupported(
            "VHD: differencing parents require the image to be opened from a file path",
        )
    })?;
    let base_dir = image_path.parent().unwrap_or_else(|| Path::new("."));
    let mut relative = Vec::new();
    let mut absolute = Vec::new();
    for i in 0..8 {
        let at = 576 + i * 24;
        let code = &header[at..at + 4];
        if code == [0, 0, 0, 0] {
            continue;
        }
        let data_space = be_u32(&header[at + 4..at + 8]) as u64;
        let data_len = be_u32(&header[at + 8..at + 12]) as usize;
        let data_offset = be_u64(&header[at + 16..at + 24]);
        if data_len == 0 || data_len > 64 * 1024 {
            continue;
        }
        if data_space.saturating_mul(512) < data_len as u64 {
            return Err(Error::invalid("VHD: parent locator data exceeds space"));
        }
        let end = data_offset
            .checked_add(data_len as u64)
            .ok_or_else(|| Error::invalid("VHD: parent locator offset overflows"))?;
        if end > inner.size() {
            return Err(Error::invalid("VHD: parent locator extends beyond image"));
        }
        let mut raw = vec![0u8; data_len];
        inner.read_at(data_offset, &mut raw)?;
        if code == b"MacX" {
            if let Some(path) = decode_macx_locator(&raw) {
                absolute.push(normalize_vhd_path(&path));
            }
            continue;
        }
        if code == b"Max " {
            if let Some(path) = decode_max_locator(&raw) {
                absolute.push(path);
            }
            continue;
        }
        let text = normalize_vhd_path(&decode_utf16(&raw, false));
        if text.is_empty() {
            continue;
        }
        if code == b"W2ru" || code == b"Wi2r" {
            relative.push(text);
        } else if code == b"W2ku" || code == b"Wi2k" {
            absolute.push(text);
        }
    }
    let parent_name = decode_utf16(&header[64..576], false);
    let parent_name = normalize_vhd_path(&parent_name);
    if !parent_name.is_empty() {
        relative.push(parent_name);
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    for name in relative {
        let path = Path::new(&name);
        candidates.push(if path.is_absolute() {
            path.to_path_buf()
        } else {
            base_dir.join(path)
        });
    }
    for name in absolute {
        let path = Path::new(&name);
        candidates.push(if path.is_absolute() {
            path.to_path_buf()
        } else {
            base_dir.join(path)
        });
    }
    if candidates.is_empty() {
        return Err(Error::invalid(
            "VHD: differencing disk has no parent locator",
        ));
    }
    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(candidate.clone());
        }
    }
    Err(Error::invalid(format!(
        "VHD: differencing parent image not found (tried {})",
        candidates
            .first()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    )))
}

impl VhdBackend {
    fn read_parent(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        buf.fill(0);
        let Some(parent) = &self.parent else {
            return Ok(());
        };
        let parent_size = parent.size();
        if offset >= parent_size {
            return Ok(());
        }
        let take = ((parent_size - offset) as usize).min(buf.len());
        parent.read_at(offset, &mut buf[..take])
    }

    fn dynamic_read(
        &self,
        inner: &dyn BlockDevice,
        state: &DynamicState,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        let mut pos = offset;
        let mut out = buf;
        while !out.is_empty() {
            let block_index = (pos / state.block_size) as usize;
            let in_block = pos % state.block_size;
            let n = ((state.block_size - in_block) as usize).min(out.len());
            let entry = state.table[block_index];
            if entry == u32::MAX {
                self.read_parent(pos, &mut out[..n])?;
            } else {
                let block_offset = u64::from(entry) * 512;
                // Read sector-by-sector so absent bitmap bits fall back to the
                // parent (differencing) or zeros (dynamic).
                let mut done = 0usize;
                while done < n {
                    let abs_in_block = in_block + done as u64;
                    let sec = abs_in_block / 512;
                    let sec_off = (abs_in_block % 512) as usize;
                    let take = (512 - sec_off).min(n - done);
                    let mut sector = [0u8; 512];
                    let mut present = false;
                    if sec < state.block_size / 512 {
                        let mut bitmap_byte = [0u8; 1];
                        inner.read_at(block_offset + sec / 8, &mut bitmap_byte)?;
                        present = bitmap_byte[0] & (0x80 >> (sec % 8)) != 0;
                    }
                    if present {
                        inner.read_at(block_offset + state.bitmap_size + sec * 512, &mut sector)?;
                    } else {
                        let virtual_offset = block_index as u64 * state.block_size + sec * 512;
                        let parent_take = 512u64.min(
                            self.parent
                                .as_ref()
                                .map_or(0, |p| p.size().saturating_sub(virtual_offset)),
                        ) as usize;
                        if parent_take > 0 {
                            if let Some(parent) = &self.parent {
                                parent.read_at(virtual_offset, &mut sector[..parent_take])?;
                            }
                        }
                    }
                    out[done..done + take].copy_from_slice(&sector[sec_off..sec_off + take]);
                    done += take;
                }
            }
            pos += n as u64;
            out = &mut out[n..];
        }
        Ok(())
    }

    fn ensure_block(
        &self,
        inner: &dyn BlockDevice,
        state: &mut DynamicState,
        block_index: usize,
    ) -> Result<()> {
        if state.table[block_index] != u32::MAX {
            return Ok(());
        }
        let file_size = inner.size();
        if file_size < FOOTER_SIZE {
            return Err(Error::invalid("VHD: backing image lost its footer"));
        }
        let old_footer_offset = file_size - FOOTER_SIZE;
        // Preserve footer by reading it before overwriting its old location.
        let mut footer = [0u8; 512];
        inner.read_at(old_footer_offset, &mut footer)?;
        let new_block_offset = old_footer_offset.div_ceil(512) * 512;
        if new_block_offset > old_footer_offset {
            // Padding between previous data and new block must be zeroed.
            let pad = vec![0u8; (new_block_offset - old_footer_offset) as usize];
            inner.write_at(old_footer_offset, &pad)?;
        }
        let new_footer_offset = new_block_offset
            .checked_add(state.block_stride)
            .ok_or_else(|| Error::invalid("VHD: image size overflows"))?;
        let new_size = new_footer_offset
            .checked_add(FOOTER_SIZE)
            .ok_or_else(|| Error::invalid("VHD: image size overflows"))?;
        inner.resize(new_size)?;
        // Zero the block (bitmap + data) in case padding/old footer overlaps,
        // then seed data from the parent for differencing disks.
        let zeros = vec![0u8; state.block_stride as usize];
        inner.write_at(new_block_offset, &zeros)?;
        if self.parent.is_some() {
            let mut data = vec![0u8; state.block_size as usize];
            let virtual_offset = block_index as u64 * state.block_size;
            let parent_take = self
                .parent
                .as_ref()
                .map_or(0, |p| p.size().saturating_sub(virtual_offset))
                .min(state.block_size) as usize;
            if parent_take > 0 {
                if let Some(parent) = &self.parent {
                    parent.read_at(virtual_offset, &mut data[..parent_take])?;
                }
            }
            inner.write_at(new_block_offset + state.bitmap_size, &data)?;
        }
        // Mark all sectors present in the block bitmap.
        let bitmap = vec![0xFFu8; state.bitmap_size as usize];
        inner.write_at(new_block_offset, &bitmap)?;
        inner.write_at(new_footer_offset, &footer)?;
        let sector = u32::try_from(new_block_offset / 512)
            .map_err(|_| Error::invalid("VHD: dynamic block offset exceeds BAT range"))?;
        state.table[block_index] = sector;
        inner.write_at(
            state.table_offset + block_index as u64 * 4,
            &sector.to_be_bytes(),
        )?;
        Ok(())
    }

    fn dynamic_write(
        &self,
        inner: &dyn BlockDevice,
        state: &mut DynamicState,
        offset: u64,
        buf: &[u8],
    ) -> Result<()> {
        let mut pos = offset;
        let mut input = buf;
        while !input.is_empty() {
            let block_index = (pos / state.block_size) as usize;
            let in_block = pos % state.block_size;
            let n = ((state.block_size - in_block) as usize).min(input.len());
            self.ensure_block(inner, state, block_index)?;
            let block_offset = u64::from(state.table[block_index]) * 512;
            let mut done = 0usize;
            while done < n {
                let abs_in_block = in_block + done as u64;
                let sec = abs_in_block / 512;
                let sec_off = (abs_in_block % 512) as usize;
                let take = (512 - sec_off).min(n - done);
                // Set bitmap bit for the sector (idempotent for full blocks).
                let bitmap_off = block_offset + sec / 8;
                let mut byte = [0u8; 1];
                inner.read_at(bitmap_off, &mut byte)?;
                let was_present = byte[0] & (0x80 >> (sec % 8)) != 0;
                byte[0] |= 0x80 >> (sec % 8);
                inner.write_at(bitmap_off, &byte)?;
                let data_off = block_offset + state.bitmap_size + abs_in_block;
                if take == 512 {
                    inner.write_at(data_off, &input[done..done + take])?;
                } else {
                    let mut sector = [0u8; 512];
                    if was_present {
                        inner.read_at(block_offset + state.bitmap_size + sec * 512, &mut sector)?;
                    } else if let Some(parent) = &self.parent {
                        let virtual_offset = block_index as u64 * state.block_size + sec * 512;
                        let parent_take =
                            parent.size().saturating_sub(virtual_offset).min(512) as usize;
                        if parent_take > 0 {
                            parent.read_at(virtual_offset, &mut sector[..parent_take])?;
                        }
                    }
                    sector[sec_off..sec_off + take].copy_from_slice(&input[done..done + take]);
                    inner.write_at(block_offset + state.bitmap_size + sec * 512, &sector)?;
                }
                done += take;
            }
            pos += n as u64;
            input = &input[n..];
        }
        Ok(())
    }
}

impl BlockDevice for VhdBackend {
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
        if self.fixed {
            self.inner.read_at(offset, buf)
        } else {
            let guard = self
                .dynamic
                .as_ref()
                .expect("dynamic state")
                .lock()
                .expect("VHD state poisoned");
            self.dynamic_read(&*self.inner, &guard, offset, buf)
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
        if self.fixed {
            self.inner.write_at(offset, buf)
        } else {
            let mut guard = self
                .dynamic
                .as_ref()
                .expect("dynamic state")
                .lock()
                .expect("VHD state poisoned");
            self.dynamic_write(&*self.inner, &mut guard, offset, buf)
        }
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        // Advisory: container blocks stay allocated.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_max_alias_and_bookmark_locators() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        for name in ["vhd-max-alias.bin", "vhd-max-bookmark.bin"] {
            let raw = std::fs::read(dir.join(name)).unwrap();
            assert_eq!(
                decode_max_locator(&raw).as_deref(),
                Some("/Users/me/My Disks/parent one.vhd"),
                "{name}"
            );
        }
        assert!(decode_max_locator(b"not an alias").is_none());
    }
}
