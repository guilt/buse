//! VHD (Virtual Hard Disk) image format backend: fixed and dynamic disks.
//!
//! Differencing disks are rejected for now (parent locator resolution belongs
//! to a higher layer). Dynamic VHDs allocate whole 2 MiB blocks on first write
//! and mark all sectors present, matching common VM implementations.

use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use crate::volumes::{be_u32, be_u64};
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
        DISK_TYPE_FIXED | DISK_TYPE_DYNAMIC => {}
        DISK_TYPE_DIFFERENCING => {
            return Err(Error::unsupported(
                "VHD: differencing disks (parent images) are not supported",
            ));
        }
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
    size: u64,
    read_only: bool,
    fixed: bool,
    dynamic: Option<Mutex<DynamicState>>,
}

impl VhdBackend {
    pub fn open(inner: Arc<dyn BlockDevice>) -> Result<Self> {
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
                    size: footer.current_size,
                    read_only,
                    fixed: true,
                    dynamic: None,
                })
            }
            DISK_TYPE_DYNAMIC => {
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

impl VhdBackend {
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
                out[..n].fill(0);
            } else {
                let block_offset = u64::from(entry) * 512;
                // Read sector-by-sector so absent bitmap bits produce zeros.
                let mut done = 0usize;
                while done < n {
                    let abs_in_block = in_block + done as u64;
                    let sec = abs_in_block / 512;
                    let sec_off = (abs_in_block % 512) as usize;
                    let take = (512 - sec_off).min(n - done);
                    let mut sector = [0u8; 512];
                    if sec < state.block_size / 512 {
                        let mut bitmap_byte = [0u8; 1];
                        inner.read_at(block_offset + sec / 8, &mut bitmap_byte)?;
                        if bitmap_byte[0] & (0x80 >> (sec % 8)) != 0 {
                            inner.read_at(
                                block_offset + state.bitmap_size + sec * 512,
                                &mut sector,
                            )?;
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
        // Zero the block (bitmap + data) in case padding/old footer overlaps.
        let zeros = vec![0u8; state.block_stride as usize];
        inner.write_at(new_block_offset, &zeros)?;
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
                byte[0] |= 0x80 >> (sec % 8);
                inner.write_at(bitmap_off, &byte)?;
                let data_off = block_offset + state.bitmap_size + abs_in_block;
                if take == 512 {
                    inner.write_at(data_off, &input[done..done + take])?;
                } else {
                    let mut sector = [0u8; 512];
                    inner.read_at(block_offset + state.bitmap_size + sec * 512, &mut sector)?;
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
