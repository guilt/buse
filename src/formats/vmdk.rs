//! VMware VMDK sparse extent backend (monolithic sparse / hosted sparse).
//!
//! Supported layout: a normal sparse extent with a grain directory and grain
//! tables (the default produced by `qemu-img create -f vmdk`). Stream-optimized
//! and split extents are detected and rejected with a clear error.

use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use std::sync::{Arc, Mutex};

const MAGIC: &[u8; 4] = b"KDMV";
const SECTOR_SIZE: u64 = 512;
const NONE_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

#[derive(Debug)]
struct SparseState {
    grain_bytes: u64,
    num_gtes_per_gt: usize,
    gd_offset: u64,
    dir: Vec<u32>,
}

/// VMDK sparse disk exposed as a [`BlockDevice`].
pub struct VmdkBackend {
    inner: Arc<dyn BlockDevice>,
    size: u64,
    read_only: bool,
    state: Mutex<SparseState>,
}

fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

impl VmdkBackend {
    pub fn open(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        if inner.size() < 512 {
            return Err(Error::invalid(
                "VMDK: image is too small for a sparse header",
            ));
        }
        let mut header = [0u8; 512];
        inner.read_at(0, &mut header)?;
        if &header[0..4] != MAGIC {
            return Err(Error::invalid("VMDK: missing KDMV sparse header magic"));
        }
        let version = le_u32(&header[4..8]);
        if version != 1 {
            return Err(Error::unsupported(format!(
                "VMDK: unsupported sparse version {version} (only version 1 is supported)"
            )));
        }
        let capacity_sectors = le_u64(&header[12..20]);
        let grain_sectors = le_u64(&header[20..28]);
        let descriptor_offset = le_u64(&header[28..36]);
        let descriptor_size = le_u64(&header[36..44]);
        let num_gtes_per_gt = le_u32(&header[44..48]) as usize;
        let gd_offset = le_u64(&header[56..64]);
        let overhead = le_u64(&header[64..72]);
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
        if gd_offset == NONE_64 || gd_offset >= overhead || gd_offset == 0 {
            return Err(Error::unsupported(
                "VMDK: stream-optimized or footer-based grain directory is not supported",
            ));
        }
        // Descriptor present means monolithic sparse; parse createType if possible.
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
                if text.contains("parentCID=") && !text.contains("parentCID=ffffffff") {
                    return Err(Error::unsupported(
                        "VMDK: differencing/parent disks are not supported",
                    ));
                }
            }
        }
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
        let read_only = inner.read_only();
        Ok(Self {
            inner,
            size,
            read_only,
            state: Mutex::new(SparseState {
                grain_bytes,
                num_gtes_per_gt,
                gd_offset: gd_off,
                dir,
            }),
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
    ) -> Result<Option<u64>> {
        let gt_index = grain_index / state.num_gtes_per_gt;
        let gte_index = grain_index % state.num_gtes_per_gt;
        let Some(&gt_sector) = state.dir.get(gt_index) else {
            return Ok(None);
        };
        if gt_sector == 0 {
            return Ok(None);
        }
        let mut raw = [0u8; 4];
        let off = u64::from(gt_sector) * SECTOR_SIZE + gte_index as u64 * 4;
        if off + 4 > inner.size() {
            return Err(Error::invalid("VMDK: grain table entry out of range"));
        }
        inner.read_at(off, &mut raw)?;
        let grain_sector = le_u32(&raw);
        if grain_sector == 0 {
            Ok(None)
        } else {
            Ok(Some(u64::from(grain_sector) * SECTOR_SIZE))
        }
    }

    fn read_bytes(&self, offset: u64, buf: &mut [u8], state: &SparseState) -> Result<()> {
        let mut pos = offset;
        let mut out = buf;
        while !out.is_empty() {
            let grain_index = (pos / state.grain_bytes) as usize;
            let in_grain = pos % state.grain_bytes;
            let n = ((state.grain_bytes - in_grain) as usize).min(out.len());
            match self.grain_lookup(&*self.inner, state, grain_index)? {
                Some(grain_off) => {
                    let abs = grain_off + in_grain;
                    // Unallocated tail beyond image? Should not happen if allocated.
                    self.inner.read_at(abs, &mut out[..n])?;
                }
                None => out[..n].fill(0),
            }
            pos += n as u64;
            out = &mut out[n..];
        }
        Ok(())
    }

    fn ensure_grain(&self, state: &mut SparseState, grain_index: usize) -> Result<u64> {
        if let Some(off) = self.grain_lookup(&*self.inner, state, grain_index)? {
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
            // Zero the freshly allocated table range (resize already zeroed,
            // but align slack may contain old data after prior allocations).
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
        let gte_off = u64::from(gt_sector) * SECTOR_SIZE + gte_index as u64 * 4;
        let gte = u32::try_from(grain_sector)
            .map_err(|_| Error::invalid("VMDK: grain offset exceeds 32-bit sector"))?;
        self.inner.write_at(gte_off, &gte.to_le_bytes())?;
        Ok(grain_sector * SECTOR_SIZE)
    }

    fn write_bytes(&self, offset: u64, buf: &[u8], state: &mut SparseState) -> Result<()> {
        let mut pos = offset;
        let mut input = buf;
        while !input.is_empty() {
            let grain_index = (pos / state.grain_bytes) as usize;
            let in_grain = pos % state.grain_bytes;
            let n = ((state.grain_bytes - in_grain) as usize).min(input.len());
            let grain_off = self.ensure_grain(state, grain_index)?;
            // If writing a partial grain into a newly allocated grain, the
            // rest is already zero because the file was extended.
            self.inner.write_at(grain_off + in_grain, &input[..n])?;
            pos += n as u64;
            input = &input[n..];
        }
        Ok(())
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
        let guard = self.state.lock().expect("VMDK state poisoned");
        self.read_bytes(offset, buf, &guard)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let mut guard = self.state.lock().expect("VMDK state poisoned");
        self.write_bytes(offset, buf, &mut guard)
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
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
