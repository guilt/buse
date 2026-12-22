use super::common::*;
use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use std::sync::Arc;

/// RAID-Z (ZFS-inspired RAIDZ1): distributed single parity with variable
/// stripe width, sector-granular ("ashift") chunks, and sequential ring
/// allocation across all members.
///
/// Layout
/// ------
/// * Widths cycle through `1, 2, ..., N-1` data chunks per stripe (period
///   `P = N-1`), so small stripes use fewer disks — the fixed-layout analogue
///   of ZFS's variable stripe width.
/// * Each stripe `s` occupies `w_s` data slots followed by one parity slot in
///   a global chunk ring. Ring slot `t` lives on member `t % N` at offset
///   `(t / N) * sector`.
/// * Logical data is packed densely in stripe order; stripe `s` holds
///   `w_s * sector` bytes, parity is the XOR of its data chunks.
///
/// For `N` members, each width cycle stores `S = N(N-1)/2` data chunks and
/// `C = S + (N-1)` total chunks (data + parity), so capacity efficiency is
/// `N / (N + 2)` of raw storage.
pub struct RaidZ {
    members: Vec<Arc<dyn BlockDevice>>,
    sector: usize,
    stripes: u64,
    size: u64,
    read_only: bool,
}

impl RaidZ {
    pub fn new(members: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        Self::with_sector(members, DEFAULT_RAIDZ_SECTOR)
    }

    pub fn with_sector(members: Vec<Arc<dyn BlockDevice>>, sector: usize) -> Result<Self> {
        validate_chunk(sector, "raidz sector size")?;
        require_members(&members, 2, "raidz")?;
        let n = members.len() as u64;
        let period = n - 1;
        let data_chunks_per_cycle = n * (n - 1) / 2;
        let chunks_per_cycle = data_chunks_per_cycle + period;
        let usable = usable_size(&members, sector);
        let chunks_per_disk = usable / sector as u64;
        let max_total_chunks = chunks_per_disk
            .checked_mul(n)
            .ok_or_else(|| Error::invalid("raidz: capacity overflows u64"))?;

        // Maximum stripe count T with total_chunks(T) <= max_total_chunks.
        // For T = q*P + r: total_chunks(T) = q*C + r(r+3)/2.
        let q = max_total_chunks / chunks_per_cycle;
        let rem = max_total_chunks % chunks_per_cycle;
        let mut r = 0u64;
        while r < period && (r + 1) * (r + 4) / 2 <= rem {
            r += 1;
        }
        let stripes = q * period + r;
        if stripes == 0 {
            return Err(Error::invalid(format!(
                "raidz: members are too small for one stripe (sector size {sector} bytes)"
            )));
        }
        let logical_chunks = q * data_chunks_per_cycle + r * (r + 1) / 2;
        let size = logical_chunks
            .checked_mul(sector as u64)
            .ok_or_else(|| Error::invalid("raidz: capacity overflows u64"))?;
        let read_only = any_read_only(&members);
        Ok(Self {
            members,
            sector,
            stripes,
            size,
            read_only,
        })
    }

    pub fn sector_size(&self) -> usize {
        self.sector
    }

    /// Number of logical stripes in the device.
    pub fn stripes(&self) -> u64 {
        self.stripes
    }

    fn n(&self) -> u64 {
        self.members.len() as u64
    }

    fn period(&self) -> u64 {
        self.n() - 1
    }

    fn data_chunks_per_cycle(&self) -> u64 {
        let n = self.n();
        n * (n - 1) / 2
    }

    fn chunks_per_cycle(&self) -> u64 {
        self.data_chunks_per_cycle() + self.period()
    }

    /// Data chunks in stripe `s`: cycles 1, 2, ..., N-1.
    pub fn stripe_width(&self, stripe: u64) -> usize {
        (1 + stripe % self.period()) as usize
    }

    /// First ring slot used by stripe `s`.
    pub fn stripe_start_slot(&self, stripe: u64) -> u64 {
        let p = self.period();
        let q = stripe / p;
        let k = stripe % p;
        q * self.chunks_per_cycle() + k * (k + 3) / 2
    }

    /// Physical location of ring slot `t`: `(member index, byte offset)`.
    pub fn slot_location(&self, slot: u64) -> (usize, u64) {
        (
            (slot % self.n()) as usize,
            (slot / self.n()) * self.sector as u64,
        )
    }

    /// Map a logical byte offset to `(stripe, chunk-in-stripe, byte-in-chunk)`.
    fn locate(&self, offset: u64) -> (u64, usize, usize) {
        let sec = self.sector as u64;
        // One width cycle (P stripes) holds S = N(N-1)/2 data chunks.
        let cycle_bytes = self.data_chunks_per_cycle() * sec;
        let q = offset / cycle_bytes;
        let rem = offset % cycle_bytes;
        let mut k = 0u64;
        while k + 1 < self.period() {
            let next = (k + 1) * (k + 2) / 2 * sec;
            if rem < next {
                break;
            }
            k += 1;
        }
        let base = k * (k + 1) / 2 * sec;
        let within = rem - base;
        let j = (within / sec) as usize;
        let off = (within % sec) as usize;
        (q * self.period() + k, j, off)
    }

    fn read_stripe_data(&self, stripe: u64, buf: &mut [u8]) -> Result<()> {
        let start = self.stripe_start_slot(stripe);
        let w = self.stripe_width(stripe);
        for j in 0..w {
            let (disk, disk_off) = self.slot_location(start + j as u64);
            self.members[disk]
                .read_at(disk_off, &mut buf[j * self.sector..(j + 1) * self.sector])?;
        }
        Ok(())
    }

    fn write_stripe_part(&self, stripe: u64, within: usize, data: &[u8]) -> Result<()> {
        let w = self.stripe_width(stripe);
        let stripe_len = w * self.sector;
        let full = within == 0 && data.len() == stripe_len;
        let mut buf = vec![0u8; stripe_len];
        if !full {
            self.read_stripe_data(stripe, &mut buf)?;
        }
        buf[within..within + data.len()].copy_from_slice(data);
        let parity = xor_chunks(&buf, self.sector);
        let start = self.stripe_start_slot(stripe);
        let first = within / self.sector;
        let last = (within + data.len() - 1) / self.sector;
        for j in first..=last {
            let (disk, disk_off) = self.slot_location(start + j as u64);
            self.members[disk].write_at(disk_off, &buf[j * self.sector..(j + 1) * self.sector])?;
        }
        let (pdisk, poff) = self.slot_location(start + w as u64);
        self.members[pdisk].write_at(poff, &parity)?;
        Ok(())
    }
}

impl BlockDevice for RaidZ {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, mut buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        let mut pos = offset;
        while !buf.is_empty() {
            let (stripe, j, off) = self.locate(pos);
            let start = self.stripe_start_slot(stripe);
            let (disk, disk_off) = self.slot_location(start + j as u64);
            let n = (self.sector - off).min(buf.len());
            self.members[disk].read_at(disk_off + off as u64, &mut buf[..n])?;
            pos += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, mut buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        let mut pos = offset;
        while !buf.is_empty() {
            let (stripe, j, off) = self.locate(pos);
            let w = self.stripe_width(stripe);
            let stripe_len = w * self.sector;
            let within = j * self.sector + off;
            let n = (stripe_len - within).min(buf.len());
            self.write_stripe_part(stripe, within, &buf[..n])?;
            pos += n as u64;
            buf = &buf[n..];
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        flush_all(&self.members)
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        // Advisory: leave data and parity untouched.
        Ok(())
    }
}
