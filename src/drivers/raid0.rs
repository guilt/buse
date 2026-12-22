use super::common::*;
use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use std::sync::Arc;

/// RAID-0: chunk-striped across two or more members, no redundancy.
///
/// Logical chunk `k` lives on member `k % N` at physical offset
/// `(k / N) * chunk`. Capacity is `N * usable`, where `usable` is the smallest
/// member size rounded down to a chunk boundary.
pub struct Raid0 {
    members: Vec<Arc<dyn BlockDevice>>,
    chunk: usize,
    size: u64,
    read_only: bool,
}

impl Raid0 {
    pub fn new(members: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        Self::with_chunk(members, DEFAULT_CHUNK)
    }

    pub fn with_chunk(members: Vec<Arc<dyn BlockDevice>>, chunk: usize) -> Result<Self> {
        validate_chunk(chunk, "raid0 chunk size")?;
        require_members(&members, 2, "raid0")?;
        let usable = usable_size(&members, chunk);
        if usable == 0 {
            return Err(Error::invalid(format!(
                "raid0: members are smaller than the chunk size ({chunk} bytes)"
            )));
        }
        let size = usable
            .checked_mul(members.len() as u64)
            .ok_or_else(|| Error::invalid("raid0: capacity overflows u64"))?;
        let read_only = any_read_only(&members);
        Ok(Self {
            members,
            chunk,
            size,
            read_only,
        })
    }

    pub fn chunk_size(&self) -> usize {
        self.chunk
    }

    fn map(&self, offset: u64) -> (usize, u64) {
        let n = self.members.len() as u64;
        let stripe = offset / self.chunk as u64;
        let dev = (stripe % n) as usize;
        let dev_off = (stripe / n) * self.chunk as u64 + offset % self.chunk as u64;
        (dev, dev_off)
    }
}

impl BlockDevice for Raid0 {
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
            let (dev, dev_off) = self.map(pos);
            let within = (pos % self.chunk as u64) as usize;
            let n = (self.chunk - within).min(buf.len());
            self.members[dev].read_at(dev_off, &mut buf[..n])?;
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
            let (dev, dev_off) = self.map(pos);
            let within = (pos % self.chunk as u64) as usize;
            let n = (self.chunk - within).min(buf.len());
            self.members[dev].write_at(dev_off, &buf[..n])?;
            pos += n as u64;
            buf = &buf[n..];
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        flush_all(&self.members)
    }

    fn discard(&self, offset: u64, mut len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        let mut pos = offset;
        while len > 0 {
            let (dev, dev_off) = self.map(pos);
            let within = pos % self.chunk as u64;
            let n = ((self.chunk as u64) - within).min(len);
            self.members[dev].discard(dev_off, n)?;
            pos += n;
            len -= n;
        }
        Ok(())
    }
}
