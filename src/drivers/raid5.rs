use super::common::*;
use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use std::sync::Arc;

/// RAID-5: block-striped data with one distributed XOR parity chunk per
/// stripe. For stripe `s` the parity disk is `s % N`; data chunk `j`
/// (`0..N-1`) lives on disk `(parity + 1 + j) % N`. Partial-stripe writes use
/// read-modify-write to keep parity consistent.
pub struct Raid5 {
    members: Vec<Arc<dyn BlockDevice>>,
    chunk: usize,
    data_disks: usize,
    size: u64,
    read_only: bool,
}

impl Raid5 {
    pub fn new(members: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        Self::with_chunk(members, DEFAULT_CHUNK)
    }

    pub fn with_chunk(members: Vec<Arc<dyn BlockDevice>>, chunk: usize) -> Result<Self> {
        validate_chunk(chunk, "raid5 chunk size")?;
        require_members(&members, 3, "raid5")?;
        let usable = usable_size(&members, chunk);
        if usable == 0 {
            return Err(Error::invalid(format!(
                "raid5: members are smaller than the chunk size ({chunk} bytes)"
            )));
        }
        let data_disks = members.len() - 1;
        let size = usable
            .checked_mul(data_disks as u64)
            .ok_or_else(|| Error::invalid("raid5: capacity overflows u64"))?;
        let read_only = any_read_only(&members);
        Ok(Self {
            members,
            chunk,
            data_disks,
            size,
            read_only,
        })
    }

    pub fn chunk_size(&self) -> usize {
        self.chunk
    }

    pub fn data_disks(&self) -> usize {
        self.data_disks
    }

    fn stripe_data_bytes(&self) -> u64 {
        (self.data_disks as u64) * self.chunk as u64
    }

    fn parity_disk(&self, stripe: u64) -> usize {
        (stripe % self.members.len() as u64) as usize
    }

    fn data_disk(&self, stripe: u64, data_idx: usize) -> usize {
        let n = self.members.len();
        let p = self.parity_disk(stripe);
        (p + 1 + data_idx) % n
    }

    fn read_stripe_data(&self, stripe: u64, buf: &mut [u8]) -> Result<()> {
        let off = stripe * self.chunk as u64;
        for j in 0..self.data_disks {
            let disk = self.data_disk(stripe, j);
            self.members[disk].read_at(off, &mut buf[j * self.chunk..(j + 1) * self.chunk])?;
        }
        Ok(())
    }

    fn write_stripe_part(&self, stripe: u64, within: usize, data: &[u8]) -> Result<()> {
        let stripe_len = self.data_disks * self.chunk;
        let full = within == 0 && data.len() == stripe_len;
        let mut buf = vec![0u8; stripe_len];
        if !full {
            self.read_stripe_data(stripe, &mut buf)?;
        }
        buf[within..within + data.len()].copy_from_slice(data);
        let parity = xor_chunks(&buf, self.chunk);
        let first = within / self.chunk;
        let last = (within + data.len() - 1) / self.chunk;
        let off = stripe * self.chunk as u64;
        for j in first..=last {
            let disk = self.data_disk(stripe, j);
            self.members[disk].write_at(off, &buf[j * self.chunk..(j + 1) * self.chunk])?;
        }
        let p = self.parity_disk(stripe);
        self.members[p].write_at(off, &parity)?;
        Ok(())
    }
}

impl BlockDevice for Raid5 {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, mut buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        let stripe_len = self.stripe_data_bytes();
        let mut pos = offset;
        while !buf.is_empty() {
            let stripe = pos / stripe_len;
            let within = pos % stripe_len;
            let data_idx = (within / self.chunk as u64) as usize;
            let chunk_off = (within % self.chunk as u64) as usize;
            let n = (self.chunk - chunk_off).min(buf.len());
            let disk = self.data_disk(stripe, data_idx);
            let dev_off = stripe * self.chunk as u64 + chunk_off as u64;
            self.members[disk].read_at(dev_off, &mut buf[..n])?;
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
        let stripe_len = self.stripe_data_bytes();
        let mut pos = offset;
        while !buf.is_empty() {
            let stripe = pos / stripe_len;
            let within = (pos % stripe_len) as usize;
            let n = ((stripe_len as usize) - within).min(buf.len());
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
