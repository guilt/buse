//! Slice a [`BlockDevice`] into a bounded byte range.

use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use std::sync::Arc;

/// A contiguous window into another block device.
pub struct SliceDevice {
    inner: Arc<dyn BlockDevice>,
    offset: u64,
    len: u64,
}

impl SliceDevice {
    pub fn new(inner: Arc<dyn BlockDevice>, offset: u64, len: u64) -> Result<Self> {
        if len == 0 {
            return Err(Error::invalid("slice length must be greater than zero"));
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| Error::invalid("slice offset + length overflows u64"))?;
        if end > inner.size() {
            return Err(Error::invalid(format!(
                "slice {offset}..{end} exceeds device size {}",
                inner.size()
            )));
        }
        Ok(Self { inner, offset, len })
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl BlockDevice for SliceDevice {
    fn size(&self) -> u64 {
        self.len
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }

    fn read_only(&self) -> bool {
        self.inner.read_only()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.len, offset, buf.len() as u64)?;
        self.inner.read_at(self.offset + offset, buf)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        check_bounds(self.len, offset, buf.len() as u64)?;
        self.inner.write_at(self.offset + offset, buf)
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        check_bounds(self.len, offset, len)?;
        self.inner.discard(self.offset + offset, len)
    }
}
