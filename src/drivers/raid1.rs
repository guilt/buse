use super::common::*;
use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use std::sync::Arc;

/// RAID-1: N-way mirror. Every write goes to every member; reads fall back to
/// the next member when one fails. Capacity is the smallest member size.
///
/// A write succeeds if at least one member accepts it (degraded mirror). The
/// device reports `read_only` only when *all* members are read-only.
pub struct Raid1 {
    members: Vec<Arc<dyn BlockDevice>>,
    size: u64,
    read_only: bool,
}

impl Raid1 {
    pub fn new(members: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        require_members(&members, 2, "raid1")?;
        let size = min_size(&members);
        let read_only = all_read_only(&members);
        Ok(Self {
            members,
            size,
            read_only,
        })
    }
}

impl BlockDevice for Raid1 {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        let mut first_err = None;
        for m in &self.members {
            match m.read_at(offset, &mut *buf) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        Err(first_err.unwrap_or_else(|| Error::invalid("raid1: no members")))
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        best_effort(&self.members, |m| m.write_at(offset, buf))
    }

    fn flush(&self) -> Result<()> {
        best_effort(&self.members, |m| m.flush())
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        best_effort(&self.members, |m| m.discard(offset, len))
    }
}
