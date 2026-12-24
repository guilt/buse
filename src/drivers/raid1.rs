use super::common::*;
use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use std::sync::Arc;

/// RAID-1: N-way mirror. Every write goes to every member; reads fall back to
/// the next member when one fails. Capacity is the smallest member size.
///
/// A write succeeds if at least `quorum` members accept it. The default
/// quorum is all members (no silent divergence); use `raid1@quorum=1` (or a
/// lower value) for explicit degraded writes. The device reports `read_only`
/// only when *all* members are read-only.
pub struct Raid1 {
    members: Vec<Arc<dyn BlockDevice>>,
    size: u64,
    read_only: bool,
    quorum: usize,
}

impl Raid1 {
    pub fn new(members: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        let quorum = members.len();
        Self::with_quorum(members, quorum)
    }

    /// Require at least `quorum` member acknowledgements for writes, flushes
    /// and discards.
    pub fn with_quorum(members: Vec<Arc<dyn BlockDevice>>, quorum: usize) -> Result<Self> {
        require_members(&members, 2, "raid1")?;
        validate_quorum("raid1", members.len(), quorum)?;
        let size = min_size(&members);
        let read_only = all_read_only(&members);
        Ok(Self {
            members,
            size,
            read_only,
            quorum,
        })
    }

    /// Required member acknowledgements for writes/flushes/discards.
    pub fn quorum(&self) -> usize {
        self.quorum
    }

    /// Copy the full device from member `source` to every other member,
    /// repairing a divergent mirror. The source must be readable and every
    /// other member must accept the write and flush.
    pub fn repair_from(&self, source: usize) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let from = self.members.get(source).ok_or_else(|| {
            Error::invalid(format!("raid1: repair source {source} is out of range"))
        })?;
        let targets: Vec<_> = self
            .members
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != source)
            .map(|(_, member)| Arc::clone(member))
            .collect();
        rewrite_members(&targets, self.size, "raid1 repair", |off, buf| {
            from.read_at(off, buf)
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
        quorum_op(&self.members, self.quorum, "raid1 write", |_, m| {
            m.write_at(offset, buf)
        })
    }

    fn flush(&self) -> Result<()> {
        quorum_op(&self.members, self.quorum, "raid1 flush", |_, m| m.flush())
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        quorum_op(&self.members, self.quorum, "raid1 discard", |_, m| {
            m.discard(offset, len)
        })
    }
}
