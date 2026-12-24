use super::common::*;
use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use std::sync::{Arc, Mutex};

/// Multipath: several paths to the same block device.
///
/// Reads and writes use the current active path and rotate to the next path
/// when an operation fails; reads are retried until one path succeeds. All
/// paths must have the same size. The device is read-only only when every
/// path is read-only.
pub struct Multipath {
    members: Vec<Arc<dyn BlockDevice>>,
    size: u64,
    read_only: bool,
    active: Mutex<usize>,
}

impl Multipath {
    pub fn new(members: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        require_members(&members, 1, "multipath")?;
        let size = members.first().map(|member| member.size()).unwrap_or(0);
        for (index, member) in members.iter().enumerate() {
            if member.size() != size {
                return Err(Error::invalid(format!(
                    "multipath: member {index} size {} differs from path 0 size {size}",
                    member.size()
                )));
            }
        }
        let read_only = all_read_only(&members);
        Ok(Self {
            members,
            size,
            read_only,
            active: Mutex::new(0),
        })
    }

    /// Number of configured paths.
    pub fn paths(&self) -> usize {
        self.members.len()
    }

    fn active_index(&self) -> usize {
        *self.active.lock().expect("multipath state poisoned")
    }
}

impl BlockDevice for Multipath {
    fn size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        self.members
            .first()
            .map(|member| member.block_size())
            .unwrap_or(512)
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let start = self.active_index();
        let mut first_err = None;
        for step in 0..self.members.len() {
            let index = (start + step) % self.members.len();
            let member = &self.members[index];
            let mut trial = vec![0u8; buf.len()];
            match member.read_at(offset, &mut trial) {
                Ok(()) => {
                    buf.copy_from_slice(&trial);
                    if index != start {
                        *self.active.lock().expect("multipath state poisoned") = index;
                    }
                    return Ok(());
                }
                Err(error) => {
                    if first_err.is_none() {
                        first_err = Some(error);
                    }
                }
            }
        }
        Err(first_err.unwrap_or_else(|| Error::invalid("multipath: no readable paths")))
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let start = self.active_index();
        let mut first_err = None;
        for step in 0..self.members.len() {
            let index = (start + step) % self.members.len();
            match self.members[index].write_at(offset, buf) {
                Ok(()) => {
                    if index != start {
                        *self.active.lock().expect("multipath state poisoned") = index;
                    }
                    return Ok(());
                }
                Err(error) => {
                    if first_err.is_none() {
                        first_err = Some(error);
                    }
                }
            }
        }
        Err(first_err.unwrap_or_else(|| Error::invalid("multipath: no writable paths")))
    }

    fn flush(&self) -> Result<()> {
        let start = self.active_index();
        let mut first_err = None;
        for step in 0..self.members.len() {
            let index = (start + step) % self.members.len();
            match self.members[index].flush() {
                Ok(()) => return Ok(()),
                Err(error) => {
                    if first_err.is_none() {
                        first_err = Some(error);
                    }
                }
            }
        }
        match first_err {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        if len == 0 {
            return Ok(());
        }
        let start = self.active_index();
        let mut first_err = None;
        for step in 0..self.members.len() {
            let index = (start + step) % self.members.len();
            match self.members[index].discard(offset, len) {
                Ok(()) => return Ok(()),
                Err(error) => {
                    if first_err.is_none() {
                        first_err = Some(error);
                    }
                }
            }
        }
        match first_err {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
