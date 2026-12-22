use super::common::*;
use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use std::sync::Arc;

/// Escrow: k-way bit replication across k member devices.
///
/// Every write stores the full data on all k members, so every bit is
/// "escrowed" k ways. On read, every bit is recovered by majority vote across
/// the members (members that fail to read are skipped):
///
/// * For odd `k`, up to `(k-1)/2` members may hold corrupted bits (or fail)
///   and reads still return the original data.
/// * For even `k`, a tie is resolved using the lowest-index readable member.
/// * A write succeeds if at least one member accepts it (degraded mode).
///
/// Capacity is the smallest member size.
pub struct Escrow {
    members: Vec<Arc<dyn BlockDevice>>,
    size: u64,
    read_only: bool,
}

impl Escrow {
    pub fn new(members: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        require_members(&members, 2, "escrow")?;
        let size = min_size(&members);
        let read_only = all_read_only(&members);
        Ok(Self {
            members,
            size,
            read_only,
        })
    }

    /// Number of escrow ways (member devices).
    pub fn ways(&self) -> usize {
        self.members.len()
    }
}

impl BlockDevice for Escrow {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let mut reads: Vec<Vec<u8>> = Vec::with_capacity(self.members.len());
        let mut first_err = None;
        for m in &self.members {
            let mut b = vec![0u8; buf.len()];
            match m.read_at(offset, &mut b) {
                Ok(()) => reads.push(b),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if reads.is_empty() {
            return Err(first_err.unwrap_or_else(|| Error::invalid("escrow: no readable members")));
        }
        if reads.len() == 1 {
            buf.copy_from_slice(&reads[0]);
            return Ok(());
        }
        let total = reads.len();
        for i in 0..buf.len() {
            let mut out = 0u8;
            for bit in 0..8u8 {
                let mask = 1u8 << bit;
                let ones = reads.iter().filter(|r| r[i] & mask != 0).count();
                let set = if ones * 2 > total {
                    true
                } else if ones * 2 < total {
                    false
                } else {
                    // Tie: lowest-index readable member wins.
                    reads[0][i] & mask != 0
                };
                if set {
                    out |= mask;
                }
            }
            buf[i] = out;
        }
        Ok(())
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
