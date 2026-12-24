//! Threshold secret-sharing block device (`split@<threshold>`).
//!
//! Every logical byte is shared independently with Shamir secret sharing over
//! GF(2^8): a random polynomial of degree `threshold - 1` is chosen with the
//! plaintext byte as its constant term, and each member stores its evaluation
//! at a distinct non-zero point. Any `threshold` readable members reconstruct
//! the data; fewer than `threshold` members reveal no information about it.
//!
//! The share layout is dense: each member has the same size as the logical
//! device, with member order giving the evaluation points `1..=N`. Writes
//! update every member, so the device is read-only if any member is read-only
//! and a write fails if any member rejects it. Compose with `enc@` or
//! `aead@` for confidentiality against share corruption or a single host
//! holding fewer than `threshold` shares.

use super::common::*;
use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use crate::gf256;
use std::sync::Arc;

const CHUNK: usize = 64 * 1024;

/// Shamir threshold secret-sharing device over member backends.
pub struct Split {
    members: Vec<Arc<dyn BlockDevice>>,
    threshold: usize,
    size: u64,
    read_only: bool,
}

impl Split {
    /// Create a threshold-share device. `threshold` must be in `1..=N` and
    /// `members` must contain 2..=255 devices.
    pub fn new(members: Vec<Arc<dyn BlockDevice>>, threshold: usize) -> Result<Self> {
        require_members(&members, 2, "split")?;
        if members.len() > 255 {
            return Err(Error::invalid(format!(
                "split: at most 255 members are supported (got {})",
                members.len()
            )));
        }
        if threshold == 0 || threshold > members.len() {
            return Err(Error::invalid(format!(
                "split: threshold {threshold} must be between 1 and {}",
                members.len()
            )));
        }
        let size = min_size(&members);
        let read_only = any_read_only(&members);
        Ok(Self {
            members,
            threshold,
            size,
            read_only,
        })
    }

    /// Number of shares required to reconstruct data.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Number of share members.
    pub fn shares(&self) -> usize {
        self.members.len()
    }

    /// Compute the share for member `share_index` (0-based, point `index+1`).
    fn share_for(&self, share_index: usize, data: &[u8], coefficients: &[u8]) -> Vec<u8> {
        let x = (share_index + 1) as u8;
        let mut powers = vec![0u8; self.threshold];
        powers[0] = 1;
        for degree in 1..self.threshold {
            powers[degree] = gf256::mul(powers[degree - 1], x);
        }
        let mut share = vec![0u8; data.len()];
        for (byte_index, &byte) in data.iter().enumerate() {
            let mut value = byte;
            for degree in 1..self.threshold {
                value ^= gf256::mul(
                    coefficients[(degree - 1) * data.len() + byte_index],
                    powers[degree],
                );
            }
            share[byte_index] = value;
        }
        share
    }
}

impl BlockDevice for Split {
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
        let mut readable: Vec<(u8, Vec<u8>)> = Vec::with_capacity(self.members.len());
        let mut first_err = None;
        for (index, member) in self.members.iter().enumerate() {
            let mut share = vec![0u8; buf.len()];
            match member.read_at(offset, &mut share) {
                Ok(()) => readable.push(((index + 1) as u8, share)),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if readable.len() < self.threshold {
            if readable.is_empty() {
                return Err(
                    first_err.unwrap_or_else(|| Error::invalid("split: no readable shares"))
                );
            }
            return Err(Error::invalid(format!(
                "split: need at least {} readable shares, got {}",
                self.threshold,
                readable.len()
            )));
        }
        let chosen = &readable[..self.threshold];
        let xs: Vec<u8> = chosen.iter().map(|(x, _)| *x).collect();
        let weights = gf256::lagrange_weights_at_zero(&xs)?;
        for (byte_index, out) in buf.iter_mut().enumerate() {
            let mut value = 0u8;
            for (weight, (_, share)) in weights.iter().zip(chosen) {
                value ^= gf256::mul(*weight, share[byte_index]);
            }
            *out = value;
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let mut pos = 0usize;
        while pos < buf.len() {
            let len = (buf.len() - pos).min(CHUNK);
            let data = &buf[pos..pos + len];
            let coefficient_len = (self.threshold - 1) * len;
            let mut coefficients = vec![0u8; coefficient_len];
            if coefficient_len != 0 {
                getrandom::getrandom(&mut coefficients).map_err(|e| {
                    Error::invalid(format!("split: OS randomness unavailable: {e}"))
                })?;
            }
            for (index, member) in self.members.iter().enumerate() {
                let share = self.share_for(index, data, &coefficients);
                member.write_at(offset + pos as u64, &share)?;
            }
            pos += len;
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
        // Advisory: leave share bytes intact so other shares stay consistent.
        Ok(())
    }
}
