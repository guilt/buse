use crate::block::BlockDevice;
use crate::error::{Error, Result};
use std::sync::Arc;

/// Default stripe/chunk unit for RAID0/4/5 (64 KiB).
pub const DEFAULT_CHUNK: usize = 64 * 1024;
/// Smallest allowed chunk / sector unit.
pub const MIN_CHUNK: usize = 512;
/// Default RAID-Z sector ("ashift") size: 4 KiB.
pub const DEFAULT_RAIDZ_SECTOR: usize = 4096;

pub(crate) fn validate_chunk(chunk: usize, what: &str) -> Result<()> {
    if chunk < MIN_CHUNK || !chunk.is_power_of_two() {
        return Err(Error::invalid(format!(
            "{what} must be a power of two >= {MIN_CHUNK} bytes (got {chunk})"
        )));
    }
    Ok(())
}

pub(crate) fn require_members(
    members: &[Arc<dyn BlockDevice>],
    min: usize,
    name: &str,
) -> Result<()> {
    if members.len() < min {
        return Err(Error::invalid(format!(
            "{name} requires at least {min} member devices (got {})",
            members.len()
        )));
    }
    for (i, m) in members.iter().enumerate() {
        if m.size() == 0 {
            return Err(Error::invalid(format!("{name}: member {i} has zero size")));
        }
    }
    Ok(())
}

pub(crate) fn min_size(members: &[Arc<dyn BlockDevice>]) -> u64 {
    members.iter().map(|m| m.size()).min().unwrap_or(0)
}

pub(crate) fn usable_size(members: &[Arc<dyn BlockDevice>], chunk: usize) -> u64 {
    let min = min_size(members);
    let c = chunk as u64;
    min - (min % c)
}

pub(crate) fn any_read_only(members: &[Arc<dyn BlockDevice>]) -> bool {
    members.iter().any(|m| m.read_only())
}

pub(crate) fn all_read_only(members: &[Arc<dyn BlockDevice>]) -> bool {
    members.iter().all(|m| m.read_only())
}

pub(crate) fn flush_all(members: &[Arc<dyn BlockDevice>]) -> Result<()> {
    let mut first_err = None;
    for m in members {
        if let Err(e) = m.flush() {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// XOR together all `chunk`-sized slices of `data` (length must be a multiple of `chunk`).
pub(crate) fn xor_chunks(data: &[u8], chunk: usize) -> Vec<u8> {
    let mut parity = vec![0u8; chunk];
    for c in data.chunks_exact(chunk) {
        for (p, b) in parity.iter_mut().zip(c) {
            *p ^= *b;
        }
    }
    parity
}

/// Succeed if at least one member succeeds; otherwise return the first error.
pub(crate) fn best_effort<F>(members: &[Arc<dyn BlockDevice>], mut op: F) -> Result<()>
where
    F: FnMut(&Arc<dyn BlockDevice>) -> Result<()>,
{
    let mut ok = false;
    let mut first_err = None;
    for m in members {
        match op(m) {
            Ok(()) => ok = true,
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if ok {
        Ok(())
    } else {
        Err(first_err.unwrap_or_else(|| Error::invalid("no member devices")))
    }
}
