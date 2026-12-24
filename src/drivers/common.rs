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

/// Validate a mirror/escrow write quorum against the member count.
pub(crate) fn validate_quorum(name: &str, members: usize, quorum: usize) -> Result<()> {
    if quorum == 0 || quorum > members {
        return Err(Error::invalid(format!(
            "{name}: quorum {quorum} must be between 1 and {members}"
        )));
    }
    Ok(())
}

/// Run `op` on every member and succeed only when at least `quorum` succeed.
///
/// Returns the original error when no member succeeded, otherwise a concise
/// quorum error when some but too few succeeded.
pub(crate) fn quorum_op<F>(
    members: &[Arc<dyn BlockDevice>],
    quorum: usize,
    what: &str,
    mut op: F,
) -> Result<()>
where
    F: FnMut(usize, &Arc<dyn BlockDevice>) -> Result<()>,
{
    let mut ok = 0usize;
    let mut first_err = None;
    let mut failed = Vec::new();
    for (index, member) in members.iter().enumerate() {
        match op(index, member) {
            Ok(()) => ok += 1,
            Err(e) => {
                failed.push(index);
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if ok >= quorum {
        Ok(())
    } else if ok == 0 {
        Err(first_err.unwrap_or_else(|| Error::invalid("no member devices")))
    } else {
        Err(Error::invalid(format!(
            "{what}: only {ok} of {} members acknowledged (quorum {quorum}; failed members: {failed:?})",
            members.len()
        )))
    }
}

/// Copy `size` bytes into every member, taking content from `fill`. Used by
/// mirror/escrow repair paths; every member write must succeed.
pub(crate) fn rewrite_members<F>(
    members: &[Arc<dyn BlockDevice>],
    size: u64,
    what: &str,
    mut fill: F,
) -> Result<()>
where
    F: FnMut(u64, &mut [u8]) -> Result<()>,
{
    const CHUNK: usize = 64 * 1024;
    let mut buf = vec![0u8; (size as usize).clamp(1, CHUNK)];
    let mut offset = 0u64;
    while offset < size {
        let n = (size - offset).min(buf.len() as u64) as usize;
        fill(offset, &mut buf[..n])?;
        let mut failed = Vec::new();
        let mut first_err = None;
        for (index, member) in members.iter().enumerate() {
            if let Err(e) = member.write_at(offset, &buf[..n]) {
                failed.push(index);
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if let Some(e) = first_err {
            return Err(Error::invalid(format!(
                "{what}: failed to rewrite members {failed:?}: {e}"
            )));
        }
        offset += n as u64;
    }
    let mut failed = Vec::new();
    let mut first_err = None;
    for (index, member) in members.iter().enumerate() {
        if let Err(e) = member.flush() {
            failed.push(index);
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    if let Some(e) = first_err {
        return Err(Error::invalid(format!(
            "{what}: failed to flush members {failed:?}: {e}"
        )));
    }
    Ok(())
}
