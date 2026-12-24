//! Threshold secret-sharing block device (`split@<threshold>`).
//!
//! Every 512-byte logical chunk is shared independently with Shamir secret
//! sharing over GF(2^8) across 2–255 ordered members. Each member stores:
//!
//! ```text
//! header[64]                      magic/version/threshold/index/total/size/CRC
//! chunk 0..N: slot A[524] slot B[524]   generation[8] || share[512] || CRC[4]
//! ```
//!
//! Two slots per chunk preserve the previously selected generation while a
//! new generation is written, so a partial write failure leaves either the
//! old threshold or the new threshold (if enough members updated) readable.
//! Reads select the highest generation with at least `threshold` valid shares
//! and ignore CRC-invalid/torn records. Unwritten chunks read as zeros.
//! `repair()` restores missing/stale slots of the selected generation from any
//! `threshold` valid shares. The driver is read-only if any member is
//! read-only.

use super::common::*;
use crate::block::{check_bounds, BlockDevice, SECTOR_SIZE};
use crate::crc32c;
use crate::error::{Error, Result};
use crate::gf256;
use std::collections::BTreeMap;
use std::sync::Arc;

const HEADER_SIZE: usize = 64;
const HEADER_MAGIC: &[u8; 8] = b"BUSESPL1";
const HEADER_VERSION: u8 = 1;
const CHUNK: usize = SECTOR_SIZE as usize;
const RECORD_SIZE: usize = 8 + CHUNK + 4;
const SLOTS: usize = 2;
const CHUNK_BYTES: usize = RECORD_SIZE * SLOTS;

/// Shamir threshold secret-sharing device over member backends.
pub struct Split {
    members: Vec<Arc<dyn BlockDevice>>,
    threshold: usize,
    size: u64,
    read_only: bool,
}

#[derive(Clone)]
struct ChunkRecord {
    member: usize,
    slot: usize,
    generation: u64,
    share: Vec<u8>,
}

struct ChunkState {
    records: Vec<ChunkRecord>,
    selected_generation: Option<u64>,
    max_generation: u64,
}

fn encode_header(
    threshold: usize,
    index: usize,
    total: usize,
    data_size: u64,
) -> [u8; HEADER_SIZE] {
    let mut h = [0u8; HEADER_SIZE];
    h[..8].copy_from_slice(HEADER_MAGIC);
    h[8] = HEADER_VERSION;
    h[9] = threshold as u8;
    h[10] = index as u8;
    h[11] = total as u8;
    h[12..20].copy_from_slice(&data_size.to_le_bytes());
    let crc = crc32c::checksum(&h[..60]);
    h[60..64].copy_from_slice(&crc.to_le_bytes());
    h
}

fn decode_header(
    header: &[u8; HEADER_SIZE],
    threshold: usize,
    index: usize,
    total: usize,
    data_size: u64,
) -> Result<()> {
    if &header[..8] != HEADER_MAGIC {
        return Err(Error::invalid(format!(
            "split: member {index} has a bad/absent share header"
        )));
    }
    if header[8] != HEADER_VERSION {
        return Err(Error::unsupported(format!(
            "split: unsupported share header version {}",
            header[8]
        )));
    }
    let stored_crc = u32::from_le_bytes(header[60..64].try_into().expect("fixed slice"));
    if crc32c::checksum(&header[..60]) != stored_crc {
        return Err(Error::invalid(format!(
            "split: member {index} share header checksum mismatch"
        )));
    }
    if usize::from(header[9]) != threshold {
        return Err(Error::invalid(format!(
            "split: member {index} header threshold {} does not match {}",
            header[9], threshold
        )));
    }
    if usize::from(header[10]) != index || usize::from(header[11]) != total {
        return Err(Error::invalid(format!(
            "split: member {index} header has index {}/total {}, expected {index}/{total} (keep members in order)",
            header[10], header[11]
        )));
    }
    let stored_size = u64::from_le_bytes(header[12..20].try_into().expect("fixed slice"));
    if stored_size != data_size {
        return Err(Error::invalid(format!(
            "split: member {index} header data size {stored_size} does not match {data_size}"
        )));
    }
    Ok(())
}

fn encode_record(generation: u64, share: &[u8]) -> [u8; RECORD_SIZE] {
    let mut r = [0u8; RECORD_SIZE];
    r[..8].copy_from_slice(&generation.to_le_bytes());
    r[8..8 + CHUNK].copy_from_slice(&share[..CHUNK]);
    let crc = crc32c::checksum(&r[..8 + CHUNK]);
    r[8 + CHUNK..].copy_from_slice(&crc.to_le_bytes());
    r
}

fn decode_record(raw: &[u8], member: usize, slot: usize) -> Option<ChunkRecord> {
    if raw.len() < RECORD_SIZE {
        return None;
    }
    let generation = u64::from_le_bytes(raw[..8].try_into().ok()?);
    if generation == 0 {
        return None;
    }
    let stored_crc = u32::from_le_bytes(raw[8 + CHUNK..RECORD_SIZE].try_into().ok()?);
    if crc32c::checksum(&raw[..8 + CHUNK]) != stored_crc {
        return None;
    }
    Some(ChunkRecord {
        member,
        slot,
        generation,
        share: raw[8..8 + CHUNK].to_vec(),
    })
}

impl Split {
    /// Logical size exposed by members of `member_size` bytes.
    pub fn logical_size(member_size: u64) -> Result<u64> {
        if member_size <= HEADER_SIZE as u64 {
            return Err(Error::invalid(format!(
                "split: member size {member_size} is too small for the 64-byte header"
            )));
        }
        let chunks = (member_size - HEADER_SIZE as u64) / CHUNK_BYTES as u64;
        if chunks == 0 {
            return Err(Error::invalid(format!(
                "split: member size {member_size} cannot hold one shared chunk"
            )));
        }
        Ok(chunks * CHUNK as u64)
    }

    /// Open/create a threshold-share device. Unformatted all-zero members are
    /// initialized with headers on a writable open; read-only opens require
    /// pre-initialized members.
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
        let size = Self::logical_size(min_size(&members))?;
        let read_only = any_read_only(&members);
        let mut headers: Vec<[u8; HEADER_SIZE]> = Vec::with_capacity(members.len());
        let mut all_zero = true;
        for (i, member) in members.iter().enumerate() {
            let mut h = [0u8; HEADER_SIZE];
            member.read_at(0, &mut h).map_err(|e| {
                Error::invalid(format!("split: cannot read member {i} header: {e}"))
            })?;
            if h.iter().any(|&b| b != 0) {
                all_zero = false;
            }
            headers.push(h);
        }
        if all_zero {
            if read_only {
                return Err(Error::invalid(
                    "split: members are unformatted; initialize them with a writable open or `buse init`",
                ));
            }
            for (i, member) in members.iter().enumerate() {
                let h = encode_header(threshold, i + 1, members.len(), size);
                member.write_at(0, &h)?;
            }
            flush_all(&members)?;
        } else {
            for (i, h) in headers.iter().enumerate() {
                decode_header(h, threshold, i + 1, members.len(), size)?;
            }
        }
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

    fn chunk_count(&self) -> u64 {
        self.size / CHUNK as u64
    }

    fn record_offset(&self, chunk: u64, slot: usize) -> Result<u64> {
        chunk
            .checked_mul(CHUNK_BYTES as u64)
            .and_then(|v| v.checked_add(HEADER_SIZE as u64))
            .and_then(|v| v.checked_add((slot * RECORD_SIZE) as u64))
            .ok_or_else(|| Error::invalid("split: chunk offset overflows u64"))
    }

    fn load_chunk(&self, chunk: u64) -> Result<ChunkState> {
        let mut records = Vec::new();
        let mut first_err = None;
        for (member_index, member) in self.members.iter().enumerate() {
            for slot in 0..SLOTS {
                let off = self.record_offset(chunk, slot)?;
                let mut raw = [0u8; RECORD_SIZE];
                match member.read_at(off, &mut raw) {
                    Ok(()) => {
                        if let Some(rec) = decode_record(&raw, member_index, slot) {
                            records.push(rec);
                        }
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
        }
        if records.is_empty() {
            if let Some(e) = first_err {
                return Err(e);
            }
            return Ok(ChunkState {
                records,
                selected_generation: None,
                max_generation: 0,
            });
        }
        let max_generation = records.iter().map(|r| r.generation).max().unwrap_or(0);
        let mut per_generation: BTreeMap<u64, BTreeMap<usize, usize>> = BTreeMap::new();
        for (index, record) in records.iter().enumerate() {
            per_generation
                .entry(record.generation)
                .or_default()
                .entry(record.member)
                .or_insert(index);
        }
        let selected_generation = per_generation
            .iter()
            .rev()
            .find(|(_, members)| members.len() >= self.threshold)
            .map(|(&generation, _)| generation);
        if selected_generation.is_none() {
            return Err(Error::invalid(format!(
                "split: chunk {chunk} has no generation with at least {} valid shares",
                self.threshold
            )));
        }
        Ok(ChunkState {
            records,
            selected_generation,
            max_generation,
        })
    }

    /// Selected records unique per member, sorted by member index.
    fn selected_records<'a>(&self, state: &'a ChunkState) -> Vec<&'a ChunkRecord> {
        let Some(generation) = state.selected_generation else {
            return Vec::new();
        };
        let mut per_member: BTreeMap<usize, &ChunkRecord> = BTreeMap::new();
        for r in &state.records {
            if r.generation == generation {
                per_member.entry(r.member).or_insert(r);
            }
        }
        per_member.into_values().collect()
    }

    fn reconstruct_chunk(&self, state: &ChunkState) -> Result<[u8; CHUNK]> {
        let selected = self.selected_records(state);
        if selected.len() < self.threshold {
            return Err(Error::invalid(
                "split: not enough selected shares for reconstruction",
            ));
        }
        let chosen = &selected[..self.threshold];
        let xs: Vec<u8> = chosen.iter().map(|r| (r.member + 1) as u8).collect();
        let weights = gf256::lagrange_weights_at_zero(&xs)?;
        let mut plain = [0u8; CHUNK];
        for (byte, out) in plain.iter_mut().enumerate() {
            let mut value = 0u8;
            for (weight, rec) in weights.iter().zip(chosen) {
                value ^= gf256::mul(*weight, rec.share[byte]);
            }
            *out = value;
        }
        Ok(plain)
    }

    fn read_chunk(&self, chunk: u64) -> Result<[u8; CHUNK]> {
        let state = self.load_chunk(chunk)?;
        if state.selected_generation.is_none() {
            return Ok([0u8; CHUNK]);
        }
        self.reconstruct_chunk(&state)
    }

    fn eval_share(&self, member_index: usize, data: &[u8], coefficients: &[u8]) -> Vec<u8> {
        let x = (member_index + 1) as u8;
        let mut powers = vec![0u8; self.threshold];
        powers[0] = 1;
        for degree in 1..self.threshold {
            powers[degree] = gf256::mul(powers[degree - 1], x);
        }
        let mut share = vec![0u8; CHUNK];
        for (byte, &value) in data.iter().enumerate() {
            let mut value = value;
            for degree in 1..self.threshold {
                value ^= gf256::mul(coefficients[(degree - 1) * CHUNK + byte], powers[degree]);
            }
            share[byte] = value;
        }
        share
    }

    fn overwrite_slot(&self, state: &ChunkState, member: usize) -> usize {
        let selected = state.selected_generation;
        let slots = |state: &ChunkState| {
            let mut out: [Option<u64>; SLOTS] = [None; SLOTS];
            for r in &state.records {
                if r.member == member {
                    out[r.slot] = Some(r.generation);
                }
            }
            out
        };
        let existing = slots(state);
        if let Some(gen) = selected {
            for (slot, value) in existing.iter().enumerate() {
                if *value == Some(gen) {
                    return 1 - slot;
                }
            }
        }
        match existing {
            [None, _] => 0,
            [_, None] => 1,
            [a, b] if a.unwrap_or(0) <= b.unwrap_or(0) => 0,
            _ => 1,
        }
    }

    /// Rewrite each chunk's missing/stale slots from the currently selected
    /// generation's `threshold` shares. Returns an error if any chunk has no
    /// generation with enough shares or any member write fails.
    pub fn repair(&self) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let chunks = self.chunk_count();
        for chunk in 0..chunks {
            let state = self.load_chunk(chunk)?;
            let Some(generation) = state.selected_generation else {
                continue;
            };
            let selected = self.selected_records(&state);
            let chosen = &selected[..self.threshold];
            let xs: Vec<u8> = chosen.iter().map(|r| (r.member + 1) as u8).collect();
            let mut present = vec![false; self.members.len()];
            for r in &selected {
                present[r.member] = true;
            }
            let mut failed = Vec::new();
            for member_index in 0..self.members.len() {
                if present[member_index] {
                    continue;
                }
                let x = (member_index + 1) as u8;
                let weights = gf256::lagrange_weights(&xs, x)?;
                let mut share = vec![0u8; CHUNK];
                for (byte, out) in share.iter_mut().enumerate() {
                    let mut value = 0u8;
                    for (weight, rec) in weights.iter().zip(chosen) {
                        value ^= gf256::mul(*weight, rec.share[byte]);
                    }
                    *out = value;
                }
                let slot = self.overwrite_slot(&state, member_index);
                let record = encode_record(generation, &share);
                if self.members[member_index]
                    .write_at(self.record_offset(chunk, slot)?, &record)
                    .is_err()
                {
                    failed.push(member_index);
                }
            }
            if !failed.is_empty() {
                return Err(Error::invalid(format!(
                    "split repair: chunk {chunk} failed to rewrite members {failed:?}"
                )));
            }
        }
        flush_all(&self.members)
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
        let mut pos = 0usize;
        while pos < buf.len() {
            let abs = offset + pos as u64;
            let chunk = abs / CHUNK as u64;
            let within = (abs % CHUNK as u64) as usize;
            let n = (CHUNK - within).min(buf.len() - pos);
            let plain = self.read_chunk(chunk)?;
            buf[pos..pos + n].copy_from_slice(&plain[within..within + n]);
            pos += n;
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
            let abs = offset + pos as u64;
            let chunk = abs / CHUNK as u64;
            let within = (abs % CHUNK as u64) as usize;
            let n = (CHUNK - within).min(buf.len() - pos);
            let state = self.load_chunk(chunk)?;
            let mut plain = if state.selected_generation.is_none() {
                [0u8; CHUNK]
            } else {
                self.reconstruct_chunk(&state)?
            };
            plain[within..within + n].copy_from_slice(&buf[pos..pos + n]);
            let new_generation = state
                .max_generation
                .checked_add(1)
                .ok_or_else(|| Error::invalid("split: share generation overflows u64"))?;
            let coefficient_len = (self.threshold - 1) * CHUNK;
            let mut coefficients = vec![0u8; coefficient_len];
            if coefficient_len != 0 {
                getrandom::getrandom(&mut coefficients).map_err(|e| {
                    Error::invalid(format!("split: OS randomness unavailable: {e}"))
                })?;
            }
            let mut failed = Vec::new();
            for member_index in 0..self.members.len() {
                let share = self.eval_share(member_index, &plain, &coefficients);
                let record = encode_record(new_generation, &share);
                let slot = self.overwrite_slot(&state, member_index);
                if self.members[member_index]
                    .write_at(self.record_offset(chunk, slot)?, &record)
                    .is_err()
                {
                    failed.push(member_index);
                }
            }
            if !failed.is_empty() {
                return Err(Error::invalid(format!(
                    "split write: chunk {chunk} failed on members {failed:?} (generation {new_generation})"
                )));
            }
            pos += n;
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
        // Advisory: leave share records intact so other shares stay consistent.
        Ok(())
    }
}
