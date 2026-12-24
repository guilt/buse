//! Linux LVM2 physical volume metadata parser and logical volume device.
//!
//! Supports standard LVM2 labels (`LABELONE` in the first four sectors), the
//! PV header UUID/data/metadata locations, the MDA metadata area, and linear,
//! striped (`type = "striped"`, any `stripe_count`), mirrored/RAID1
//! (`type = "mirror"` / `"raid1"` with linear/striped images) or RAID5/RAID6
//! (`type = "raid5"` / `"raid6"`, using LVM's default left-symmetric and
//! rotating-zero-restart layouts) logical volumes across one or more physical
//! volumes. Thin and snapshot LVs are mapped through the pool's dm-thin
//! metadata and data LVs: writes allocate data blocks, update the dm-thin
//! mapping/device-details trees and data/metadata space maps, and copy shared
//! blocks on write for snapshots. Read-only opens only parse metadata and
//! never mutate the PVs.

use super::{le_u32, le_u64};
use crate::block::{check_bounds, BlockDevice, SECTOR_SIZE};
use crate::error::{Error, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

const LVM_LABEL: &[u8; 8] = b"LABELONE";
const LVM2_TYPE: &[u8; 8] = b"LVM2 001";
const MDA_MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";
const LVM2_LABEL_SECTORS: u64 = 4;
const MAX_METADATA_BYTES: u64 = 1024 * 1024;

/// An LVM logical volume mapped onto one or more physical volumes.
pub struct LvmDevice {
    segments: Vec<Segment>,
    members: Vec<Arc<dyn BlockDevice>>,
    size: u64,
    read_only: bool,
    io_lock: Mutex<()>,
}

struct Stripe {
    dev: Arc<dyn BlockDevice>,
    dev_offset: u64,
}

struct StripeSet {
    /// Stripe chunk size in bytes. Unused for single-stripe sets.
    stripe_size: u64,
    stripes: Vec<Stripe>,
}

impl StripeSet {
    fn read_within(&self, within: u64, out: &mut [u8]) -> Result<()> {
        if self.stripes.len() == 1 {
            let stripe = &self.stripes[0];
            return stripe.dev.read_at(stripe.dev_offset + within, out);
        }
        let stripe_count = self.stripes.len() as u64;
        let mut done = 0usize;
        while done < out.len() {
            let pos = within + done as u64;
            let chunk = pos / self.stripe_size;
            let in_chunk = pos % self.stripe_size;
            let stripe = &self.stripes[(chunk % stripe_count) as usize];
            let stripe_offset = (chunk / stripe_count) * self.stripe_size + in_chunk;
            let n = ((self.stripe_size - in_chunk).min((out.len() - done) as u64)) as usize;
            stripe
                .dev
                .read_at(stripe.dev_offset + stripe_offset, &mut out[done..done + n])?;
            done += n;
        }
        Ok(())
    }

    fn write_within(&self, within: u64, buf: &[u8]) -> Result<()> {
        if self.stripes.len() == 1 {
            let stripe = &self.stripes[0];
            return stripe.dev.write_at(stripe.dev_offset + within, buf);
        }
        let stripe_count = self.stripes.len() as u64;
        let mut done = 0usize;
        while done < buf.len() {
            let pos = within + done as u64;
            let chunk = pos / self.stripe_size;
            let in_chunk = pos % self.stripe_size;
            let stripe = &self.stripes[(chunk % stripe_count) as usize];
            let stripe_offset = (chunk / stripe_count) * self.stripe_size + in_chunk;
            let n = ((self.stripe_size - in_chunk).min((buf.len() - done) as u64)) as usize;
            stripe
                .dev
                .write_at(stripe.dev_offset + stripe_offset, &buf[done..done + n])?;
            done += n;
        }
        Ok(())
    }
}

enum SegmentKind {
    /// One entry for linear/striped segments, or one per mirror image.
    Mirrors(Vec<StripeSet>),
    Raid56 {
        level: u8,
        layout: u8,
        ddf_layout: bool,
        chunk_sectors: u64,
        data_disks: usize,
        /// One StripeSet per array member (the `rimage_*` data images).
        members: Vec<StripeSet>,
    },
    Thin {
        chunk_bytes: u64,
        state: Arc<Mutex<ThinState>>,
    },
}

struct Segment {
    start: u64,
    len: u64,
    kind: SegmentKind,
}

impl Segment {
    fn read_within(&self, within: u64, out: &mut [u8]) -> Result<()> {
        match &self.kind {
            SegmentKind::Mirrors(mirrors) => {
                let mut last_err = None;
                for set in mirrors {
                    match set.read_within(within, out) {
                        Ok(()) => return Ok(()),
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(last_err.unwrap_or_else(|| Error::invalid("lvm: mirror has no readable image")))
            }
            SegmentKind::Raid56 { .. } => self.read_raid56(within, out),
            SegmentKind::Thin { chunk_bytes, state } => {
                let state = state.lock().expect("lvm thin state poisoned");
                let mut pos = 0usize;
                while pos < out.len() {
                    let relative = within
                        .checked_add(pos as u64)
                        .ok_or_else(|| Error::invalid("lvm: thin logical offset overflows"))?;
                    let chunk = relative / *chunk_bytes;
                    let in_chunk = relative % *chunk_bytes;
                    let n = ((*chunk_bytes - in_chunk).min((out.len() - pos) as u64)) as usize;
                    if let Some(&packed) = state.mappings.get(&chunk) {
                        let block = packed >> 24;
                        let phys = block
                            .checked_mul(*chunk_bytes)
                            .and_then(|base| base.checked_add(in_chunk))
                            .ok_or_else(|| Error::invalid("lvm: thin data offset overflows"))?;
                        let end = phys
                            .checked_add(n as u64)
                            .ok_or_else(|| Error::invalid("lvm: thin data range overflows"))?;
                        if end > state.pool.data.size() {
                            return Err(Error::invalid(format!(
                                "lvm: thin mapping data block {block} is outside the pool data LV"
                            )));
                        }
                        state.pool.data.read_at(phys, &mut out[pos..pos + n])?;
                    } else {
                        out[pos..pos + n].fill(0);
                    }
                    pos += n;
                }
                Ok(())
            }
        }
    }

    fn write_within(&self, within: u64, buf: &[u8]) -> Result<()> {
        match &self.kind {
            SegmentKind::Mirrors(mirrors) => {
                let mut wrote = false;
                let mut last_err = None;
                for set in mirrors {
                    match set.write_within(within, buf) {
                        Ok(()) => wrote = true,
                        Err(e) => last_err = Some(e),
                    }
                }
                if let Some(err) = last_err {
                    return Err(err);
                }
                if wrote {
                    Ok(())
                } else {
                    Err(Error::invalid("lvm: mirror has no writable image"))
                }
            }
            SegmentKind::Raid56 { .. } => self.write_raid56(within, buf),
            SegmentKind::Thin { chunk_bytes, state } => {
                let mut state = state.lock().expect("lvm thin state poisoned");
                if !state.pool.writable {
                    return Err(Error::ReadOnly);
                }
                let mut pos = 0usize;
                while pos < buf.len() {
                    let relative = within
                        .checked_add(pos as u64)
                        .ok_or_else(|| Error::invalid("lvm: thin logical offset overflows"))?;
                    let chunk = relative / *chunk_bytes;
                    let in_chunk = relative % *chunk_bytes;
                    let n = ((*chunk_bytes - in_chunk).min((buf.len() - pos) as u64)) as usize;
                    state.write_chunk_slice(chunk, in_chunk, &buf[pos..pos + n])?;
                    pos += n;
                }
                Ok(())
            }
        }
    }

    fn requires_read_only(&self) -> bool {
        match &self.kind {
            SegmentKind::Thin { state, .. } => {
                !state.lock().expect("lvm thin state poisoned").pool.writable
            }
            _ => false,
        }
    }

    fn raid56_map(&self, sector: u64) -> Result<(usize, usize, usize, u64)> {
        let SegmentKind::Raid56 {
            level,
            layout,
            chunk_sectors,
            data_disks,
            members,
            ..
        } = &self.kind
        else {
            return Err(Error::invalid("lvm: not a RAID5/6 segment"));
        };
        let n = members.len();
        let data_disks = *data_disks;
        let chunk = sector / *chunk_sectors;
        let within = sector % *chunk_sectors;
        let s_mod = (chunk / data_disks as u64 % n as u64) as usize;
        let dd0 = (chunk % data_disks as u64) as usize;
        let (pd_idx, qd_idx, dd_idx) = if *level == 5 {
            let pd = if *layout == 2 {
                data_disks - s_mod
            } else {
                s_mod
            };
            let dd = if *layout == 2 {
                (pd + 1 + dd0) % n
            } else if dd0 >= pd {
                dd0 + 1
            } else {
                dd0
            };
            (pd, 0, dd)
        } else {
            // LVM's default RAID6 layout is dm-raid's `raid6_zr`
            // (ALGORITHM_ROTATING_ZERO_RESTART), whose data/parity placement
            // matches md layout 1 (right-asymmetric) with DDF Q parity.
            let pd = s_mod;
            let mut qd = pd + 1;
            let dd = if pd == n - 1 {
                qd = 0;
                dd0 + 1
            } else if dd0 >= pd {
                dd0 + 2
            } else {
                dd0
            };
            (pd, qd, dd)
        };
        let stripe = chunk / data_disks as u64;
        let member_sector = stripe
            .checked_mul(*chunk_sectors)
            .and_then(|v| v.checked_add(within))
            .ok_or_else(|| Error::invalid("lvm: RAID5/6 member sector overflows"))?;
        Ok((dd_idx, pd_idx, qd_idx, member_sector))
    }

    fn read_raid56_sector(&self, sector: u64) -> Result<[u8; SECTOR_SIZE as usize]> {
        let (dd_idx, _, _, member_sector) = self.raid56_map(sector)?;
        let SegmentKind::Raid56 { members, .. } = &self.kind else {
            return Err(Error::invalid("lvm: not a RAID5/6 segment"));
        };
        let mut out = [0u8; SECTOR_SIZE as usize];
        members[dd_idx].read_within(member_sector * SECTOR_SIZE, &mut out)?;
        Ok(out)
    }

    fn read_raid56(&self, within: u64, mut out: &mut [u8]) -> Result<()> {
        let mut pos = within;
        while !out.is_empty() {
            let sector = pos / SECTOR_SIZE;
            let off = (pos % SECTOR_SIZE) as usize;
            let n = (SECTOR_SIZE as usize - off).min(out.len());
            let sec = self.read_raid56_sector(sector)?;
            out[..n].copy_from_slice(&sec[off..off + n]);
            pos += n as u64;
            out = &mut out[n..];
        }
        Ok(())
    }

    fn write_raid56_sector(&self, sector: u64, data: &[u8; SECTOR_SIZE as usize]) -> Result<()> {
        let (dd_idx, pd_idx, qd_idx, member_sector) = self.raid56_map(sector)?;
        let SegmentKind::Raid56 {
            level,
            ddf_layout,
            members,
            ..
        } = &self.kind
        else {
            return Err(Error::invalid("lvm: not a RAID5/6 segment"));
        };
        let mut old = [0u8; SECTOR_SIZE as usize];
        members[dd_idx].read_within(member_sector * SECTOR_SIZE, &mut old)?;
        let mut delta = [0u8; SECTOR_SIZE as usize];
        for i in 0..SECTOR_SIZE as usize {
            delta[i] = old[i] ^ data[i];
        }
        members[dd_idx].write_within(member_sector * SECTOR_SIZE, data)?;
        let mut parity = [0u8; SECTOR_SIZE as usize];
        members[pd_idx].read_within(member_sector * SECTOR_SIZE, &mut parity)?;
        for i in 0..SECTOR_SIZE as usize {
            parity[i] ^= delta[i];
        }
        members[pd_idx].write_within(member_sector * SECTOR_SIZE, &parity)?;
        if *level == 6 {
            let coeff = if *ddf_layout {
                gf_pow_two(dd_idx)
            } else {
                self.raid6_coeff(dd_idx, pd_idx, qd_idx)
            };
            let mut q = [0u8; SECTOR_SIZE as usize];
            members[qd_idx].read_within(member_sector * SECTOR_SIZE, &mut q)?;
            for i in 0..SECTOR_SIZE as usize {
                q[i] ^= gf_mul(delta[i], coeff);
            }
            members[qd_idx].write_within(member_sector * SECTOR_SIZE, &q)?;
        }
        Ok(())
    }

    fn raid6_coeff(&self, dd_idx: usize, pd_idx: usize, qd_idx: usize) -> u8 {
        let SegmentKind::Raid56 { members, .. } = &self.kind else {
            return 0;
        };
        let n = members.len();
        let d0 = if qd_idx == n - 1 { 0 } else { qd_idx + 1 };
        let mut disk = d0;
        let mut slot = 0usize;
        for _ in 0..n {
            if disk == pd_idx || disk == qd_idx {
                // skip parity disks
            } else if disk == dd_idx {
                return gf_pow_two(slot);
            } else {
                slot += 1;
            }
            disk = (disk + 1) % n;
        }
        0
    }

    fn write_raid56(&self, within: u64, mut input: &[u8]) -> Result<()> {
        let mut pos = within;
        while !input.is_empty() {
            let sector = pos / SECTOR_SIZE;
            let off = (pos % SECTOR_SIZE) as usize;
            let n = (SECTOR_SIZE as usize - off).min(input.len());
            let mut sec = [0u8; SECTOR_SIZE as usize];
            if off != 0 || n != SECTOR_SIZE as usize {
                sec = self.read_raid56_sector(sector)?;
            }
            sec[off..off + n].copy_from_slice(&input[..n]);
            self.write_raid56_sector(sector, &sec)?;
            pos += n as u64;
            input = &input[n..];
        }
        Ok(())
    }
}

const THIN_META_BLOCK: u64 = 4096;
const THIN_SUPERBLOCK_XOR: u32 = 160_774;
const THIN_NODE_XOR: u32 = 121_107;
const THIN_BITMAP_XOR: u32 = 240_779;
const THIN_INDEX_XOR: u32 = 160_478;
const THIN_MAGIC: u64 = 27_022_010;
const THIN_BITMAP_HEADER: usize = 16;
const THIN_ENTRIES_PER_BLOCK: u64 = ((THIN_META_BLOCK as usize - THIN_BITMAP_HEADER) * 4) as u64;
const THIN_MAX_METADATA_BITMAPS: usize = 255;

fn crc32c_raw(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    crc
}

fn thin_checksum(data: &[u8], salt: u32) -> bool {
    data.len() >= 4 && (crc32c_raw(&data[4..]) ^ le_u32(&data[..4])) == salt
}

/// Walk a dm-persistent-data B-tree whose leaf values are little-endian u64
/// (used for both the pool's device-root tree and a thin device's mapping
/// tree, where mapping values pack data block and time in one u64).
fn walk_thin_btree(
    metadata: &dyn BlockDevice,
    root: u64,
    nr_blocks: u64,
    out: &mut Vec<(u64, u64)>,
) -> Result<()> {
    let mut visited = HashSet::new();
    let mut last_key: Option<u64> = None;
    walk_thin_node(
        metadata,
        root,
        nr_blocks,
        &mut visited,
        &mut last_key,
        out,
        0,
    )
}

fn walk_thin_node(
    metadata: &dyn BlockDevice,
    loc: u64,
    nr_blocks: u64,
    visited: &mut HashSet<u64>,
    last_key: &mut Option<u64>,
    out: &mut Vec<(u64, u64)>,
    depth: usize,
) -> Result<()> {
    if depth > 64 {
        return Err(Error::invalid("lvm: thin metadata B-tree is too deep"));
    }
    if loc == 0 || loc >= nr_blocks {
        return Err(Error::invalid(format!(
            "lvm: thin metadata block {loc} is outside nr_metadata_blocks {nr_blocks}"
        )));
    }
    if !visited.insert(loc) {
        return Err(Error::invalid("lvm: thin metadata B-tree contains a cycle"));
    }
    let mut node = vec![0u8; THIN_META_BLOCK as usize];
    metadata.read_at(
        loc.checked_mul(THIN_META_BLOCK)
            .ok_or_else(|| Error::invalid("lvm: thin metadata offset overflows"))?,
        &mut node,
    )?;
    if !thin_checksum(&node, THIN_NODE_XOR) {
        return Err(Error::invalid(format!(
            "lvm: thin metadata B-tree block {loc} has a bad checksum"
        )));
    }
    let flags = le_u32(&node[4..8]);
    let is_leaf = match flags {
        1 => false,
        2 => true,
        _ => {
            return Err(Error::invalid(format!(
                "lvm: thin metadata B-tree block {loc} has invalid flags {flags}"
            )))
        }
    };
    let block = le_u64(&node[8..16]);
    if block != loc {
        return Err(Error::invalid(format!(
            "lvm: thin metadata B-tree block {loc} claims block number {block}"
        )));
    }
    let nr_entries = le_u32(&node[16..20]) as usize;
    let max_entries = le_u32(&node[20..24]) as usize;
    let value_size = le_u32(&node[24..28]) as usize;
    if max_entries == 0 || nr_entries > max_entries {
        return Err(Error::invalid(
            "lvm: thin metadata B-tree node has an invalid entry count",
        ));
    }
    if value_size != 8 {
        return Err(Error::invalid(format!(
            "lvm: thin metadata B-tree node has unexpected value size {value_size}"
        )));
    }
    let keys_end = 32usize
        .checked_add(
            max_entries
                .checked_mul(8)
                .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree node size overflows"))?,
        )
        .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree node size overflows"))?;
    let values_end = keys_end
        .checked_add(
            nr_entries
                .checked_mul(if is_leaf { value_size } else { 8 })
                .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree node size overflows"))?,
        )
        .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree node size overflows"))?;
    if values_end > node.len() {
        return Err(Error::invalid(
            "lvm: thin metadata B-tree node does not fit in a block",
        ));
    }
    let mut keys = Vec::with_capacity(nr_entries);
    for i in 0..nr_entries {
        let key = le_u64(&node[32 + i * 8..40 + i * 8]);
        if let Some(prev) = keys.last() {
            if key <= *prev {
                return Err(Error::invalid(
                    "lvm: thin metadata B-tree keys are not strictly increasing",
                ));
            }
        }
        keys.push(key);
    }
    let mut values = Vec::with_capacity(nr_entries);
    for i in 0..nr_entries {
        let at = keys_end + i * 8;
        values.push(le_u64(&node[at..at + 8]));
    }
    if is_leaf {
        for (key, value) in keys.into_iter().zip(values) {
            if let Some(prev) = *last_key {
                if key <= prev {
                    return Err(Error::invalid(
                        "lvm: thin metadata B-tree leaf keys are out of order",
                    ));
                }
            }
            *last_key = Some(key);
            out.push((key, value));
        }
    } else {
        for value in values {
            walk_thin_node(
                metadata,
                value,
                nr_blocks,
                visited,
                last_key,
                out,
                depth + 1,
            )?;
        }
    }
    Ok(())
}

fn thin_crc_set(block: &mut [u8], salt: u32) {
    let crc = crc32c_raw(&block[4..]) ^ salt;
    block[0..4].copy_from_slice(&crc.to_le_bytes());
}

fn thin_crc_check(block: &[u8], salt: u32) -> bool {
    block.len() >= 4 && (crc32c_raw(&block[4..]) ^ le_u32(&block[0..4])) == salt
}

fn bitmap_get(block: &[u8], bit: usize) -> u32 {
    let byte = THIN_BITMAP_HEADER + bit / 4;
    let shift = (bit % 4) * 2;
    let raw = u32::from((block[byte] >> shift) & 0x3);
    ((raw & 1) << 1) | ((raw >> 1) & 1)
}

fn bitmap_set(block: &mut [u8], bit: usize, value: u32) {
    let byte = THIN_BITMAP_HEADER + bit / 4;
    let shift = (bit % 4) * 2;
    let raw = (((value & 1) << 1) | ((value >> 1) & 1)) as u8;
    block[byte] = (block[byte] & !(0x3 << shift)) | (raw << shift);
}

#[derive(Clone)]
struct ThinNode {
    loc: u64,
    flags: u32,
    max_entries: u32,
    value_size: u32,
    keys: Vec<u64>,
    values: Vec<Vec<u8>>,
}

fn thin_node_read(
    metadata: &dyn BlockDevice,
    loc: u64,
    nr_metadata_blocks: u64,
) -> Result<ThinNode> {
    if loc == 0 || loc >= nr_metadata_blocks {
        return Err(Error::invalid(format!(
            "lvm: thin metadata block {loc} is outside nr_metadata_blocks {nr_metadata_blocks}"
        )));
    }
    let mut block = vec![0u8; THIN_META_BLOCK as usize];
    metadata.read_at(
        loc.checked_mul(THIN_META_BLOCK)
            .ok_or_else(|| Error::invalid("lvm: thin metadata offset overflows"))?,
        &mut block,
    )?;
    if !thin_crc_check(&block, THIN_NODE_XOR) {
        return Err(Error::invalid(format!(
            "lvm: thin metadata B-tree block {loc} has a bad checksum"
        )));
    }
    let flags = le_u32(&block[4..8]);
    let flags = if flags == 1 {
        1
    } else if flags == 2 {
        2
    } else {
        return Err(Error::invalid(format!(
            "lvm: thin metadata B-tree block {loc} has invalid flags {flags}"
        )));
    };
    let blocknr = le_u64(&block[8..16]);
    if blocknr != loc {
        return Err(Error::invalid(format!(
            "lvm: thin metadata B-tree block {loc} claims block number {blocknr}"
        )));
    }
    let nr_entries = le_u32(&block[16..20]) as usize;
    let max_entries = le_u32(&block[20..24]);
    let value_size = le_u32(&block[24..28]);
    if max_entries == 0 || nr_entries > max_entries as usize || value_size == 0 {
        return Err(Error::invalid(
            "lvm: thin metadata B-tree node has an invalid entry count",
        ));
    }
    if flags == 1 && value_size != 8 {
        return Err(Error::invalid(format!(
            "lvm: thin metadata internal node has value size {value_size}"
        )));
    }
    let keys_end = 32usize
        .checked_add(
            (max_entries as usize)
                .checked_mul(8)
                .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree node size overflows"))?,
        )
        .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree node size overflows"))?;
    let values_end = keys_end
        .checked_add(
            nr_entries
                .checked_mul(value_size as usize)
                .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree node size overflows"))?,
        )
        .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree node size overflows"))?;
    if values_end > block.len() {
        return Err(Error::invalid(
            "lvm: thin metadata B-tree node does not fit in a block",
        ));
    }
    let mut keys = Vec::with_capacity(nr_entries);
    for i in 0..nr_entries {
        let key = le_u64(&block[32 + i * 8..40 + i * 8]);
        if keys.last().is_some_and(|prev| key <= *prev) {
            return Err(Error::invalid(
                "lvm: thin metadata B-tree node keys are not strictly increasing",
            ));
        }
        keys.push(key);
    }
    let mut values = Vec::with_capacity(nr_entries);
    for i in 0..nr_entries {
        let at = keys_end + i * value_size as usize;
        values.push(block[at..at + value_size as usize].to_vec());
    }
    Ok(ThinNode {
        loc,
        flags,
        max_entries,
        value_size,
        keys,
        values,
    })
}

fn thin_node_write(metadata: &dyn BlockDevice, node: &ThinNode) -> Result<()> {
    let mut block = vec![0u8; THIN_META_BLOCK as usize];
    block[4..8].copy_from_slice(&node.flags.to_le_bytes());
    block[8..16].copy_from_slice(&node.loc.to_le_bytes());
    block[16..20].copy_from_slice(&(node.keys.len() as u32).to_le_bytes());
    block[20..24].copy_from_slice(&node.max_entries.to_le_bytes());
    block[24..28].copy_from_slice(&node.value_size.to_le_bytes());
    let keys_end = 32usize
        .checked_add(node.max_entries as usize * 8)
        .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree node overflows"))?;
    if node.keys.len() > node.max_entries as usize {
        return Err(Error::invalid(
            "lvm: thin metadata B-tree node has too many entries",
        ));
    }
    for (i, key) in node.keys.iter().enumerate() {
        block[32 + i * 8..40 + i * 8].copy_from_slice(&key.to_le_bytes());
    }
    for (i, value) in node.values.iter().enumerate() {
        if value.len() != node.value_size as usize {
            return Err(Error::invalid(
                "lvm: thin metadata B-tree value has wrong size",
            ));
        }
        let at = keys_end + i * node.value_size as usize;
        block[at..at + value.len()].copy_from_slice(value);
    }
    thin_crc_set(&mut block, THIN_NODE_XOR);
    metadata.write_at(
        node.loc
            .checked_mul(THIN_META_BLOCK)
            .ok_or_else(|| Error::invalid("lvm: thin metadata offset overflows"))?,
        &block,
    )
}

fn balanced_chunks<T>(items: &[T], max_entries: usize) -> Vec<&[T]> {
    if items.is_empty() || max_entries == 0 {
        return Vec::new();
    }
    let groups = items.len().div_ceil(max_entries);
    let base = items.len() / groups;
    let extra = items.len() % groups;
    let mut out = Vec::with_capacity(groups);
    let mut start = 0usize;
    for group in 0..groups {
        let len = base + usize::from(group < extra);
        out.push(&items[start..start + len]);
        start += len;
    }
    out
}

struct ThinState {
    pool: Arc<ThinPool>,
    device_id: u64,
    root: u64,
    /// Virtual chunk -> packed (data block << 24 | mapping time).
    mappings: BTreeMap<u64, u64>,
    mapped_blocks: u64,
}

struct ThinPool {
    metadata: Arc<dyn BlockDevice>,
    data: Arc<dyn BlockDevice>,
    chunk_bytes: u64,
    data_chunks: u64,
    nr_metadata_blocks: u64,
    mapping_roots: BTreeMap<u64, u64>,
    writable: bool,
    time: u32,
}

impl ThinPool {
    fn open(metadata: Arc<dyn BlockDevice>, data: Arc<dyn BlockDevice>) -> Result<Self> {
        let meta_bytes = metadata.size();
        let meta_blocks = meta_bytes / THIN_META_BLOCK;
        if meta_blocks == 0 || meta_bytes < THIN_META_BLOCK {
            return Err(Error::invalid(
                "lvm: thin pool metadata device is too small",
            ));
        }
        let mut sb = vec![0u8; THIN_META_BLOCK as usize];
        metadata.read_at(0, &mut sb)?;
        if le_u64(&sb[32..40]) != THIN_MAGIC {
            return Err(Error::invalid("lvm: thin pool metadata has bad magic"));
        }
        if !thin_checksum(&sb, THIN_SUPERBLOCK_XOR) {
            return Err(Error::invalid(
                "lvm: thin pool metadata superblock has a bad checksum",
            ));
        }
        if le_u64(&sb[8..16]) != 0 {
            return Err(Error::invalid(
                "lvm: thin pool metadata superblock is not block zero",
            ));
        }
        let flags = le_u32(&sb[4..8]);
        if flags & 1 != 0 {
            return Err(Error::unsupported(
                "lvm: thin pool metadata is marked NEEDS_CHECK",
            ));
        }
        let version = le_u32(&sb[40..44]);
        if !(1..=2).contains(&version) {
            return Err(Error::unsupported(format!(
                "lvm: unsupported thin pool metadata version {version}"
            )));
        }
        let mapping_root = le_u64(&sb[320..328]);
        let block_size = le_u32(&sb[336..340]);
        let metadata_block_size = le_u32(&sb[340..344]);
        let nr_metadata_blocks = le_u64(&sb[344..352]);
        let chunk_bytes = u64::from(block_size)
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| Error::invalid("lvm: thin pool block size overflows"))?;
        if chunk_bytes == 0 || !chunk_bytes.is_power_of_two() {
            return Err(Error::invalid(format!(
                "lvm: invalid thin pool block size {block_size} sectors"
            )));
        }
        if metadata_block_size != (THIN_META_BLOCK / SECTOR_SIZE) as u32 {
            return Err(Error::invalid(format!(
                "lvm: unsupported thin metadata block size {metadata_block_size} sectors"
            )));
        }
        if nr_metadata_blocks == 0 || nr_metadata_blocks > meta_blocks {
            return Err(Error::invalid(format!(
                "lvm: thin metadata nr_metadata_blocks {nr_metadata_blocks} exceeds device blocks {meta_blocks}"
            )));
        }
        let data_size = data.size();
        if data_size == 0 || !data_size.is_multiple_of(chunk_bytes) {
            return Err(Error::invalid(
                "lvm: thin pool data device size is not a multiple of its chunk size",
            ));
        }
        let data_chunks = data_size / chunk_bytes;
        let mut roots_entries = Vec::new();
        walk_thin_btree(
            &*metadata,
            mapping_root,
            nr_metadata_blocks,
            &mut roots_entries,
        )?;
        if roots_entries.is_empty() {
            return Err(Error::invalid(
                "lvm: thin pool metadata has no thin devices",
            ));
        }
        let writable = !metadata.read_only() && !data.read_only();
        let time = le_u32(&sb[44..48]);
        let mut mapping_roots = BTreeMap::new();
        for (dev_id, root) in roots_entries {
            if root == 0 || root >= nr_metadata_blocks {
                return Err(Error::invalid(format!(
                    "lvm: thin device {dev_id} mapping root {root} is outside the metadata device"
                )));
            }
            if mapping_roots.insert(dev_id, root).is_some() {
                return Err(Error::invalid(format!(
                    "lvm: duplicate thin device id {dev_id}"
                )));
            }
        }
        Ok(Self {
            metadata,
            data,
            chunk_bytes,
            data_chunks,
            nr_metadata_blocks,
            mapping_roots,
            writable,
            time,
        })
    }

    fn mappings_for(&self, dev_id: u64) -> Result<BTreeMap<u64, u64>> {
        let root = *self.mapping_roots.get(&dev_id).ok_or_else(|| {
            Error::invalid(format!(
                "lvm: thin device id {dev_id} is not in the pool metadata"
            ))
        })?;
        let mut entries = Vec::new();
        walk_thin_btree(&*self.metadata, root, self.nr_metadata_blocks, &mut entries)?;
        let mut mappings = BTreeMap::new();
        for (virtual_block, packed) in entries {
            let data_block = packed >> 24;
            if data_block >= self.data_chunks {
                return Err(Error::invalid(format!(
                    "lvm: thin mapping for virtual block {virtual_block} points to data block {data_block} outside the pool ({})",
                    self.data_chunks
                )));
            }
            if mappings.insert(virtual_block, packed).is_some() {
                return Err(Error::invalid(format!(
                    "lvm: duplicate thin mapping for virtual block {virtual_block}"
                )));
            }
        }
        Ok(mappings)
    }
}

impl ThinPool {
    fn read_superblock(&self) -> Result<Vec<u8>> {
        let mut sb = vec![0u8; THIN_META_BLOCK as usize];
        self.metadata.read_at(0, &mut sb)?;
        if le_u64(&sb[32..40]) != THIN_MAGIC || !thin_crc_check(&sb, THIN_SUPERBLOCK_XOR) {
            return Err(Error::invalid(
                "lvm: thin pool metadata superblock has a bad checksum",
            ));
        }
        Ok(sb)
    }

    fn write_superblock(&self, sb: &mut [u8]) -> Result<()> {
        thin_crc_set(sb, THIN_SUPERBLOCK_XOR);
        self.metadata.write_at(0, sb)
    }

    fn descend_leaf(&self, root: u64, key: u64, missing_low: bool) -> Result<Option<ThinNode>> {
        let mut loc = root;
        for _ in 0..64 {
            let node = thin_node_read(&*self.metadata, loc, self.nr_metadata_blocks)?;
            if node.flags == 2 {
                return Ok(Some(node));
            }
            if node.keys.is_empty() || node.values.is_empty() {
                return Err(Error::invalid(
                    "lvm: thin metadata internal B-tree node has no entries",
                ));
            }
            if key < node.keys[0] {
                if missing_low {
                    return Ok(None);
                }
                return Err(Error::invalid("lvm: thin metadata B-tree key out of range"));
            }
            let index = node
                .keys
                .iter()
                .rposition(|k| *k <= key)
                .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree lookup failed"))?;
            loc =
                u64::from_le_bytes(node.values[index].as_slice().try_into().map_err(|_| {
                    Error::invalid("lvm: thin metadata child pointer is malformed")
                })?);
        }
        Err(Error::invalid("lvm: thin metadata B-tree is too deep"))
    }

    fn btree_lookup(&self, root: u64, key: u64) -> Result<Option<Vec<u8>>> {
        let leaf = self
            .descend_leaf(root, key, false)?
            .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree leaf missing"))?;
        Ok(leaf
            .keys
            .iter()
            .position(|k| *k == key)
            .map(|i| leaf.values[i].clone()))
    }

    fn btree_update_existing(&self, root: u64, key: u64, value: &[u8]) -> Result<()> {
        let mut leaf = self
            .descend_leaf(root, key, false)?
            .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree leaf missing"))?;
        let index = leaf
            .keys
            .iter()
            .position(|k| *k == key)
            .ok_or_else(|| Error::invalid("lvm: thin metadata B-tree key not found"))?;
        if leaf.values[index].len() != value.len() {
            return Err(Error::invalid(
                "lvm: thin metadata B-tree value size mismatch",
            ));
        }
        leaf.values[index].copy_from_slice(value);
        thin_node_write(&*self.metadata, &leaf)
    }

    fn btree_insert_leaf(&self, root: u64, key: u64, value: &[u8]) -> Result<bool> {
        let Some(mut leaf) = self.descend_leaf(root, key, true)? else {
            return Ok(false);
        };
        if let Some(index) = leaf.keys.iter().position(|k| *k == key) {
            if leaf.values[index].len() != value.len() {
                return Err(Error::invalid(
                    "lvm: thin metadata B-tree value size mismatch",
                ));
            }
            leaf.values[index].copy_from_slice(value);
            thin_node_write(&*self.metadata, &leaf)?;
            return Ok(true);
        }
        if leaf.keys.len() >= leaf.max_entries as usize {
            return Ok(false);
        }
        let index = leaf.keys.partition_point(|k| *k < key);
        leaf.keys.insert(index, key);
        leaf.values.insert(index, value.to_vec());
        thin_node_write(&*self.metadata, &leaf)?;
        Ok(true)
    }

    fn mapping_roots_root(&self) -> Result<u64> {
        Ok(le_u64(&self.read_superblock()?[320..328]))
    }

    fn device_mapped_blocks(&self, dev_id: u64) -> Result<u64> {
        let sb = self.read_superblock()?;
        let details_root = le_u64(&sb[328..336]);
        let value = self.btree_lookup(details_root, dev_id)?.ok_or_else(|| {
            Error::invalid(format!(
                "lvm: thin device id {dev_id} is not in the pool metadata"
            ))
        })?;
        if value.len() < 24 {
            return Err(Error::invalid(
                "lvm: thin device details have the wrong size",
            ));
        }
        Ok(le_u64(&value[0..8]))
    }

    fn set_device_mapped_blocks(&self, dev_id: u64, mapped_blocks: u64) -> Result<()> {
        let sb = self.read_superblock()?;
        let details_root = le_u64(&sb[328..336]);
        let mut value = self.btree_lookup(details_root, dev_id)?.ok_or_else(|| {
            Error::invalid(format!(
                "lvm: thin device id {dev_id} is not in the pool metadata"
            ))
        })?;
        if value.len() < 24 {
            return Err(Error::invalid(
                "lvm: thin device details have the wrong size",
            ));
        }
        value[0..8].copy_from_slice(&mapped_blocks.to_le_bytes());
        self.btree_update_existing(details_root, dev_id, &value)
    }

    fn alloc_meta_block(&self) -> Result<u64> {
        let mut sb = self.read_superblock()?;
        let nr_blocks = le_u64(&sb[192..200]);
        let nr_allocated = le_u64(&sb[200..208]);
        let index_loc = le_u64(&sb[208..216]);
        let mut index = vec![0u8; THIN_META_BLOCK as usize];
        self.metadata
            .read_at(index_loc * THIN_META_BLOCK, &mut index)?;
        if !thin_crc_check(&index, THIN_INDEX_XOR) || le_u64(&index[8..16]) != index_loc {
            return Err(Error::invalid(
                "lvm: thin metadata space-map index has a bad checksum",
            ));
        }
        let nr_indexes = usize::try_from(nr_blocks.div_ceil(THIN_ENTRIES_PER_BLOCK))
            .map_err(|_| Error::invalid("lvm: thin metadata space-map size overflows"))?;
        for idx in 0..nr_indexes.min(THIN_MAX_METADATA_BITMAPS) {
            let base = 16 + idx * 16;
            let bm_loc = le_u64(&index[base..base + 8]);
            let nr_free = le_u32(&index[base + 8..base + 12]);
            let none_free_before = le_u32(&index[base + 12..base + 16]);
            if nr_free == 0 || bm_loc == 0 {
                continue;
            }
            let mut bitmap = vec![0u8; THIN_META_BLOCK as usize];
            self.metadata
                .read_at(bm_loc * THIN_META_BLOCK, &mut bitmap)?;
            if !thin_crc_check(&bitmap, THIN_BITMAP_XOR) || le_u64(&bitmap[8..16]) != bm_loc {
                return Err(Error::invalid(
                    "lvm: thin metadata space-map bitmap has a bad checksum",
                ));
            }
            for bit in 0..THIN_ENTRIES_PER_BLOCK as usize {
                let block = idx as u64 * THIN_ENTRIES_PER_BLOCK + bit as u64;
                if block >= nr_blocks {
                    break;
                }
                if bitmap_get(&bitmap, bit) == 0 {
                    bitmap_set(&mut bitmap, bit, 1);
                    thin_crc_set(&mut bitmap, THIN_BITMAP_XOR);
                    self.metadata.write_at(bm_loc * THIN_META_BLOCK, &bitmap)?;
                    index[base + 8..base + 12].copy_from_slice(&(nr_free - 1).to_le_bytes());
                    if none_free_before as usize == bit {
                        index[base + 12..base + 16]
                            .copy_from_slice(&((bit + 1) as u32).to_le_bytes());
                    }
                    thin_crc_set(&mut index, THIN_INDEX_XOR);
                    self.metadata
                        .write_at(index_loc * THIN_META_BLOCK, &index)?;
                    sb[200..208].copy_from_slice(&(nr_allocated + 1).to_le_bytes());
                    self.write_superblock(&mut sb)?;
                    return Ok(block);
                }
            }
        }
        Err(Error::invalid("lvm: thin pool metadata space is full"))
    }

    fn free_meta_block(&self, block: u64) -> Result<()> {
        let mut sb = self.read_superblock()?;
        let nr_allocated = le_u64(&sb[200..208]);
        let index_loc = le_u64(&sb[208..216]);
        let index_num = block / THIN_ENTRIES_PER_BLOCK;
        let bit_in_block = (block % THIN_ENTRIES_PER_BLOCK) as usize;
        let idx = usize::try_from(index_num)
            .map_err(|_| Error::invalid("lvm: thin metadata index overflows"))?;
        if idx >= THIN_MAX_METADATA_BITMAPS {
            return Err(Error::invalid("lvm: thin metadata block out of range"));
        }
        let mut index = vec![0u8; THIN_META_BLOCK as usize];
        self.metadata
            .read_at(index_loc * THIN_META_BLOCK, &mut index)?;
        let base = 16 + idx * 16;
        if base + 16 > index.len() {
            return Err(Error::invalid("lvm: thin metadata index out of range"));
        }
        let bm_loc = le_u64(&index[base..base + 8]);
        let nr_free = le_u32(&index[base + 8..base + 12]);
        let none_free_before = le_u32(&index[base + 12..base + 16]);
        let mut bitmap = vec![0u8; THIN_META_BLOCK as usize];
        self.metadata
            .read_at(bm_loc * THIN_META_BLOCK, &mut bitmap)?;
        let old = bitmap_get(&bitmap, bit_in_block);
        if old == 0 {
            return Err(Error::invalid(
                "lvm: freeing an unallocated thin metadata block",
            ));
        }
        if old == 3 {
            return Err(Error::unsupported(
                "lvm: freeing a multiply-referenced thin metadata block",
            ));
        }
        bitmap_set(&mut bitmap, bit_in_block, old - 1);
        thin_crc_set(&mut bitmap, THIN_BITMAP_XOR);
        self.metadata.write_at(bm_loc * THIN_META_BLOCK, &bitmap)?;
        index[base + 8..base + 12].copy_from_slice(&(nr_free + 1).to_le_bytes());
        index[base + 12..base + 16]
            .copy_from_slice(&none_free_before.min(bit_in_block as u32).to_le_bytes());
        thin_crc_set(&mut index, THIN_INDEX_XOR);
        self.metadata
            .write_at(index_loc * THIN_META_BLOCK, &index)?;
        sb[200..208].copy_from_slice(&nr_allocated.wrapping_sub(1).to_le_bytes());
        self.write_superblock(&mut sb)
    }

    fn data_root(&self, sb: &[u8]) -> (u64, u64, u64, u64) {
        (
            le_u64(&sb[64..72]),
            le_u64(&sb[72..80]),
            le_u64(&sb[80..88]),
            le_u64(&sb[88..96]),
        )
    }

    fn set_data_root_allocated(&self, sb: &mut [u8], nr_allocated: u64) {
        sb[72..80].copy_from_slice(&nr_allocated.to_le_bytes());
    }

    fn refcount_get(&self, root: u64, block: u64) -> Result<u32> {
        if root == 0 {
            return Ok(0);
        }
        let leaf = self
            .descend_leaf(root, block, true)?
            .ok_or_else(|| Error::invalid("lvm: thin refcount tree leaf missing"))?;
        if leaf.flags != 2 || leaf.value_size != 4 {
            return Err(Error::unsupported(
                "lvm: unsupported thin data refcount tree layout",
            ));
        }
        Ok(leaf
            .keys
            .iter()
            .position(|k| *k == block)
            .map(|i| le_u32(&leaf.values[i]))
            .unwrap_or(0))
    }

    fn refcount_set(&self, root: u64, block: u64, count: u32) -> Result<()> {
        if root == 0 {
            return Err(Error::unsupported(
                "lvm: thin data refcount tree is not initialized",
            ));
        }
        let leaf = self
            .descend_leaf(root, block, true)?
            .ok_or_else(|| Error::invalid("lvm: thin refcount tree leaf missing"))?;
        if leaf.flags != 2 || leaf.value_size != 4 {
            return Err(Error::unsupported(
                "lvm: unsupported thin data refcount tree layout",
            ));
        }
        let mut leaf = leaf;
        if let Some(index) = leaf.keys.iter().position(|k| *k == block) {
            leaf.values[index].copy_from_slice(&count.to_le_bytes());
            thin_node_write(&*self.metadata, &leaf)?;
            return Ok(());
        }
        if leaf.keys.len() >= leaf.max_entries as usize {
            return Err(Error::unsupported(
                "lvm: thin data refcount tree node is full",
            ));
        }
        let index = leaf.keys.partition_point(|k| *k < block);
        leaf.keys.insert(index, block);
        leaf.values.insert(index, count.to_le_bytes().to_vec());
        thin_node_write(&*self.metadata, &leaf)
    }

    fn refcount_remove(&self, root: u64, block: u64) -> Result<()> {
        if root == 0 {
            return Ok(());
        }
        let leaf = self
            .descend_leaf(root, block, true)?
            .ok_or_else(|| Error::invalid("lvm: thin refcount tree leaf missing"))?;
        if leaf.flags != 2 || leaf.value_size != 4 {
            return Err(Error::unsupported(
                "lvm: unsupported thin data refcount tree layout",
            ));
        }
        let mut leaf = leaf;
        let Some(index) = leaf.keys.iter().position(|k| *k == block) else {
            return Ok(());
        };
        leaf.keys.remove(index);
        leaf.values.remove(index);
        thin_node_write(&*self.metadata, &leaf)
    }

    fn data_sm_count(&self, block: u64) -> Result<u32> {
        if block >= self.data_chunks {
            return Err(Error::invalid(format!(
                "lvm: thin data block {block} is outside the pool"
            )));
        }
        let sb = self.read_superblock()?;
        let (_, _, bitmap_root, ref_root) = self.data_root(&sb);
        let index = block / THIN_ENTRIES_PER_BLOCK;
        let bit = (block % THIN_ENTRIES_PER_BLOCK) as usize;
        let leaf = self
            .descend_leaf(bitmap_root, index, false)?
            .ok_or_else(|| Error::invalid("lvm: thin data bitmap index missing"))?;
        let pos = leaf
            .keys
            .iter()
            .position(|k| *k == index)
            .ok_or_else(|| Error::invalid("lvm: thin data bitmap index missing"))?;
        let value = &leaf.values[pos];
        if value.len() != 16 {
            return Err(Error::invalid(
                "lvm: thin data bitmap index entry has wrong size",
            ));
        }
        let bm_loc = le_u64(&value[0..8]);
        let mut bitmap = vec![0u8; THIN_META_BLOCK as usize];
        self.metadata
            .read_at(bm_loc * THIN_META_BLOCK, &mut bitmap)?;
        let raw = bitmap_get(&bitmap, bit);
        if raw == 3 {
            self.refcount_get(ref_root, block)
        } else {
            Ok(raw)
        }
    }

    fn set_data_sm_count(&self, block: u64, new_count: u32) -> Result<()> {
        if block >= self.data_chunks {
            return Err(Error::invalid(format!(
                "lvm: thin data block {block} is outside the pool"
            )));
        }
        let mut sb = self.read_superblock()?;
        let (_, nr_allocated, bitmap_root, ref_root) = self.data_root(&sb);
        let index = block / THIN_ENTRIES_PER_BLOCK;
        let bit = (block % THIN_ENTRIES_PER_BLOCK) as usize;
        let leaf = self
            .descend_leaf(bitmap_root, index, false)?
            .ok_or_else(|| Error::invalid("lvm: thin data bitmap index missing"))?;
        let mut leaf = leaf;
        let pos = leaf
            .keys
            .iter()
            .position(|k| *k == index)
            .ok_or_else(|| Error::invalid("lvm: thin data bitmap index missing"))?;
        if leaf.values[pos].len() != 16 {
            return Err(Error::invalid(
                "lvm: thin data bitmap index entry has wrong size",
            ));
        }
        let entry = leaf.values[pos].clone();
        let bm_loc = le_u64(&entry[0..8]);
        let mut nr_free = le_u32(&entry[8..12]);
        let mut none_free_before = le_u32(&entry[12..16]);
        let mut bitmap = vec![0u8; THIN_META_BLOCK as usize];
        self.metadata
            .read_at(bm_loc * THIN_META_BLOCK, &mut bitmap)?;
        if !thin_crc_check(&bitmap, THIN_BITMAP_XOR) || le_u64(&bitmap[8..16]) != bm_loc {
            return Err(Error::invalid(
                "lvm: thin data space-map bitmap has a bad checksum",
            ));
        }
        let raw = bitmap_get(&bitmap, bit);
        let old_count = if raw == 3 {
            self.refcount_get(ref_root, block)?
        } else {
            raw
        };
        let mut nr_allocated = nr_allocated;
        if old_count == 0 && new_count > 0 {
            nr_allocated = nr_allocated
                .checked_add(1)
                .ok_or_else(|| Error::invalid("lvm: thin data allocation count overflows"))?;
            nr_free = nr_free
                .checked_sub(1)
                .ok_or_else(|| Error::invalid("lvm: thin data space map is inconsistent"))?;
            if none_free_before as usize == bit {
                none_free_before = (bit + 1) as u32;
            }
        } else if old_count > 0 && new_count == 0 {
            nr_allocated = nr_allocated
                .checked_sub(1)
                .ok_or_else(|| Error::invalid("lvm: thin data allocation count is inconsistent"))?;
            nr_free = nr_free
                .checked_add(1)
                .ok_or_else(|| Error::invalid("lvm: thin data space map overflows"))?;
            none_free_before = none_free_before.min(bit as u32);
        }
        if new_count <= 2 {
            if raw == 3 {
                self.refcount_remove(ref_root, block)?;
            }
            bitmap_set(&mut bitmap, bit, new_count);
        } else {
            bitmap_set(&mut bitmap, bit, 3);
            self.refcount_set(ref_root, block, new_count)?;
        }
        thin_crc_set(&mut bitmap, THIN_BITMAP_XOR);
        self.metadata.write_at(bm_loc * THIN_META_BLOCK, &bitmap)?;
        leaf.values[pos][8..12].copy_from_slice(&nr_free.to_le_bytes());
        leaf.values[pos][12..16].copy_from_slice(&none_free_before.to_le_bytes());
        thin_node_write(&*self.metadata, &leaf)?;
        self.set_data_root_allocated(&mut sb, nr_allocated);
        self.write_superblock(&mut sb)
    }

    fn alloc_data_block(&self) -> Result<u64> {
        let sb = self.read_superblock()?;
        let (nr_blocks, nr_allocated, bitmap_root, _) = self.data_root(&sb);
        if nr_allocated >= nr_blocks {
            return Err(Error::invalid("lvm: thin pool data space is full"));
        }
        let leaf = self
            .descend_leaf(bitmap_root, 0, false)?
            .ok_or_else(|| Error::invalid("lvm: thin data bitmap root missing"))?;
        if leaf.flags != 2 || leaf.value_size != 16 {
            return Err(Error::unsupported(
                "lvm: unsupported thin data space-map layout",
            ));
        }
        for (pos, value) in leaf.values.iter().enumerate() {
            if value.len() != 16 {
                return Err(Error::invalid(
                    "lvm: thin data bitmap index entry has wrong size",
                ));
            }
            let index = leaf.keys[pos];
            let bm_loc = le_u64(&value[0..8]);
            let nr_free = le_u32(&value[8..12]);
            if nr_free == 0 {
                continue;
            }
            let mut bitmap = vec![0u8; THIN_META_BLOCK as usize];
            self.metadata
                .read_at(bm_loc * THIN_META_BLOCK, &mut bitmap)?;
            if !thin_crc_check(&bitmap, THIN_BITMAP_XOR) || le_u64(&bitmap[8..16]) != bm_loc {
                return Err(Error::invalid(
                    "lvm: thin data space-map bitmap has a bad checksum",
                ));
            }
            let start = index
                .checked_mul(THIN_ENTRIES_PER_BLOCK)
                .ok_or_else(|| Error::invalid("lvm: thin data bitmap index overflows"))?;
            for bit in 0..THIN_ENTRIES_PER_BLOCK as usize {
                let block = start
                    .checked_add(bit as u64)
                    .ok_or_else(|| Error::invalid("lvm: thin data block index overflows"))?;
                if block >= self.data_chunks {
                    break;
                }
                if bitmap_get(&bitmap, bit) == 0 {
                    self.set_data_sm_count(block, 1)?;
                    return Ok(block);
                }
            }
        }
        Err(Error::invalid("lvm: thin pool data space is full"))
    }

    fn build_btree(&self, entries: &BTreeMap<u64, u64>) -> Result<u64> {
        const VALUE_SIZE: u32 = 8;
        let max_entries = 252u32;
        let make_node = |loc: u64, flags: u32, items: &[(u64, u64)]| -> Result<ThinNode> {
            Ok(ThinNode {
                loc,
                flags,
                max_entries,
                value_size: VALUE_SIZE,
                keys: items.iter().map(|(k, _)| *k).collect(),
                values: items
                    .iter()
                    .map(|(_, v)| v.to_le_bytes().to_vec())
                    .collect(),
            })
        };
        if entries.is_empty() {
            let loc = self.alloc_meta_block()?;
            let node = make_node(loc, 2, &[])?;
            thin_node_write(&*self.metadata, &node)?;
            return Ok(loc);
        }
        let items: Vec<(u64, u64)> = entries.iter().map(|(&k, &v)| (k, v)).collect();
        let mut level: Vec<(u64, u64)> = Vec::new();
        for chunk in balanced_chunks(&items, max_entries as usize) {
            let loc = self.alloc_meta_block()?;
            let node = make_node(loc, 2, chunk)?;
            thin_node_write(&*self.metadata, &node)?;
            level.push((chunk[0].0, loc));
        }
        while level.len() > 1 {
            let mut next = Vec::new();
            for chunk in balanced_chunks(&level, max_entries as usize) {
                let loc = self.alloc_meta_block()?;
                let node = make_node(loc, 1, chunk)?;
                thin_node_write(&*self.metadata, &node)?;
                next.push((chunk[0].0, loc));
            }
            level = next;
        }
        Ok(level[0].1)
    }

    fn collect_btree_blocks(&self, root: u64, out: &mut Vec<u64>) -> Result<()> {
        let node = thin_node_read(&*self.metadata, root, self.nr_metadata_blocks)?;
        if node.flags == 1 {
            for value in &node.values {
                let child = u64::from_le_bytes(value.as_slice().try_into().map_err(|_| {
                    Error::invalid("lvm: thin metadata child pointer is malformed")
                })?);
                self.collect_btree_blocks(child, out)?;
            }
        }
        out.push(root);
        Ok(())
    }

    fn free_btree(&self, root: u64) -> Result<()> {
        let mut blocks = Vec::new();
        self.collect_btree_blocks(root, &mut blocks)?;
        for block in blocks {
            self.free_meta_block(block)?;
        }
        Ok(())
    }
}

impl ThinState {
    fn update_mapping_value(&self, chunk: u64, packed: u64) -> Result<()> {
        self.pool
            .btree_update_existing(self.root, chunk, &packed.to_le_bytes())
    }

    fn insert_mapping_value(&mut self, chunk: u64, packed: u64) -> Result<()> {
        if self
            .pool
            .btree_insert_leaf(self.root, chunk, &packed.to_le_bytes())?
        {
            return Ok(());
        }
        let mut new_mappings = self.mappings.clone();
        new_mappings.insert(chunk, packed);
        let new_root = self.pool.build_btree(&new_mappings)?;
        let top_root = self.pool.mapping_roots_root()?;
        self.pool
            .btree_update_existing(top_root, self.device_id, &new_root.to_le_bytes())?;
        let old_root = self.root;
        self.root = new_root;
        self.mappings = new_mappings;
        self.pool.free_btree(old_root)
    }

    fn write_chunk_slice(&mut self, chunk: u64, in_chunk: u64, data: &[u8]) -> Result<()> {
        let chunk_bytes = self.pool.chunk_bytes;
        let block = if let Some(&packed) = self.mappings.get(&chunk) {
            let old_block = packed >> 24;
            let count = self.pool.data_sm_count(old_block)?;
            if count > 1 {
                let new_block = self.pool.alloc_data_block()?;
                let len = usize::try_from(chunk_bytes)
                    .map_err(|_| Error::invalid("lvm: thin chunk size overflows"))?;
                let mut buffer = vec![0u8; len];
                self.pool
                    .data
                    .read_at(old_block * chunk_bytes, &mut buffer)?;
                self.pool.data.write_at(new_block * chunk_bytes, &buffer)?;
                self.pool.set_data_sm_count(old_block, count - 1)?;
                let new_packed = (new_block << 24) | u64::from(self.pool.time);
                self.update_mapping_value(chunk, new_packed)?;
                self.mappings.insert(chunk, new_packed);
                new_block
            } else {
                old_block
            }
        } else {
            let new_block = self.pool.alloc_data_block()?;
            let len = usize::try_from(chunk_bytes)
                .map_err(|_| Error::invalid("lvm: thin chunk size overflows"))?;
            let zeros = vec![0u8; len];
            self.pool.data.write_at(new_block * chunk_bytes, &zeros)?;
            let new_packed = (new_block << 24) | u64::from(self.pool.time);
            self.insert_mapping_value(chunk, new_packed)?;
            self.mappings.insert(chunk, new_packed);
            self.mapped_blocks = self
                .mapped_blocks
                .checked_add(1)
                .ok_or_else(|| Error::invalid("lvm: thin mapped block count overflows"))?;
            self.pool
                .set_device_mapped_blocks(self.device_id, self.mapped_blocks)?;
            new_block
        };
        let physical = block
            .checked_mul(chunk_bytes)
            .and_then(|base| base.checked_add(in_chunk))
            .ok_or_else(|| Error::invalid("lvm: thin data offset overflows"))?;
        self.pool.data.write_at(physical, data)
    }
}

struct SegmentDevice {
    segments: Vec<Segment>,
    size: u64,
    read_only: bool,
}

impl SegmentDevice {
    fn new(mut segments: Vec<Segment>) -> Result<Self> {
        if segments.is_empty() {
            return Err(Error::invalid("lvm: hidden logical volume has no segments"));
        }
        segments.sort_by_key(|segment| segment.start);
        let mut size = 0u64;
        let mut read_only = false;
        for segment in &segments {
            if segment.start != size {
                return Err(Error::invalid(
                    "lvm: hidden logical volume segments are not contiguous",
                ));
            }
            size = size
                .checked_add(segment.len)
                .ok_or_else(|| Error::invalid("lvm: hidden logical volume size overflows"))?;
            read_only |= segment.requires_read_only();
        }
        if size == 0 {
            return Err(Error::invalid("lvm: hidden logical volume has zero size"));
        }
        Ok(Self {
            segments,
            size,
            read_only,
        })
    }

    fn segment_at(&self, offset: u64) -> Result<(&Segment, u64)> {
        let segment = self
            .segments
            .iter()
            .find(|segment| offset >= segment.start && offset < segment.start + segment.len)
            .ok_or_else(|| Error::invalid(format!("lvm: offset {offset} is outside hidden LV")))?;
        Ok((segment, offset - segment.start))
    }
}

impl BlockDevice for SegmentDevice {
    fn size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        let mut done = 0usize;
        while done < buf.len() {
            let (segment, within) = self.segment_at(offset + done as u64)?;
            let n = ((segment.len - within).min((buf.len() - done) as u64)) as usize;
            segment.read_within(within, &mut buf[done..done + n])?;
            done += n;
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        let mut done = 0usize;
        while done < buf.len() {
            let (segment, within) = self.segment_at(offset + done as u64)?;
            let n = ((segment.len - within).min((buf.len() - done) as u64)) as usize;
            segment.write_within(within, &buf[done..done + n])?;
            done += n;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        for segment in &self.segments {
            if let SegmentKind::Mirrors(sets) = &segment.kind {
                for set in sets {
                    for stripe in &set.stripes {
                        stripe.dev.flush()?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn build_thin_pool(
    pool_name: &str,
    vg_entries: &[(String, Value)],
    extent_bytes: u64,
    pv_map: &HashMap<String, PvEntry>,
    pv_devices: &HashMap<String, Arc<dyn BlockDevice>>,
    thin_pools: &mut HashMap<String, Arc<ThinPool>>,
    depth: usize,
) -> Result<Arc<ThinPool>> {
    if let Some(pool) = thin_pools.get(pool_name) {
        return Ok(Arc::clone(pool));
    }
    let pool_entries = lv_block(vg_entries, pool_name).ok_or_else(|| {
        Error::invalid(format!(
            "lvm: thin volume references unknown pool LV '{pool_name}'"
        ))
    })?;
    let mut found: Option<(&str, &str, Option<u64>)> = None;
    for (key, value) in pool_entries {
        if !key.starts_with("segment") {
            continue;
        }
        let Value::Block(seg) = value else { continue };
        if scalar(seg, "type") != Some("thin-pool") {
            continue;
        }
        if found.is_some() {
            return Err(Error::unsupported(
                "lvm: thin pools with multiple segments are not supported",
            ));
        }
        let metadata_lv = scalar(seg, "metadata")
            .ok_or_else(|| Error::invalid("lvm: thin-pool segment has no metadata LV"))?;
        let data_lv = scalar(seg, "pool")
            .ok_or_else(|| Error::invalid("lvm: thin-pool segment has no data LV"))?;
        let chunk_size = scalar(seg, "chunk_size")
            .map(|value| {
                value.parse::<u64>().map_err(|_| {
                    Error::invalid(format!("lvm: invalid thin-pool chunk_size '{value}'"))
                })
            })
            .transpose()?;
        found = Some((metadata_lv, data_lv, chunk_size));
    }
    let (metadata_lv, data_lv, chunk_size) = found.ok_or_else(|| {
        Error::invalid(format!(
            "lvm: logical volume '{pool_name}' is not a thin-pool"
        ))
    })?;
    let metadata_entries = lv_block(vg_entries, metadata_lv).ok_or_else(|| {
        Error::invalid(format!(
            "lvm: thin-pool references unknown metadata LV '{metadata_lv}'"
        ))
    })?;
    let data_entries = lv_block(vg_entries, data_lv).ok_or_else(|| {
        Error::invalid(format!(
            "lvm: thin-pool references unknown data LV '{data_lv}'"
        ))
    })?;
    let meta_segments = parse_lv_segments(
        metadata_entries,
        vg_entries,
        extent_bytes,
        pv_map,
        pv_devices,
        thin_pools,
        depth + 1,
    )?;
    let data_segments = parse_lv_segments(
        data_entries,
        vg_entries,
        extent_bytes,
        pv_map,
        pv_devices,
        thin_pools,
        depth + 1,
    )?;
    let metadata_dev: Arc<dyn BlockDevice> = Arc::new(SegmentDevice::new(meta_segments)?);
    let data_dev: Arc<dyn BlockDevice> = Arc::new(SegmentDevice::new(data_segments)?);
    let pool = Arc::new(ThinPool::open(metadata_dev, data_dev)?);
    if let Some(chunk_size) = chunk_size {
        let expected = chunk_size
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| Error::invalid("lvm: thin-pool chunk_size overflows"))?;
        if expected != pool.chunk_bytes {
            return Err(Error::invalid(format!(
                "lvm: thin-pool chunk_size {chunk_size} sectors does not match metadata block size {} sectors",
                pool.chunk_bytes / SECTOR_SIZE
            )));
        }
    }
    thin_pools.insert(pool_name.to_owned(), Arc::clone(&pool));
    Ok(pool)
}

fn gf_pow_two(exponent: usize) -> u8 {
    let mut value = 1u8;
    for _ in 0..exponent {
        value = gf_mul(value, 2);
    }
    value
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    product
}

#[derive(Debug, Clone)]
enum Value {
    Scalar(String),
    Array(Vec<String>),
    Block(Vec<(String, Value)>),
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Eq,
    Comma,
}

fn tokenize(input: &str) -> Result<Vec<Token>> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b'{' => {
                tokens.push(Token::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(Token::RBrace);
                i += 1;
            }
            b'[' => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            b']' => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            b'=' => {
                tokens.push(Token::Eq);
                i += 1;
            }
            b',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            b'"' => {
                i += 1;
                let mut out = String::new();
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                    }
                    out.push(bytes[i] as char);
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(Error::invalid("lvm: unterminated metadata string"));
                }
                i += 1;
                tokens.push(Token::Word(out));
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'{' | b'}' | b'[' | b']' | b'=' | b',' | b'#')
                {
                    i += 1;
                }
                if start == i {
                    return Err(Error::invalid(format!(
                        "lvm: unexpected metadata character '{}'",
                        bytes[i] as char
                    )));
                }
                tokens.push(Token::Word(input[start..i].to_string()));
            }
        }
    }
    Ok(tokens)
}

struct MetadataParser {
    tokens: Vec<Token>,
    pos: usize,
}

impl MetadataParser {
    fn parse(input: &str) -> Result<Vec<(String, Value)>> {
        let mut parser = Self {
            tokens: tokenize(input)?,
            pos: 0,
        };
        let entries = parser.parse_entries(false)?;
        if parser.pos != parser.tokens.len() {
            return Err(Error::invalid("lvm: trailing metadata tokens"));
        }
        Ok(entries)
    }

    fn parse_entries(&mut self, expect_brace: bool) -> Result<Vec<(String, Value)>> {
        let mut entries = Vec::new();
        loop {
            if self.pos >= self.tokens.len() {
                if expect_brace {
                    return Err(Error::invalid("lvm: unterminated metadata block"));
                }
                break;
            }
            if matches!(self.tokens[self.pos], Token::RBrace) {
                if expect_brace {
                    self.pos += 1;
                    break;
                }
                return Err(Error::invalid("lvm: unexpected '}' in metadata"));
            }
            if matches!(self.tokens[self.pos], Token::Comma) {
                self.pos += 1;
                continue;
            }
            let key = match &self.tokens[self.pos] {
                Token::Word(word) => word.clone(),
                _ => return Err(Error::invalid("lvm: expected metadata key")),
            };
            self.pos += 1;
            match self.tokens.get(self.pos) {
                Some(Token::Eq) => {
                    self.pos += 1;
                    let value = self.parse_value()?;
                    entries.push((key, value));
                }
                Some(Token::LBrace) => {
                    self.pos += 1;
                    let block = self.parse_entries(true)?;
                    entries.push((key, Value::Block(block)));
                }
                _ => {
                    return Err(Error::invalid(format!(
                        "lvm: expected '=' or '{{' after '{key}'"
                    )));
                }
            }
        }
        Ok(entries)
    }

    fn parse_value(&mut self) -> Result<Value> {
        match self.tokens.get(self.pos) {
            Some(Token::Word(word)) => {
                let value = word.clone();
                self.pos += 1;
                Ok(Value::Scalar(value))
            }
            Some(Token::LBracket) => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    match self.tokens.get(self.pos) {
                        Some(Token::RBracket) => {
                            self.pos += 1;
                            break;
                        }
                        Some(Token::Comma) => self.pos += 1,
                        Some(Token::Word(word)) => {
                            items.push(word.clone());
                            self.pos += 1;
                        }
                        _ => return Err(Error::invalid("lvm: malformed metadata array")),
                    }
                }
                Ok(Value::Array(items))
            }
            _ => Err(Error::invalid("lvm: expected metadata value")),
        }
    }
}

fn scalar<'a>(entries: &'a [(String, Value)], key: &str) -> Option<&'a str> {
    entries.iter().find(|(k, _)| k == key).and_then(|(_, v)| {
        if let Value::Scalar(value) = v {
            Some(value.as_str())
        } else {
            None
        }
    })
}

fn block<'a>(entries: &'a [(String, Value)], key: &str) -> Option<&'a [(String, Value)]> {
    entries.iter().find(|(k, _)| k == key).and_then(|(_, v)| {
        if let Value::Block(block) = v {
            Some(block.as_slice())
        } else {
            None
        }
    })
}

fn array<'a>(entries: &'a [(String, Value)], key: &str) -> Option<&'a [String]> {
    entries.iter().find(|(k, _)| k == key).and_then(|(_, v)| {
        if let Value::Array(items) = v {
            Some(items.as_slice())
        } else {
            None
        }
    })
}

fn parse_u64(entries: &[(String, Value)], key: &str) -> Result<u64> {
    let value = scalar(entries, key)
        .ok_or_else(|| Error::invalid(format!("lvm: metadata is missing '{key}'")))?;
    value
        .parse::<u64>()
        .map_err(|_| Error::invalid(format!("lvm: invalid number '{value}' for '{key}'")))
}

fn normalize_uuid(value: &str) -> String {
    value
        .chars()
        .filter(|c| *c != '-' && *c != '\0')
        .collect::<String>()
        .trim()
        .to_ascii_lowercase()
}

struct PvHeader {
    uuid: String,
    metadata_locations: Vec<(u64, u64)>,
}

fn read_pv_header(dev: &dyn BlockDevice, index: usize) -> Result<PvHeader> {
    for sector in 0..LVM2_LABEL_SECTORS {
        let label_offset = sector * SECTOR_SIZE;
        if label_offset + 512 > dev.size() {
            break;
        }
        let mut label = [0u8; 512];
        dev.read_at(label_offset, &mut label)?;
        if &label[0..8] != LVM_LABEL {
            continue;
        }
        let sector_xl = le_u64(&label[8..16]);
        if sector_xl != sector {
            continue;
        }
        if &label[24..32] != LVM2_TYPE {
            continue;
        }
        let offset_xl = u64::from(le_u32(&label[20..24]));
        let pvh_offset = label_offset
            .checked_add(offset_xl)
            .ok_or_else(|| Error::invalid("lvm: PV header offset overflows"))?;
        if pvh_offset
            .checked_add(512)
            .is_none_or(|end| end > dev.size())
        {
            return Err(Error::invalid(format!(
                "lvm: member {index} PV header extends past the device"
            )));
        }
        let mut pvh = [0u8; 512];
        dev.read_at(pvh_offset, &mut pvh)?;
        let uuid = normalize_uuid(&String::from_utf8_lossy(&pvh[0..32]));
        if uuid.is_empty() {
            return Err(Error::invalid(format!(
                "lvm: member {index} has an empty PV UUID"
            )));
        }
        let mut pos = 40usize;
        // First NULL-terminated list: data areas.
        loop {
            if pos + 16 > pvh.len() {
                return Err(Error::invalid(format!(
                    "lvm: member {index} PV data area list is malformed"
                )));
            }
            let offset = le_u64(&pvh[pos..pos + 8]);
            pos += 16;
            if offset == 0 {
                break;
            }
        }
        // Second NULL-terminated list: metadata area locations.
        let mut metadata_locations = Vec::new();
        loop {
            if pos + 16 > pvh.len() {
                return Err(Error::invalid(format!(
                    "lvm: member {index} PV metadata area list is malformed"
                )));
            }
            let offset = le_u64(&pvh[pos..pos + 8]);
            let size = le_u64(&pvh[pos + 8..pos + 16]);
            pos += 16;
            if offset == 0 {
                break;
            }
            if size > 0 {
                metadata_locations.push((offset, size));
            }
        }
        return Ok(PvHeader {
            uuid,
            metadata_locations,
        });
    }
    Err(Error::invalid(format!(
        "lvm: member {index} has no LVM2 physical volume label"
    )))
}

fn read_metadata_text(
    dev: &dyn BlockDevice,
    pv: &PvHeader,
    index: usize,
) -> Result<Option<String>> {
    for &(mda_start, _mda_size) in &pv.metadata_locations {
        if mda_start
            .checked_add(512)
            .is_none_or(|end| end > dev.size())
        {
            continue;
        }
        let mut header = [0u8; 512];
        dev.read_at(mda_start, &mut header)?;
        if &header[4..20] != MDA_MAGIC {
            continue;
        }
        let version = le_u32(&header[20..24]);
        if version != 1 {
            return Err(Error::invalid(format!(
                "lvm: member {index} has unsupported MDA version {version}"
            )));
        }
        let mut pos = 40usize;
        while pos + 24 <= header.len() {
            let offset = le_u64(&header[pos..pos + 8]);
            let size = le_u64(&header[pos + 8..pos + 16]);
            pos += 24;
            if offset == 0 {
                break;
            }
            if size == 0 {
                continue;
            }
            let text_offset = mda_start
                .checked_add(offset)
                .ok_or_else(|| Error::invalid("lvm: metadata text offset overflows"))?;
            let text_end = text_offset
                .checked_add(size)
                .ok_or_else(|| Error::invalid("lvm: metadata text size overflows"))?;
            if text_end > dev.size() {
                return Err(Error::invalid(format!(
                    "lvm: member {index} metadata text exceeds device size"
                )));
            }
            if size > MAX_METADATA_BYTES {
                return Err(Error::invalid(format!(
                    "lvm: member {index} metadata text is too large ({size} bytes)"
                )));
            }
            let mut text = vec![0u8; size as usize];
            dev.read_at(text_offset, &mut text)?;
            let text = String::from_utf8_lossy(&text);
            let text = text.split('\0').next().unwrap_or("");
            if !text.trim().is_empty() {
                return Ok(Some(text.to_string()));
            }
        }
    }
    Ok(None)
}

struct PvEntry {
    uuid: String,
    pe_start: u64,
    pe_count: u64,
}

fn lv_block<'a>(vg_entries: &'a [(String, Value)], lv_name: &str) -> Option<&'a [(String, Value)]> {
    let lvs = block(vg_entries, "logical_volumes")?;
    block(lvs, lv_name)
}

fn parse_stripe_set(
    seg: &[(String, Value)],
    segment_type: &str,
    extent_count: u64,
    extent_bytes: u64,
    pv_map: &HashMap<String, PvEntry>,
    pv_devices: &HashMap<String, Arc<dyn BlockDevice>>,
) -> Result<StripeSet> {
    let stripe_count = scalar(seg, "stripe_count")
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| Error::invalid(format!("lvm: invalid stripe_count '{value}'")))
        })
        .transpose()?
        .unwrap_or(1);
    if stripe_count == 0 || (segment_type == "linear" && stripe_count != 1) {
        return Err(Error::invalid(format!(
            "lvm: invalid stripe_count {stripe_count} for '{segment_type}' segment"
        )));
    }
    let stripes =
        array(seg, "stripes").ok_or_else(|| Error::invalid("lvm: segment has no stripes array"))?;
    let expected_stripes = stripe_count
        .checked_mul(2)
        .and_then(|count| usize::try_from(count).ok())
        .ok_or_else(|| Error::invalid("lvm: stripe_count is too large"))?;
    if stripes.len() != expected_stripes {
        return Err(Error::invalid(format!(
            "lvm: stripe_count {stripe_count} does not match {} stripes entries",
            stripes.len()
        )));
    }
    if !extent_count.is_multiple_of(stripe_count) {
        return Err(Error::invalid(format!(
            "lvm: extent_count {extent_count} is not divisible by stripe_count {stripe_count}"
        )));
    }
    let extents_per_stripe = extent_count / stripe_count;
    let len = extent_count
        .checked_mul(extent_bytes)
        .ok_or_else(|| Error::invalid("lvm: segment length overflows"))?;
    let stripe_len = extents_per_stripe
        .checked_mul(extent_bytes)
        .ok_or_else(|| Error::invalid("lvm: stripe length overflows"))?;
    let stripe_size = if stripe_count == 1 {
        len
    } else {
        let stripe_size_sectors = parse_u64(seg, "stripe_size")?;
        let stripe_size_bytes = stripe_size_sectors
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| Error::invalid("lvm: stripe_size overflows"))?;
        if stripe_size_bytes == 0
            || !stripe_size_bytes.is_power_of_two()
            || stripe_size_bytes > extent_bytes
            || !extent_bytes.is_multiple_of(stripe_size_bytes)
        {
            return Err(Error::invalid(format!(
                "lvm: invalid stripe_size {stripe_size_sectors} sectors for extent size {extent_bytes} bytes"
            )));
        }
        stripe_size_bytes
    };
    let mut stripe_list = Vec::with_capacity(stripe_count as usize);
    for i in 0..stripe_count as usize {
        let pv_name = &stripes[i * 2];
        let start_pe = stripes[i * 2 + 1].parse::<u64>().map_err(|_| {
            Error::invalid(format!("lvm: invalid starting PE '{}'", stripes[i * 2 + 1]))
        })?;
        let pv_entry = pv_map.get(pv_name).ok_or_else(|| {
            Error::invalid(format!("lvm: segment references unknown PV '{pv_name}'"))
        })?;
        if pv_entry.pe_count > 0
            && start_pe
                .checked_add(extents_per_stripe)
                .is_none_or(|end| end > pv_entry.pe_count)
        {
            return Err(Error::invalid(format!(
                "lvm: segment on PV '{pv_name}' exceeds pe_count {}",
                pv_entry.pe_count
            )));
        }
        let dev = pv_devices.get(&pv_entry.uuid).ok_or_else(|| {
            Error::invalid(format!(
                "lvm: PV '{pv_name}' ({}) is not among the provided member devices",
                pv_entry.uuid
            ))
        })?;
        let dev_offset = pv_entry
            .pe_start
            .checked_mul(SECTOR_SIZE)
            .and_then(|base| {
                start_pe
                    .checked_mul(extent_bytes)
                    .and_then(|rel| base.checked_add(rel))
            })
            .ok_or_else(|| Error::invalid("lvm: segment physical offset overflows"))?;
        let end = dev_offset
            .checked_add(stripe_len)
            .ok_or_else(|| Error::invalid("lvm: segment physical end overflows"))?;
        if end > dev.size() {
            return Err(Error::invalid(format!(
                "lvm: segment on PV '{pv_name}' ({dev_offset}..{end}) exceeds device size {}",
                dev.size()
            )));
        }
        stripe_list.push(Stripe {
            dev: dev.clone(),
            dev_offset,
        });
    }
    Ok(StripeSet {
        stripe_size,
        stripes: stripe_list,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_lv_segments(
    lv_entries: &[(String, Value)],
    vg_entries: &[(String, Value)],
    extent_bytes: u64,
    pv_map: &HashMap<String, PvEntry>,
    pv_devices: &HashMap<String, Arc<dyn BlockDevice>>,
    thin_pools: &mut HashMap<String, Arc<ThinPool>>,
    depth: usize,
) -> Result<Vec<Segment>> {
    if depth > 4 {
        return Err(Error::unsupported(
            "lvm: mirror nesting is too deep (maximum 4)",
        ));
    }
    let mut segments = Vec::new();
    for (key, value) in lv_entries {
        if !key.starts_with("segment") {
            continue;
        }
        let Value::Block(seg) = value else {
            continue;
        };
        let start_extent = parse_u64(seg, "start_extent")?;
        let extent_count = parse_u64(seg, "extent_count")?;
        if extent_count == 0 {
            return Err(Error::invalid("lvm: segment has zero extents"));
        }
        let segment_type = scalar(seg, "type").unwrap_or("striped");
        let start = start_extent
            .checked_mul(extent_bytes)
            .ok_or_else(|| Error::invalid("lvm: segment start overflows"))?;
        let len = extent_count
            .checked_mul(extent_bytes)
            .ok_or_else(|| Error::invalid("lvm: segment length overflows"))?;
        match segment_type {
            "striped" | "linear" => {
                let set = parse_stripe_set(
                    seg,
                    segment_type,
                    extent_count,
                    extent_bytes,
                    pv_map,
                    pv_devices,
                )?;
                segments.push(Segment {
                    start,
                    len,
                    kind: SegmentKind::Mirrors(vec![set]),
                });
            }
            "mirror" | "raid1" => {
                let is_raid1 = segment_type == "raid1";
                let count_name = if is_raid1 {
                    "device_count"
                } else {
                    "mirror_count"
                };
                let array_name = if is_raid1 { "raids" } else { "mirrors" };
                let count = parse_u64(seg, count_name)?;
                if count == 0 {
                    return Err(Error::invalid(format!(
                        "lvm: {segment_type} segment has zero images"
                    )));
                }
                let entries = array(seg, array_name).ok_or_else(|| {
                    Error::invalid(format!(
                        "lvm: {segment_type} segment has no {array_name} array"
                    ))
                })?;
                let expected = count
                    .checked_mul(2)
                    .and_then(|value| usize::try_from(value).ok())
                    .ok_or_else(|| Error::invalid(format!("lvm: {count_name} is too large")))?;
                if entries.len() != expected {
                    return Err(Error::invalid(format!(
                        "lvm: {count_name} {count} does not match {} {array_name} entries",
                        entries.len()
                    )));
                }
                let mut sets = Vec::with_capacity(count as usize);
                for i in 0..count as usize {
                    let (sub_name, sub_start_extent) = if is_raid1 {
                        // RAID1 stores pairs of (rmeta, rimage); only the data
                        // image participates in the logical volume mapping.
                        (entries[i * 2 + 1].clone(), 0u64)
                    } else {
                        let sub_start = entries[i * 2 + 1].parse::<u64>().map_err(|_| {
                            Error::invalid(format!(
                                "lvm: invalid mirror starting extent '{}'",
                                entries[i * 2 + 1]
                            ))
                        })?;
                        (entries[i * 2].clone(), sub_start)
                    };
                    let sub_entries = lv_block(vg_entries, &sub_name).ok_or_else(|| {
                        Error::invalid(format!(
                            "lvm: {segment_type} references unknown logical volume '{sub_name}'"
                        ))
                    })?;
                    let sub_segments = parse_lv_segments(
                        sub_entries,
                        vg_entries,
                        extent_bytes,
                        pv_map,
                        pv_devices,
                        thin_pools,
                        depth + 1,
                    )?;
                    if sub_segments.len() != 1 {
                        return Err(Error::unsupported(format!(
                            "lvm: {segment_type} image '{sub_name}' must have a single segment"
                        )));
                    }
                    let sub = sub_segments.into_iter().next().expect("checked length");
                    let expected_start = sub_start_extent
                        .checked_mul(extent_bytes)
                        .ok_or_else(|| Error::invalid("lvm: mirror image start overflows"))?;
                    if sub.start != expected_start || sub.len != len {
                        return Err(Error::unsupported(format!(
                            "lvm: {segment_type} image '{sub_name}' does not match the {segment_type} segment"
                        )));
                    }
                    let SegmentKind::Mirrors(mut sub_sets) = sub.kind else {
                        return Err(Error::unsupported(format!(
                            "lvm: {segment_type} image '{sub_name}' must be linear or striped"
                        )));
                    };
                    if sub_sets.len() != 1 {
                        return Err(Error::unsupported(format!(
                            "lvm: {segment_type} image '{sub_name}' has multiple segments"
                        )));
                    }
                    sets.push(sub_sets.remove(0));
                }
                segments.push(Segment {
                    start,
                    len,
                    kind: SegmentKind::Mirrors(sets),
                });
            }
            "raid5" | "raid6" => {
                let level = if segment_type == "raid5" { 5u8 } else { 6u8 };
                let parity_disks = if level == 5 { 1usize } else { 2usize };
                let count = parse_u64(seg, "device_count")?;
                let count_usize = usize::try_from(count)
                    .map_err(|_| Error::invalid("lvm: raid device_count is too large"))?;
                if count_usize <= parity_disks {
                    return Err(Error::invalid(format!(
                        "lvm: {segment_type} device_count {count} is too small"
                    )));
                }
                let data_disks = count_usize - parity_disks;
                let chunk_sectors = parse_u64(seg, "stripe_size").map_err(|_| {
                    Error::invalid(format!("lvm: {segment_type} segment has no stripe_size"))
                })?;
                if chunk_sectors == 0 || !chunk_sectors.is_power_of_two() {
                    return Err(Error::invalid(format!(
                        "lvm: invalid {segment_type} stripe_size {chunk_sectors}"
                    )));
                }
                let entries = array(seg, "raids").ok_or_else(|| {
                    Error::invalid(format!("lvm: {segment_type} segment has no raids array"))
                })?;
                let expected = count_usize
                    .checked_mul(2)
                    .ok_or_else(|| Error::invalid("lvm: raids array length overflows"))?;
                if entries.len() != expected {
                    return Err(Error::invalid(format!(
                        "lvm: device_count {count} does not match {} raids entries",
                        entries.len()
                    )));
                }
                if !len.is_multiple_of(data_disks as u64) {
                    return Err(Error::invalid(format!(
                        "lvm: {segment_type} segment length is not a multiple of {data_disks} data disks"
                    )));
                }
                let expected_member_len = len / data_disks as u64;
                let mut members = Vec::with_capacity(count_usize);
                for i in 0..count_usize {
                    let sub_name = &entries[i * 2 + 1];
                    let sub_entries = lv_block(vg_entries, sub_name).ok_or_else(|| {
                        Error::invalid(format!(
                            "lvm: {segment_type} references unknown logical volume '{sub_name}'"
                        ))
                    })?;
                    let sub_segments = parse_lv_segments(
                        sub_entries,
                        vg_entries,
                        extent_bytes,
                        pv_map,
                        pv_devices,
                        thin_pools,
                        depth + 1,
                    )?;
                    if sub_segments.len() != 1 {
                        return Err(Error::unsupported(format!(
                            "lvm: {segment_type} image '{sub_name}' must have a single segment"
                        )));
                    }
                    let sub = sub_segments.into_iter().next().expect("checked length");
                    if sub.start != 0 || sub.len != expected_member_len {
                        return Err(Error::unsupported(format!(
                            "lvm: {segment_type} image '{sub_name}' does not match the {segment_type} segment geometry"
                        )));
                    }
                    let SegmentKind::Mirrors(mut sets) = sub.kind else {
                        return Err(Error::unsupported(format!(
                            "lvm: nested RAID image '{sub_name}' is not supported"
                        )));
                    };
                    if sets.len() != 1 {
                        return Err(Error::unsupported(format!(
                            "lvm: {segment_type} image '{sub_name}' must be a linear or striped sub-LV"
                        )));
                    }
                    members.push(sets.remove(0));
                }
                let (layout, ddf_layout) = if level == 5 {
                    (2u8, false)
                } else {
                    (1u8, true)
                };
                segments.push(Segment {
                    start,
                    len,
                    kind: SegmentKind::Raid56 {
                        level,
                        layout,
                        ddf_layout,
                        chunk_sectors,
                        data_disks,
                        members,
                    },
                });
            }
            "thin" => {
                let pool_name = scalar(seg, "thin_pool")
                    .ok_or_else(|| Error::invalid("lvm: thin segment has no thin_pool"))?;
                let device_id = parse_u64(seg, "device_id")?;
                let pool = build_thin_pool(
                    pool_name,
                    vg_entries,
                    extent_bytes,
                    pv_map,
                    pv_devices,
                    thin_pools,
                    depth,
                )?;
                let mappings = pool.mappings_for(device_id)?;
                let root = *pool.mapping_roots.get(&device_id).ok_or_else(|| {
                    Error::invalid(format!(
                        "lvm: thin device id {device_id} is not in the pool metadata"
                    ))
                })?;
                let mapped_blocks = pool.device_mapped_blocks(device_id)?;
                let state = Arc::new(Mutex::new(ThinState {
                    pool: Arc::clone(&pool),
                    device_id,
                    root,
                    mappings,
                    mapped_blocks,
                }));
                segments.push(Segment {
                    start,
                    len,
                    kind: SegmentKind::Thin {
                        chunk_bytes: pool.chunk_bytes,
                        state,
                    },
                });
            }
            "thin-pool" => {
                return Err(Error::unsupported(
                    "lvm: a thin-pool LV cannot be opened directly; select a thin logical volume",
                ));
            }
            other => {
                return Err(Error::unsupported(format!(
                    "lvm: unsupported segment type '{other}' (only linear, striped, mirror, raid1, raid5/raid6 and thin LVs are supported)"
                )));
            }
        }
    }
    Ok(segments)
}

impl LvmDevice {
    /// Open a linear logical volume selected by `<vg>/<lv>` (or `<lv>` when
    /// unambiguous) from the provided physical volume devices.
    pub fn open(members: Vec<Arc<dyn BlockDevice>>, selector: &str) -> Result<Self> {
        if members.is_empty() {
            return Err(Error::invalid(
                "lvm: at least one physical volume device is required",
            ));
        }
        let selector = selector.trim();
        let (want_vg, want_lv) = match selector.split_once('/') {
            Some((vg, lv)) => (Some(vg.trim()), lv.trim()),
            None => (None, selector),
        };
        if want_lv.is_empty() || want_vg == Some("") {
            return Err(Error::invalid(
                "lvm: selector must be '<vg>/<lv>' or '<lv>'",
            ));
        }

        let mut pv_devices: HashMap<String, Arc<dyn BlockDevice>> = HashMap::new();
        let mut vgs: Vec<(String, Vec<(String, Value)>)> = Vec::new();
        for (index, dev) in members.iter().enumerate() {
            let pv = read_pv_header(&**dev, index)?;
            pv_devices
                .entry(pv.uuid.clone())
                .or_insert_with(|| dev.clone());
            if let Some(text) = read_metadata_text(&**dev, &pv, index)? {
                let root = MetadataParser::parse(&text)?;
                for (name, value) in root {
                    let Value::Block(entries) = value else {
                        continue;
                    };
                    if scalar(&entries, "extent_size").is_none() {
                        continue;
                    }
                    if !vgs.iter().any(|(existing, _)| existing == &name) {
                        vgs.push((name, entries));
                    }
                }
            }
        }
        if vgs.is_empty() {
            return Err(Error::invalid(
                "lvm: no volume group metadata found on the provided PVs",
            ));
        }

        let (vg_name, vg_entries) = if let Some(vg_name) = want_vg {
            vgs.iter()
                .find(|(name, _)| name == vg_name)
                .ok_or_else(|| {
                    let available: Vec<&str> = vgs.iter().map(|(n, _)| n.as_str()).collect();
                    Error::invalid(format!(
                        "lvm: volume group '{vg_name}' not found (available: {})",
                        available.join(", ")
                    ))
                })?
        } else {
            let mut matches = vgs
                .iter()
                .filter(|(_, entries)| lv_block(entries, want_lv).is_some());
            let first = matches.next().ok_or_else(|| {
                Error::invalid(format!("lvm: logical volume '{want_lv}' not found"))
            })?;
            if matches.next().is_some() {
                return Err(Error::invalid(format!(
                    "lvm: logical volume '{want_lv}' exists in multiple volume groups; use '<vg>/<lv>'"
                )));
            }
            first
        };
        let _ = vg_name;
        let extent_size = parse_u64(vg_entries, "extent_size")?;
        let extent_bytes = extent_size
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| Error::invalid("lvm: extent size overflows"))?;
        if extent_bytes == 0 {
            return Err(Error::invalid("lvm: zero extent size"));
        }

        let pvs_block = block(vg_entries, "physical_volumes").ok_or_else(|| {
            Error::invalid("lvm: volume group metadata has no physical_volumes block")
        })?;
        let mut pv_map: HashMap<String, PvEntry> = HashMap::new();
        for (pv_name, value) in pvs_block {
            let Value::Block(pv_entries) = value else {
                continue;
            };
            let id = scalar(pv_entries, "id")
                .ok_or_else(|| Error::invalid(format!("lvm: PV '{pv_name}' has no id")))?;
            let pe_start = parse_u64(pv_entries, "pe_start")?;
            let pe_count = scalar(pv_entries, "pe_count")
                .map(|value| {
                    value.parse::<u64>().map_err(|_| {
                        Error::invalid(format!(
                            "lvm: invalid pe_count '{value}' for PV '{pv_name}'"
                        ))
                    })
                })
                .transpose()?
                .unwrap_or(0);
            pv_map.insert(
                pv_name.clone(),
                PvEntry {
                    uuid: normalize_uuid(id),
                    pe_start,
                    pe_count,
                },
            );
        }

        let lv_entries = lv_block(vg_entries, want_lv).ok_or_else(|| {
            let available: Vec<&str> = block(vg_entries, "logical_volumes")
                .map(|lvs| lvs.iter().map(|(name, _)| name.as_str()).collect())
                .unwrap_or_default();
            Error::invalid(format!(
                "lvm: logical volume '{want_lv}' not found in volume group (available: {})",
                if available.is_empty() {
                    "none".to_string()
                } else {
                    available.join(", ")
                }
            ))
        })?;

        let mut thin_pools = HashMap::new();
        let mut segments = parse_lv_segments(
            lv_entries,
            vg_entries,
            extent_bytes,
            &pv_map,
            &pv_devices,
            &mut thin_pools,
            0,
        )?;
        if segments.is_empty() {
            return Err(Error::invalid(format!(
                "lvm: logical volume '{want_lv}' has no segments"
            )));
        }
        segments.sort_by_key(|segment| segment.start);
        let mut size = 0u64;
        for segment in &segments {
            if segment.start != size {
                return Err(Error::invalid(
                    "lvm: logical volume segments are not contiguous",
                ));
            }
            size = size
                .checked_add(segment.len)
                .ok_or_else(|| Error::invalid("lvm: logical volume size overflows"))?;
        }
        if size == 0 {
            return Err(Error::invalid("lvm: logical volume has zero size"));
        }
        let read_only = members.iter().any(|member| member.read_only())
            || segments.iter().any(|segment| segment.requires_read_only());
        Ok(Self {
            segments,
            members,
            size,
            read_only,
            io_lock: Mutex::new(()),
        })
    }

    fn segment_at(&self, offset: u64) -> Result<(&Segment, u64)> {
        let segment = self
            .segments
            .iter()
            .find(|segment| offset >= segment.start && offset < segment.start + segment.len)
            .ok_or_else(|| Error::invalid(format!("lvm: offset {offset} is outside the LV")))?;
        Ok((segment, offset - segment.start))
    }
}

impl BlockDevice for LvmDevice {
    fn size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.io_lock.lock().expect("lvm lock poisoned");
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            let (segment, within) = self.segment_at(pos)?;
            let n = ((segment.len - within).min((buf.len() - done) as u64)) as usize;
            segment.read_within(within, &mut buf[done..done + n])?;
            done += n;
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.io_lock.lock().expect("lvm lock poisoned");
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            let (segment, within) = self.segment_at(pos)?;
            let n = ((segment.len - within).min((buf.len() - done) as u64)) as usize;
            segment.write_within(within, &buf[done..done + n])?;
            done += n;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        for member in &self.members {
            member.flush()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::balanced_chunks;

    #[test]
    fn thin_btree_chunks_balance_without_underfull_tail() {
        for len in [0usize, 1, 251, 252, 253, 304, 504, 505, 1000] {
            let items: Vec<usize> = (0..len).collect();
            let chunks = balanced_chunks(&items, 252);
            assert_eq!(chunks.iter().map(|chunk| chunk.len()).sum::<usize>(), len);
            for chunk in &chunks {
                assert!(!chunk.is_empty());
                assert!(chunk.len() <= 252);
                if len > 252 {
                    assert!(chunk.len() >= 84, "len {len} chunk {}", chunk.len());
                }
            }
        }
    }
}
