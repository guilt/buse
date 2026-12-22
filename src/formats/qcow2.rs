//! QCOW2 disk image backend (v2/v3, uncompressed sparse clusters).
//!
//! Supported: standard uncompressed qcow2 images, including read-only backing
//! file chains (relative paths resolved from the image directory) and COW
//! writes. Refcount maintenance is implemented. Compressed clusters, internal
//! snapshots, external data files and internal encryption are rejected with a
//! clear error.

use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use crate::volumes::{be_u32, be_u64};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAGIC: &[u8; 4] = b"QFI\xfb";
const OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const COMPRESSED_FLAG: u64 = 1 << 62;
const COPIED_FLAG: u64 = 1 << 63;
const INCOMPAT_DIRTY: u64 = 1 << 0;
const INCOMPAT_CORRUPT: u64 = 1 << 1;
const INCOMPAT_DATA_FILE: u64 = 1 << 2;
const INCOMPAT_COMPRESSION: u64 = 1 << 3;
const INCOMPAT_EXTL2: u64 = 1 << 4;

#[derive(Debug)]
struct State {
    virtual_size: u64,
    cluster_size: u64,
    l1_table_offset: u64,
    l1: Vec<u64>,
    l2_entries: usize,
    refcount_table_offset: u64,
    refcount_table: Vec<u64>,
    refcount_bits: u32,
    refcount_block_entries: usize,
}

/// QCOW2 image exposed as a [`BlockDevice`].
pub struct Qcow2Backend {
    inner: Arc<dyn BlockDevice>,
    backing: Option<Box<dyn BlockDevice>>,
    read_only: bool,
    state: Mutex<State>,
}

impl State {
    fn l1_index(&self, cluster: u64) -> usize {
        (cluster as usize) / self.l2_entries
    }
    fn l2_index(&self, cluster: u64) -> usize {
        (cluster as usize) % self.l2_entries
    }
    fn refcount_width(&self) -> usize {
        (self.refcount_bits / 8) as usize
    }
}

impl Qcow2Backend {
    pub fn open(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        Self::open_depth(inner, 0)
    }

    pub(crate) fn open_depth(inner: Arc<dyn BlockDevice>, depth: usize) -> Result<Self> {
        if inner.size() < 72 {
            return Err(Error::invalid("qcow2: image is too small for a header"));
        }
        let mut header = [0u8; 104];
        let to_read = header.len().min(inner.size() as usize);
        inner.read_at(0, &mut header[..to_read])?;
        if &header[0..4] != MAGIC {
            return Err(Error::invalid("qcow2: missing QFI\\xfb magic"));
        }
        let version = be_u32(&header[4..8]);
        if version != 2 && version != 3 {
            return Err(Error::unsupported(format!(
                "qcow2: unsupported version {version} (expected 2 or 3)"
            )));
        }
        let backing_offset = be_u64(&header[8..16]);
        let backing_size = be_u32(&header[16..20]);
        if (backing_offset == 0) != (backing_size == 0) {
            return Err(Error::invalid("qcow2: incomplete backing file fields"));
        }
        let backing = if backing_size != 0 {
            if backing_size > 4096 {
                return Err(Error::invalid(format!(
                    "qcow2: backing file path is too long ({backing_size} bytes)"
                )));
            }
            let end = backing_offset
                .checked_add(u64::from(backing_size))
                .ok_or_else(|| Error::invalid("qcow2: backing file path offset overflows"))?;
            if end > inner.size() {
                return Err(Error::invalid(
                    "qcow2: backing file path extends beyond image",
                ));
            }
            let mut raw = vec![0u8; backing_size as usize];
            inner.read_at(backing_offset, &mut raw)?;
            while raw.last() == Some(&0) {
                raw.pop();
            }
            let name = String::from_utf8(raw)
                .map_err(|_| Error::invalid("qcow2: backing file path is not UTF-8"))?;
            if name.is_empty() {
                return Err(Error::invalid("qcow2: empty backing file path"));
            }
            let image_path = inner.path().ok_or_else(|| {
                Error::unsupported(
                    "qcow2: backing files require the image to be opened from a file path",
                )
            })?;
            let backing_path: PathBuf = if Path::new(&name).is_absolute() {
                PathBuf::from(&name)
            } else {
                image_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(&name)
            };
            Some(super::open_backing(&backing_path, depth + 1)?)
        } else {
            None
        };
        let cluster_bits = be_u32(&header[20..24]);
        if !(9..=21).contains(&cluster_bits) {
            return Err(Error::invalid(format!(
                "qcow2: invalid cluster_bits {cluster_bits}"
            )));
        }
        let cluster_size = 1u64 << cluster_bits;
        let virtual_size = be_u64(&header[24..32]);
        let crypt_method = be_u32(&header[32..36]);
        if crypt_method != 0 {
            return Err(Error::unsupported(
                "qcow2: internal encryption is not supported (use an enc@... wrapper)",
            ));
        }
        let l1_size = be_u32(&header[36..40]) as usize;
        let l1_table_offset = be_u64(&header[40..48]);
        let refcount_table_offset = be_u64(&header[48..56]);
        let refcount_table_clusters = be_u32(&header[56..60]) as u64;
        let nb_snapshots = be_u32(&header[60..64]);
        let snapshots_offset = be_u64(&header[64..72]);
        let (incompatible, refcount_order, header_length) = if version >= 3 {
            let incompatible = be_u64(&header[72..80]);
            let refcount_order = be_u32(&header[96..100]);
            let header_length = be_u32(&header[100..104]) as usize;
            (incompatible, refcount_order, header_length)
        } else {
            (0, 4, 72)
        };
        if incompatible
            & (INCOMPAT_DIRTY
                | INCOMPAT_CORRUPT
                | INCOMPAT_DATA_FILE
                | INCOMPAT_COMPRESSION
                | INCOMPAT_EXTL2)
            != 0
        {
            return Err(Error::unsupported(format!(
                "qcow2: unsupported incompatible feature bits {incompatible:#x}"
            )));
        }
        if header_length < 72 || header_length as u64 > cluster_size {
            return Err(Error::invalid(format!(
                "qcow2: invalid header length {header_length}"
            )));
        }
        if nb_snapshots != 0 || snapshots_offset != 0 {
            return Err(Error::unsupported(
                "qcow2: internal snapshots are not supported",
            ));
        }
        if !(3..=4).contains(&refcount_order) {
            return Err(Error::unsupported(format!(
                "qcow2: unsupported refcount_order {refcount_order} (refcount_bits must be 8, 16 or 32)"
            )));
        }
        let refcount_bits = 1u32 << refcount_order;
        let refcount_block_entries = (cluster_size as usize * 8) / refcount_bits as usize;
        if l1_size == 0 || l1_size > 1 << 24 || !cluster_size.is_multiple_of(8) {
            return Err(Error::invalid(format!(
                "qcow2: invalid L1 table size {l1_size}"
            )));
        }
        let l1_bytes = (l1_size as u64)
            .checked_mul(8)
            .ok_or_else(|| Error::invalid("qcow2: L1 table size overflows"))?;
        let l1_end = l1_table_offset
            .checked_add(l1_bytes)
            .ok_or_else(|| Error::invalid("qcow2: L1 table offset overflows"))?;
        if l1_end > inner.size() {
            return Err(Error::invalid("qcow2: L1 table extends beyond image"));
        }
        let mut raw_l1 = vec![0u8; l1_bytes as usize];
        inner.read_at(l1_table_offset, &mut raw_l1)?;
        let l1: Vec<u64> = raw_l1
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| be_u64(c))
            .collect();
        let table_bytes = refcount_table_clusters
            .checked_mul(cluster_size)
            .ok_or_else(|| Error::invalid("qcow2: refcount table size overflows"))?;
        if table_bytes == 0 || !table_bytes.is_multiple_of(8) {
            return Err(Error::invalid("qcow2: invalid refcount table size"));
        }
        let table_end = refcount_table_offset
            .checked_add(table_bytes)
            .ok_or_else(|| Error::invalid("qcow2: refcount table offset overflows"))?;
        if table_end > inner.size() {
            return Err(Error::invalid("qcow2: refcount table extends beyond image"));
        }
        let mut raw_rt = vec![0u8; table_bytes as usize];
        inner.read_at(refcount_table_offset, &mut raw_rt)?;
        let refcount_table: Vec<u64> = raw_rt
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| be_u64(c))
            .collect();
        let l2_entries = (cluster_size / 8) as usize;
        let max_virtual = (l1_size as u64)
            .checked_mul(l2_entries as u64)
            .and_then(|c| c.checked_mul(cluster_size))
            .unwrap_or(u64::MAX);
        if virtual_size > max_virtual {
            return Err(Error::invalid(
                "qcow2: virtual size exceeds L1 table coverage",
            ));
        }
        let read_only = inner.read_only();
        Ok(Self {
            inner,
            backing,
            read_only,
            state: Mutex::new(State {
                virtual_size,
                cluster_size,
                l1_table_offset,
                l1,
                l2_entries,
                refcount_table_offset,
                refcount_table,
                refcount_bits,
                refcount_block_entries,
            }),
        })
    }

    fn lookup(&self, state: &State, cluster: u64) -> Result<Option<u64>> {
        let l1_idx = state.l1_index(cluster);
        let Some(&l1_entry) = state.l1.get(l1_idx) else {
            return Ok(None);
        };
        let l2_offset = l1_entry & OFFSET_MASK;
        if l2_offset == 0 {
            return Ok(None);
        }
        let l2_idx = state.l2_index(cluster);
        let mut raw = [0u8; 8];
        let off = l2_offset + l2_idx as u64 * 8;
        if off + 8 > self.inner.size() {
            return Err(Error::invalid("qcow2: L2 entry offset out of range"));
        }
        self.inner.read_at(off, &mut raw)?;
        let entry = be_u64(&raw);
        if entry & COMPRESSED_FLAG != 0 {
            return Err(Error::unsupported(
                "qcow2: compressed clusters are not supported",
            ));
        }
        let data_offset = entry & OFFSET_MASK;
        if data_offset == 0 {
            Ok(None)
        } else {
            Ok(Some(data_offset))
        }
    }

    fn read_refcount(&self, state: &State, cluster: u64) -> Result<u32> {
        let table_idx = (cluster as usize) / state.refcount_block_entries;
        let Some(&entry) = state.refcount_table.get(table_idx) else {
            return Ok(0);
        };
        let block_offset = entry & OFFSET_MASK;
        if block_offset == 0 {
            return Ok(0);
        }
        let slot = (cluster as usize) % state.refcount_block_entries;
        let width = state.refcount_width();
        let mut raw = [0u8; 8];
        self.inner
            .read_at(block_offset + (slot * width) as u64, &mut raw[..width])?;
        Ok(read_be_uint(&raw[..width]))
    }

    fn write_refcount(&self, state: &State, cluster: u64, value: u32) -> Result<()> {
        let table_idx = (cluster as usize) / state.refcount_block_entries;
        let Some(&entry) = state.refcount_table.get(table_idx) else {
            return Err(Error::invalid("qcow2: refcount table too small"));
        };
        let block_offset = entry & OFFSET_MASK;
        if block_offset == 0 {
            return Err(Error::invalid("qcow2: missing refcount block"));
        }
        let slot = (cluster as usize) % state.refcount_block_entries;
        let width = state.refcount_width();
        let max = if width == 1 {
            u8::MAX as u32
        } else if width == 2 {
            u16::MAX as u32
        } else {
            u32::MAX
        };
        if value > max {
            return Err(Error::invalid("qcow2: refcount overflow"));
        }
        let bytes = (value as u64).to_be_bytes();
        self.inner
            .write_at(block_offset + (slot * width) as u64, &bytes[8 - width..])?;
        Ok(())
    }

    fn next_cluster_index(&self, state: &State) -> Result<u64> {
        let size = self.inner.size();
        let aligned = size.div_ceil(state.cluster_size) * state.cluster_size;
        Ok(aligned / state.cluster_size)
    }

    fn write_refcount_table_entry(
        &self,
        state: &mut State,
        table_idx: usize,
        value: u64,
    ) -> Result<()> {
        if table_idx >= state.refcount_table.len() {
            return Err(Error::invalid(
                "qcow2: refcount table capacity exceeded (image too large)",
            ));
        }
        state.refcount_table[table_idx] = value;
        let off = state.refcount_table_offset + table_idx as u64 * 8;
        self.inner.write_at(off, &value.to_be_bytes())?;
        Ok(())
    }

    fn alloc_cluster(&self, state: &mut State) -> Result<u64> {
        let mut idx = self.next_cluster_index(state)?;
        let table_idx = (idx as usize) / state.refcount_block_entries;
        let table_entry = state
            .refcount_table
            .get(table_idx)
            .copied()
            .ok_or_else(|| Error::invalid("qcow2: refcount table too small"))?;
        if table_entry & OFFSET_MASK == 0 {
            // Allocate a new refcount block first. Its own refcount lives in
            // that block, so we initialize the block in one shot.
            let rb_cluster = idx;
            let rb_offset = rb_cluster * state.cluster_size;
            let new_end = rb_offset
                .checked_add(state.cluster_size)
                .ok_or_else(|| Error::invalid("qcow2: image size overflows"))?;
            self.inner.resize(new_end)?;
            let mut block = vec![0u8; state.cluster_size as usize];
            let width = state.refcount_width();
            let slot = (rb_cluster as usize) % state.refcount_block_entries;
            let bytes = 1u32.to_be_bytes();
            block[slot * width..(slot + 1) * width].copy_from_slice(&bytes[8 - width..]);
            self.inner.write_at(rb_offset, &block)?;
            self.write_refcount_table_entry(state, table_idx, rb_offset)?;
            idx += 1;
            let next_table_idx = (idx as usize) / state.refcount_block_entries;
            if next_table_idx != table_idx {
                return Err(Error::unsupported(
                    "qcow2: image crossed a refcount-table boundary while growing",
                ));
            }
        }
        let offset = idx
            .checked_mul(state.cluster_size)
            .ok_or_else(|| Error::invalid("qcow2: image size overflows"))?;
        let new_end = offset
            .checked_add(state.cluster_size)
            .ok_or_else(|| Error::invalid("qcow2: image size overflows"))?;
        self.inner.resize(new_end)?;
        self.write_refcount(state, idx, 1)?;
        Ok(idx)
    }

    fn ensure_l2(&self, state: &mut State, cluster: u64) -> Result<u64> {
        let l1_idx = state.l1_index(cluster);
        if l1_idx >= state.l1.len() {
            return Err(Error::invalid("qcow2: cluster index beyond L1 table"));
        }
        let existing = state.l1[l1_idx] & OFFSET_MASK;
        if existing != 0 {
            return Ok(existing);
        }
        let l2_cluster = self.alloc_cluster(state)?;
        let l2_offset = l2_cluster * state.cluster_size;
        // resize() zero-fills the new cluster.
        state.l1[l1_idx] = l2_offset | COPIED_FLAG;
        let off = state.l1_table_offset + l1_idx as u64 * 8;
        self.inner
            .write_at(off, &(l2_offset | COPIED_FLAG).to_be_bytes())?;
        Ok(l2_offset)
    }

    fn set_l2_entry(&self, state: &State, cluster: u64, data_offset: u64) -> Result<()> {
        let l2_offset = state.l1[state.l1_index(cluster)] & OFFSET_MASK;
        let l2_idx = state.l2_index(cluster);
        let entry = data_offset | COPIED_FLAG;
        self.inner
            .write_at(l2_offset + l2_idx as u64 * 8, &entry.to_be_bytes())?;
        Ok(())
    }

    fn free_cluster(&self, state: &State, cluster: u64) -> Result<()> {
        let rc = self.read_refcount(state, cluster)?;
        if rc > 1 {
            self.write_refcount(state, cluster, rc - 1)?;
        } else if rc == 1 {
            self.write_refcount(state, cluster, 0)?;
        }
        Ok(())
    }

    fn read_virtual(&self, offset: u64, buf: &mut [u8], state: &State) -> Result<()> {
        let mut pos = offset;
        let mut out = buf;
        while !out.is_empty() {
            let cluster = pos / state.cluster_size;
            let in_cluster = pos % state.cluster_size;
            let n = ((state.cluster_size - in_cluster) as usize).min(out.len());
            match self.lookup(state, cluster)? {
                Some(data_offset) => {
                    let abs = data_offset + in_cluster;
                    if abs + n as u64 > self.inner.size() {
                        return Err(Error::invalid("qcow2: data cluster exceeds image size"));
                    }
                    self.inner.read_at(abs, &mut out[..n])?;
                }
                None => {
                    if let Some(backing) = &self.backing {
                        let avail = backing.size().saturating_sub(pos);
                        let take = (n as u64).min(avail) as usize;
                        if take > 0 {
                            backing.read_at(pos, &mut out[..take])?;
                        }
                        if take < n {
                            out[take..n].fill(0);
                        }
                    } else {
                        out[..n].fill(0);
                    }
                }
            }
            pos += n as u64;
            out = &mut out[n..];
        }
        Ok(())
    }

    fn write_virtual(&self, offset: u64, buf: &[u8], state: &mut State) -> Result<()> {
        let mut pos = offset;
        let mut input = buf;
        while !input.is_empty() {
            let cluster = pos / state.cluster_size;
            let in_cluster = pos % state.cluster_size;
            let n = ((state.cluster_size - in_cluster) as usize).min(input.len());
            let existing = self.lookup(state, cluster)?;
            let data_offset = match existing {
                Some(old_offset) => {
                    let old_cluster = old_offset / state.cluster_size;
                    let rc = self.read_refcount(state, old_cluster)?;
                    if rc > 1 {
                        // Shared cluster: copy-on-write.
                        let new_cluster = self.alloc_cluster(state)?;
                        let new_offset = new_cluster * state.cluster_size;
                        let mut copy = vec![0u8; state.cluster_size as usize];
                        self.inner.read_at(old_offset, &mut copy)?;
                        self.inner.write_at(new_offset, &copy)?;
                        self.free_cluster(state, old_cluster)?;
                        self.ensure_l2_for_set(state, cluster)?;
                        self.set_l2_entry(state, cluster, new_offset)?;
                        new_offset
                    } else {
                        old_offset
                    }
                }
                None => {
                    let new_cluster = self.alloc_cluster(state)?;
                    let new_offset = new_cluster * state.cluster_size;
                    if let Some(backing) = &self.backing {
                        // Preserve the inherited backing data for unwritten
                        // parts of the freshly allocated cluster.
                        let mut copy = vec![0u8; state.cluster_size as usize];
                        let virtual_cluster_start = cluster * state.cluster_size;
                        let avail = backing.size().saturating_sub(virtual_cluster_start);
                        let take = (state.cluster_size).min(avail) as usize;
                        if take > 0 {
                            backing.read_at(virtual_cluster_start, &mut copy[..take])?;
                        }
                        self.inner.write_at(new_offset, &copy)?;
                    }
                    self.ensure_l2_for_set(state, cluster)?;
                    self.set_l2_entry(state, cluster, new_offset)?;
                    new_offset
                }
            };
            self.inner.write_at(data_offset + in_cluster, &input[..n])?;
            pos += n as u64;
            input = &input[n..];
        }
        Ok(())
    }

    fn ensure_l2_for_set(&self, state: &mut State, cluster: u64) -> Result<()> {
        if state.l1[state.l1_index(cluster)] & OFFSET_MASK == 0 {
            self.ensure_l2(state, cluster)?;
        }
        Ok(())
    }
}

fn read_be_uint(bytes: &[u8]) -> u32 {
    let mut v = 0u32;
    for &b in bytes {
        v = (v << 8) | b as u32;
    }
    v
}

impl BlockDevice for Qcow2Backend {
    fn size(&self) -> u64 {
        self.state
            .lock()
            .expect("qcow2 state poisoned")
            .virtual_size
    }

    fn block_size(&self) -> u32 {
        512
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let guard = self.state.lock().expect("qcow2 state poisoned");
        check_bounds(guard.virtual_size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        self.read_virtual(offset, buf, &guard)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let mut guard = self.state.lock().expect("qcow2 state poisoned");
        check_bounds(guard.virtual_size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        self.write_virtual(offset, buf, &mut guard)
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let guard = self.state.lock().expect("qcow2 state poisoned");
        check_bounds(guard.virtual_size, offset, len)?;
        // Advisory: container clusters stay allocated.
        Ok(())
    }
}
