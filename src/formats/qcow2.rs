//! QCOW2 disk image backend (v2/v3).
//!
//! Supported: standard and deflate-compressed clusters, 1–64-bit refcounts,
//! read-only backing file chains (relative paths resolved from the image
//! directory), COW writes, and images with internal snapshots (the active L1
//! table is exposed and shared L2/data clusters are COW-preserved on write),
//! and external data files. Legacy internal AES-CBC encryption (QEMU's
//! `crypt_method = 1`, supplied via `qcow2@key:<key-spec>:<image>`) is
//! supported with the `crypto` feature.

use crate::backends::FileBackend;
use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use crate::volumes::{be_u16, be_u32, be_u64};
#[cfg(feature = "crypto")]
use atlas_fs_core::io::block::{BlockSource as AtlasBlockSource, BlockTarget as AtlasBlockTarget};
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

#[derive(Debug, Clone, Copy)]
enum ClusterMap {
    Unallocated,
    Zero(u64),
    Standard(u64),
    Compressed { offset: u64, csize: u64 },
}

/// Legacy qcow2 AES-CBC key transform: AES-128-CBC per 512-byte virtual
/// sector, with the plain64 IV (the virtual sector number as an 8-byte
/// little-endian value).
#[cfg(feature = "crypto")]
struct Qcow2CryptoAes {
    cipher: aes::Aes128,
}

#[cfg(feature = "crypto")]
enum Qcow2Crypto {
    Aes(Box<Qcow2CryptoAes>),
    Luks(Box<atlas_luks::source::Decrypted>),
}

#[cfg(feature = "crypto")]
impl Qcow2CryptoAes {
    fn new(key: &[u8]) -> Result<Self> {
        use aes::cipher::KeyInit;
        if key.is_empty() {
            return Err(Error::invalid("qcow2: empty AES key"));
        }
        let mut raw = [0u8; 16];
        let take = key.len().min(raw.len());
        raw[..take].copy_from_slice(&key[..take]);
        let cipher = aes::Aes128::new_from_slice(&raw)
            .map_err(|_| Error::invalid("qcow2: invalid AES key"))?;
        raw.fill(0);
        Ok(Self { cipher })
    }

    fn crypt_sector(&self, sector: u64, data: &mut [u8], encrypt: bool) {
        use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
        let mut previous = [0u8; 16];
        previous[..8].copy_from_slice(&sector.to_le_bytes());
        for chunk in data.as_chunks_mut::<16>().0 {
            let mut saved = [0u8; 16];
            if !encrypt {
                saved.copy_from_slice(chunk);
            }
            let bytes: &mut [u8] = chunk;
            if encrypt {
                let Ok(block) = <&mut aes::cipher::Block<aes::Aes128>>::try_from(bytes) else {
                    break;
                };
                for (byte, mask) in block.iter_mut().zip(&previous) {
                    *byte ^= *mask;
                }
                self.cipher.encrypt_block(block);
                previous.copy_from_slice(chunk);
            } else {
                let Ok(block) = <&mut aes::cipher::Block<aes::Aes128>>::try_from(bytes) else {
                    break;
                };
                self.cipher.decrypt_block(block);
                for (byte, mask) in block.iter_mut().zip(&previous) {
                    *byte ^= *mask;
                }
                previous = saved;
            }
        }
    }
}

/// QCOW2 image exposed as a [`BlockDevice`].
pub struct Qcow2Backend {
    inner: Arc<dyn BlockDevice>,
    backing: Option<Box<dyn BlockDevice>>,
    data_file: Option<Arc<dyn BlockDevice>>,
    #[cfg(feature = "crypto")]
    crypto: Option<Qcow2Crypto>,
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
}

impl Qcow2Backend {
    pub fn open(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        Self::open_depth(inner, 0)
    }

    /// Open a qcow2 image, optionally exposing an internal snapshot selected by
    /// its name (or numeric string id). Selecting a snapshot yields a read-only
    /// view of the snapshot's L1 table. `key` supplies the legacy AES key for
    /// `crypt_method = 1` images.
    pub fn open_selected(
        inner: Arc<dyn BlockDevice>,
        snapshot: Option<&str>,
        key: Option<&[u8]>,
    ) -> Result<Self> {
        Self::open_inner(inner, 0, snapshot, key)
    }

    pub(crate) fn open_depth(inner: Arc<dyn BlockDevice>, depth: usize) -> Result<Self> {
        Self::open_inner(inner, depth, None, None)
    }

    fn open_inner(
        inner: Arc<dyn BlockDevice>,
        depth: usize,
        snapshot: Option<&str>,
        key: Option<&[u8]>,
    ) -> Result<Self> {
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
        #[cfg(feature = "crypto")]
        let mut crypto: Option<Qcow2Crypto> = match crypt_method {
            0 => {
                if key.is_some() {
                    return Err(Error::invalid(
                        "qcow2: a key was provided but the image is not encrypted",
                    ));
                }
                None
            }
            1 => {
                let key = key.ok_or_else(|| {
                    Error::invalid(
                        "qcow2: AES-encrypted image requires a key (use qcow2@key:\"<key-spec>\":<image>)",
                    )
                })?;
                Some(Qcow2Crypto::Aes(Box::new(Qcow2CryptoAes::new(key)?)))
            }
            2 => {
                if key.is_none() {
                    return Err(Error::invalid(
                        "qcow2: LUKS-encrypted image requires a key (use qcow2@key:\"<key-spec>\":<image>)",
                    ));
                }
                None
            }
            other => {
                return Err(Error::unsupported(format!(
                    "qcow2: encryption method {other} is not supported (only AES and LUKS are supported)"
                )));
            }
        };
        #[cfg(not(feature = "crypto"))]
        {
            match crypt_method {
                0 => {
                    if key.is_some() {
                        return Err(Error::invalid(
                            "qcow2: a key was provided but the image is not encrypted",
                        ));
                    }
                }
                1 => {
                    return Err(Error::unsupported(
                        "qcow2: AES-encrypted images require the 'crypto' feature",
                    ));
                }
                2 => {
                    return Err(Error::unsupported(
                        "qcow2: LUKS-encrypted images require the 'crypto' feature",
                    ));
                }
                other => {
                    return Err(Error::unsupported(format!(
                        "qcow2: encryption method {other} is not supported (only AES and LUKS are supported)"
                    )));
                }
            }
        }
        let mut l1_size = be_u32(&header[36..40]) as usize;
        let mut l1_table_offset = be_u64(&header[40..48]);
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
            & (INCOMPAT_DIRTY | INCOMPAT_CORRUPT | INCOMPAT_COMPRESSION | INCOMPAT_EXTL2)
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
        if (nb_snapshots == 0) != (snapshots_offset == 0) {
            return Err(Error::invalid("qcow2: inconsistent snapshot table fields"));
        }
        let mut selected_snapshot = false;
        if let Some(wanted) = snapshot {
            if nb_snapshots == 0 {
                return Err(Error::invalid(format!(
                    "qcow2: snapshot '{wanted}' requested but the image has no internal snapshots"
                )));
            }
            let mut entry_offset = snapshots_offset;
            let mut found: Option<(u64, usize)> = None;
            for _ in 0..nb_snapshots {
                let header_end = entry_offset
                    .checked_add(40)
                    .ok_or_else(|| Error::invalid("qcow2: snapshot table entry overflows"))?;
                if header_end > inner.size() {
                    return Err(Error::invalid("qcow2: snapshot table extends beyond image"));
                }
                let mut raw = [0u8; 40];
                inner.read_at(entry_offset, &mut raw)?;
                let snap_l1_offset = be_u64(&raw[0..8]);
                let snap_l1_size = be_u32(&raw[8..12]) as usize;
                let id_size = be_u16(&raw[12..14]) as usize;
                let name_size = be_u16(&raw[14..16]) as usize;
                let extra_size = be_u32(&raw[36..40]) as usize;
                let strings_len = id_size
                    .checked_add(name_size)
                    .ok_or_else(|| Error::invalid("qcow2: snapshot strings overflow"))?;
                let data_len = 40usize
                    .checked_add(extra_size)
                    .and_then(|n| n.checked_add(strings_len))
                    .ok_or_else(|| Error::invalid("qcow2: snapshot table entry overflows"))?;
                let padded = (data_len as u64)
                    .checked_add(7)
                    .map(|n| n & !7)
                    .ok_or_else(|| Error::invalid("qcow2: snapshot table entry overflows"))?;
                let next = entry_offset
                    .checked_add(padded)
                    .ok_or_else(|| Error::invalid("qcow2: snapshot table entry overflows"))?;
                if next > inner.size() {
                    return Err(Error::invalid("qcow2: snapshot table extends beyond image"));
                }
                let mut strings = vec![0u8; extra_size + strings_len];
                if !strings.is_empty() {
                    inner.read_at(entry_offset + 40, &mut strings)?;
                }
                let id = String::from_utf8(strings[extra_size..extra_size + id_size].to_vec())
                    .map_err(|_| Error::invalid("qcow2: snapshot id is not UTF-8"))?;
                let name = String::from_utf8(
                    strings[extra_size + id_size..extra_size + id_size + name_size].to_vec(),
                )
                .map_err(|_| Error::invalid("qcow2: snapshot name is not UTF-8"))?;
                if name == wanted || id == wanted {
                    found = Some((snap_l1_offset, snap_l1_size));
                    break;
                }
                entry_offset = next;
            }
            let (snap_l1_offset, snap_l1_size) = found
                .ok_or_else(|| Error::invalid(format!("qcow2: snapshot '{wanted}' not found")))?;
            l1_table_offset = snap_l1_offset;
            l1_size = snap_l1_size;
            selected_snapshot = true;
        }
        // Parse header extensions (notably the external data file name and
        // the embedded LUKS/FDE header pointer).
        let mut data_file_name: Option<String> = None;
        let mut fde_pointer: Option<(u64, u64)> = None;
        let ext_end = cluster_size.min(inner.size());
        if (header_length as u64) < ext_end {
            let ext_len = (ext_end - header_length as u64) as usize;
            let mut ext = vec![0u8; ext_len];
            inner.read_at(header_length as u64, &mut ext)?;
            let mut pos = 0usize;
            while pos + 8 <= ext.len() {
                let typ = be_u32(&ext[pos..pos + 4]);
                let len = be_u32(&ext[pos + 4..pos + 8]) as usize;
                let start = pos + 8;
                let end = start
                    .checked_add(len)
                    .ok_or_else(|| Error::invalid("qcow2: header extension overflows"))?;
                if end > ext.len() {
                    return Err(Error::invalid(
                        "qcow2: header extension extends beyond first cluster",
                    ));
                }
                if typ == 0 {
                    break;
                }
                if typ == 0x0537_be77 {
                    if len != 16 {
                        return Err(Error::invalid("qcow2: invalid encryption header pointer"));
                    }
                    let offset = be_u64(&ext[start..start + 8]);
                    let length = be_u64(&ext[start + 8..start + 16]);
                    fde_pointer = Some((offset, length));
                }
                if typ == 0x4441_5441 {
                    let mut raw = ext[start..end].to_vec();
                    while raw.last() == Some(&0) {
                        raw.pop();
                    }
                    let name = String::from_utf8(raw).map_err(|_| {
                        Error::invalid("qcow2: external data file name is not UTF-8")
                    })?;
                    if name.is_empty() {
                        return Err(Error::invalid("qcow2: empty external data file name"));
                    }
                    data_file_name = Some(name);
                }
                let padded = start
                    .checked_add((len + 7) & !7)
                    .ok_or_else(|| Error::invalid("qcow2: header extension padding overflows"))?;
                if padded > ext.len() {
                    return Err(Error::invalid(
                        "qcow2: header extension padding extends beyond first cluster",
                    ));
                }
                pos = padded;
            }
        }
        let external_data = incompatible & INCOMPAT_DATA_FILE != 0;
        let data_file = if external_data {
            if nb_snapshots != 0 {
                return Err(Error::unsupported(
                    "qcow2: internal snapshots with an external data file are not supported",
                ));
            }
            let name = data_file_name
                .ok_or_else(|| Error::invalid("qcow2: missing external data file name"))?;
            let image_path = inner.path().ok_or_else(|| {
                Error::unsupported(
                    "qcow2: external data files require the image to be opened from a file path",
                )
            })?;
            let cleaned = if cfg!(windows) {
                name.clone()
            } else {
                name.replace('\\', "/")
            };
            let data_path: PathBuf = if Path::new(&cleaned).is_absolute() {
                PathBuf::from(&cleaned)
            } else {
                image_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(&cleaned)
            };
            let file = FileBackend::open(&data_path, inner.read_only())?;
            if file.size() < virtual_size {
                return Err(Error::invalid(format!(
                    "qcow2: external data file {} is smaller than the virtual disk",
                    data_path.display()
                )));
            }
            Some(Arc::new(file) as Arc<dyn BlockDevice>)
        } else {
            None
        };
        if refcount_order > 6 {
            return Err(Error::unsupported(format!(
                "qcow2: unsupported refcount_order {refcount_order} (refcount_bits must be 1..=64)"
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
        let read_only = inner.read_only() || selected_snapshot;
        #[cfg(feature = "crypto")]
        if crypt_method == 2 {
            if external_data {
                return Err(Error::unsupported(
                    "qcow2: LUKS encryption with an external data file is not supported",
                ));
            }
            let (header_offset, header_length) = fde_pointer
                .ok_or_else(|| Error::invalid("qcow2: missing LUKS encryption header pointer"))?;
            if header_offset == 0
                || !header_offset.is_multiple_of(cluster_size)
                || header_length == 0
                || header_offset
                    .checked_add(header_length)
                    .is_none_or(|end| end > inner.size())
            {
                return Err(Error::invalid(
                    "qcow2: invalid LUKS encryption header pointer",
                ));
            }
            let key = key.ok_or_else(|| Error::invalid("qcow2: missing LUKS key"))?;
            let payload = crate::volumes::open_embedded_luks_payload(
                Arc::clone(&inner),
                header_offset,
                header_length,
                key,
                !read_only,
            )?;
            crypto = Some(Qcow2Crypto::Luks(Box::new(payload)));
        }
        #[cfg(not(feature = "crypto"))]
        let _ = fde_pointer;
        Ok(Self {
            inner,
            backing,
            data_file,
            #[cfg(feature = "crypto")]
            crypto,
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

    fn lookup(&self, state: &State, cluster: u64) -> Result<ClusterMap> {
        let l1_idx = state.l1_index(cluster);
        let Some(&l1_entry) = state.l1.get(l1_idx) else {
            return Ok(ClusterMap::Unallocated);
        };
        let l2_offset = l1_entry & OFFSET_MASK;
        if l2_offset == 0 {
            return Ok(ClusterMap::Unallocated);
        }
        let l2_idx = state.l2_index(cluster);
        let mut raw = [0u8; 8];
        let off = l2_offset + l2_idx as u64 * 8;
        if off + 8 > self.inner.size() {
            return Err(Error::invalid("qcow2: L2 entry offset out of range"));
        }
        self.inner.read_at(off, &mut raw)?;
        let entry = be_u64(&raw);
        if self.data_file.is_some() {
            if entry & COMPRESSED_FLAG != 0 {
                return Err(Error::unsupported(
                    "qcow2: compressed clusters with an external data file are not supported",
                ));
            }
            let data_offset = entry & OFFSET_MASK;
            if entry & 1 != 0 {
                return Ok(ClusterMap::Zero(data_offset));
            }
            if entry & COPIED_FLAG != 0 || data_offset != 0 {
                return Ok(ClusterMap::Standard(data_offset));
            }
            return Ok(ClusterMap::Unallocated);
        }
        if entry & COMPRESSED_FLAG != 0 {
            let cluster_bits = state.cluster_size.trailing_zeros();
            if !(8..=62).contains(&cluster_bits) {
                return Err(Error::invalid(
                    "qcow2: invalid cluster size for compressed cluster",
                ));
            }
            let csize_bits = cluster_bits - 8;
            let csize_shift = 62 - csize_bits;
            let offset_mask = (1u64 << csize_shift) - 1;
            let offset = entry & offset_mask;
            let nb_sectors = ((entry >> csize_shift) & ((1u64 << csize_bits) - 1)) + 1;
            let csize = nb_sectors * 512 - (offset & 511);
            return Ok(ClusterMap::Compressed { offset, csize });
        }
        let data_offset = entry & OFFSET_MASK;
        if entry & 1 != 0 {
            return Ok(ClusterMap::Zero(data_offset));
        }
        if data_offset == 0 {
            Ok(ClusterMap::Unallocated)
        } else {
            Ok(ClusterMap::Standard(data_offset))
        }
    }

    fn read_compressed_cluster(&self, state: &State, offset: u64, csize: u64) -> Result<Vec<u8>> {
        if csize == 0 {
            return Err(Error::invalid("qcow2: empty compressed cluster"));
        }
        let end = offset
            .checked_add(csize)
            .ok_or_else(|| Error::invalid("qcow2: compressed cluster offset overflows"))?;
        if end > self.inner.size() {
            return Err(Error::invalid(
                "qcow2: compressed cluster data exceeds image size",
            ));
        }
        let mut raw = vec![0u8; csize as usize];
        self.inner.read_at(offset, &mut raw)?;
        let cluster_size = state.cluster_size as usize;
        let data = super::deflate::inflate_raw(&raw, cluster_size)?;
        if data.len() != cluster_size {
            return Err(Error::invalid(
                "qcow2: compressed cluster did not decompress to a full cluster",
            ));
        }
        Ok(data)
    }

    fn read_refcount(&self, state: &State, cluster: u64) -> Result<u64> {
        let table_idx = (cluster as usize) / state.refcount_block_entries;
        let Some(&entry) = state.refcount_table.get(table_idx) else {
            return Ok(0);
        };
        let block_offset = entry & OFFSET_MASK;
        if block_offset == 0 {
            return Ok(0);
        }
        let slot = (cluster as usize) % state.refcount_block_entries;
        let bits = state.refcount_bits;
        if bits < 8 {
            let bit_offset = slot * bits as usize;
            let mut raw = [0u8; 1];
            self.inner
                .read_at(block_offset + (bit_offset / 8) as u64, &mut raw)?;
            let shift = bit_offset % 8;
            let mask = (1u64 << bits) - 1;
            Ok((u64::from(raw[0]) >> shift) & mask)
        } else {
            let width = (bits / 8) as usize;
            let mut raw = [0u8; 8];
            self.inner
                .read_at(block_offset + (slot * width) as u64, &mut raw[..width])?;
            Ok(read_be_uint(&raw[..width]))
        }
    }

    fn write_refcount(&self, state: &State, cluster: u64, value: u64) -> Result<()> {
        let table_idx = (cluster as usize) / state.refcount_block_entries;
        let Some(&entry) = state.refcount_table.get(table_idx) else {
            return Err(Error::invalid("qcow2: refcount table too small"));
        };
        let block_offset = entry & OFFSET_MASK;
        if block_offset == 0 {
            return Err(Error::invalid("qcow2: missing refcount block"));
        }
        let slot = (cluster as usize) % state.refcount_block_entries;
        let bits = state.refcount_bits;
        let max = if bits == 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        if value > max {
            return Err(Error::invalid("qcow2: refcount overflow"));
        }
        if bits < 8 {
            let bit_offset = slot * bits as usize;
            let off = block_offset + (bit_offset / 8) as u64;
            let mut raw = [0u8; 1];
            self.inner.read_at(off, &mut raw)?;
            let shift = bit_offset % 8;
            let mask = ((1u16 << bits) - 1) as u8;
            raw[0] = (raw[0] & !(mask << shift)) | ((value as u8) << shift);
            self.inner.write_at(off, &raw)?;
        } else {
            let width = (bits / 8) as usize;
            let bytes = value.to_be_bytes();
            self.inner
                .write_at(block_offset + (slot * width) as u64, &bytes[8 - width..])?;
        }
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
            let slot = (rb_cluster as usize) % state.refcount_block_entries;
            set_refcount_in_buffer(&mut block, slot, state.refcount_bits, 1);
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

    fn is_encrypted(&self) -> bool {
        #[cfg(feature = "crypto")]
        {
            self.crypto.is_some()
        }
        #[cfg(not(feature = "crypto"))]
        {
            false
        }
    }

    #[cfg(feature = "crypto")]
    fn crypt_sectors(&self, first_sector: u64, buf: &mut [u8], encrypt: bool) -> Result<()> {
        if let Some(Qcow2Crypto::Aes(crypto)) = &self.crypto {
            if !buf.len().is_multiple_of(512) {
                return Err(Error::invalid(
                    "qcow2: encrypted range is not 512-byte aligned",
                ));
            }
            for (index, sector) in buf.as_chunks_mut::<512>().0.iter_mut().enumerate() {
                crypto.crypt_sector(first_sector + index as u64, sector, encrypt);
            }
        }
        Ok(())
    }

    fn read_storage(
        &self,
        external: bool,
        storage_offset: u64,
        virtual_offset: u64,
        out: &mut [u8],
    ) -> Result<()> {
        let _ = virtual_offset;
        let dev: &dyn BlockDevice = match (&self.data_file, external) {
            (Some(data_file), true) => &**data_file,
            _ => &*self.inner,
        };
        if out.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "crypto")]
        if let Some(crypto) = &self.crypto {
            if let Qcow2Crypto::Luks(payload) = crypto {
                if external {
                    return Err(Error::unsupported(
                        "qcow2: LUKS encryption with an external data file is not supported",
                    ));
                }
                return payload
                    .read_at(storage_offset, out)
                    .map_err(|e| Error::invalid(format!("qcow2: LUKS: {e}")));
            }
            let delta = (virtual_offset % 512) as usize;
            let start_virtual = virtual_offset - delta as u64;
            let end_virtual = virtual_offset
                .checked_add(out.len() as u64)
                .and_then(|end| end.checked_add(511))
                .map(|end| end & !511)
                .ok_or_else(|| Error::invalid("qcow2: encrypted read range overflows"))?;
            let len = usize::try_from(end_virtual - start_virtual)
                .map_err(|_| Error::invalid("qcow2: encrypted read range is too large"))?;
            let storage_start = storage_offset
                .checked_sub(delta as u64)
                .ok_or_else(|| Error::invalid("qcow2: encrypted read offset underflows"))?;
            let mut tmp = vec![0u8; len];
            dev.read_at(storage_start, &mut tmp)?;
            self.crypt_sectors(start_virtual / 512, &mut tmp, false)?;
            out.copy_from_slice(&tmp[delta..delta + out.len()]);
            return Ok(());
        }
        dev.read_at(storage_offset, out)
    }

    fn write_storage(
        &self,
        external: bool,
        storage_offset: u64,
        virtual_offset: u64,
        input: &[u8],
    ) -> Result<()> {
        let _ = virtual_offset;
        let dev: &dyn BlockDevice = match (&self.data_file, external) {
            (Some(data_file), true) => &**data_file,
            _ => &*self.inner,
        };
        if input.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "crypto")]
        if let Some(crypto) = &self.crypto {
            if let Qcow2Crypto::Luks(payload) = crypto {
                if external {
                    return Err(Error::unsupported(
                        "qcow2: LUKS encryption with an external data file is not supported",
                    ));
                }
                return payload
                    .write_at(storage_offset, input)
                    .map_err(|e| Error::invalid(format!("qcow2: LUKS: {e}")));
            }
            let delta = (virtual_offset % 512) as usize;
            let start_virtual = virtual_offset - delta as u64;
            let end_virtual = virtual_offset
                .checked_add(input.len() as u64)
                .and_then(|end| end.checked_add(511))
                .map(|end| end & !511)
                .ok_or_else(|| Error::invalid("qcow2: encrypted write range overflows"))?;
            let len = usize::try_from(end_virtual - start_virtual)
                .map_err(|_| Error::invalid("qcow2: encrypted write range is too large"))?;
            let storage_start = storage_offset
                .checked_sub(delta as u64)
                .ok_or_else(|| Error::invalid("qcow2: encrypted write offset underflows"))?;
            let mut tmp = if delta == 0 && input.len() == len {
                input.to_vec()
            } else {
                let mut tmp = vec![0u8; len];
                dev.read_at(storage_start, &mut tmp)?;
                self.crypt_sectors(start_virtual / 512, &mut tmp, false)?;
                tmp[delta..delta + input.len()].copy_from_slice(input);
                tmp
            };
            self.crypt_sectors(start_virtual / 512, &mut tmp, true)?;
            dev.write_at(storage_start, &tmp)?;
            return Ok(());
        }
        dev.write_at(storage_offset, input)
    }

    fn read_virtual(&self, offset: u64, buf: &mut [u8], state: &State) -> Result<()> {
        let mut pos = offset;
        let mut out = buf;
        while !out.is_empty() {
            let cluster = pos / state.cluster_size;
            let in_cluster = pos % state.cluster_size;
            let n = ((state.cluster_size - in_cluster) as usize).min(out.len());
            match self.lookup(state, cluster)? {
                ClusterMap::Standard(data_offset) => {
                    let abs = data_offset + in_cluster;
                    if let Some(data_file) = &self.data_file {
                        if abs + n as u64 > data_file.size() {
                            return Err(Error::invalid(
                                "qcow2: data cluster exceeds external data file size",
                            ));
                        }
                        self.read_storage(true, abs, pos, &mut out[..n])?;
                    } else {
                        if abs + n as u64 > self.inner.size() {
                            return Err(Error::invalid("qcow2: data cluster exceeds image size"));
                        }
                        self.read_storage(false, abs, pos, &mut out[..n])?;
                    }
                }
                ClusterMap::Compressed { offset, csize } => {
                    let data = self.read_compressed_cluster(state, offset, csize)?;
                    let start = in_cluster as usize;
                    out[..n].copy_from_slice(&data[start..start + n]);
                }
                ClusterMap::Zero(_) => out[..n].fill(0),
                ClusterMap::Unallocated => {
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

    fn free_compressed(&self, state: &State, offset: u64, csize: u64) -> Result<()> {
        let start = offset / state.cluster_size;
        let end = (offset + csize - 1) / state.cluster_size;
        for cluster in start..=end {
            self.free_cluster(state, cluster)?;
        }
        Ok(())
    }

    fn ensure_l2_writable(&self, state: &mut State, cluster: u64) -> Result<()> {
        let l1_idx = state.l1_index(cluster);
        let entry = state.l1[l1_idx];
        let l2_offset = entry & OFFSET_MASK;
        if l2_offset == 0 {
            self.ensure_l2(state, cluster)?;
            return Ok(());
        }
        let l2_cluster = l2_offset / state.cluster_size;
        let rc = self.read_refcount(state, l2_cluster)?;
        if rc <= 1 {
            return Ok(());
        }
        let new_cluster = self.alloc_cluster(state)?;
        let new_offset = new_cluster * state.cluster_size;
        let mut table = vec![0u8; state.cluster_size as usize];
        self.inner.read_at(l2_offset, &mut table)?;
        self.inner.write_at(new_offset, &table)?;
        let new_entry = new_offset | COPIED_FLAG;
        state.l1[l1_idx] = new_entry;
        self.inner.write_at(
            state.l1_table_offset + l1_idx as u64 * 8,
            &new_entry.to_be_bytes(),
        )?;
        self.free_cluster(state, l2_cluster)?;
        Ok(())
    }

    fn write_virtual(&self, offset: u64, buf: &[u8], state: &mut State) -> Result<()> {
        let mut pos = offset;
        let mut input = buf;
        while !input.is_empty() {
            let cluster = pos / state.cluster_size;
            let in_cluster = pos % state.cluster_size;
            let cluster_virtual = cluster * state.cluster_size;
            let n = ((state.cluster_size - in_cluster) as usize).min(input.len());
            let existing = self.lookup(state, cluster)?;
            let external = self.data_file.is_some();
            let data_offset = match existing {
                ClusterMap::Standard(old_offset) => {
                    if external {
                        old_offset
                    } else {
                        let old_cluster = old_offset / state.cluster_size;
                        let rc = self.read_refcount(state, old_cluster)?;
                        if rc > 1 {
                            // Shared cluster: copy-on-write. For encrypted
                            // images the data is re-encrypted for the new
                            // physical offset when the cipher uses physical IVs.
                            let new_cluster = self.alloc_cluster(state)?;
                            let new_offset = new_cluster * state.cluster_size;
                            let mut copy = vec![0u8; state.cluster_size as usize];
                            if self.is_encrypted() {
                                self.read_storage(false, old_offset, cluster_virtual, &mut copy)?;
                                self.write_storage(false, new_offset, cluster_virtual, &copy)?;
                            } else {
                                self.inner.read_at(old_offset, &mut copy)?;
                                self.inner.write_at(new_offset, &copy)?;
                            }
                            self.free_cluster(state, old_cluster)?;
                            self.ensure_l2_writable(state, cluster)?;
                            self.set_l2_entry(state, cluster, new_offset)?;
                            new_offset
                        } else {
                            old_offset
                        }
                    }
                }
                ClusterMap::Compressed {
                    offset: old_offset,
                    csize,
                } => {
                    let data = self.read_compressed_cluster(state, old_offset, csize)?;
                    let new_cluster = self.alloc_cluster(state)?;
                    let new_offset = new_cluster * state.cluster_size;
                    self.write_storage(false, new_offset, cluster_virtual, &data)?;
                    self.ensure_l2_writable(state, cluster)?;
                    self.set_l2_entry(state, cluster, new_offset)?;
                    self.free_compressed(state, old_offset, csize)?;
                    new_offset
                }
                ClusterMap::Zero(old_offset) => {
                    if external {
                        let guest_offset = cluster * state.cluster_size;
                        let zeros = vec![0u8; state.cluster_size as usize];
                        self.write_storage(true, guest_offset, guest_offset, &zeros)?;
                        self.ensure_l2_writable(state, cluster)?;
                        self.set_l2_entry(state, cluster, guest_offset)?;
                        guest_offset
                    } else {
                        let new_cluster = self.alloc_cluster(state)?;
                        let new_offset = new_cluster * state.cluster_size;
                        let zeros = vec![0u8; state.cluster_size as usize];
                        self.write_storage(false, new_offset, cluster_virtual, &zeros)?;
                        self.ensure_l2_writable(state, cluster)?;
                        self.set_l2_entry(state, cluster, new_offset)?;
                        if old_offset != 0 {
                            self.free_cluster(state, old_offset / state.cluster_size)?;
                        }
                        new_offset
                    }
                }
                ClusterMap::Unallocated => {
                    if external {
                        let guest_offset = cluster * state.cluster_size;
                        let zeros = vec![0u8; state.cluster_size as usize];
                        self.write_storage(true, guest_offset, guest_offset, &zeros)?;
                        self.ensure_l2_writable(state, cluster)?;
                        self.set_l2_entry(state, cluster, guest_offset)?;
                        guest_offset
                    } else {
                        let new_cluster = self.alloc_cluster(state)?;
                        let new_offset = new_cluster * state.cluster_size;
                        let mut copy = vec![0u8; state.cluster_size as usize];
                        if let Some(backing) = &self.backing {
                            // Preserve the inherited backing data for unwritten
                            // parts of the freshly allocated cluster.
                            let avail = backing.size().saturating_sub(cluster_virtual);
                            let take = (state.cluster_size).min(avail) as usize;
                            if take > 0 {
                                backing.read_at(cluster_virtual, &mut copy[..take])?;
                            }
                        }
                        self.write_storage(false, new_offset, cluster_virtual, &copy)?;
                        self.ensure_l2_writable(state, cluster)?;
                        self.set_l2_entry(state, cluster, new_offset)?;
                        new_offset
                    }
                }
            };
            self.write_storage(
                self.data_file.is_some(),
                data_offset + in_cluster,
                pos,
                &input[..n],
            )?;
            pos += n as u64;
            input = &input[n..];
        }
        Ok(())
    }
}

fn read_be_uint(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in bytes {
        v = (v << 8) | u64::from(b);
    }
    v
}

fn set_refcount_in_buffer(block: &mut [u8], slot: usize, bits: u32, value: u64) {
    if bits < 8 {
        let bit_offset = slot * bits as usize;
        let byte_idx = bit_offset / 8;
        let shift = bit_offset % 8;
        let mask = ((1u16 << bits) - 1) as u8;
        block[byte_idx] = (block[byte_idx] & !(mask << shift)) | ((value as u8) << shift);
    } else {
        let width = (bits / 8) as usize;
        let bytes = value.to_be_bytes();
        let at = slot * width;
        block[at..at + width].copy_from_slice(&bytes[8 - width..]);
    }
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
        if let Some(data_file) = &self.data_file {
            data_file.flush()?;
        }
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
