//! Unlock helpers for LUKS, BitLocker and Apple CoreStorage/FileVault volumes.
//!
//! The heavy lifting is provided by the pure-Rust `atlas-luks`,
//! `atlas-bitlocker` and `atlas-corestorage` crates (enabled with the `crypto`
//! feature). This module adapts a [`BlockDevice`] to their positional
//! `BlockSource`/`BlockTarget` traits and exposes the unlocked payload as a
//! regular [`BlockDevice`], read-only or writable depending on the request and
//! on what the on-disk format permits.

use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use atlas_fs_core::error::{Error as AtlasError, IoContext};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use std::io;
use std::sync::Arc;

pub(crate) struct DeviceIo {
    dev: Arc<dyn BlockDevice>,
}

impl DeviceIo {
    pub(crate) fn new(dev: Arc<dyn BlockDevice>) -> Self {
        Self { dev }
    }
}

impl BlockSource for DeviceIo {
    fn len(&self) -> u64 {
        self.dev.size()
    }

    fn sector_size(&self) -> u32 {
        self.dev.block_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> atlas_fs_core::error::Result<()> {
        self.dev.read_at(offset, buf).map_err(|e| {
            AtlasError::io(
                IoContext::Read {
                    offset,
                    len: buf.len() as u64,
                },
                io::Error::other(e.to_string()),
            )
        })
    }
}

impl BlockTarget for DeviceIo {
    fn write_at(&self, offset: u64, buf: &[u8]) -> atlas_fs_core::error::Result<()> {
        self.dev.write_at(offset, buf).map_err(|e| {
            AtlasError::io(
                IoContext::Write {
                    offset,
                    len: buf.len() as u64,
                },
                io::Error::other(e.to_string()),
            )
        })
    }

    fn flush(&self) -> atlas_fs_core::error::Result<()> {
        self.dev.flush().map_err(|e| {
            AtlasError::io(
                IoContext::Write { offset: 0, len: 0 },
                io::Error::other(e.to_string()),
            )
        })
    }
}

enum AtlasKind {
    ReadOnly(Arc<dyn BlockSource>),
    Writable(Arc<dyn BlockTarget>),
}

struct AtlasVolume {
    kind: AtlasKind,
    name: &'static str,
}

impl AtlasVolume {
    fn read_only(source: Arc<dyn BlockSource>, name: &'static str) -> Self {
        Self {
            kind: AtlasKind::ReadOnly(source),
            name,
        }
    }

    fn writable(target: Arc<dyn BlockTarget>, name: &'static str) -> Self {
        Self {
            kind: AtlasKind::Writable(target),
            name,
        }
    }
}

fn map_atlas(name: &str, err: AtlasError) -> Error {
    match err {
        AtlasError::Unsupported(what) => Error::unsupported(format!("{name}: {what}")),
        AtlasError::WrongPassword => Error::invalid(format!("{name}: wrong password or key")),
        AtlasError::ReadOnly { reason } => Error::invalid(format!("{name}: read-only: {reason}")),
        other => Error::invalid(format!("{name}: {other}")),
    }
}

fn is_read_only(err: &AtlasError) -> bool {
    matches!(err, AtlasError::ReadOnly { .. })
}

fn secret_utf8<'a>(name: &str, key: &'a [u8]) -> Result<&'a str> {
    std::str::from_utf8(key)
        .map_err(|_| Error::invalid(format!("{name}: passphrase/key must be valid UTF-8")))
}

impl BlockDevice for AtlasVolume {
    fn size(&self) -> u64 {
        match &self.kind {
            AtlasKind::ReadOnly(source) => source.len(),
            AtlasKind::Writable(target) => target.len(),
        }
    }

    fn block_size(&self) -> u32 {
        let size = match &self.kind {
            AtlasKind::ReadOnly(source) => source.sector_size(),
            AtlasKind::Writable(target) => target.sector_size(),
        };
        if size == 0 {
            512
        } else {
            size
        }
    }

    fn read_only(&self) -> bool {
        matches!(self.kind, AtlasKind::ReadOnly(_))
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size(), offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        match &self.kind {
            AtlasKind::ReadOnly(source) => source
                .read_at(offset, buf)
                .map_err(|e| map_atlas(self.name, e)),
            AtlasKind::Writable(target) => target
                .read_at(offset, buf)
                .map_err(|e| map_atlas(self.name, e)),
        }
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        match &self.kind {
            AtlasKind::ReadOnly(_) => Err(Error::ReadOnly),
            AtlasKind::Writable(target) => {
                check_bounds(self.size(), offset, buf.len() as u64)?;
                if buf.is_empty() {
                    return Ok(());
                }
                target
                    .write_at(offset, buf)
                    .map_err(|e| map_atlas(self.name, e))
            }
        }
    }

    fn flush(&self) -> Result<()> {
        match &self.kind {
            AtlasKind::ReadOnly(_) => Ok(()),
            AtlasKind::Writable(target) => target.flush().map_err(|e| map_atlas(self.name, e)),
        }
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only() {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size(), offset, len)?;
        Ok(())
    }
}

pub(crate) fn open_luks(
    member: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
    open_luks_multi(member, std::slice::from_ref(&key), read_only)
}

pub(crate) fn open_luks_multi(
    member: Arc<dyn BlockDevice>,
    keys: &[&[u8]],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
    let mut passwords = Vec::with_capacity(keys.len());
    for key in keys {
        passwords.push(secret_utf8("luks", key)?);
    }
    if passwords.is_empty() {
        return Err(Error::invalid("luks: at least one key is required"));
    }
    let io = Arc::new(DeviceIo::new(member.clone()));
    let writable = !read_only && !member.read_only();
    if writable {
        let target: Arc<dyn BlockTarget> = io.clone();
        let volume = atlas_luks::luks::open_writable(target).map_err(|e| map_atlas("luks", e))?;
        match volume.unlock_target_multi(&passwords) {
            Ok(payload) => return Ok(Arc::new(AtlasVolume::writable(payload, "luks"))),
            Err(e) if is_read_only(&e) => {}
            Err(e) => return Err(map_atlas("luks", e)),
        }
    }
    let source: Arc<dyn BlockSource> = io;
    let volume = atlas_luks::luks::open(source).map_err(|e| map_atlas("luks", e))?;
    let payload = volume
        .unlock_source_multi(&passwords)
        .map_err(|e| map_atlas("luks", e))?;
    Ok(Arc::new(AtlasVolume::read_only(payload, "luks")))
}

struct EmbeddedHeaderSource {
    dev: Arc<dyn BlockDevice>,
    offset: u64,
    length: u64,
}

impl BlockSource for EmbeddedHeaderSource {
    fn len(&self) -> u64 {
        // A LUKS header embedded in qcow2 declares its payload offset at the
        // end of the header region; leave one virtual sector after it so the
        // LUKS reader accepts the header while never exposing header padding.
        self.length.saturating_add(512)
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> atlas_fs_core::error::Result<()> {
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let end = start
            .checked_add(buf.len())
            .ok_or_else(|| AtlasError::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size: self.len(),
            })?;
        if end as u64 > self.len() {
            return Err(AtlasError::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size: self.len(),
            });
        }
        buf.fill(0);
        if offset >= self.length {
            return Ok(());
        }
        let take = usize::try_from((self.length - offset).min(buf.len() as u64)).unwrap_or(0);
        self.dev
            .read_at(self.offset + offset, &mut buf[..take])
            .map_err(|e| {
                AtlasError::io(
                    IoContext::Read {
                        offset: self.offset + offset,
                        len: take as u64,
                    },
                    io::Error::other(e.to_string()),
                )
            })
    }
}

/// Build a LUKS payload decryptor over `member` for an embedded LUKS header
/// at `header_offset .. header_offset + header_length`. The returned decryptor
/// maps physical offsets in `member` directly, so IVs based on physical sector
/// numbers work as required by qcow2's `crypt_method = LUKS`.
pub(crate) fn open_embedded_luks_payload(
    member: Arc<dyn BlockDevice>,
    header_offset: u64,
    header_length: u64,
    key: &[u8],
    writable: bool,
) -> Result<atlas_luks::source::Decrypted> {
    let password = secret_utf8("luks", key)?;
    let header_end = header_offset
        .checked_add(header_length)
        .ok_or_else(|| Error::invalid("luks: embedded header overflows"))?;
    if header_length == 0 || header_end > member.size() {
        return Err(Error::invalid("luks: embedded qcow2 header out of range"));
    }
    let header_source: Arc<dyn BlockSource> = Arc::new(EmbeddedHeaderSource {
        dev: Arc::clone(&member),
        offset: header_offset,
        length: header_length,
    });
    let volume = atlas_luks::luks::open(header_source).map_err(|e| map_atlas("luks", e))?;
    let (cipher, sector_size) = volume
        .unlock_cipher(password)
        .map_err(|e| map_atlas("luks", e))?;
    let io: Arc<dyn BlockTarget> = Arc::new(DeviceIo::new(member));
    let source: Arc<dyn BlockSource> = io.clone();
    let payload = atlas_luks::source::Decrypted::new_growable(source, cipher, sector_size, 0, 1)
        .map_err(|e| map_atlas("luks", e))?;
    if writable {
        payload.with_target(io).map_err(|e| map_atlas("luks", e))
    } else {
        Ok(payload)
    }
}

fn parse_bek_key(bytes: &[u8]) -> Option<[u8; 32]> {
    fn u16_le(bytes: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
    }
    fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    }
    // BEK files are a 48-byte metadata header followed by metadata entries.
    if bytes.len() < 56 {
        return None;
    }
    let metadata_size = u32_le(bytes, 0)? as usize;
    if u32_le(bytes, 4)? != 1 || u32_le(bytes, 8)? != 48 {
        return None;
    }
    let total = metadata_size.max(48).min(bytes.len());
    let mut pos = 48usize;
    while pos + 8 <= total {
        let size = u16_le(bytes, pos)? as usize;
        if size < 8 || pos + size > total {
            break;
        }
        let kind = u16_le(bytes, pos + 2)?;
        let value_type = u16_le(bytes, pos + 4)?;
        let data = bytes.get(pos + 8..pos + size)?;
        if (kind == 0x0006 || value_type == 0x0009) && data.len() >= 24 {
            let mut ppos = 24usize;
            while ppos + 8 <= data.len() {
                let psize = u16_le(data, ppos)? as usize;
                if psize < 8 || ppos + psize > data.len() {
                    break;
                }
                let pvalue = u16_le(data, ppos + 4)?;
                let pdata = data.get(ppos + 8..ppos + psize)?;
                if pvalue == 0x0001 && pdata.len() >= 4 {
                    let key = &pdata[4..];
                    if key.len() == 32 {
                        return key.try_into().ok();
                    }
                }
                ppos += psize;
            }
        }
        pos += size;
    }
    None
}

fn open_bitlocker_external(
    member: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
    let io = Arc::new(DeviceIo::new(member.clone()));
    let writable = !read_only && !member.read_only();
    if writable {
        let target: Arc<dyn BlockTarget> = io.clone();
        let volume = atlas_bitlocker::bitlocker::open_writable(target)
            .map_err(|e| map_atlas("bitlocker", e))?;
        match volume.unlock_target_with_external_key(key) {
            Ok(payload) => return Ok(Arc::new(AtlasVolume::writable(payload, "bitlocker"))),
            Err(e) if is_read_only(&e) => {}
            Err(e) => return Err(map_atlas("bitlocker", e)),
        }
    }
    let source: Arc<dyn BlockSource> = io;
    let volume = atlas_bitlocker::bitlocker::open(source).map_err(|e| map_atlas("bitlocker", e))?;
    let payload = volume
        .unlock_source_with_external_key(key)
        .map_err(|e| map_atlas("bitlocker", e))?;
    Ok(Arc::new(AtlasVolume::read_only(payload, "bitlocker")))
}

pub(crate) fn open_bitlocker(
    member: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
    if let Some(bek_key) = parse_bek_key(key) {
        return open_bitlocker_external(member, &bek_key, read_only);
    }
    if key.len() == 32 {
        if let Ok(secret) = std::str::from_utf8(key) {
            let io = Arc::new(DeviceIo::new(member.clone()));
            let writable = !read_only && !member.read_only();
            let mut last_error = None;
            if writable {
                let target: Arc<dyn BlockTarget> = io.clone();
                let volume = atlas_bitlocker::bitlocker::open_writable(target)
                    .map_err(|e| map_atlas("bitlocker", e))?;
                match volume.unlock_target(secret) {
                    Ok(payload) => {
                        return Ok(Arc::new(AtlasVolume::writable(payload, "bitlocker")))
                    }
                    Err(e) if is_read_only(&e) => {}
                    Err(e) => last_error = Some(e),
                }
            }
            if last_error.is_none() {
                let source: Arc<dyn BlockSource> = io;
                let volume = atlas_bitlocker::bitlocker::open(source)
                    .map_err(|e| map_atlas("bitlocker", e))?;
                match volume.unlock_source(secret) {
                    Ok(payload) => {
                        return Ok(Arc::new(AtlasVolume::read_only(payload, "bitlocker")))
                    }
                    Err(e) => last_error = Some(e),
                }
            }
            if last_error.is_some() {
                return open_bitlocker_external(member, key, read_only);
            }
        } else {
            return open_bitlocker_external(member, key, read_only);
        }
    }
    let secret = secret_utf8("bitlocker", key)?;
    let io = Arc::new(DeviceIo::new(member.clone()));
    let writable = !read_only && !member.read_only();
    if writable {
        let target: Arc<dyn BlockTarget> = io.clone();
        let volume = atlas_bitlocker::bitlocker::open_writable(target)
            .map_err(|e| map_atlas("bitlocker", e))?;
        match volume.unlock_target(secret) {
            Ok(payload) => return Ok(Arc::new(AtlasVolume::writable(payload, "bitlocker"))),
            Err(e) if is_read_only(&e) => {}
            Err(e) => return Err(map_atlas("bitlocker", e)),
        }
    }
    let source: Arc<dyn BlockSource> = io;
    let volume = atlas_bitlocker::bitlocker::open(source).map_err(|e| map_atlas("bitlocker", e))?;
    let payload = volume
        .unlock_source(secret)
        .map_err(|e| map_atlas("bitlocker", e))?;
    Ok(Arc::new(AtlasVolume::read_only(payload, "bitlocker")))
}

pub(crate) fn open_filevault(
    member: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
    let secret = secret_utf8("filevault", key)?;
    let io = Arc::new(DeviceIo::new(member.clone()));
    let writable = !read_only && !member.read_only();
    let source: Arc<dyn BlockSource> = io.clone();
    let cs = if writable {
        let target: Arc<dyn BlockTarget> = io;
        atlas_corestorage::open_writable(target).map_err(|e| map_atlas("filevault", e))?
    } else {
        atlas_corestorage::open(source.clone()).map_err(|e| map_atlas("filevault", e))?
    };
    let volume = cs
        .volumes()
        .iter()
        .find(|v| matches!(v.kind(), atlas_corestorage::VolumeKind::Encrypted))
        .or_else(|| cs.volumes().first())
        .ok_or_else(|| Error::invalid("filevault: no logical volume found"))?;
    if writable {
        match volume.unlock_writable(secret) {
            Ok(lv) => {
                let target: Arc<dyn BlockTarget> = Arc::new(lv);
                return Ok(Arc::new(AtlasVolume::writable(target, "filevault")));
            }
            Err(e) if is_read_only(&e) => {}
            Err(e) => return Err(map_atlas("filevault", e)),
        }
        // The physical volume was opened writable but this logical volume is
        // not safe to write; reopen read-only so reads still work.
        let cs = atlas_corestorage::open(source).map_err(|e| map_atlas("filevault", e))?;
        let volume = cs
            .volumes()
            .iter()
            .find(|v| matches!(v.kind(), atlas_corestorage::VolumeKind::Encrypted))
            .or_else(|| cs.volumes().first())
            .ok_or_else(|| Error::invalid("filevault: no logical volume found"))?;
        let lv = volume
            .unlock(secret)
            .map_err(|e| map_atlas("filevault", e))?;
        let source: Arc<dyn BlockSource> = Arc::new(lv);
        return Ok(Arc::new(AtlasVolume::read_only(source, "filevault")));
    }
    let lv = volume
        .unlock(secret)
        .map_err(|e| map_atlas("filevault", e))?;
    let source: Arc<dyn BlockSource> = Arc::new(lv);
    Ok(Arc::new(AtlasVolume::read_only(source, "filevault")))
}
