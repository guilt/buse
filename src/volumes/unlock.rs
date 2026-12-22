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

struct DeviceIo {
    dev: Arc<dyn BlockDevice>,
}

impl DeviceIo {
    fn new(dev: Arc<dyn BlockDevice>) -> Self {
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
    let password = secret_utf8("luks", key)?;
    let io = Arc::new(DeviceIo::new(member.clone()));
    let writable = !read_only && !member.read_only();
    if writable {
        let target: Arc<dyn BlockTarget> = io.clone();
        let volume = atlas_luks::luks::open_writable(target).map_err(|e| map_atlas("luks", e))?;
        match volume.unlock_target(password) {
            Ok(payload) => return Ok(Arc::new(AtlasVolume::writable(payload, "luks"))),
            Err(e) if is_read_only(&e) => {}
            Err(e) => return Err(map_atlas("luks", e)),
        }
    }
    let source: Arc<dyn BlockSource> = io;
    let volume = atlas_luks::luks::open(source).map_err(|e| map_atlas("luks", e))?;
    let payload = volume
        .unlock_source(password)
        .map_err(|e| map_atlas("luks", e))?;
    Ok(Arc::new(AtlasVolume::read_only(payload, "luks")))
}

pub(crate) fn open_bitlocker(
    member: Arc<dyn BlockDevice>,
    key: &[u8],
    read_only: bool,
) -> Result<Arc<dyn BlockDevice>> {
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
