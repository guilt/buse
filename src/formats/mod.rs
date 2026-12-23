//! Container disk-image formats.
//!
//! Format backends sit *below* partition-table volume parsers and *above* raw
//! byte sources. Each format implements [`crate::block::BlockDevice`], so any
//! format can be sliced by any volume parser or wrapped by any transform.
//! Formats that need scratch space allocate clusters through the underlying
//! device (`resize`).

mod deflate;
mod qcow2;
mod vhd;
mod vhdx;
mod vmdk;

pub use qcow2::Qcow2Backend;
pub use vhd::VhdBackend;
pub use vhdx::VhdxBackend;
pub use vmdk::VmdkBackend;

use crate::backends::FileBackend;
use crate::block::BlockDevice;
use crate::error::{Error, Result};
use std::path::Path;
use std::sync::Arc;

const MAX_BACKING_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetectedFormat {
    Vhd,
    Vhdx,
    Qcow2,
    Vmdk,
}

fn detect(dev: &dyn BlockDevice) -> Result<Option<DetectedFormat>> {
    let mut magic = [0u8; 64];
    if dev.size() >= 4 {
        let n = magic.len().min(dev.size() as usize);
        dev.read_at(0, &mut magic[..n])?;
    }
    if magic[0..8] == *b"vhdxfile" {
        return Ok(Some(DetectedFormat::Vhdx));
    }
    if magic[0..4] == *b"QFI\xfb" {
        return Ok(Some(DetectedFormat::Qcow2));
    }
    if magic[0..4] == *b"KDMV" || magic.starts_with(b"# Disk DescriptorFile") {
        return Ok(Some(DetectedFormat::Vmdk));
    }
    if magic[0..8] == *b"conectix" {
        return Ok(Some(DetectedFormat::Vhd));
    }
    if let Some(cookie) = footer_cookie(dev)? {
        if cookie == *b"conectix" {
            return Ok(Some(DetectedFormat::Vhd));
        }
    }
    Ok(None)
}

fn footer_cookie(dev: &dyn BlockDevice) -> Result<Option<[u8; 8]>> {
    let size = dev.size();
    if size < 512 {
        return Ok(None);
    }
    let mut cookie = [0u8; 8];
    dev.read_at(size - 512, &mut cookie)?;
    Ok(Some(cookie))
}

fn open_detected(
    dev: Arc<dyn BlockDevice>,
    format: DetectedFormat,
    depth: usize,
) -> Result<Box<dyn BlockDevice>> {
    if depth > MAX_BACKING_DEPTH {
        return Err(Error::invalid(format!(
            "image parent/backing chain is too deep (maximum {MAX_BACKING_DEPTH})"
        )));
    }
    match format {
        DetectedFormat::Vhd => Ok(Box::new(VhdBackend::open_depth(dev, depth)?)),
        DetectedFormat::Vhdx => Ok(Box::new(VhdxBackend::open_depth(dev, depth)?)),
        DetectedFormat::Qcow2 => Ok(Box::new(Qcow2Backend::open_depth(dev, depth)?)),
        DetectedFormat::Vmdk => Ok(Box::new(VmdkBackend::open_depth(dev, depth)?)),
    }
}

/// Open a linked backing/parent file read-only, auto-detecting its format.
/// Unknown formats are treated as raw images.
pub(crate) fn open_backing(path: &Path, depth: usize) -> Result<Box<dyn BlockDevice>> {
    if depth > MAX_BACKING_DEPTH {
        return Err(Error::invalid(format!(
            "image parent/backing chain is too deep (maximum {MAX_BACKING_DEPTH})"
        )));
    }
    let raw = FileBackend::open(path, true)?;
    match detect(&raw)? {
        Some(format) => open_detected(Arc::new(raw), format, depth),
        None => Ok(Box::new(raw)),
    }
}

/// Open an image format using the magic bytes at the start/end of `dev`.
pub fn open_auto(dev: Arc<dyn BlockDevice>) -> Result<Box<dyn BlockDevice>> {
    let format = detect(&*dev)?.ok_or_else(|| {
        Error::unsupported("unknown image format (expected VHD, VHDX, qcow2 or VMDK)")
    })?;
    open_detected(dev, format, 0)
}
