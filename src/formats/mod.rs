//! Container disk-image formats.
//!
//! Format backends sit *below* volume parsers and *above* raw byte sources:
//!
//! ```mermaid
//! flowchart BT
//!     SRC["byte source<br/>file: · mem:"] --> FMT["image format<br/>vhd · vhdx · qcow2 · vmdk"]
//!     FMT --> TR["transform<br/>enc · raid* · ..."]
//!     TR --> VP["volume parser<br/>gpt · mbr · apm<br/>future: LUKS · VeraCrypt · BitLocker"]
//!     VP --> APP["filesystem / application"]
//! ```
//!
//! Each format implements [`crate::block::BlockDevice`], so any format can be
//! sliced by any volume parser or wrapped by any transform. Formats that need
//! scratch space allocate clusters through the underlying device (`resize`).

mod qcow2;
mod vhd;
mod vhdx;
mod vmdk;

pub use qcow2::Qcow2Backend;
pub use vhd::VhdBackend;
pub use vhdx::VhdxBackend;
pub use vmdk::VmdkBackend;

use crate::block::BlockDevice;
use crate::error::{Error, Result};
use std::sync::Arc;

/// Open an image format using the magic bytes at the start of `dev`.
/// Used by `format:auto` style helpers and tests; grammar drivers select the
/// format explicitly (`vhd:`, `vhdx:`, `qcow2:`, `vmdk:`).
pub fn open_auto(dev: Arc<dyn BlockDevice>) -> Result<Box<dyn BlockDevice>> {
    let mut magic = [0u8; 8];
    if dev.size() >= 8 {
        dev.read_at(0, &mut magic)?;
    }
    if magic == *b"conectix" || (dev.size() >= 512 && footer_cookie(&*dev)? == *b"conectix") {
        return Ok(Box::new(VhdBackend::open(dev)?));
    }
    if magic[0..4] == *b"QFI\xfb" {
        return Ok(Box::new(Qcow2Backend::open(dev)?));
    }
    if magic[0..4] == *b"KDMV" {
        return Ok(Box::new(VmdkBackend::open(dev)?));
    }
    if magic[0..8] == *b"vhdxfile" {
        return Ok(Box::new(VhdxBackend::open(dev)?));
    }
    Err(Error::unsupported(
        "unknown image format (expected VHD, VHDX, qcow2 or VMDK)",
    ))
}

fn footer_cookie(dev: &dyn BlockDevice) -> Result<[u8; 8]> {
    let mut cookie = [0u8; 8];
    let size = dev.size();
    if size < 512 {
        return Ok(cookie);
    }
    dev.read_at(size - 512, &mut cookie)?;
    Ok(cookie)
}
