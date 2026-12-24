//! A deterministic, read-only, "infinite" byte-sequence block device.
//!
//! [`ByteSequenceDevice`] implements [`buse::BlockDevice`] without any backing
//! storage: every byte is a pure function of its absolute offset, and
//! `size()` reports `u64::MAX`. Writes, discards and resizes are rejected with
//! [`buse::Error::ReadOnly`].
//!
//! Run the demo:
//!
//! ```sh
//! cargo run --example byte_sequence
//! ```
//!
//! The device can be composed like any other `Arc<dyn BlockDevice>`, including
//! with `buse::NbdServer` or the RAID/mirror drivers.

use buse::block::check_bounds;
use buse::{BlockDevice, Error, Result};
use std::process::ExitCode;
use std::sync::Arc;

/// Read-only device whose byte at offset `N` is `(N & 0xff) as u8`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ByteSequenceDevice;

impl ByteSequenceDevice {
    pub const fn new() -> Self {
        Self
    }

    /// The deterministic byte generated at an absolute offset.
    pub const fn byte_at(offset: u64) -> u8 {
        offset as u8
    }
}

impl BlockDevice for ByteSequenceDevice {
    fn size(&self) -> u64 {
        u64::MAX
    }

    fn read_only(&self) -> bool {
        true
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size(), offset, buf.len() as u64)?;
        for (index, byte) in buf.iter_mut().enumerate() {
            *byte = Self::byte_at(offset + index as u64);
        }
        Ok(())
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<()> {
        Err(Error::ReadOnly)
    }

    fn discard(&self, _offset: u64, _len: u64) -> Result<()> {
        Err(Error::ReadOnly)
    }

    fn resize(&self, _new_size: u64) -> Result<()> {
        Err(Error::ReadOnly)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("byte_sequence: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let dev: Arc<dyn BlockDevice> = Arc::new(ByteSequenceDevice::new());
    println!(
        "size: {} bytes (u64::MAX), block_size: {}, read_only: {}",
        dev.size(),
        dev.block_size(),
        dev.read_only()
    );
    for offset in [0u64, 252, 510, 1 << 40] {
        let mut buf = [0u8; 16];
        dev.read_at(offset, &mut buf)?;
        println!("offset {offset:#x}: {buf:02x?}");
    }
    match dev.write_at(0, b"x") {
        Err(error @ Error::ReadOnly) => println!("write rejected as expected: {error}"),
        Err(error) => return Err(error),
        Ok(()) => return Err(Error::invalid("read-only device accepted a write")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_sequence_and_rejects_writes() {
        let dev = ByteSequenceDevice::new();
        assert_eq!(dev.size(), u64::MAX);
        assert_eq!(dev.block_size(), 512);
        assert!(dev.read_only());

        let mut buf = [0u8; 8];
        dev.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0, 1, 2, 3, 4, 5, 6, 7]);

        let mut buf = [0u8; 5];
        dev.read_at(254, &mut buf).unwrap();
        assert_eq!(buf, [254, 255, 0, 1, 2]);

        let mut tail = [0u8; 2];
        dev.read_at(u64::MAX - 2, &mut tail).unwrap();
        assert_eq!(tail, [253, 254]);

        dev.read_at(u64::MAX, &mut []).unwrap();
        assert!(dev.read_at(u64::MAX - 1, &mut [0u8; 2]).is_err());
        assert!(dev.read_at(u64::MAX, &mut [0u8; 1]).is_err());

        assert!(matches!(dev.write_at(0, b"x"), Err(Error::ReadOnly)));
        assert!(matches!(dev.discard(0, 512), Err(Error::ReadOnly)));
        assert!(matches!(dev.resize(4096), Err(Error::ReadOnly)));
        dev.flush().unwrap();
    }
}
