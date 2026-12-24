use crate::block::{check_bounds, BlockDevice, SECTOR_SIZE};
use crate::error::{Error, Result};
use std::sync::{Arc, Mutex};

const SECTOR: usize = SECTOR_SIZE as usize;

/// Full-sector transform used by sector-oriented wrappers (`enc`, `aead`).
pub(crate) trait SectorCodec: Send + Sync {
    /// Read and decode one logical sector.
    fn read_sector(&self, inner: &dyn BlockDevice, sector: u64, out: &mut [u8]) -> Result<()>;
    /// Encode and write one logical sector of plaintext.
    fn write_sector(&self, inner: &dyn BlockDevice, sector: u64, plain: &[u8]) -> Result<()>;
}

/// Shared `BlockDevice` implementation for sector codecs.
///
/// Handles logical bounds, partial-sector read-modify-write, per-device
/// serialization and read-only propagation, leaving only the actual sector
/// transform to each codec.
pub(crate) struct SectorDevice {
    inner: Arc<dyn BlockDevice>,
    codec: Box<dyn SectorCodec>,
    size: u64,
    read_only: bool,
    lock: Mutex<()>,
}

impl SectorDevice {
    pub(crate) fn new(inner: Arc<dyn BlockDevice>, codec: Box<dyn SectorCodec>, size: u64) -> Self {
        let read_only = inner.read_only();
        Self {
            inner,
            codec,
            size,
            read_only,
            lock: Mutex::new(()),
        }
    }

    pub(crate) fn read_at(&self, offset: u64, mut buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.lock.lock().expect("sector device lock poisoned");
        let mut pos = offset;
        while !buf.is_empty() {
            let sector = pos / SECTOR as u64;
            let within = (pos % SECTOR as u64) as usize;
            let n = (SECTOR - within).min(buf.len());
            let mut sec = [0u8; SECTOR];
            self.codec.read_sector(&*self.inner, sector, &mut sec)?;
            buf[..n].copy_from_slice(&sec[within..within + n]);
            pos += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    pub(crate) fn write_at(&self, offset: u64, mut buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.lock.lock().expect("sector device lock poisoned");
        let mut pos = offset;
        while !buf.is_empty() {
            let sector = pos / SECTOR as u64;
            let within = (pos % SECTOR as u64) as usize;
            let n = (SECTOR - within).min(buf.len());
            let mut sec = [0u8; SECTOR];
            if within != 0 || n != SECTOR {
                self.codec.read_sector(&*self.inner, sector, &mut sec)?;
            }
            sec[within..within + n].copy_from_slice(&buf[..n]);
            self.codec.write_sector(&*self.inner, sector, &sec)?;
            pos += n as u64;
            buf = &buf[n..];
        }
        Ok(())
    }

    pub(crate) fn flush(&self) -> Result<()> {
        self.inner.flush()
    }

    pub(crate) fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        // Advisory: keep ciphertext/records intact.
        Ok(())
    }
}

impl BlockDevice for SectorDevice {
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
        SectorDevice::read_at(self, offset, buf)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        SectorDevice::write_at(self, offset, buf)
    }

    fn flush(&self) -> Result<()> {
        SectorDevice::flush(self)
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        SectorDevice::discard(self, offset, len)
    }
}
