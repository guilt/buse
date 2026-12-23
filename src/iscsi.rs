//! iSCSI target frontend for exposing an arbitrary [`BlockDevice`] as a SCSI
//! disk. Used by the Windows attach path with the built-in iSCSI Initiator;
//! the module itself is portable and can also be used for testing elsewhere.

use crate::block::BlockDevice;
use crate::error::{Error, Result};
use iscsi_target::{IscsiError, ScsiBlockDevice, ScsiResult};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

struct StderrLogger;

static LOG_FILE: OnceLock<Mutex<std::fs::File>> = OnceLock::new();

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Debug
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if let Some(file) = LOG_FILE.get() {
            if let Ok(mut file) = file.lock() {
                let _ = writeln!(file, "[iscsi {}] {}", record.level(), record.args());
                let _ = file.flush();
            }
        } else {
            eprintln!("[iscsi {}] {}", record.level(), record.args());
        }
    }

    fn flush(&self) {}
}

static LOGGER: StderrLogger = StderrLogger;

fn init_logging(log_file: Option<&Path>) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let env_enabled = std::env::var_os("BUSE_ISCSI_LOG").is_some();
        if !env_enabled && log_file.is_none() {
            return;
        }
        if let Some(path) = log_file {
            match OpenOptions::new().create(true).append(true).open(path) {
                Ok(file) => {
                    let _ = LOG_FILE.set(Mutex::new(file));
                }
                Err(_) => return,
            }
        }
        let _ = log::set_logger(&LOGGER);
        log::set_max_level(log::LevelFilter::Debug);
    });
}

const ISCSI_BLOCK_SIZE: u32 = 512;

struct DeviceScsi {
    dev: Arc<dyn BlockDevice>,
    capacity: u64,
    read_only: bool,
}

impl DeviceScsi {
    fn new(dev: Arc<dyn BlockDevice>) -> Result<Self> {
        let size = dev.size();
        if size < ISCSI_BLOCK_SIZE as u64 {
            return Err(Error::invalid(
                "iscsi: backing device is smaller than one 512-byte block",
            ));
        }
        let capacity = size / ISCSI_BLOCK_SIZE as u64;
        let read_only = dev.read_only();
        Ok(Self {
            dev,
            capacity,
            read_only,
        })
    }

    fn byte_range(&self, lba: u64, blocks: u32, block_size: u32) -> ScsiResult<(u64, usize)> {
        if block_size != ISCSI_BLOCK_SIZE {
            return Err(IscsiError::Scsi(format!(
                "unsupported block size {block_size} (expected {ISCSI_BLOCK_SIZE})"
            )));
        }
        let offset = lba
            .checked_mul(u64::from(block_size))
            .ok_or_else(|| IscsiError::Scsi("LBA offset overflows".into()))?;
        let len = (blocks as usize)
            .checked_mul(block_size as usize)
            .ok_or_else(|| IscsiError::Scsi("transfer length overflows".into()))?;
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| IscsiError::Scsi("transfer range overflows".into()))?;
        if end > self.capacity * u64::from(ISCSI_BLOCK_SIZE) {
            return Err(IscsiError::Scsi(format!(
                "transfer at LBA {lba} length {blocks} exceeds capacity {}",
                self.capacity
            )));
        }
        Ok((offset, len))
    }
}

impl ScsiBlockDevice for DeviceScsi {
    fn read(&self, lba: u64, blocks: u32, block_size: u32) -> ScsiResult<Vec<u8>> {
        let (offset, len) = self.byte_range(lba, blocks, block_size)?;
        let mut buf = vec![0u8; len];
        self.dev
            .read_at(offset, &mut buf)
            .map_err(|e| IscsiError::Scsi(format!("read failed: {e}")))?;
        Ok(buf)
    }

    fn write(&mut self, lba: u64, data: &[u8], block_size: u32) -> ScsiResult<()> {
        if self.read_only {
            return Err(IscsiError::Scsi("device is read-only".into()));
        }
        if block_size != ISCSI_BLOCK_SIZE {
            return Err(IscsiError::Scsi(format!(
                "unsupported block size {block_size} (expected {ISCSI_BLOCK_SIZE})"
            )));
        }
        if !data.len().is_multiple_of(block_size as usize) {
            return Err(IscsiError::Scsi(format!(
                "write length {} is not a multiple of block size {block_size}",
                data.len()
            )));
        }
        let blocks = u32::try_from(data.len() / block_size as usize)
            .map_err(|_| IscsiError::Scsi("write length too large".into()))?;
        let (offset, len) = self.byte_range(lba, blocks, block_size)?;
        if len != data.len() {
            return Err(IscsiError::Scsi("write length mismatch".into()));
        }
        self.dev
            .write_at(offset, data)
            .map_err(|e| IscsiError::Scsi(format!("write failed: {e}")))
    }

    fn capacity(&self) -> u64 {
        self.capacity
    }

    fn block_size(&self) -> u32 {
        ISCSI_BLOCK_SIZE
    }

    fn flush(&mut self) -> ScsiResult<()> {
        self.dev
            .flush()
            .map_err(|e| IscsiError::Scsi(format!("flush failed: {e}")))
    }

    fn vendor_id(&self) -> &str {
        "BUSE    "
    }

    fn product_id(&self) -> &str {
        "buse disk       "
    }

    fn product_rev(&self) -> &str {
        "0.5 "
    }
}

/// Serve `dev` as an iSCSI target on `bind_addr` with `target_name`.
///
/// Blocks until the target is stopped. The Windows attach frontend runs this
/// in a helper process while the initiator keeps a session connected.
pub fn serve(dev: Arc<dyn BlockDevice>, bind_addr: &str, target_name: &str) -> Result<()> {
    serve_with_log(dev, bind_addr, target_name, None)
}

/// Like [`serve`], optionally writing debug logs to `log_file`.
pub fn serve_with_log(
    dev: Arc<dyn BlockDevice>,
    bind_addr: &str,
    target_name: &str,
    log_file: Option<&Path>,
) -> Result<()> {
    init_logging(log_file);
    if target_name.is_empty() || target_name.len() > 223 {
        return Err(Error::invalid(
            "iscsi: target name must be 1..=223 characters",
        ));
    }
    let storage = DeviceScsi::new(dev)?;
    let server = iscsi_target::IscsiServer::builder()
        .bind_addr(bind_addr)
        .add_target(target_name.to_string(), Box::new(storage), None)
        .build()
        .map_err(|e| Error::invalid(format!("iscsi: {e}")))?;
    server
        .run()
        .map_err(|e| Error::invalid(format!("iscsi: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::MemoryBackend;

    #[test]
    fn device_scsi_reads_and_writes_512_byte_blocks() {
        let dev = Arc::new(MemoryBackend::new(4096, false).unwrap());
        let mut scsi = DeviceScsi::new(dev).unwrap();
        assert_eq!(scsi.capacity(), 8);
        assert_eq!(scsi.block_size(), 512);
        let data = vec![0xA5; 1024];
        scsi.write(2, &data, 512).unwrap();
        assert_eq!(scsi.read(2, 2, 512).unwrap(), data);
        assert!(scsi.read(7, 2, 512).is_err());
        assert!(scsi.write(0, &[0u8; 100], 512).is_err());
    }

    #[test]
    fn device_scsi_honours_read_only() {
        let dev = Arc::new(MemoryBackend::new(1024, true).unwrap());
        let mut scsi = DeviceScsi::new(dev).unwrap();
        assert!(scsi.write(0, &[0u8; 512], 512).is_err());
        assert_eq!(scsi.read(0, 1, 512).unwrap(), vec![0u8; 512]);
    }

    #[test]
    fn device_scsi_rejects_tiny_and_wrong_block_size() {
        let dev = Arc::new(MemoryBackend::new(256, false).unwrap());
        assert!(DeviceScsi::new(dev).is_err());
        let dev = Arc::new(MemoryBackend::new(1024, false).unwrap());
        let scsi = DeviceScsi::new(dev).unwrap();
        assert!(scsi.read(0, 1, 4096).is_err());
    }
}
