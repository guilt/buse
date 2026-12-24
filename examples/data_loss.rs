//! Silent data-loss simulation wrapper example.
//!
//! [`DataLossDevice`] models common storage failures instead of returning I/O
//! errors:
//!
//! * **Dropped writes** — the write is acknowledged (`Ok(())`) but never
//!   reaches the inner device.
//! * **Torn writes** — only the first half of the write reaches the inner
//!   device; the rest is lost.
//! * **Lost reads** — the read succeeds but returns zeroes instead of the
//!   stored bytes.
//!
//! Fault selection is deterministic from a seed, and [`DataLossDevice::metrics`]
//! tracks how many writes/reads were affected and how many bytes were lost.
//!
//! ```sh
//! cargo run --example data_loss -- mem:64K --seed 11 \
//!     --drop-write 25 --torn-write 25 --zero-read 20 --ops 8
//! ```

use buse::block::check_bounds;
use buse::{BlockDevice, Error, Result};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard};

/// Data-loss injection settings; percentages must be in `0..=100`.
#[derive(Debug, Clone, Copy)]
pub struct DataLossConfig {
    /// Seed for deterministic fault selection. Zero uses the default seed.
    pub seed: u64,
    /// Acknowledged writes silently dropped instead of being written.
    pub drop_write_percent: u8,
    /// Writes truncated to the first half (only if not dropped).
    pub torn_write_percent: u8,
    /// Reads that succeed but return zeroes.
    pub zero_read_percent: u8,
}

impl Default for DataLossConfig {
    fn default() -> Self {
        Self {
            seed: 0x9E37_79B9_7F4A_7C15,
            drop_write_percent: 0,
            torn_write_percent: 0,
            zero_read_percent: 0,
        }
    }
}

impl DataLossConfig {
    fn validate(&self) -> Result<()> {
        let rates = [
            ("drop_write_percent", self.drop_write_percent),
            ("torn_write_percent", self.torn_write_percent),
            ("zero_read_percent", self.zero_read_percent),
        ];
        for (name, value) in rates {
            if value > 100 {
                return Err(Error::invalid(format!(
                    "data_loss: {name} must be between 0 and 100 (got {value})"
                )));
            }
        }
        Ok(())
    }
}

/// Counters observed by a [`DataLossDevice`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DataLossMetrics {
    pub reads: u64,
    pub writes: u64,
    pub dropped_writes: u64,
    pub torn_writes: u64,
    pub zeroed_reads: u64,
    /// Total bytes acknowledged/read as valid but silently lost.
    pub bytes_lost: u64,
}

struct DataLossState {
    rng: u64,
    metrics: DataLossMetrics,
}

impl DataLossState {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn hit(&mut self, percent: u8) -> bool {
        if percent == 0 {
            false
        } else if percent >= 100 {
            true
        } else {
            self.next_u64() % 100 < u64::from(percent)
        }
    }
}

/// Block-device wrapper that silently loses written or read data.
pub struct DataLossDevice {
    inner: Arc<dyn BlockDevice>,
    config: DataLossConfig,
    state: Mutex<DataLossState>,
}

impl DataLossDevice {
    pub fn new(inner: Arc<dyn BlockDevice>, config: DataLossConfig) -> Result<Self> {
        config.validate()?;
        let seed = if config.seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            config.seed
        };
        Ok(Self {
            inner,
            config,
            state: Mutex::new(DataLossState {
                rng: seed,
                metrics: DataLossMetrics::default(),
            }),
        })
    }

    pub fn config(&self) -> &DataLossConfig {
        &self.config
    }

    pub fn metrics(&self) -> DataLossMetrics {
        self.lock().metrics
    }

    fn lock(&self) -> MutexGuard<'_, DataLossState> {
        self.state.lock().expect("data_loss state poisoned")
    }
}

impl BlockDevice for DataLossDevice {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }

    fn read_only(&self) -> bool {
        self.inner.read_only()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size(), offset, buf.len() as u64)?;
        let zeroed = {
            let mut state = self.lock();
            state.metrics.reads += 1;
            let zeroed = state.hit(self.config.zero_read_percent);
            if zeroed {
                state.metrics.zeroed_reads += 1;
                state.metrics.bytes_lost += buf.len() as u64;
            }
            zeroed
        };
        self.inner.read_at(offset, buf)?;
        if zeroed {
            buf.fill(0);
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.inner.read_only() {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size(), offset, buf.len() as u64)?;
        enum Outcome {
            Pass,
            Dropped,
            Torn(usize),
        }
        let outcome = {
            let mut state = self.lock();
            state.metrics.writes += 1;
            if state.hit(self.config.drop_write_percent) {
                state.metrics.dropped_writes += 1;
                state.metrics.bytes_lost += buf.len() as u64;
                Outcome::Dropped
            } else if state.hit(self.config.torn_write_percent) {
                let kept = buf.len() / 2;
                state.metrics.torn_writes += 1;
                state.metrics.bytes_lost += (buf.len() - kept) as u64;
                Outcome::Torn(kept)
            } else {
                Outcome::Pass
            }
        };
        match outcome {
            Outcome::Pass => self.inner.write_at(offset, buf),
            Outcome::Dropped => Ok(()),
            Outcome::Torn(0) => Ok(()),
            Outcome::Torn(kept) => self.inner.write_at(offset, &buf[..kept]),
        }
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        self.inner.discard(offset, len)
    }

    fn resize(&self, new_size: u64) -> Result<()> {
        self.inner.resize(new_size)
    }

    fn path(&self) -> Option<&std::path::Path> {
        self.inner.path()
    }

    fn initialize(&self) -> Result<()> {
        self.inner.initialize()
    }
}

const HELP: &str = "\
usage: data_loss [BACKEND] [OPTIONS]

BACKEND defaults to mem:64K. Options:
  --seed N           PRNG seed (default 11)
  --drop-write PCT   acknowledged writes silently lost, 0..=100 (default 25)
  --torn-write PCT   writes truncated to half, 0..=100 (default 25)
  --zero-read PCT    reads that return zeroes, 0..=100 (default 20)
  --ops N            sectors to write and verify (default 8)
  -h, --help         show this help";

fn next_value<'a>(iter: &mut std::slice::Iter<'a, String>, flag: &str) -> Result<&'a String> {
    iter.next()
        .ok_or_else(|| Error::invalid(format!("data_loss: missing value for {flag}")))
}

fn parse_percent(value: &str, flag: &str) -> Result<u8> {
    let parsed = value
        .parse::<u8>()
        .map_err(|_| Error::invalid(format!("data_loss: {flag} needs a value in 0..=100")))?;
    if parsed > 100 {
        return Err(Error::invalid(format!(
            "data_loss: {flag} must be between 0 and 100 (got {parsed})"
        )));
    }
    Ok(parsed)
}

fn parse_number<T: std::str::FromStr>(value: &str, flag: &str) -> Result<T> {
    value
        .parse::<T>()
        .map_err(|_| Error::invalid(format!("data_loss: {flag} needs a valid number")))
}

fn parse_cli(args: &[String]) -> Result<(String, DataLossConfig, usize, bool)> {
    let mut backend = "mem:64K".to_string();
    let mut config = DataLossConfig {
        seed: 11,
        drop_write_percent: 25,
        torn_write_percent: 25,
        zero_read_percent: 20,
    };
    let mut ops = 8usize;
    let mut positional_seen = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok((backend, config, ops, true)),
            "--seed" => {
                let value = next_value(&mut iter, "--seed")?;
                config.seed = parse_number(value, "--seed")?;
            }
            "--drop-write" => {
                let value = next_value(&mut iter, "--drop-write")?;
                config.drop_write_percent = parse_percent(value, "--drop-write")?;
            }
            "--torn-write" => {
                let value = next_value(&mut iter, "--torn-write")?;
                config.torn_write_percent = parse_percent(value, "--torn-write")?;
            }
            "--zero-read" => {
                let value = next_value(&mut iter, "--zero-read")?;
                config.zero_read_percent = parse_percent(value, "--zero-read")?;
            }
            "--ops" => {
                let value = next_value(&mut iter, "--ops")?;
                ops = parse_number(value, "--ops")?;
            }
            other if other.starts_with('-') => {
                return Err(Error::invalid(format!(
                    "data_loss: unknown option: {other}"
                )))
            }
            other if positional_seen => {
                return Err(Error::invalid(format!(
                    "data_loss: unexpected argument '{other}'"
                )))
            }
            other => {
                backend = other.to_string();
                positional_seen = true;
            }
        }
    }
    Ok((backend, config, ops, false))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("data_loss: {error}");
            ExitCode::FAILURE
        }
    }
}

fn sector_pattern(sector: usize) -> [u8; 512] {
    let mut data = [0u8; 512];
    for (index, byte) in data.iter_mut().enumerate() {
        *byte = (sector as u8)
            .wrapping_mul(29)
            .wrapping_add(index as u8)
            .wrapping_add(7);
    }
    data
}

fn run(args: &[String]) -> Result<()> {
    let (backend, config, ops, help) = parse_cli(args)?;
    if help {
        println!("{HELP}");
        return Ok(());
    }
    let inner = buse::open(&backend, false)?;
    let lossy = DataLossDevice::new(inner, config)?;
    println!(
        "data_loss wrapping {backend}: seed={} drop-write={}% torn-write={}% zero-read={}%",
        lossy.config().seed,
        lossy.config().drop_write_percent,
        lossy.config().torn_write_percent,
        lossy.config().zero_read_percent
    );
    for sector in 0..ops {
        let offset = sector as u64 * 512;
        match lossy.write_at(offset, &sector_pattern(sector)) {
            Ok(()) => println!("sector {sector}: write acknowledged"),
            Err(error) => println!("sector {sector}: write error: {error}"),
        }
    }
    let mut mismatched_sectors = 0usize;
    for sector in 0..ops {
        let offset = sector as u64 * 512;
        let expected = sector_pattern(sector);
        let mut got = [0u8; 512];
        match lossy.read_at(offset, &mut got) {
            Ok(()) => {
                let bad = got.iter().zip(&expected).filter(|(a, b)| a != b).count();
                if bad > 0 {
                    mismatched_sectors += 1;
                    println!("sector {sector}: read back with {bad}/512 mismatched bytes");
                } else {
                    println!("sector {sector}: read back intact");
                }
            }
            Err(error) => {
                mismatched_sectors += 1;
                println!("sector {sector}: read error: {error}");
            }
        }
    }
    let metrics = lossy.metrics();
    println!(
        "metrics: reads={} writes={} dropped_writes={} torn_writes={} \
         zeroed_reads={} bytes_lost={} mismatched_sectors={mismatched_sectors}",
        metrics.reads,
        metrics.writes,
        metrics.dropped_writes,
        metrics.torn_writes,
        metrics.zeroed_reads,
        metrics.bytes_lost
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use buse::backends::MemoryBackend;

    fn memory(size: u64, read_only: bool) -> Arc<dyn BlockDevice> {
        Arc::new(MemoryBackend::new(size, read_only).unwrap())
    }

    #[test]
    fn dropped_writes_are_acknowledged_but_not_persisted() {
        let inner = memory(4096, false);
        let config = DataLossConfig {
            drop_write_percent: 100,
            ..DataLossConfig::default()
        };
        let lossy = DataLossDevice::new(Arc::clone(&inner), config).unwrap();
        lossy.write_at(0, &[0xAA; 512]).unwrap();
        let mut direct = [0x55u8; 512];
        inner.read_at(0, &mut direct).unwrap();
        assert_eq!(direct, [0u8; 512]);
        let mut through = [0x55u8; 512];
        lossy.read_at(0, &mut through).unwrap();
        assert_eq!(through, [0u8; 512]);
        let metrics = lossy.metrics();
        assert_eq!(metrics.dropped_writes, 1);
        assert_eq!(metrics.bytes_lost, 512);
    }

    #[test]
    fn torn_writes_keep_only_the_first_half() {
        let inner = memory(4096, false);
        let config = DataLossConfig {
            torn_write_percent: 100,
            ..DataLossConfig::default()
        };
        let lossy = DataLossDevice::new(Arc::clone(&inner), config).unwrap();
        lossy.write_at(0, &[0xAA; 16]).unwrap();
        let mut direct = [0u8; 16];
        inner.read_at(0, &mut direct).unwrap();
        assert_eq!(&direct[..8], &[0xAA; 8]);
        assert_eq!(&direct[8..], &[0u8; 8]);
        let metrics = lossy.metrics();
        assert_eq!(metrics.torn_writes, 1);
        assert_eq!(metrics.bytes_lost, 8);
    }

    #[test]
    fn zeroed_reads_hide_stored_data() {
        let inner = memory(4096, false);
        inner.write_at(0, &[0x55; 512]).unwrap();
        let config = DataLossConfig {
            zero_read_percent: 100,
            ..DataLossConfig::default()
        };
        let lossy = DataLossDevice::new(Arc::clone(&inner), config).unwrap();
        let mut buf = [1u8; 512];
        lossy.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 512]);
        let mut direct = [0u8; 512];
        inner.read_at(0, &mut direct).unwrap();
        assert_eq!(direct, [0x55; 512]);
        let metrics = lossy.metrics();
        assert_eq!(metrics.zeroed_reads, 1);
        assert_eq!(metrics.bytes_lost, 512);
    }

    #[test]
    fn zero_rates_pass_through_and_preserve_read_only() {
        let inner = memory(4096, false);
        let lossy = DataLossDevice::new(Arc::clone(&inner), DataLossConfig::default()).unwrap();
        lossy.write_at(8, b"persisted").unwrap();
        let mut got = [0u8; 9];
        lossy.read_at(8, &mut got).unwrap();
        assert_eq!(&got, b"persisted");
        lossy.flush().unwrap();
        assert_eq!(lossy.metrics().bytes_lost, 0);

        let ro = DataLossDevice::new(memory(4096, true), DataLossConfig::default()).unwrap();
        assert!(ro.read_only());
        assert!(matches!(ro.write_at(0, b"x"), Err(Error::ReadOnly)));
        assert!(lossy.read_at(4096, &mut [0u8; 1]).is_err());
    }
}
