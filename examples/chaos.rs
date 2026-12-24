//! Chaos-engineering block-device wrapper example.
//!
//! [`ChaosDevice`] wraps any [`BlockDevice`] and injects deterministic faults:
//! read/write/flush/discard errors, read corruption (single-bit flips), and
//! artificial latency. All fault decisions come from a seeded xorshift PRNG,
//! so failures are reproducible across runs.
//!
//! Run a short fault-injection session:
//!
//! ```sh
//! cargo run --example chaos -- mem:1M --seed 7 \
//!     --read-fail 25 --write-fail 25 --corrupt 15 --delay-ms 0 --ops 12
//! ```
//!
//! [`ChaosDevice::metrics`] reports observed operations and injected faults.

use buse::block::check_bounds;
use buse::{BlockDevice, Error, Result};
use std::io;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Fault-injection settings; all percentages must be in `0..=100`.
#[derive(Debug, Clone, Copy)]
pub struct ChaosConfig {
    /// Seed for the deterministic PRNG. Zero is replaced by the default seed.
    pub seed: u64,
    pub read_error_percent: u8,
    pub write_error_percent: u8,
    pub flush_error_percent: u8,
    pub discard_error_percent: u8,
    pub corrupt_read_percent: u8,
    /// Artificial latency added to every operation.
    pub delay_ms: u64,
}

impl Default for ChaosConfig {
    fn default() -> Self {
        Self {
            seed: 0x9E37_79B9_7F4A_7C15,
            read_error_percent: 0,
            write_error_percent: 0,
            flush_error_percent: 0,
            discard_error_percent: 0,
            corrupt_read_percent: 0,
            delay_ms: 0,
        }
    }
}

impl ChaosConfig {
    fn validate(&self) -> Result<()> {
        let rates = [
            ("read_error_percent", self.read_error_percent),
            ("write_error_percent", self.write_error_percent),
            ("flush_error_percent", self.flush_error_percent),
            ("discard_error_percent", self.discard_error_percent),
            ("corrupt_read_percent", self.corrupt_read_percent),
        ];
        for (name, value) in rates {
            if value > 100 {
                return Err(Error::invalid(format!(
                    "chaos: {name} must be between 0 and 100 (got {value})"
                )));
            }
        }
        Ok(())
    }
}

/// Counters observed by a [`ChaosDevice`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChaosMetrics {
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
    pub discards: u64,
    pub read_errors: u64,
    pub write_errors: u64,
    pub flush_errors: u64,
    pub discard_errors: u64,
    pub corrupted_reads: u64,
}

struct ChaosState {
    rng: u64,
    metrics: ChaosMetrics,
}

impl ChaosState {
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

/// Fault-injecting wrapper around another block device.
pub struct ChaosDevice {
    inner: Arc<dyn BlockDevice>,
    config: ChaosConfig,
    state: Mutex<ChaosState>,
}

impl ChaosDevice {
    pub fn new(inner: Arc<dyn BlockDevice>, config: ChaosConfig) -> Result<Self> {
        config.validate()?;
        let seed = if config.seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            config.seed
        };
        Ok(Self {
            inner,
            config,
            state: Mutex::new(ChaosState {
                rng: seed,
                metrics: ChaosMetrics::default(),
            }),
        })
    }

    pub fn config(&self) -> &ChaosConfig {
        &self.config
    }

    pub fn metrics(&self) -> ChaosMetrics {
        self.lock().metrics
    }

    fn lock(&self) -> MutexGuard<'_, ChaosState> {
        self.state.lock().expect("chaos state poisoned")
    }

    fn delay(&self) {
        if self.config.delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.config.delay_ms));
        }
    }

    fn injected_error(operation: &str) -> Error {
        Error::Io(io::Error::other(format!(
            "chaos: injected {operation} failure"
        )))
    }
}

impl BlockDevice for ChaosDevice {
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
        let (fail, corrupt_index) = {
            let mut state = self.lock();
            state.metrics.reads += 1;
            let fail = state.hit(self.config.read_error_percent);
            if fail {
                state.metrics.read_errors += 1;
            }
            let corrupt = !fail && !buf.is_empty() && state.hit(self.config.corrupt_read_percent);
            let corrupt_index = if corrupt {
                Some((state.next_u64() as usize) % buf.len())
            } else {
                None
            };
            (fail, corrupt_index)
        };
        self.delay();
        if fail {
            return Err(Self::injected_error("read"));
        }
        self.inner.read_at(offset, buf)?;
        if let Some(index) = corrupt_index {
            buf[index] ^= 0x01;
            self.lock().metrics.corrupted_reads += 1;
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.inner.read_only() {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size(), offset, buf.len() as u64)?;
        let fail = {
            let mut state = self.lock();
            state.metrics.writes += 1;
            let fail = state.hit(self.config.write_error_percent);
            if fail {
                state.metrics.write_errors += 1;
            }
            fail
        };
        self.delay();
        if fail {
            return Err(Self::injected_error("write"));
        }
        self.inner.write_at(offset, buf)
    }

    fn flush(&self) -> Result<()> {
        let fail = {
            let mut state = self.lock();
            state.metrics.flushes += 1;
            let fail = state.hit(self.config.flush_error_percent);
            if fail {
                state.metrics.flush_errors += 1;
            }
            fail
        };
        self.delay();
        if fail {
            return Err(Self::injected_error("flush"));
        }
        self.inner.flush()
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.inner.read_only() {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size(), offset, len)?;
        let fail = {
            let mut state = self.lock();
            state.metrics.discards += 1;
            let fail = state.hit(self.config.discard_error_percent);
            if fail {
                state.metrics.discard_errors += 1;
            }
            fail
        };
        self.delay();
        if fail {
            return Err(Self::injected_error("discard"));
        }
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
usage: chaos [BACKEND] [OPTIONS]

BACKEND defaults to mem:1M. Options:
  --seed N          PRNG seed (default 7)
  --read-fail PCT   injected read failures, 0..=100 (default 25)
  --write-fail PCT  injected write failures, 0..=100 (default 25)
  --flush-fail PCT  injected flush failures, 0..=100 (default 10)
  --discard-fail PCT injected discard failures, 0..=100 (default 25)
  --corrupt PCT     reads with a flipped bit, 0..=100 (default 15)
  --delay-ms N      latency added per operation (default 0)
  --ops N           demo operations to run (default 12)
  -h, --help        show this help";

fn parse_percent(value: &str, flag: &str) -> Result<u8> {
    let parsed = value
        .parse::<u8>()
        .map_err(|_| Error::invalid(format!("chaos: {flag} needs a value in 0..=100")))?;
    if parsed > 100 {
        return Err(Error::invalid(format!(
            "chaos: {flag} must be between 0 and 100 (got {parsed})"
        )));
    }
    Ok(parsed)
}

fn parse_number<T: std::str::FromStr>(value: &str, flag: &str) -> Result<T> {
    value
        .parse::<T>()
        .map_err(|_| Error::invalid(format!("chaos: {flag} needs a valid number")))
}

fn parse_cli(args: &[String]) -> Result<(String, ChaosConfig, usize, bool)> {
    let mut backend = "mem:1M".to_string();
    let mut config = ChaosConfig {
        seed: 7,
        read_error_percent: 25,
        write_error_percent: 25,
        flush_error_percent: 10,
        discard_error_percent: 25,
        corrupt_read_percent: 15,
        delay_ms: 0,
    };
    let mut ops = 12usize;
    let mut positional_seen = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let mut value = |flag: &str| -> Result<&String> {
            iter.next()
                .ok_or_else(|| Error::invalid(format!("chaos: missing value for {flag}")))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok((backend, config, ops, true)),
            "--seed" => config.seed = parse_number(value("--seed")?, "--seed")?,
            "--read-fail" => {
                config.read_error_percent = parse_percent(value("--read-fail")?, "--read-fail")?
            }
            "--write-fail" => {
                config.write_error_percent = parse_percent(value("--write-fail")?, "--write-fail")?
            }
            "--flush-fail" => {
                config.flush_error_percent = parse_percent(value("--flush-fail")?, "--flush-fail")?
            }
            "--discard-fail" => {
                config.discard_error_percent =
                    parse_percent(value("--discard-fail")?, "--discard-fail")?
            }
            "--corrupt" => {
                config.corrupt_read_percent = parse_percent(value("--corrupt")?, "--corrupt")?
            }
            "--delay-ms" => config.delay_ms = parse_number(value("--delay-ms")?, "--delay-ms")?,
            "--ops" => ops = parse_number(value("--ops")?, "--ops")?,
            other if other.starts_with('-') => {
                return Err(Error::invalid(format!("chaos: unknown option: {other}")))
            }
            other if positional_seen => {
                return Err(Error::invalid(format!(
                    "chaos: unexpected argument '{other}'"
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
            eprintln!("chaos: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    let (backend, config, ops, help) = parse_cli(args)?;
    if help {
        println!("{HELP}");
        return Ok(());
    }
    let inner = buse::open(&backend, false)?;
    let chaos = ChaosDevice::new(inner, config)?;
    println!(
        "chaos wrapping {backend}: seed={} read-fail={}% write-fail={}% \
         flush-fail={}% discard-fail={}% corrupt={}% delay={}ms",
        chaos.config().seed,
        chaos.config().read_error_percent,
        chaos.config().write_error_percent,
        chaos.config().flush_error_percent,
        chaos.config().discard_error_percent,
        chaos.config().corrupt_read_percent,
        chaos.config().delay_ms
    );
    for step in 0..ops {
        let offset = (step as u64 % 4) * 512;
        match step % 4 {
            0 => {
                let data = vec![(step as u8).wrapping_mul(17).wrapping_add(3); 512];
                match chaos.write_at(offset, &data) {
                    Ok(()) => println!("op {step}: write {offset}+512 ok"),
                    Err(error) => println!("op {step}: write {offset}+512 failed: {error}"),
                }
            }
            1 => {
                let mut buf = vec![0u8; 512];
                match chaos.read_at(offset, &mut buf) {
                    Ok(()) => println!(
                        "op {step}: read {offset}+512 ok, first bytes {:02x?}",
                        &buf[..8]
                    ),
                    Err(error) => println!("op {step}: read {offset}+512 failed: {error}"),
                }
            }
            2 => match chaos.flush() {
                Ok(()) => println!("op {step}: flush ok"),
                Err(error) => println!("op {step}: flush failed: {error}"),
            },
            _ => match chaos.discard(offset, 512) {
                Ok(()) => println!("op {step}: discard {offset}+512 ok"),
                Err(error) => println!("op {step}: discard {offset}+512 failed: {error}"),
            },
        }
    }
    let metrics = chaos.metrics();
    println!(
        "metrics: reads={} writes={} flushes={} discards={} read_errors={} \
         write_errors={} flush_errors={} discard_errors={} corrupted_reads={}",
        metrics.reads,
        metrics.writes,
        metrics.flushes,
        metrics.discards,
        metrics.read_errors,
        metrics.write_errors,
        metrics.flush_errors,
        metrics.discard_errors,
        metrics.corrupted_reads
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
    fn pass_through_when_fault_rates_are_zero() {
        let inner = memory(4096, false);
        let config = ChaosConfig::default();
        let chaos = ChaosDevice::new(Arc::clone(&inner), config).unwrap();
        chaos.write_at(10, b"hello").unwrap();
        let mut got = [0u8; 5];
        chaos.read_at(10, &mut got).unwrap();
        assert_eq!(&got, b"hello");
        chaos.discard(0, 512).unwrap();
        chaos.flush().unwrap();
        let mut zeroed = [1u8; 5];
        chaos.read_at(10, &mut zeroed).unwrap();
        assert_eq!(zeroed, [0u8; 5]);

        let metrics = chaos.metrics();
        assert_eq!(metrics.reads, 2);
        assert_eq!(metrics.writes, 1);
        assert_eq!(metrics.discards, 1);
        assert_eq!(metrics.flushes, 1);
        assert_eq!(metrics.read_errors, 0);
        assert_eq!(metrics.write_errors, 0);
        assert_eq!(metrics.corrupted_reads, 0);
    }

    #[test]
    fn injected_errors_do_not_touch_inner_device() {
        let inner = memory(4096, false);
        inner.write_at(0, &[0x5A; 512]).unwrap();
        let config = ChaosConfig {
            seed: 99,
            read_error_percent: 100,
            write_error_percent: 100,
            flush_error_percent: 100,
            discard_error_percent: 100,
            corrupt_read_percent: 100,
            delay_ms: 0,
        };
        let chaos = ChaosDevice::new(Arc::clone(&inner), config).unwrap();
        assert!(matches!(
            chaos.read_at(0, &mut [0u8; 512]),
            Err(Error::Io(_))
        ));
        assert!(matches!(chaos.write_at(0, &[0u8; 512]), Err(Error::Io(_))));
        assert!(matches!(chaos.flush(), Err(Error::Io(_))));
        assert!(matches!(chaos.discard(0, 512), Err(Error::Io(_))));

        let mut direct = [0u8; 512];
        inner.read_at(0, &mut direct).unwrap();
        assert_eq!(direct, [0x5A; 512]);
        let metrics = chaos.metrics();
        assert_eq!(metrics.read_errors, 1);
        assert_eq!(metrics.write_errors, 1);
        assert_eq!(metrics.flush_errors, 1);
        assert_eq!(metrics.discard_errors, 1);
        assert_eq!(metrics.corrupted_reads, 0);
    }

    #[test]
    fn read_corruption_flips_exactly_one_bit() {
        let inner = memory(4096, false);
        inner.write_at(0, &[0xAA; 64]).unwrap();
        let config = ChaosConfig {
            corrupt_read_percent: 100,
            ..ChaosConfig::default()
        };
        let chaos = ChaosDevice::new(Arc::clone(&inner), config).unwrap();
        let mut buf = [0u8; 64];
        chaos.read_at(0, &mut buf).unwrap();
        let changed = buf.iter().filter(|&&byte| byte != 0xAA).count();
        assert_eq!(changed, 1);
        assert!(buf.iter().any(|&byte| byte == 0xAB));
        assert_eq!(chaos.metrics().corrupted_reads, 1);
    }

    #[test]
    fn read_only_and_bounds_are_preserved() {
        let ro = ChaosDevice::new(memory(4096, true), ChaosConfig::default()).unwrap();
        assert!(ro.read_only());
        assert!(matches!(ro.write_at(0, &[0u8; 512]), Err(Error::ReadOnly)));
        assert!(matches!(ro.discard(0, 512), Err(Error::ReadOnly)));

        let rw = ChaosDevice::new(memory(4096, false), ChaosConfig::default()).unwrap();
        assert!(rw.read_at(4096, &mut [0u8; 1]).is_err());
        assert!(rw.write_at(4096, &[0u8; 1]).is_err());
        assert!(rw.discard(4000, 100).is_err());
    }
}
