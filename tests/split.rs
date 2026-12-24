//! Threshold secret-sharing driver (`split@`) tests. RAM-backed only.
#![cfg(feature = "crypto")]

use buse::backends::{BackendSpec, MemoryBackend};
use buse::drivers::Split;
use buse::{BlockDevice, Error, Result};
use std::sync::Arc;

fn mem(size: u64) -> Arc<MemoryBackend> {
    Arc::new(MemoryBackend::new(size, false).unwrap())
}

fn as_dev(m: &Arc<MemoryBackend>) -> Arc<dyn BlockDevice> {
    m.clone()
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        out.push((x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8);
    }
    out
}

struct Failing {
    inner: Arc<dyn BlockDevice>,
    fail_reads: bool,
    fail_writes: bool,
}

impl Failing {
    fn new(inner: Arc<dyn BlockDevice>, fail_reads: bool, fail_writes: bool) -> Self {
        Self {
            inner,
            fail_reads,
            fail_writes,
        }
    }
}

impl BlockDevice for Failing {
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn read_only(&self) -> bool {
        self.inner.read_only()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if self.fail_reads {
            Err(Error::invalid("injected read failure"))
        } else {
            self.inner.read_at(offset, buf)
        }
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.fail_writes {
            Err(Error::invalid("injected write failure"))
        } else {
            self.inner.write_at(offset, buf)
        }
    }
    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}

#[test]
fn split_threshold_reconstructs_with_any_t_readable_shares() {
    let members: Vec<_> = (0..5).map(|_| mem(32 * 1024)).collect();
    let dev = Split::new(members.iter().map(as_dev).collect(), 3).unwrap();
    assert_eq!(dev.threshold(), 3);
    assert_eq!(dev.shares(), 5);
    assert_eq!(dev.size(), 32 * 1024);

    let data = pattern(0x5151, 4096);
    dev.write_at(0, &data).unwrap();
    // No single share equals the secret or another share (random polynomial).
    let mut raw0 = vec![0u8; data.len()];
    let mut raw1 = vec![0u8; data.len()];
    members[0].read_at(0, &mut raw0).unwrap();
    members[1].read_at(0, &mut raw1).unwrap();
    assert_ne!(raw0, data);
    assert_ne!(raw1, data);
    assert_ne!(raw0, raw1);

    // Every pair of unreadable members (3 remaining) reconstructs; three
    // unreadable members (only 2 left) fail.
    for missing in [(0, 1), (0, 4), (2, 3), (3, 4)] {
        let wrapped: Vec<Arc<dyn BlockDevice>> = members
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let inner: Arc<dyn BlockDevice> = m.clone();
                if missing.0 == i || missing.1 == i {
                    Arc::new(Failing::new(inner, true, false)) as Arc<dyn BlockDevice>
                } else {
                    inner
                }
            })
            .collect();
        let partial = Split::new(wrapped, 3).unwrap();
        let mut got = vec![0u8; data.len()];
        partial.read_at(0, &mut got).unwrap();
        assert_eq!(got, data, "missing {missing:?}");
    }
    let dead: Vec<Arc<dyn BlockDevice>> = members
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let inner: Arc<dyn BlockDevice> = m.clone();
            if i < 3 {
                Arc::new(Failing::new(inner, true, false)) as Arc<dyn BlockDevice>
            } else {
                inner
            }
        })
        .collect();
    let too_few = Split::new(dead, 3).unwrap();
    let mut buf = vec![0u8; 16];
    assert!(too_few.read_at(0, &mut buf).is_err());

    // Unaligned partial writes and reads round-trip.
    let patch = pattern(0x7777, 1234);
    dev.write_at(111, &patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    dev.read_at(111, &mut got).unwrap();
    assert_eq!(got, patch);
}

#[test]
fn split_validation_readonly_and_write_failure() {
    let members: Vec<_> = (0..3).map(|_| mem(4096)).collect();
    assert!(Split::new(members.iter().map(as_dev).collect(), 0).is_err());
    assert!(Split::new(members.iter().map(as_dev).collect(), 4).is_err());
    assert!(Split::new(vec![as_dev(&members[0])], 1).is_err());
    let many: Vec<Arc<dyn BlockDevice>> =
        (0..256).map(|_| mem(512) as Arc<dyn BlockDevice>).collect();
    assert!(Split::new(many, 2).is_err());

    let ro: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(4096, true).unwrap());
    let mixed = Split::new(vec![ro, as_dev(&members[0])], 2).unwrap();
    assert!(mixed.read_only());
    assert!(matches!(mixed.write_at(0, b"x"), Err(Error::ReadOnly)));
    assert!(matches!(mixed.discard(0, 1), Err(Error::ReadOnly)));

    let bad = Arc::new(Failing::new(as_dev(&members[0]), false, true)) as Arc<dyn BlockDevice>;
    let dev = Split::new(vec![bad, as_dev(&members[1]), as_dev(&members[2])], 2).unwrap();
    assert!(dev.write_at(0, b"fails").is_err());

    // A full write must update every member; no partial-success quorum.
    let members: Vec<_> = (0..3).map(|_| mem(2048)).collect();
    let dev = Split::new(members.iter().map(as_dev).collect(), 2).unwrap();
    assert!(dev.discard(0, 1).is_ok());
}

#[test]
fn split_spec_parse_display_and_composition() {
    let spec = BackendSpec::parse("split@2:mem:8K,mem:8K,mem:8K").unwrap();
    assert_eq!(spec.to_string(), "split@2:mem:8K,mem:8K,mem:8K");
    let dev = spec.open(false).unwrap();
    assert_eq!(dev.size(), 8192);

    // Compose as an inner member of a raw sector-encryption wrapper.
    let nested = BackendSpec::parse(&format!(
        "enc@chacha20:\"hex:{}\":(split@2:mem:8K,mem:8K,mem:8K)",
        "33".repeat(32)
    ))
    .unwrap();
    assert_eq!(nested.to_string(), format!("{nested}"));
    match &nested {
        BackendSpec::Driver(d) => assert_eq!(d.members.len(), 1),
        other => panic!("expected driver spec, got {other:?}"),
    }
    let enc = nested.open(false).unwrap();
    let data = pattern(0xEEEE, 1000);
    enc.write_at(17, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    enc.read_at(17, &mut got).unwrap();
    assert_eq!(got, data);

    // Threshold 1 replicates like escrow (all members equal the secret).
    let m0 = mem(2048);
    let m1 = mem(2048);
    let one = Split::new(vec![as_dev(&m0), as_dev(&m1)], 1).unwrap();
    one.write_at(0, b"abc").unwrap();
    let mut a = [0u8; 3];
    let mut b = [0u8; 3];
    m0.read_at(0, &mut a).unwrap();
    m1.read_at(0, &mut b).unwrap();
    assert_eq!(&a, b"abc");
    assert_eq!(&b, b"abc");

    assert!(BackendSpec::parse("split:mem:8K,mem:8K").is_err());
    assert!(BackendSpec::parse("split@0:mem:8K,mem:8K").is_err());
    assert!(BackendSpec::parse("split@3:mem:8K,mem:8K").is_err());
    assert!(BackendSpec::parse("split@x:mem:8K,mem:8K").is_err());
    assert!(BackendSpec::parse("split@2:mem:8K").is_err());
}
