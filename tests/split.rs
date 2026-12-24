//! Threshold secret-sharing driver (`split@`) tests. RAM-backed only.
#![cfg(feature = "crypto")]

use buse::backends::{BackendSpec, MemoryBackend};
use buse::drivers::Split;
use buse::{BlockDevice, Error, Result};
use std::sync::Arc;

const HEADER: u64 = 64;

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

/// Failing wrapper that skips payload reads/writes (offset >= header) so the
/// split header remains readable during construction.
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
        if self.fail_reads && offset >= HEADER {
            Err(Error::invalid("injected read failure"))
        } else {
            self.inner.read_at(offset, buf)
        }
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.fail_writes && offset >= HEADER {
            Err(Error::invalid("injected write failure"))
        } else {
            self.inner.write_at(offset, buf)
        }
    }
    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}

/// Read-only view over an already-initialized member.
struct ReadOnly {
    inner: Arc<dyn BlockDevice>,
}

impl ReadOnly {
    fn new(inner: Arc<dyn BlockDevice>) -> Self {
        Self { inner }
    }
}

impl BlockDevice for ReadOnly {
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn read_only(&self) -> bool {
        true
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<()> {
        Err(Error::ReadOnly)
    }
    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}

fn prepare(n: usize, size: u64, threshold: usize) -> (Vec<Arc<MemoryBackend>>, Split) {
    let members: Vec<_> = (0..n).map(|_| mem(size)).collect();
    let dev = Split::new(members.iter().map(as_dev).collect(), threshold).unwrap();
    (members, dev)
}

#[test]
fn split_threshold_reconstructs_with_any_t_readable_shares() {
    let (members, _init) = prepare(5, 64 * 1024, 3);
    let dev = Split::new(members.iter().map(as_dev).collect(), 3).unwrap();
    assert_eq!(dev.threshold(), 3);
    assert_eq!(dev.shares(), 5);
    assert_eq!(dev.size(), Split::logical_size(64 * 1024).unwrap());

    let data = pattern(0x5151, 4096);
    dev.write_at(0, &data).unwrap();
    // Raw member payload/records differ between shares and from the secret.
    let mut raw0 = vec![0u8; 4096];
    let mut raw1 = vec![0u8; 4096];
    members[0].read_at(HEADER, &mut raw0).unwrap();
    members[1].read_at(HEADER, &mut raw1).unwrap();
    assert_ne!(raw0, data[..raw0.len()]);
    assert_ne!(raw1, data[..raw1.len()]);
    assert_ne!(raw0, raw1);

    // Two unreadable members (three readable shares) still reconstruct.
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

    // Three unreadable members leaves only two shares -> error.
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
    let mut buf = [0u8; 16];
    assert!(too_few.read_at(0, &mut buf).is_err());

    // Unaligned partial writes and reads round-trip.
    let patch = pattern(0x7777, 1234);
    dev.write_at(111, &patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    dev.read_at(111, &mut got).unwrap();
    assert_eq!(got, patch);
}

#[test]
fn split_two_slots_survive_failed_writes_and_repair() {
    // Three members, threshold 2: one failed member leaves new generation
    // with 2 shares, the third retains the old copy in its spare slot.
    let (members, dev) = prepare(3, 4096, 2);
    let old = pattern(0x1111, 512);
    dev.write_at(0, &old).unwrap();
    let bad: Vec<Arc<dyn BlockDevice>> = members
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let inner: Arc<dyn BlockDevice> = m.clone();
            if i == 2 {
                Arc::new(Failing::new(inner, false, true)) as Arc<dyn BlockDevice>
            } else {
                inner
            }
        })
        .collect();
    let partial = Split::new(bad, 2).unwrap();
    let new = pattern(0x2222, 512);
    assert!(partial.write_at(0, &new).is_err());
    // Two shares of the new generation reconstruct it.
    let normal = Split::new(members.iter().map(as_dev).collect(), 2).unwrap();
    let mut got = vec![0u8; 512];
    normal.read_at(0, &mut got).unwrap();
    assert_eq!(got, new);
    // Repair adds the missing generation to member 2; subsequent reads still work.
    normal.repair().unwrap();
    let mut got = vec![0u8; 512];
    normal.read_at(0, &mut got).unwrap();
    assert_eq!(got, new);

    // Threshold 3 with only one updated member cannot reach a new-generation
    // quorum; the old generation remains readable from spare slots.
    let (members, dev) = prepare(3, 4096, 3);
    let old = pattern(0x3333, 512);
    dev.write_at(0, &old).unwrap();
    let bad: Vec<Arc<dyn BlockDevice>> = members
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let inner: Arc<dyn BlockDevice> = m.clone();
            if i >= 1 {
                Arc::new(Failing::new(inner, false, true)) as Arc<dyn BlockDevice>
            } else {
                inner
            }
        })
        .collect();
    let partial = Split::new(bad, 3).unwrap();
    assert!(partial.write_at(0, &pattern(0x4444, 512)).is_err());
    let normal = Split::new(members.iter().map(as_dev).collect(), 3).unwrap();
    let mut got = vec![0u8; 512];
    normal.read_at(0, &mut got).unwrap();
    assert_eq!(got, old);
}

#[test]
fn split_headers_order_readonly_and_validation() {
    // Fresh writable members auto-initialize headers.
    let (members, dev) = prepare(3, 4096, 2);
    assert!(dev.size() > 0);
    // Reordering members is rejected by the per-share index header.
    let swapped = vec![
        as_dev(&members[1]),
        as_dev(&members[0]),
        as_dev(&members[2]),
    ];
    assert!(Split::new(swapped, 2).is_err());
    // Wrong threshold also mismatches the headers.
    assert!(Split::new(members.iter().map(as_dev).collect(), 3).is_err());

    // Fresh read-only members require initialization first.
    let ro: Vec<Arc<dyn BlockDevice>> = (0..3)
        .map(|_| Arc::new(MemoryBackend::new(4096, true).unwrap()) as Arc<dyn BlockDevice>)
        .collect();
    assert!(Split::new(ro, 2).is_err());

    // Initialized member wrapped read-only makes the device read-only.
    let (members, _dev) = prepare(3, 4096, 2);
    let ro_member: Arc<dyn BlockDevice> = Arc::new(ReadOnly::new(as_dev(&members[0])));
    let mixed = Split::new(vec![ro_member, as_dev(&members[1]), as_dev(&members[2])], 2).unwrap();
    assert!(mixed.read_only());
    assert!(matches!(mixed.write_at(0, b"x"), Err(Error::ReadOnly)));
    assert!(matches!(mixed.discard(0, 1), Err(Error::ReadOnly)));

    // Constructor validation.
    let members: Vec<_> = (0..3).map(|_| mem(4096)).collect();
    assert!(Split::new(members.iter().map(as_dev).collect(), 0).is_err());
    assert!(Split::new(members.iter().map(as_dev).collect(), 4).is_err());
    assert!(Split::new(vec![as_dev(&members[0])], 1).is_err());
    let many: Vec<Arc<dyn BlockDevice>> = (0..256)
        .map(|_| mem(2048) as Arc<dyn BlockDevice>)
        .collect();
    assert!(Split::new(many, 2).is_err());
    assert!(Split::new(
        vec![
            Arc::new(MemoryBackend::new(64, false).unwrap()) as Arc<dyn BlockDevice>,
            as_dev(&mem(4096)),
        ],
        2
    )
    .is_err());
}

#[test]
fn split_spec_parse_display_and_composition() {
    let spec = BackendSpec::parse("split@2:mem:8K,mem:8K,mem:8K").unwrap();
    assert_eq!(spec.to_string(), "split@2:mem:8K,mem:8K,mem:8K");
    let dev = spec.open(false).unwrap();
    assert_eq!(dev.size(), Split::logical_size(8192).unwrap());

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
    // The nested split initializes its own private members on writable open.
    let data = pattern(0xEEEE, 1000);
    enc.write_at(17, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    enc.read_at(17, &mut got).unwrap();
    assert_eq!(got, data);

    // Threshold 1 replicates: all members hold the same share records.
    let m0 = mem(4096);
    let m1 = mem(4096);
    let one = Split::new(vec![as_dev(&m0), as_dev(&m1)], 1).unwrap();
    one.write_at(0, b"abc").unwrap();
    let mut raw0 = vec![0u8; 4096];
    let mut raw1 = vec![0u8; 4096];
    m0.read_at(0, &mut raw0).unwrap();
    m1.read_at(0, &mut raw1).unwrap();
    assert_eq!(raw0[HEADER as usize..], raw1[HEADER as usize..]);

    assert!(BackendSpec::parse("split:mem:8K,mem:8K").is_err());
    assert!(BackendSpec::parse("split@0:mem:8K,mem:8K").is_err());
    assert!(BackendSpec::parse("split@3:mem:8K,mem:8K").is_err());
    assert!(BackendSpec::parse("split@x:mem:8K,mem:8K").is_err());
    assert!(BackendSpec::parse("split@2:mem:8K").is_err());
}

#[test]
fn split_aead_composition_and_cli_init() {
    use buse::aead::AEAD_RECORD_SIZE;
    use std::process::Command;

    let key_hex = "44".repeat(32);
    // enc@ with an AEAD cipher routes to Aead and requires initialization.
    let tmp = std::env::temp_dir().join(format!("buse-split-aead-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let members: Vec<String> = (0..3)
        .map(|i| {
            let path = tmp.join(format!("share{i}.img"));
            std::fs::File::create(&path)
                .unwrap()
                .set_len(64 * 540)
                .unwrap();
            format!("file:{}", path.display())
        })
        .collect();
    let spec = format!(
        "aead@aes-256-gcm:\"hex:{key_hex}\":(split@2:{})",
        members.join(",")
    );
    // Split initializes headers on open; AEAD needs buse init to write zeros.
    let init = Command::new(env!("CARGO_BIN_EXE_buse"))
        .args(["init", &spec])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(String::from_utf8_lossy(&init.stdout).contains("initialized"));
    assert_eq!(AEAD_RECORD_SIZE, 540);
    let _ = std::fs::remove_dir_all(&tmp);
}
