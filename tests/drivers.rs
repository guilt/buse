//! Tests for the sample disk drivers. Every member device is a `MemoryBackend`
//! (RAM), so the suite performs no disk I/O and does not wear the SSD.

use buse::backends::{BackendSpec, DriverKind, MemoryBackend};
use buse::drivers::{Escrow, Raid0, Raid1, Raid4, Raid5, RaidZ};
use buse::{BlockDevice, Error, Result};
use std::sync::Arc;

fn mem(size: u64) -> Arc<MemoryBackend> {
    Arc::new(MemoryBackend::new(size, false).unwrap())
}

fn mems(n: usize, size: u64) -> Vec<Arc<MemoryBackend>> {
    (0..n).map(|_| mem(size)).collect()
}

fn as_dev(m: &Arc<MemoryBackend>) -> Arc<dyn BlockDevice> {
    m.clone()
}

fn devs(members: &[Arc<MemoryBackend>]) -> Vec<Arc<dyn BlockDevice>> {
    members.iter().map(as_dev).collect()
}

fn ro_mems(n: usize, size: u64) -> Vec<Arc<dyn BlockDevice>> {
    (0..n)
        .map(|_| Arc::new(MemoryBackend::new(size, true).unwrap()) as Arc<dyn BlockDevice>)
        .collect()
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

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0);
        self.next() % n
    }
}

/// Randomized read/write model test: random unaligned writes and reads are
/// checked against a reference byte vector, followed by full-device checks.
fn exercise(device: &dyn BlockDevice, seed: u64) {
    let size = device.size();
    assert!(size > 0);
    // Seed the model from the current device contents so the test can be run
    // on a device that already contains data.
    let mut model = vec![0u8; size as usize];
    device.read_at(0, &mut model).unwrap();
    let mut rng = Rng::new(seed);

    for step in 0..250u64 {
        let max_len = size.min(4096) as usize;
        let len = rng.below(max_len as u64) as usize + 1;
        let off = rng.below(size - len as u64 + 1);
        if step % 3 == 0 {
            let data = pattern(seed ^ (step << 16) ^ 0x55, len);
            device.write_at(off, &data).unwrap();
            model[off as usize..off as usize + len].copy_from_slice(&data);
        } else {
            let mut buf = vec![0u8; len];
            device.read_at(off, &mut buf).unwrap();
            assert_eq!(
                &buf[..],
                &model[off as usize..off as usize + len],
                "read mismatch at step {step}, offset {off}, len {len}"
            );
        }
    }

    let mut full = vec![0u8; size as usize];
    device.read_at(0, &mut full).unwrap();
    assert_eq!(full, model, "full-device read mismatch after random ops");

    let data = pattern(seed ^ 0xABCD_EF01, size as usize);
    device.write_at(0, &data).unwrap();
    let mut full = vec![0u8; size as usize];
    device.read_at(0, &mut full).unwrap();
    assert_eq!(full, data, "full-device write/read mismatch");

    // Zero-length operations at the very end of the device are legal.
    device.read_at(size, &mut []).unwrap();
    device.write_at(size, &[]).unwrap();
}

fn cross_boundary(device: &dyn BlockDevice, chunk: usize) {
    let size = device.size();
    let off = chunk as u64 - 7;
    let len = chunk * 2 + 19;
    assert!(
        off + len as u64 <= size,
        "device too small for cross_boundary"
    );
    let data = pattern(0xC0FFEE ^ len as u64, len);
    device.write_at(off, &data).unwrap();
    let mut got = vec![0u8; len];
    device.read_at(off, &mut got).unwrap();
    assert_eq!(got, data);

    let mid = len / 3;
    let mut a = vec![0u8; mid];
    let mut b = vec![0u8; len - mid];
    device.read_at(off, &mut a).unwrap();
    device.read_at(off + mid as u64, &mut b).unwrap();
    assert_eq!(&a[..], &data[..mid]);
    assert_eq!(&b[..], &data[mid..]);
}

fn assert_bounds(device: &dyn BlockDevice) {
    let size = device.size();
    let buf = [0u8; 8];
    assert!(device.read_at(size - 4, &mut [0u8; 8]).is_err());
    assert!(device.write_at(size - 4, &buf).is_err());
    assert!(device.read_at(size, &mut [0u8; 1]).is_err());
    assert!(device.read_at(size + 1, &mut []).is_err());
    assert!(device.write_at(size + 1, &[]).is_err());
}

fn read_chunk(m: &Arc<MemoryBackend>, off: u64, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    m.read_at(off, &mut b).unwrap();
    b
}

fn xor_into(acc: &mut [u8], data: &[u8]) {
    for (a, b) in acc.iter_mut().zip(data) {
        *a ^= *b;
    }
}

/// Test double that injects read and/or write failures for degraded tests.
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

    fn block_size(&self) -> u32 {
        self.inner.block_size()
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

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        self.inner.discard(offset, len)
    }
}

// ---------------------------------------------------------------- RAID-0

#[test]
fn raid0_striping_capacity_and_integrity() {
    let members = mems(3, 64 * 1024);
    let dev = Raid0::with_chunk(devs(&members), 4096).unwrap();
    assert_eq!(dev.size(), 3 * 64 * 1024);
    assert_eq!(dev.chunk_size(), 4096);

    // Logical chunk k -> member k % 3 at offset (k / 3) * chunk.
    let mut chunks = Vec::new();
    for k in 0..7u64 {
        let c = pattern(0x100 + k, 4096);
        dev.write_at(k * 4096, &c).unwrap();
        let disk = (k % 3) as usize;
        let off = (k / 3) * 4096;
        assert_eq!(
            read_chunk(&members[disk], off, 4096),
            c,
            "chunk {k} placement"
        );
        chunks.push(c);
    }
    let mut got = vec![0u8; 7 * 4096];
    dev.read_at(0, &mut got).unwrap();
    for (k, c) in chunks.iter().enumerate() {
        assert_eq!(&got[k * 4096..(k + 1) * 4096], &c[..]);
    }

    cross_boundary(&dev, 4096);
    exercise(&dev, 0x101);
    assert_bounds(&dev);
    dev.flush().unwrap();
}

#[test]
fn raid0_uses_smallest_member_capacity() {
    let a = mem(32 * 1024);
    let b = mem(64 * 1024);
    let c = mem(16 * 1024);
    let dev = Raid0::with_chunk(vec![as_dev(&a), as_dev(&b), as_dev(&c)], 4096).unwrap();
    assert_eq!(dev.size(), 3 * 16 * 1024);
    exercise(&dev, 0x102);
}

#[test]
fn raid0_validation_and_read_only() {
    let two = || devs(&mems(2, 64 * 1024));
    assert!(Raid0::with_chunk(two(), 1000).is_err());
    assert!(Raid0::with_chunk(two(), 256).is_err());
    assert!(Raid0::new(devs(&mems(1, 64 * 1024))).is_err());
    assert!(Raid0::with_chunk(devs(&mems(2, 1024)), 4096).is_err());
    let zero = Arc::new(MemoryBackend::new(0, false).unwrap()) as Arc<dyn BlockDevice>;
    assert!(Raid0::new(vec![zero, as_dev(&mem(64 * 1024))]).is_err());

    let dev = Raid0::new(two()).unwrap();
    assert_eq!(dev.chunk_size(), 64 * 1024);
    assert_eq!(dev.size(), 128 * 1024);

    let ro = Raid0::with_chunk(
        vec![
            Arc::new(MemoryBackend::new(64 * 1024, true).unwrap()) as Arc<dyn BlockDevice>,
            as_dev(&mem(64 * 1024)),
        ],
        4096,
    )
    .unwrap();
    assert!(ro.read_only());
    assert!(matches!(ro.write_at(0, b"x"), Err(Error::ReadOnly)));
    assert!(matches!(ro.discard(0, 1), Err(Error::ReadOnly)));
    let mut b = [0u8; 4];
    ro.read_at(0, &mut b).unwrap();
}

// ---------------------------------------------------------------- RAID-1

#[test]
fn raid1_mirrors_and_falls_back_on_read_failure() {
    let members = mems(3, 32 * 1024);
    let dev = Raid1::new(devs(&members)).unwrap();
    assert_eq!(dev.size(), 32 * 1024);

    let data = pattern(0x201, 32 * 1024);
    dev.write_at(0, &data).unwrap();
    for (i, m) in members.iter().enumerate() {
        assert_eq!(read_chunk(m, 0, data.len()), data, "member {i} mirror copy");
    }
    let mut got = vec![0u8; data.len()];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);

    // First member fails reads: read falls back to the second.
    let m0 = mem(32 * 1024);
    let m1 = mem(32 * 1024);
    let failing = Arc::new(Failing::new(as_dev(&m0), true, false)) as Arc<dyn BlockDevice>;
    let degraded = Raid1::new(vec![failing, as_dev(&m1)]).unwrap();
    degraded.write_at(0, b"mirror-data").unwrap();
    let mut got = vec![0u8; 11];
    degraded.read_at(0, &mut got).unwrap();
    assert_eq!(&got[..], &b"mirror-data"[..]);

    // Safest default requires all mirror writes; explicit quorum=1 allows a
    // member that fails writes to be skipped.
    let m2 = mem(32 * 1024);
    let m3 = mem(32 * 1024);
    let bad_writer = Arc::new(Failing::new(as_dev(&m2), true, true)) as Arc<dyn BlockDevice>;
    let strict = Raid1::new(vec![bad_writer.clone(), as_dev(&m3)]).unwrap();
    assert_eq!(strict.quorum(), 2);
    assert!(strict.write_at(0, b"strict").is_err());
    let degraded_w = Raid1::with_quorum(vec![bad_writer, as_dev(&m3)], 1).unwrap();
    degraded_w.write_at(0, b"degraded").unwrap();
    assert_eq!(read_chunk(&m3, 0, 8), b"degraded".to_vec());
    let mut got = vec![0u8; 8];
    degraded_w.read_at(0, &mut got).unwrap();
    assert_eq!(&got[..], &b"degraded"[..]);

    // All members failing reads -> error.
    let f1 = Arc::new(Failing::new(as_dev(&mem(4096)), true, false)) as Arc<dyn BlockDevice>;
    let f2 = Arc::new(Failing::new(as_dev(&mem(4096)), true, false)) as Arc<dyn BlockDevice>;
    let dead = Raid1::new(vec![f1, f2]).unwrap();
    let mut buf = [0u8; 4];
    assert!(dead.read_at(0, &mut buf).is_err());
}

#[test]
fn raid1_capacity_readonly_and_integrity() {
    let a = mem(16 * 1024);
    let b = mem(64 * 1024);
    let dev = Raid1::new(vec![as_dev(&a), as_dev(&b)]).unwrap();
    assert_eq!(dev.size(), 16 * 1024);
    exercise(&dev, 0x202);
    cross_boundary(&dev, 4096);
    assert_bounds(&dev);

    // One read-only member: default quorum rejects writes, explicit
    // quorum=1 writes through the healthy mirror copy.
    let rw = mem(8192);
    let ro_member = Arc::new(MemoryBackend::new(8192, true).unwrap()) as Arc<dyn BlockDevice>;
    let strict = Raid1::new(vec![ro_member.clone(), as_dev(&rw)]).unwrap();
    assert!(!strict.read_only());
    assert!(strict.write_at(0, b"no").is_err());
    let mixed = Raid1::with_quorum(vec![ro_member, as_dev(&rw)], 1).unwrap();
    assert!(!mixed.read_only());
    mixed.write_at(0, b"ok").unwrap();
    assert_eq!(read_chunk(&rw, 0, 2), b"ok".to_vec());

    // All members read-only -> device read-only and rejects writes.
    let all_ro = Raid1::new(ro_mems(2, 8192)).unwrap();
    assert!(all_ro.read_only());
    assert!(matches!(all_ro.write_at(0, b"x"), Err(Error::ReadOnly)));
    assert!(matches!(all_ro.discard(0, 1), Err(Error::ReadOnly)));

    // Validation.
    assert!(Raid1::new(devs(&mems(1, 8192))).is_err());
    assert!(Raid1::new(ro_mems(0, 0)).is_err());
    let zero = Arc::new(MemoryBackend::new(0, false).unwrap()) as Arc<dyn BlockDevice>;
    assert!(Raid1::new(vec![zero, as_dev(&mem(8192))]).is_err());
}

// ---------------------------------------------------------------- RAID-4

fn verify_raid4_parity(members: &[Arc<MemoryBackend>], chunk: usize, stripes: u64) {
    let n = members.len();
    for s in 0..stripes {
        let off = s * chunk as u64;
        let mut parity = vec![0u8; chunk];
        for m in members.iter().take(n - 1) {
            xor_into(&mut parity, &read_chunk(m, off, chunk));
        }
        assert_eq!(
            read_chunk(&members[n - 1], off, chunk),
            parity,
            "raid4 parity mismatch at stripe {s}"
        );
    }
}

#[test]
fn raid4_parity_layout_and_updates() {
    let chunk = 4096usize;
    let members = mems(3, 64 * 1024);
    let dev = Raid4::with_chunk(devs(&members), chunk).unwrap();
    assert_eq!(dev.size(), 2 * 64 * 1024);
    assert_eq!(dev.data_disks(), 2);

    // Stripe 0 and 1 data placement + parity.
    for k in 0..4u64 {
        let c = pattern(0x400 + k, chunk);
        dev.write_at(k * chunk as u64, &c).unwrap();
        let stripe = k / 2;
        let d = (k % 2) as usize;
        assert_eq!(
            read_chunk(&members[d], stripe * chunk as u64, chunk),
            c,
            "raid4 chunk {k} placement"
        );
    }
    verify_raid4_parity(&members, chunk, 2);

    // Partial unaligned overwrite inside stripe 1 (read-modify-write).
    let patch = pattern(0x4FF, 333);
    dev.write_at(chunk as u64 + 100, &patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    dev.read_at(chunk as u64 + 100, &mut got).unwrap();
    assert_eq!(got, patch);
    verify_raid4_parity(&members, chunk, 2);

    // Full-stripe write (skips the read side of RMW).
    let full = pattern(0x4F0, 2 * chunk);
    dev.write_at(2 * chunk as u64, &full).unwrap();
    verify_raid4_parity(&members, chunk, 3);

    cross_boundary(&dev, chunk);
    exercise(&dev, 0x401);
    let stripes = dev.size() / (2 * chunk as u64);
    verify_raid4_parity(&members, chunk, stripes);
    assert_bounds(&dev);
}

#[test]
fn raid4_four_members_integrity() {
    let chunk = 4096usize;
    let members = mems(4, 32 * 1024);
    let dev = Raid4::with_chunk(devs(&members), chunk).unwrap();
    assert_eq!(dev.size(), 3 * 32 * 1024);
    assert_eq!(dev.data_disks(), 3);
    exercise(&dev, 0x402);
    verify_raid4_parity(&members, chunk, (32 * 1024 / chunk) as u64);
}

#[test]
fn raid4_validation_and_read_only() {
    assert!(Raid4::new(devs(&mems(2, 64 * 1024))).is_err());
    assert!(Raid4::with_chunk(devs(&mems(3, 64 * 1024)), 1000).is_err());
    assert!(Raid4::with_chunk(devs(&mems(3, 1024)), 4096).is_err());

    let dev = Raid4::new(devs(&mems(3, 128 * 1024))).unwrap();
    assert_eq!(dev.chunk_size(), 64 * 1024);
    assert_eq!(dev.size(), 2 * 128 * 1024);

    let mut members = mems(3, 64 * 1024);
    members[2] = Arc::new(MemoryBackend::new(64 * 1024, true).unwrap());
    let ro = Raid4::with_chunk(devs(&members), 4096).unwrap();
    assert!(ro.read_only());
    assert!(matches!(ro.write_at(0, b"x"), Err(Error::ReadOnly)));
    assert!(matches!(ro.discard(0, 1), Err(Error::ReadOnly)));
    let mut b = [0u8; 4];
    ro.read_at(0, &mut b).unwrap();
}

// ---------------------------------------------------------------- RAID-5

fn verify_raid5_parity(members: &[Arc<MemoryBackend>], chunk: usize, stripes: u64) {
    let n = members.len();
    for s in 0..stripes {
        let p = (s as usize) % n;
        let off = s * chunk as u64;
        let mut parity = vec![0u8; chunk];
        for j in 0..n - 1 {
            let disk = (p + 1 + j) % n;
            xor_into(&mut parity, &read_chunk(&members[disk], off, chunk));
        }
        assert_eq!(
            read_chunk(&members[p], off, chunk),
            parity,
            "raid5 parity mismatch at stripe {s}"
        );
    }
}

#[test]
fn raid5_rotating_parity_layout_and_updates() {
    let chunk = 4096usize;
    let members = mems(4, 64 * 1024);
    let dev = Raid5::with_chunk(devs(&members), chunk).unwrap();
    assert_eq!(dev.size(), 3 * 64 * 1024);
    assert_eq!(dev.data_disks(), 3);

    // Stripe 0: parity on disk 0, data on 1,2,3.
    // Stripe 1: parity on disk 1, data on 2,3,0.
    for k in 0..6u64 {
        let c = pattern(0x500 + k, chunk);
        dev.write_at(k * chunk as u64, &c).unwrap();
        let stripe = (k / 3) as usize;
        let j = (k % 3) as usize;
        let p = stripe % 4;
        let disk = (p + 1 + j) % 4;
        let off = stripe as u64 * chunk as u64;
        assert_eq!(
            read_chunk(&members[disk], off, chunk),
            c,
            "raid5 chunk {k} placement"
        );
    }
    verify_raid5_parity(&members, chunk, 2);

    // Partial unaligned overwrite in stripe 1 (RMW).
    let patch = pattern(0x5FF, 777);
    dev.write_at(3 * chunk as u64 + 55, &patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    dev.read_at(3 * chunk as u64 + 55, &mut got).unwrap();
    assert_eq!(got, patch);
    verify_raid5_parity(&members, chunk, 2);

    // Full stripe write to stripe 2 (parity disk 2 -> data disks 3,0,1).
    let full = pattern(0x5F0, 3 * chunk);
    dev.write_at(6 * chunk as u64, &full).unwrap();
    verify_raid5_parity(&members, chunk, 3);

    cross_boundary(&dev, chunk);
    exercise(&dev, 0x501);
    verify_raid5_parity(&members, chunk, (64 * 1024 / chunk) as u64);
    assert_bounds(&dev);
}

#[test]
fn raid5_three_members_and_validation() {
    let chunk = 4096usize;
    let members = mems(3, 32 * 1024);
    let dev = Raid5::with_chunk(devs(&members), chunk).unwrap();
    assert_eq!(dev.size(), 2 * 32 * 1024);
    exercise(&dev, 0x502);
    verify_raid5_parity(&members, chunk, (32 * 1024 / chunk) as u64);

    assert!(Raid5::new(devs(&mems(2, 64 * 1024))).is_err());
    assert!(Raid5::with_chunk(devs(&mems(3, 64 * 1024)), 1000).is_err());
    assert!(Raid5::with_chunk(devs(&mems(3, 1024)), 4096).is_err());

    let mut members = mems(3, 64 * 1024);
    members[1] = Arc::new(MemoryBackend::new(64 * 1024, true).unwrap());
    let ro = Raid5::with_chunk(devs(&members), 4096).unwrap();
    assert!(ro.read_only());
    assert!(matches!(ro.write_at(0, b"x"), Err(Error::ReadOnly)));
    assert!(matches!(ro.discard(0, 1), Err(Error::ReadOnly)));
    let mut b = [0u8; 4];
    ro.read_at(0, &mut b).unwrap();
}

// ---------------------------------------------------------------- RAID-Z

fn expected_raidz_capacity(members: usize, member_size: u64, sector: usize) -> u64 {
    let n = members as u64;
    let p = n - 1;
    let s = n * (n - 1) / 2;
    let c = s + p;
    let max_total = (member_size / sector as u64) * n;
    let q = max_total / c;
    let rem = max_total % c;
    let mut r = 0u64;
    while r < p && (r + 1) * (r + 4) / 2 <= rem {
        r += 1;
    }
    (q * s + r * (r + 1) / 2) * sector as u64
}

/// Independently verify RAID-Z's variable-width ring layout: slot continuity,
/// parity (XOR of data chunks), and logical-to-physical data mapping.
fn verify_raidz_layout(driver: &RaidZ, members: &[Arc<MemoryBackend>], sector: usize) {
    let n = members.len() as u64;
    let p = n - 1;
    let s_cycle = n * (n - 1) / 2;
    let c_cycle = s_cycle + p;
    let stripes = driver.stripes();
    let total_slots = n * (members[0].size() / sector as u64);
    let mut prev_start = 0u64;

    for s in 0..stripes {
        let w = 1 + s % p;
        let q = s / p;
        let k = s % p;
        let start = q * c_cycle + k * (k + 3) / 2;
        assert_eq!(start, prev_start, "raidz slot continuity at stripe {s}");
        assert_eq!(driver.stripe_width(s) as u64, w);
        assert_eq!(driver.stripe_start_slot(s), start);

        // Parity check from raw member data.
        let mut parity = vec![0u8; sector];
        let mut physical = Vec::new();
        for j in 0..w {
            let slot = start + j;
            let disk = (slot % n) as usize;
            let off = (slot / n) * sector as u64;
            let c = read_chunk(&members[disk], off, sector);
            xor_into(&mut parity, &c);
            physical.extend_from_slice(&c);
        }
        let pslot = start + w;
        assert!(pslot < total_slots, "parity slot {pslot} out of range");
        let pdisk = (pslot % n) as usize;
        let poff = (pslot / n) * sector as u64;
        assert_eq!(
            read_chunk(&members[pdisk], poff, sector),
            parity,
            "raidz parity mismatch at stripe {s}"
        );

        // Logical stripe bytes equal the concatenated physical data chunks.
        let logical_off = (q * s_cycle + k * (k + 1) / 2) * sector as u64;
        let mut logical = vec![0u8; w as usize * sector];
        driver.read_at(logical_off, &mut logical).unwrap();
        assert_eq!(
            logical, physical,
            "raidz logical/physical mismatch at stripe {s}"
        );

        prev_start = start + w + 1;
    }
    assert!(prev_start <= total_slots);
}

#[test]
fn raidz_variable_width_layout_capacity_and_parity() {
    let sector = 4096usize;
    let members = mems(4, 64 * 1024);
    let dev = RaidZ::with_sector(devs(&members), sector).unwrap();
    // N=4: widths 1,2,3; S=6 data chunks, C=9 total chunks per cycle.
    // 16 chunks/disk * 4 = 64 slots -> 7 full cycles (63 slots) + 0 remainder,
    // i.e. 21 stripes and 7*6 = 42 logical chunks.
    assert_eq!(dev.stripes(), 21);
    assert_eq!(dev.size(), 42 * 4096);
    assert_eq!(dev.size(), expected_raidz_capacity(4, 64 * 1024, sector));

    let data = pattern(0x700, dev.size() as usize);
    dev.write_at(0, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
    verify_raidz_layout(&dev, &members, sector);

    // Partial unaligned RMW within stripe 1 (width 2) spanning both chunks.
    let stripe1_off = sector as u64;
    let patch = pattern(0x7F1, 5000);
    dev.write_at(stripe1_off + 33, &patch).unwrap();
    let mut back = vec![0u8; patch.len()];
    dev.read_at(stripe1_off + 33, &mut back).unwrap();
    assert_eq!(back, patch);
    verify_raidz_layout(&dev, &members, sector);

    // Full-stripe writes: stripe 0 (width 1) and stripe 2 (width 3).
    let s0 = pattern(0x7A0, sector);
    dev.write_at(0, &s0).unwrap();
    let stripe2_off = 3 * sector as u64; // widths 1 + 2 precede stripe 2
    let s2 = pattern(0x7A2, 3 * sector);
    dev.write_at(stripe2_off, &s2).unwrap();
    verify_raidz_layout(&dev, &members, sector);

    cross_boundary(&dev, sector);
    exercise(&dev, 0x701);
    verify_raidz_layout(&dev, &members, sector);
    assert_bounds(&dev);
}

#[test]
fn raidz_other_geometry_capacities_and_integrity() {
    let sector = 4096usize;

    // N=3: P=2, S=3, C=5; 8 chunks/disk -> 24 slots -> q=4 (20), rem=4, r=1
    // -> T=9 stripes, 13 logical chunks.
    let m3 = mems(3, 32 * 1024);
    let d3 = RaidZ::with_sector(devs(&m3), sector).unwrap();
    assert_eq!(d3.stripes(), 9);
    assert_eq!(d3.size(), 13 * 4096);
    assert_eq!(d3.size(), expected_raidz_capacity(3, 32 * 1024, sector));
    exercise(&d3, 0x702);
    verify_raidz_layout(&d3, &m3, sector);

    // N=5: P=4, S=10, C=14; 16 chunks/disk -> 80 slots -> q=5 (70), rem=10,
    // r=3 -> T=23 stripes, 56 logical chunks.
    let m5 = mems(5, 64 * 1024);
    let d5 = RaidZ::with_sector(devs(&m5), sector).unwrap();
    assert_eq!(d5.stripes(), 23);
    assert_eq!(d5.size(), 56 * 4096);
    assert_eq!(d5.size(), expected_raidz_capacity(5, 64 * 1024, sector));
    exercise(&d5, 0x703);
    verify_raidz_layout(&d5, &m5, sector);

    // N=2: P=1, every stripe is 1 data chunk + 1 parity chunk (mirror-like).
    let m2 = mems(2, 16 * 1024);
    let d2 = RaidZ::with_sector(devs(&m2), sector).unwrap();
    assert_eq!(d2.stripes(), 4);
    assert_eq!(d2.size(), 4 * 4096);
    exercise(&d2, 0x704);
    verify_raidz_layout(&d2, &m2, sector);
}

#[test]
fn raidz_validation_and_read_only() {
    assert!(RaidZ::new(devs(&mems(1, 64 * 1024))).is_err());
    assert!(RaidZ::with_sector(devs(&mems(3, 64 * 1024)), 1000).is_err());
    assert!(RaidZ::with_sector(devs(&mems(3, 64 * 1024)), 256).is_err());
    assert!(RaidZ::with_sector(devs(&mems(3, 2048)), 4096).is_err());

    let dev = RaidZ::new(devs(&mems(3, 256 * 1024))).unwrap();
    assert_eq!(dev.sector_size(), 4096);

    let mut members = mems(3, 64 * 1024);
    members[2] = Arc::new(MemoryBackend::new(64 * 1024, true).unwrap());
    let ro = RaidZ::with_sector(devs(&members), 4096).unwrap();
    assert!(ro.read_only());
    assert!(matches!(ro.write_at(0, b"x"), Err(Error::ReadOnly)));
    assert!(matches!(ro.discard(0, 1), Err(Error::ReadOnly)));
    let mut b = [0u8; 4];
    ro.read_at(0, &mut b).unwrap();
}

// ---------------------------------------------------------------- Escrow

#[test]
fn escrow_three_way_majority_recovers_corrupted_bits() {
    let members = mems(3, 32 * 1024);
    let dev = Escrow::new(devs(&members)).unwrap();
    assert_eq!(dev.ways(), 3);
    assert_eq!(dev.size(), 32 * 1024);

    let data = pattern(0xE00, 4096);
    dev.write_at(0, &data).unwrap();
    for (i, m) in members.iter().enumerate() {
        assert_eq!(read_chunk(m, 0, data.len()), data, "escrow member {i} copy");
    }

    // Corrupt the low nibble on member 0 and the high nibble on member 1: every
    // bit is wrong on at most one member, so majority vote recovers the data.
    let mut c0 = read_chunk(&members[0], 0, data.len());
    let mut c1 = read_chunk(&members[1], 0, data.len());
    for b in c0.iter_mut() {
        *b ^= 0x0F;
    }
    for b in c1.iter_mut() {
        *b ^= 0xF0;
    }
    members[0].write_at(0, &c0).unwrap();
    members[1].write_at(0, &c1).unwrap();

    let mut got = vec![0u8; data.len()];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);

    // Unaligned read through the corrupted region.
    let mut part = vec![0u8; 1000];
    dev.read_at(17, &mut part).unwrap();
    assert_eq!(&part[..], &data[17..1017]);
}

#[test]
fn escrow_five_way_tolerates_two_bad_members() {
    let members = mems(5, 16 * 1024);
    let dev = Escrow::new(devs(&members)).unwrap();
    let data = pattern(0xE01, 2048);
    dev.write_at(0, &data).unwrap();

    // Two fully corrupted members: the 3 good copies still win the majority.
    for m in &members[0..2] {
        m.write_at(0, &vec![0xFFu8; data.len()]).unwrap();
    }
    let mut got = vec![0u8; data.len()];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);

    // Corrupt three members in disjoint bit positions: each bit has at most one
    // wrong copy out of five.
    for m in &members {
        m.write_at(0, &data).unwrap();
    }
    for (i, mask) in [0x01u8, 0x02, 0x04].iter().enumerate() {
        let mut c = data.clone();
        for b in c.iter_mut() {
            *b ^= *mask;
        }
        members[i].write_at(0, &c).unwrap();
    }
    let mut got = vec![0u8; data.len()];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
}

#[test]
fn escrow_degrades_with_failing_members() {
    let m0 = mem(16 * 1024);
    let m1 = mem(16 * 1024);
    let m2 = mem(16 * 1024);
    let f1 = Arc::new(Failing::new(as_dev(&m1), true, true)) as Arc<dyn BlockDevice>;
    let dev = Escrow::new(vec![as_dev(&m0), f1, as_dev(&m2)]).unwrap();
    dev.write_at(0, b"escrowed").unwrap();
    assert_eq!(read_chunk(&m0, 0, 8), b"escrowed".to_vec());
    assert_eq!(read_chunk(&m2, 0, 8), b"escrowed".to_vec());
    let mut got = vec![0u8; 8];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(&got[..], &b"escrowed"[..]);

    // One member fails reads: the remaining readable copy is returned.
    let m3 = mem(4096);
    let m4 = mem(4096);
    let f3 = Arc::new(Failing::new(as_dev(&m3), true, false)) as Arc<dyn BlockDevice>;
    let dev2 = Escrow::new(vec![f3, as_dev(&m4)]).unwrap();
    dev2.write_at(0, b"two").unwrap();
    let mut got = vec![0u8; 3];
    dev2.read_at(0, &mut got).unwrap();
    assert_eq!(&got[..], &b"two"[..]);

    // All members failing reads -> error.
    let f5 = Arc::new(Failing::new(as_dev(&mem(4096)), true, false)) as Arc<dyn BlockDevice>;
    let f6 = Arc::new(Failing::new(as_dev(&mem(4096)), true, false)) as Arc<dyn BlockDevice>;
    let dead = Escrow::new(vec![f5, f6]).unwrap();
    let mut buf = [0u8; 4];
    assert!(dead.read_at(0, &mut buf).is_err());
}

#[test]
fn escrow_two_way_capacity_readonly_and_integrity() {
    let members = mems(3, 32 * 1024);
    let dev = Escrow::new(devs(&members)).unwrap();
    exercise(&dev, 0xE10);
    cross_boundary(&dev, 4096);
    assert_bounds(&dev);

    // Capacity is the smallest member.
    let mixed = Escrow::new(vec![
        as_dev(&mem(32 * 1024)),
        as_dev(&mem(8 * 1024)),
        as_dev(&mem(64 * 1024)),
    ])
    .unwrap();
    assert_eq!(mixed.size(), 8 * 1024);

    // Two-way: tie-break uses the lowest-index readable member.
    let a = mem(8192);
    let b = mem(8192);
    let two = Escrow::new(vec![as_dev(&a), as_dev(&b)]).unwrap();
    two.write_at(0, b"ab").unwrap();
    assert_eq!(read_chunk(&a, 0, 2), b"ab".to_vec());
    assert_eq!(read_chunk(&b, 0, 2), b"ab".to_vec());
    b.write_at(0, b"XY").unwrap();
    let mut got = [0u8; 2];
    two.read_at(0, &mut got).unwrap();
    assert_eq!(&got[..], &b"ab"[..]);

    // Read-only only when all members are read-only.
    let all_ro = Escrow::new(ro_mems(3, 8192)).unwrap();
    assert!(all_ro.read_only());
    assert!(matches!(all_ro.write_at(0, b"x"), Err(Error::ReadOnly)));
    assert!(matches!(all_ro.discard(0, 1), Err(Error::ReadOnly)));

    let rw = mem(8192);
    let one_ro = Arc::new(MemoryBackend::new(8192, true).unwrap()) as Arc<dyn BlockDevice>;
    let strict = Escrow::new(vec![one_ro.clone(), as_dev(&rw)]).unwrap();
    assert!(!strict.read_only());
    assert!(strict.write_at(0, b"no").is_err());
    let mixed_ro = Escrow::with_quorum(vec![one_ro, as_dev(&rw)], 1).unwrap();
    assert!(!mixed_ro.read_only());
    mixed_ro.write_at(0, b"ok").unwrap();
    assert_eq!(read_chunk(&rw, 0, 2), b"ok".to_vec());

    // Validation.
    assert!(Escrow::new(devs(&mems(1, 8192))).is_err());
    assert!(Escrow::new(ro_mems(0, 0)).is_err());
    let zero = Arc::new(MemoryBackend::new(0, false).unwrap()) as Arc<dyn BlockDevice>;
    assert!(Escrow::new(vec![zero, as_dev(&mem(8192))]).is_err());
}

// ---------------------------------------------------------------- CLI specs

#[test]
fn driver_backend_specs_parse_open_and_run() {
    let spec = BackendSpec::parse("raid5@4K:mem:64K,mem:64K,mem:64K").unwrap();
    match &spec {
        BackendSpec::Driver(d) => {
            assert_eq!(d.kind, DriverKind::Raid5);
            assert_eq!(d.param, Some(4096));
            assert_eq!(d.members.len(), 3);
        }
        other => panic!("expected driver spec, got {other:?}"),
    }
    let dev = spec.open(false).unwrap();
    assert_eq!(dev.size(), 2 * 64 * 1024);
    exercise(&*dev, 0xF00);

    let spec = BackendSpec::parse("raidz@4K:mem:64K,mem:64K,mem:64K,mem:64K").unwrap();
    let dev = spec.open(false).unwrap();
    assert_eq!(dev.size(), 42 * 4096);
    exercise(&*dev, 0xF01);

    let dev = BackendSpec::parse("raid0:mem:128K,mem:128K")
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(dev.size(), 2 * 128 * 1024);
    exercise(&*dev, 0xF02);

    let dev = BackendSpec::parse("raid1:mem:32K,mem:32K")
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(dev.size(), 32 * 1024);
    exercise(&*dev, 0xF03);

    let dev = BackendSpec::parse("raid4@4K:mem:32K,mem:32K,mem:32K")
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(dev.size(), 2 * 32 * 1024);
    exercise(&*dev, 0xF04);

    let dev = BackendSpec::parse("escrow:mem:16K,mem:16K,mem:16K")
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(dev.size(), 16 * 1024);
    exercise(&*dev, 0xF05);

    // Read-only open propagates to members and makes the driver read-only.
    let ro = BackendSpec::parse("raid5@4K:mem:64K,mem:64K,mem:64K")
        .unwrap()
        .open(true)
        .unwrap();
    assert!(ro.read_only());
    assert!(matches!(ro.write_at(0, b"x"), Err(Error::ReadOnly)));

    // Errors.
    assert!(BackendSpec::parse("raid5:").is_err());
    assert!(BackendSpec::parse("raid5:mem:64K,,mem:64K").is_err());
    assert!(BackendSpec::parse("escrow@4K:mem:16K,mem:16K").is_err());
    assert!(BackendSpec::parse("raid1@4K:mem:16K,mem:16K").is_err());
    assert!(BackendSpec::parse("raid5@nope:mem:64K,mem:64K,mem:64K").is_err());
    assert!(BackendSpec::parse("raid0@4K:raid1:mem:16K,mem:16K,raid1:mem:16K,mem:16K").is_err());
    assert!(BackendSpec::parse("raid5@4K:mem:2K,mem:2K,mem:2K")
        .unwrap()
        .open(false)
        .is_err());

    // Unknown prefixes and bare paths stay file backends.
    match BackendSpec::parse("foo:bar").unwrap() {
        BackendSpec::File(p) => assert_eq!(p, std::path::PathBuf::from("foo:bar")),
        other => panic!("expected file spec, got {other:?}"),
    }
    match BackendSpec::parse("/tmp/plain.raw").unwrap() {
        BackendSpec::File(p) => assert_eq!(p, std::path::PathBuf::from("/tmp/plain.raw")),
        other => panic!("expected file spec, got {other:?}"),
    }
}

// ---------------------------------------------------------------- Nested topologies

fn read_device(dev: &dyn BlockDevice, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    dev.read_at(offset, &mut buf).unwrap();
    buf
}

fn parse_roundtrip(spec: &str) -> BackendSpec {
    let parsed = BackendSpec::parse(spec).unwrap_or_else(|e| panic!("parse {spec}: {e}"));
    let printed = parsed.to_string();
    let reparsed =
        BackendSpec::parse(&printed).unwrap_or_else(|e| panic!("reparse {printed}: {e}"));
    assert_eq!(
        parsed, reparsed,
        "roundtrip mismatch for {spec} (printed {printed})"
    );
    reparsed
}

#[test]
fn nested_specs_parse_display_and_errors() {
    let s = "raid0:(raid1:mem:64K,mem:64K),(raid1:mem:64K,mem:64K)";
    let parsed = parse_roundtrip(s);
    assert_eq!(parsed.to_string(), s);
    match &parsed {
        BackendSpec::Driver(d) => {
            assert_eq!(d.kind, DriverKind::Raid0);
            assert_eq!(d.members.len(), 2);
            for m in &d.members {
                match m {
                    BackendSpec::Driver(inner) => {
                        assert_eq!(inner.kind, DriverKind::Raid1);
                        assert_eq!(inner.members.len(), 2);
                        assert!(inner
                            .members
                            .iter()
                            .all(|x| matches!(x, BackendSpec::Memory(65536))));
                    }
                    other => panic!("expected nested raid1, got {other:?}"),
                }
            }
        }
        other => panic!("expected driver, got {other:?}"),
    }

    // Whitespace is tolerated and normalizes away.
    let spaced = " raid0 : ( raid1 : mem:64K , mem:64K ) , ( raid1 : mem:64K , mem:64K ) ";
    assert_eq!(parse_roundtrip(spaced), parsed);

    // Deep nesting (raid0 -> raid5 -> raid1) parses, opens and passes I/O.
    let deep = "raid0@4K:(raid5@4K:(raid1:mem:16K,mem:16K),(raid1:mem:16K,mem:16K),(raid1:mem:16K,mem:16K)),(raid0@4K:mem:32K,mem:32K)";
    let deep_parsed = parse_roundtrip(deep);
    assert_eq!(deep_parsed.to_string(), deep);
    let dev = deep_parsed.open(false).unwrap();
    assert_eq!(dev.size(), 64 * 1024);
    exercise(&*dev, 0xF10);

    // Quoted paths with commas/parentheses/whitespace and Windows-style paths.
    let quoted = r#"raid1:"/tmp/disk, one (a).img",'/tmp/disk two.img'"#;
    match parse_roundtrip(quoted) {
        BackendSpec::Driver(d) => {
            assert_eq!(
                d.members[0],
                BackendSpec::File("/tmp/disk, one (a).img".into())
            );
            assert_eq!(d.members[1], BackendSpec::File("/tmp/disk two.img".into()));
        }
        other => panic!("expected driver, got {other:?}"),
    }
    let win = r"raid1:file:C:\disks\a.img,file:C:\disks\b.img";
    match parse_roundtrip(win) {
        BackendSpec::Driver(d) => {
            assert_eq!(d.members[0], BackendSpec::File(r"C:\disks\a.img".into()));
            assert_eq!(d.members[1], BackendSpec::File(r"C:\disks\b.img".into()));
        }
        other => panic!("expected driver, got {other:?}"),
    }

    // Error cases.
    for bad in [
        "raid1:()",
        "raid1:(mem:64K",
        "raid1:mem:64K)",
        "raid1:(mem:64K),",
        "raid1:(mem:64K),,mem:64K",
        "raid1:",
        "raid0@4K:raid1:mem:16K,mem:16K,raid1:mem:16K,mem:16K",
        "raid1:\"unterminated",
        "raid0@4K:(mem:64K),(mem:64K",
        "raid1:mem:0",
    ] {
        assert!(
            BackendSpec::parse(bad).is_err(),
            "expected parse error for {bad:?}"
        );
    }
    let err =
        BackendSpec::parse("raid0@4K:raid1:mem:16K,mem:16K,raid1:mem:16K,mem:16K").unwrap_err();
    assert!(
        err.to_string().contains("parenthesized"),
        "unexpected error: {err}"
    );

    // Depth limit: a 40-level nested chain must fail cleanly.
    let mut too_deep = String::from("raid1:mem:4K,mem:4K");
    for _ in 0..40 {
        too_deep = format!("raid1:({too_deep}),mem:4K");
    }
    let err = BackendSpec::parse(&too_deep).unwrap_err();
    assert!(
        err.to_string().contains("too deep"),
        "unexpected error: {err}"
    );
}

#[test]
fn nested_raid0_of_raid1_pairs() {
    // Build directly from known memory members so the physical placement of
    // each mirrored stripe can be checked.
    let pair0 = mems(2, 64 * 1024);
    let pair1 = mems(2, 64 * 1024);
    let mirror0 = Arc::new(Raid1::new(devs(&pair0)).unwrap()) as Arc<dyn BlockDevice>;
    let mirror1 = Arc::new(Raid1::new(devs(&pair1)).unwrap()) as Arc<dyn BlockDevice>;
    let dev = Raid0::with_chunk(vec![mirror0, mirror1], 4096).unwrap();
    assert_eq!(dev.size(), 2 * 64 * 1024);

    let chunk0 = pattern(0x1100, 4096);
    let chunk1 = pattern(0x1101, 4096);
    dev.write_at(0, &chunk0).unwrap();
    dev.write_at(4096, &chunk1).unwrap();
    for m in &pair0 {
        assert_eq!(read_chunk(m, 0, 4096), chunk0);
        assert_eq!(read_chunk(m, 4096, 4096), vec![0u8; 4096]);
    }
    for m in &pair1 {
        assert_eq!(read_chunk(m, 0, 4096), chunk1);
    }

    exercise(&dev, 0x1110);
    cross_boundary(&dev, 4096);
    assert_bounds(&dev);

    // The same topology through the spec parser (separate memory members).
    let spec =
        BackendSpec::parse("raid0@4K:(raid1:mem:64K,mem:64K),(raid1:mem:64K,mem:64K)").unwrap();
    let parsed = spec.open(false).unwrap();
    assert_eq!(parsed.size(), 128 * 1024);
    exercise(&*parsed, 0x1111);
}

#[test]
fn nested_raid5_over_mirrors_preserves_parity() {
    let chunk = 4096usize;
    let pairs: Vec<(Vec<Arc<MemoryBackend>>, Arc<Raid1>)> = (0..3)
        .map(|_| {
            let raw = mems(2, 32 * 1024);
            let mirror = Arc::new(Raid1::new(devs(&raw)).unwrap());
            (raw, mirror)
        })
        .collect();
    let members: Vec<Arc<dyn BlockDevice>> = pairs
        .iter()
        .map(|(_, m)| m.clone() as Arc<dyn BlockDevice>)
        .collect();
    let dev = Raid5::with_chunk(members, chunk).unwrap();
    assert_eq!(dev.size(), 2 * 32 * 1024);

    exercise(&dev, 0x1120);
    cross_boundary(&dev, chunk);

    // Every mirror pair holds identical bytes.
    for (raw, _) in &pairs {
        assert_eq!(
            read_chunk(&raw[0], 0, 32 * 1024),
            read_chunk(&raw[1], 0, 32 * 1024)
        );
    }
    // RAID-5 parity over the logical mirror devices.
    let stripes = 32 * 1024 / chunk as u64;
    for s in 0..stripes {
        let off = s * chunk as u64;
        let p = (s as usize) % 3;
        let mut parity = vec![0u8; chunk];
        for j in 0..2 {
            let d = (p + 1 + j) % 3;
            xor_into(&mut parity, &read_device(&*pairs[d].1, off, chunk));
        }
        assert_eq!(
            read_device(&*pairs[p].1, off, chunk),
            parity,
            "nested raid5 parity mismatch at stripe {s}"
        );
    }
}

// ---------------------------------------------------------------- Quorum writes

#[test]
fn escrow_and_raid1_quorum_writes_and_specs() {
    // Escrow: two healthy writers satisfy quorum=2 despite one dead member.
    let a = mem(16 * 1024);
    let b = mem(16 * 1024);
    let c = mem(16 * 1024);
    let bad: Arc<dyn BlockDevice> = Arc::new(Failing::new(as_dev(&b), true, true));
    let escrow = Escrow::with_quorum(vec![as_dev(&a), bad.clone(), as_dev(&c)], 2).unwrap();
    assert_eq!(escrow.quorum(), 2);
    escrow.write_at(0, b"escrow-q").unwrap();
    assert_eq!(read_chunk(&a, 0, 8), b"escrow-q".to_vec());
    assert_eq!(read_chunk(&c, 0, 8), b"escrow-q".to_vec());

    // Requiring all three rejects the same write.
    let strict = Escrow::with_quorum(vec![as_dev(&a), bad.clone(), as_dev(&c)], 3).unwrap();
    assert!(strict.write_at(0, b"strict").is_err());
    assert!(Escrow::with_quorum(devs(&mems(2, 4096)), 0).is_err());
    assert!(Escrow::with_quorum(devs(&mems(2, 4096)), 3).is_err());

    // RAID-1: quorum=2 with 3 members tolerates one failing writer.
    let r0 = mem(16 * 1024);
    let r1 = mem(16 * 1024);
    let r2 = mem(16 * 1024);
    let rbad: Arc<dyn BlockDevice> = Arc::new(Failing::new(as_dev(&r1), true, true));
    let mirror = Raid1::with_quorum(vec![as_dev(&r0), rbad.clone(), as_dev(&r2)], 2).unwrap();
    assert_eq!(mirror.quorum(), 2);
    mirror.write_at(0, b"raid1-q").unwrap();
    assert_eq!(read_chunk(&r0, 0, 7), b"raid1-q".to_vec());
    assert_eq!(read_chunk(&r2, 0, 7), b"raid1-q".to_vec());
    let strict = Raid1::with_quorum(vec![as_dev(&r0), rbad, as_dev(&r2)], 3).unwrap();
    assert!(strict.write_at(0, b"strict").is_err());
    assert!(Raid1::with_quorum(devs(&mems(2, 4096)), 0).is_err());
    assert!(Raid1::with_quorum(devs(&mems(2, 4096)), 3).is_err());

    // Spec grammar canonicalizes only explicit quorum selectors.
    for spec in [
        "escrow@quorum=2:mem:16K,mem:16K,mem:16K",
        "raid1@quorum=3:mem:16K,mem:16K,mem:16K",
    ] {
        let parsed = BackendSpec::parse(spec).unwrap();
        assert_eq!(parsed.to_string(), spec);
        match parsed {
            BackendSpec::Driver(d) => assert!(d.param.is_some()),
            other => panic!("expected driver, got {other:?}"),
        }
    }
    assert_eq!(
        BackendSpec::parse("escrow:mem:4K,mem:4K")
            .unwrap()
            .to_string(),
        "escrow:mem:4K,mem:4K"
    );
    for bad_spec in [
        "escrow@quorum=0:mem:4K,mem:4K",
        "escrow@quorum=3:mem:4K,mem:4K",
        "escrow@2:mem:4K,mem:4K",
        "escrow@quorum=x:mem:4K,mem:4K",
        "raid1@quorum=0:mem:4K,mem:4K",
        "raid1@quorum=3:mem:4K,mem:4K",
        "raid1@4K:mem:4K,mem:4K",
    ] {
        assert!(
            BackendSpec::parse(bad_spec).is_err(),
            "{bad_spec} should fail"
        );
    }
}

#[test]
fn default_quorums_and_divergence_repair() {
    // Default escrow quorum is strict majority; default raid1 quorum is all.
    let members = mems(3, 8192);
    let e = Escrow::new(devs(&members)).unwrap();
    assert_eq!(e.quorum(), 2);
    let r = Raid1::new(devs(&members)).unwrap();
    assert_eq!(r.quorum(), 3);

    // Escrow repair majority-votes away one corrupted copy.
    let data = pattern(0xD1, 4096);
    e.write_at(0, &data).unwrap();
    let mut bad = vec![0u8; data.len()];
    members[1].read_at(0, &mut bad).unwrap();
    bad[7] ^= 0xff;
    members[1].write_at(0, &bad).unwrap();
    let mut got = vec![0u8; data.len()];
    e.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
    e.repair().unwrap();
    for (i, m) in members.iter().enumerate() {
        assert_eq!(
            read_chunk(m, 0, data.len()),
            data,
            "member {i} after repair"
        );
    }

    // Explicit lower-quorum write with one stale member: repair restores the
    // majority copy on all three members.
    let members = mems(3, 4096);
    let degraded = Escrow::with_quorum(devs(&members), 2).unwrap();
    degraded.write_at(0, b"good").unwrap();
    let mut wrong = vec![0u8; 4096];
    wrong[0] = b'X';
    members[0].write_at(0, &wrong).unwrap();
    degraded.repair().unwrap();
    for (i, m) in members.iter().enumerate() {
        assert_eq!(read_chunk(m, 0, 4), b"good".to_vec(), "degraded member {i}");
    }

    // RAID-1 repair copies from an explicit good source to a corrupted mirror.
    let rmembers = mems(3, 4096);
    let r = Raid1::new(devs(&rmembers)).unwrap();
    r.write_at(0, b"mirror").unwrap();
    let mut bad = vec![0u8; 4096];
    bad[0] = b'!';
    rmembers[1].write_at(0, &bad).unwrap();
    r.repair_from(0).unwrap();
    for (i, m) in rmembers.iter().enumerate() {
        assert_eq!(read_chunk(m, 0, 6), b"mirror".to_vec(), "member {i}");
    }
    assert!(r.repair_from(9).is_err());
    let ro = Raid1::new(ro_mems(2, 4096)).unwrap();
    assert!(matches!(ro.repair_from(0), Err(Error::ReadOnly)));
    let ro_e = Escrow::new(ro_mems(3, 4096)).unwrap();
    assert!(matches!(ro_e.repair(), Err(Error::ReadOnly)));

    // Insufficient-quorum error names failed members.
    let bad: Arc<dyn BlockDevice> = Arc::new(Failing::new(as_dev(&mem(4096)), false, true));
    let e = Escrow::with_quorum(vec![as_dev(&mem(4096)), as_dev(&mem(4096)), bad], 3).unwrap();
    let err = e.write_at(0, b"x").unwrap_err().to_string();
    assert!(err.contains("failed members"), "{err}");
    assert!(err.contains("[2]"), "{err}");
}
