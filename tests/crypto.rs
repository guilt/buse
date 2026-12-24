//! Encryption layer and key-spec integration tests. Only built when the
//! optional `crypto` feature is enabled (`cargo test --features crypto`).
//! All member devices are `MemoryBackend`s (RAM), so no disk I/O.
#![cfg(feature = "crypto")]

use buse::aead::AEAD_CIPHERS;
use buse::backends::{BackendSpec, MemoryBackend};
use buse::ciphers::CIPHERS;
use buse::drivers::{Enc, Raid0, Raid1};
use buse::{BlockDevice, Error};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

static SEQ: AtomicU32 = AtomicU32::new(0);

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

fn key_hex(seed: u8, len: usize) -> String {
    let mut s = String::with_capacity(len * 2);
    for i in 0..len {
        s.push_str(&format!("{:02x}", seed.wrapping_add(i as u8)));
    }
    s
}

fn key_bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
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

fn exercise(device: &dyn BlockDevice, seed: u64) {
    let size = device.size();
    let mut model = vec![0u8; size as usize];
    device.read_at(0, &mut model).unwrap();
    let mut rng = Rng::new(seed);
    for step in 0..200u64 {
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
                "mismatch at step {step}, offset {off}, len {len}"
            );
        }
    }
    let mut full = vec![0u8; size as usize];
    device.read_at(0, &mut full).unwrap();
    assert_eq!(full, model);
    let data = pattern(seed ^ 0xABCD_EF01, size as usize);
    device.write_at(0, &data).unwrap();
    device.read_at(0, &mut full).unwrap();
    assert_eq!(full, data);
}

fn cross_boundary(device: &dyn BlockDevice, chunk: usize) {
    let size = device.size();
    let off = chunk as u64 - 7;
    let len = chunk * 2 + 19;
    assert!(off + len as u64 <= size);
    let data = pattern(0xC0FFEE ^ len as u64, len);
    device.write_at(off, &data).unwrap();
    let mut got = vec![0u8; len];
    device.read_at(off, &mut got).unwrap();
    assert_eq!(got, data);
}

fn assert_bounds(device: &dyn BlockDevice) {
    let size = device.size();
    assert!(device.read_at(size - 4, &mut [0u8; 8]).is_err());
    assert!(device.write_at(size - 4, &[0u8; 8]).is_err());
    assert!(device.read_at(size, &mut [0u8; 1]).is_err());
    assert!(device.read_at(size + 1, &mut []).is_err());
    assert!(device.write_at(size + 1, &[]).is_err());
}

fn read_raw(m: &Arc<MemoryBackend>, off: u64, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    m.read_at(off, &mut b).unwrap();
    b
}

#[test]
fn enc_roundtrip_physical_ciphertext_and_errors() {
    let key = key_bytes(0x40, 64);
    let raw = mem(64 * 1024);
    let dev = Enc::new(as_dev(&raw), "aes-256-xts", &key).unwrap();
    assert_eq!(dev.cipher_name(), "aes-256-xts");
    assert_eq!(dev.size(), 64 * 1024);
    assert_eq!(dev.block_size(), 512);
    assert!(!dev.read_only());

    let data = pattern(0xEE, 8192);
    dev.write_at(0, &data).unwrap();
    let mut back = vec![0u8; data.len()];
    dev.read_at(0, &mut back).unwrap();
    assert_eq!(back, data);

    // The backing memory holds ciphertext, not plaintext.
    let cipher = read_raw(&raw, 0, data.len());
    assert_ne!(cipher, data, "ciphertext must differ from plaintext");
    assert_ne!(cipher, vec![0u8; data.len()], "ciphertext must not be zero");

    // A second instance with the same key decrypts the same backing bytes.
    let dev2 = Enc::new(as_dev(&raw), "aes-256-xts", &key).unwrap();
    let mut back2 = vec![0u8; data.len()];
    dev2.read_at(0, &mut back2).unwrap();
    assert_eq!(back2, data);

    // Partial-sector / unaligned writes and random I/O use sector RMW.
    let patch = pattern(0xF0, 333);
    dev.write_at(100, &patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    dev.read_at(100, &mut got).unwrap();
    assert_eq!(got, patch);
    exercise(&dev, 0xE001);
    cross_boundary(&dev, 512);
    assert_bounds(&dev);
    dev.flush().unwrap();
    dev.discard(0, 512).unwrap();

    // AES-128-XTS with a 32-byte key.
    let key128 = key_bytes(0x70, 32);
    let raw128 = mem(64 * 1024);
    let dev128 = Enc::new(as_dev(&raw128), "aes-128-xts", &key128).unwrap();
    assert_eq!(dev128.cipher_name(), "aes-128-xts");
    exercise(&dev128, 0xE002);

    // Wrong key sizes / unknown ciphers / unaligned backing size.
    assert!(Enc::new(as_dev(&mem(64 * 1024)), "aes-256-xts", &key128).is_err());
    assert!(Enc::new(as_dev(&mem(64 * 1024)), "aes-128-xts", &key).is_err());
    assert!(Enc::new(as_dev(&mem(64 * 1024)), "rot13", &key).is_err());
    assert!(Enc::new(as_dev(&mem(1000)), "aes-256-xts", &key).is_err());

    // Read-only propagation.
    let ro_raw = Arc::new(MemoryBackend::new(64 * 1024, true).unwrap());
    let ro = Enc::new(ro_raw, "aes-256-xts", &key).unwrap();
    assert!(ro.read_only());
    assert!(matches!(ro.write_at(0, b"x"), Err(Error::ReadOnly)));
    assert!(matches!(ro.discard(0, 1), Err(Error::ReadOnly)));
    ro.read_at(0, &mut [0u8; 16]).unwrap();
}

#[test]
fn enc_specs_nested_and_env_keys() {
    let key = key_hex(0x50, 64);
    let spec = format!("enc@aes-256-xts:hex:{key}:(mem:64K)");
    let dev = BackendSpec::parse(&spec).unwrap().open(false).unwrap();
    assert_eq!(dev.size(), 64 * 1024);
    exercise(&*dev, 0xE010);
    let ro = BackendSpec::parse(&spec).unwrap().open(true).unwrap();
    assert!(ro.read_only());
    assert!(matches!(ro.write_at(0, b"x"), Err(Error::ReadOnly)));

    // Key from an environment variable (the variable value can itself be hex:).
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let env_name = format!("BUSE_TEST_ENC_KEY_{}_{}", std::process::id(), n);
    std::env::set_var(&env_name, format!("hex:{key}"));
    let env_spec = format!("enc@aes-256-xts:env:{env_name}:(mem:64K)");
    let dev = BackendSpec::parse(&env_spec).unwrap().open(false).unwrap();
    exercise(&*dev, 0xE011);
    std::env::remove_var(&env_name);
    assert!(BackendSpec::parse(&env_spec).unwrap().open(false).is_err());

    // Nested: RAID-0 of two encrypted mirrors with different ciphers/keys.
    let k1 = key_hex(0x60, 64);
    let k2 = key_hex(0x80, 32);
    let nested = format!(
        "raid0@4K:(enc@aes-256-xts:hex:{k1}:(raid1:mem:32K,mem:32K)),(enc@aes-128-xts:hex:{k2}:(raid1:mem:32K,mem:32K))"
    );
    let dev = BackendSpec::parse(&nested).unwrap().open(false).unwrap();
    assert_eq!(dev.size(), 64 * 1024);
    exercise(&*dev, 0xE012);
    cross_boundary(&*dev, 4096);

    // Standalone CLI: key passed through the environment.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args(["info", "enc@aes-256-xts:env:BUSE_CLI_TEST_KEY:(mem:64K)"])
        .env("BUSE_CLI_TEST_KEY", format!("hex:{key}"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("size: 65536 bytes"), "{stdout}");
    assert!(stdout.contains("read_only: true"), "{stdout}");
}

#[test]
fn encrypted_mirrored_pairs_under_raid0() {
    // RAID-0 across two RAID-1 pairs, where every physical disk is encrypted.
    let a0 = mem(64 * 1024);
    let a1 = mem(64 * 1024);
    let b0 = mem(64 * 1024);
    let b1 = mem(64 * 1024);
    let ka = key_bytes(0x11, 64);
    let kb = key_bytes(0x22, 64);

    let enc = |m: &Arc<MemoryBackend>, key: &[u8]| -> Arc<dyn BlockDevice> {
        Arc::new(Enc::new(as_dev(m), "aes-256-xts", key).unwrap())
    };
    let pair0 =
        Arc::new(Raid1::new(vec![enc(&a0, &ka), enc(&a1, &ka)]).unwrap()) as Arc<dyn BlockDevice>;
    let pair1 =
        Arc::new(Raid1::new(vec![enc(&b0, &kb), enc(&b1, &kb)]).unwrap()) as Arc<dyn BlockDevice>;
    let dev = Raid0::with_chunk(vec![pair0, pair1], 4096).unwrap();
    assert_eq!(dev.size(), 2 * 64 * 1024);

    let chunk0 = pattern(0xA0, 4096);
    let chunk1 = pattern(0xB0, 4096);
    dev.write_at(0, &chunk0).unwrap();
    dev.write_at(4096, &chunk1).unwrap();
    assert_eq!(read_raw(&a0, 0, 4096), read_raw(&a1, 0, 4096));
    assert_eq!(read_raw(&b0, 0, 4096), read_raw(&b1, 0, 4096));
    assert_ne!(read_raw(&a0, 0, 4096), chunk0);
    assert_ne!(read_raw(&b0, 0, 4096), chunk1);

    exercise(&dev, 0xE020);
    cross_boundary(&dev, 4096);
    assert_bounds(&dev);

    // The mirrored encrypted disks stay identical after all writes.
    assert_eq!(read_raw(&a0, 0, 64 * 1024), read_raw(&a1, 0, 64 * 1024));
    assert_eq!(read_raw(&b0, 0, 64 * 1024), read_raw(&b1, 0, 64 * 1024));
    // And the raw disks do not contain the logical plaintext.
    let mut plain = vec![0u8; 64 * 1024];
    dev.read_at(0, &mut plain).unwrap();
    assert_ne!(read_raw(&a0, 0, 4096), plain[0..4096]);
    assert_ne!(read_raw(&b0, 0, 4096), plain[4096..8192]);
}

#[test]
fn all_registered_ciphers_roundtrip_and_validate_keys() {
    assert!(!CIPHERS.is_empty());
    for info in CIPHERS {
        assert!(
            info.available(),
            "{} should be available with --features crypto",
            info.name
        );
        let seed = (info.key_len as u8).wrapping_mul(7).wrapping_add(1);
        let key = key_bytes(seed, info.key_len);

        // Direct constructor + ciphertext-on-backing check.
        let raw = mem(64 * 1024);
        let dev = Enc::new(as_dev(&raw), info.name, &key)
            .unwrap_or_else(|e| panic!("{}: {e}", info.name));
        assert_eq!(dev.cipher_name(), info.name);
        let data = pattern(0x1000 + info.key_len as u64, 8192);
        dev.write_at(0, &data).unwrap();
        let stored = read_raw(&raw, 0, data.len());
        assert_ne!(stored, data, "{} wrote plaintext", info.name);
        let dev2 = Enc::new(as_dev(&raw), info.name, &key).unwrap();
        let mut got = vec![0u8; data.len()];
        dev2.read_at(0, &mut got).unwrap();
        assert_eq!(got, data, "{} roundtrip failed", info.name);

        // Partial-sector read-modify-write and cross-sector I/O.
        let patch = pattern(0x55, 333);
        dev.write_at(100, &patch).unwrap();
        let mut got_patch = vec![0u8; patch.len()];
        dev.read_at(100, &mut got_patch).unwrap();
        assert_eq!(got_patch, patch, "{} partial RMW failed", info.name);
        cross_boundary(&dev, 512);
        assert_bounds(&dev);

        // Wrong key length is rejected.
        assert!(
            Enc::new(as_dev(&mem(64 * 1024)), info.name, &key[..info.key_len - 1]).is_err(),
            "{} accepted a short key",
            info.name
        );

        // Grammar/spec path works with inline hex keys, and aliases canonicalize.
        let spec = format!(
            "enc@{}:hex:{}:(mem:64K)",
            info.name,
            key_hex(seed, info.key_len)
        );
        let spec_dev = BackendSpec::parse(&spec).unwrap().open(false).unwrap();
        assert_eq!(spec_dev.size(), 64 * 1024);
        cross_boundary(&*spec_dev, 512);
        if let Some(alias) = info.aliases.first() {
            let alias_dev = Enc::new(as_dev(&mem(64 * 1024)), alias, &key)
                .unwrap_or_else(|e| panic!("{} alias {alias}: {e}", info.name));
            assert_eq!(alias_dev.cipher_name(), info.name);
        }
    }
}

#[test]
fn ciphers_cli_lists_registry() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args(["ciphers"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for info in CIPHERS {
        assert!(
            stdout.contains(info.name),
            "missing {} in:\n{stdout}",
            info.name
        );
    }
    for info in AEAD_CIPHERS {
        assert!(
            stdout.contains(info.name),
            "missing AEAD {} in:\n{stdout}",
            info.name
        );
    }
    assert!(stdout.contains("aes-256-xts"));
    assert!(stdout.contains("sm4-xts"));
    assert!(stdout.contains("chacha20"));
    assert!(stdout.contains("aes-256-gcm"));
    assert!(stdout.contains("chacha20-poly1305"));
    assert!(stdout.contains("aead"));
    assert!(stdout.contains("audited"));
    assert!(stdout.contains("yes"));
}

#[test]
fn nested_enc_cascade_roundtrip() {
    let key_a = key_bytes(0x31, 64);
    let key_b = key_bytes(0x52, 32);
    let raw = mem(64 * 1024);
    let inner: Arc<dyn BlockDevice> = Arc::new(Enc::new(as_dev(&raw), "chacha20", &key_b).unwrap());
    let outer = Enc::new(inner, "aes-256-xts", &key_a).unwrap();
    assert_eq!(outer.size(), 64 * 1024);
    let data = pattern(0xCA5CADE, 8192);
    outer.write_at(0, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    outer.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
    // The backing store is encrypted (not plaintext), and reopening the same
    // cascade decrypts it again.
    let stored = read_raw(&raw, 0, data.len());
    assert_ne!(stored, data);
    let reopened_inner: Arc<dyn BlockDevice> =
        Arc::new(Enc::new(as_dev(&raw), "chacha20", &key_b).unwrap());
    let reopened = Enc::new(reopened_inner, "aes-256-xts", &key_a).unwrap();
    let mut again = vec![0u8; data.len()];
    reopened.read_at(0, &mut again).unwrap();
    assert_eq!(again, data);
    cross_boundary(&outer, 512);

    // The nested spec grammar round-trips too.
    let spec = format!(
        "enc@aes-256-xts:hex:{}:(enc@chacha20:hex:{}:(mem:64K))",
        key_hex(0x31, 64),
        key_hex(0x52, 32)
    );
    let parsed = BackendSpec::parse(&spec).unwrap();
    let printed = parsed.to_string();
    assert_eq!(BackendSpec::parse(&printed).unwrap(), parsed);
    assert_eq!(parsed.open(false).unwrap().size(), 64 * 1024);
}
