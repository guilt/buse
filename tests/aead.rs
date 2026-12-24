//! Authenticated sector encryption (`aead@`) tests. RAM-backed only.
#![cfg(feature = "crypto")]

use buse::aead::{AEAD_CIPHERS, AEAD_NONCE_LEN, AEAD_RECORD_SIZE, AEAD_SECTOR_SIZE, AEAD_TAG_LEN};
use buse::backends::{BackendSpec, MemoryBackend};
use buse::drivers::{Aead, Escrow};
use buse::{BlockDevice, Error};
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

fn key(seed: u8) -> Vec<u8> {
    (0..32).map(|i| seed.wrapping_add(i as u8)).collect()
}

#[test]
fn aead_roundtrip_partial_writes_and_integrity() {
    assert_eq!(
        AEAD_RECORD_SIZE,
        AEAD_SECTOR_SIZE + AEAD_NONCE_LEN + AEAD_TAG_LEN
    );
    for info in AEAD_CIPHERS {
        let records = 10u64;
        let backing = mem(records * AEAD_RECORD_SIZE as u64);
        let dev = Aead::new(backing.clone(), info.name, &key(0x31)).unwrap();
        assert_eq!(dev.cipher_name(), info.name);
        assert_eq!(dev.size(), records * AEAD_SECTOR_SIZE as u64);

        // All-zero backing records are uninitialized, not valid ciphertext.
        let mut buf = [0u8; AEAD_SECTOR_SIZE];
        assert!(dev.read_at(0, &mut buf).is_err());

        // Initialization authenticates zero plaintext across the whole device.
        dev.initialize().unwrap();
        let mut whole = vec![0u8; dev.size() as usize];
        dev.read_at(0, &mut whole).unwrap();
        assert!(whole.iter().all(|&b| b == 0));

        // Unaligned / cross-sector writes use authenticated full-sector RMW.
        let data = pattern(0xAEA0 ^ info.key_len as u64, 4096);
        dev.write_at(123, &data).unwrap();
        let mut got = vec![0u8; data.len()];
        dev.read_at(123, &mut got).unwrap();
        assert_eq!(got, data, "{}", info.name);
        let mut full = vec![0u8; dev.size() as usize];
        dev.read_at(0, &mut full).unwrap();
        assert_eq!(&full[123..123 + data.len()], &data[..]);
        assert!(dev.read_at(dev.size() - 4, &mut [0u8; 8]).is_err());
        assert!(dev.write_at(dev.size(), b"x").is_err());

        // Tampering with nonce, ciphertext or tag is rejected.
        let mut raw = vec![0u8; backing.size() as usize];
        backing.read_at(0, &mut raw).unwrap();
        for offset in [0usize, AEAD_NONCE_LEN + 17, AEAD_RECORD_SIZE - 1] {
            let mut bad = raw.clone();
            bad[offset] ^= 0x01;
            backing.write_at(0, &bad).unwrap();
            assert!(
                dev.read_at(0, &mut buf).is_err(),
                "{} accepted tamper at {offset}",
                info.name
            );
            backing.write_at(0, &raw).unwrap();
        }

        // A valid record copied to a different sector fails AAD binding.
        let record0 = raw[..AEAD_RECORD_SIZE].to_vec();
        let mut moved = raw.clone();
        moved[AEAD_RECORD_SIZE..2 * AEAD_RECORD_SIZE].copy_from_slice(&record0);
        backing.write_at(0, &moved).unwrap();
        assert!(dev.read_at(AEAD_SECTOR_SIZE as u64, &mut buf).is_err());

        // Wrong key and wrong physical size are rejected.
        assert!(
            Aead::new(backing.clone(), info.name, &key(0x99)).is_err()
                || Aead::new(backing.clone(), info.name, &key(0x99))
                    .unwrap()
                    .read_at(0, &mut buf)
                    .is_err()
        );
        assert!(Aead::new(mem(100), info.name, &key(1)).is_err());
        assert!(Aead::new(mem(AEAD_RECORD_SIZE as u64 - 1), info.name, &key(1)).is_err());
        assert!(Aead::new(backing, info.name, &key(1)[..31]).is_err());
    }
}

#[test]
fn aead_read_only_and_spec_roundtrip() {
    let key_hex = "11".repeat(32);
    let spec = format!(
        "aead@aes-256-gcm:\"hex:{key_hex}\":(mem:{})",
        AEAD_RECORD_SIZE * 4
    );
    let parsed = BackendSpec::parse(&spec).unwrap();
    assert_eq!(parsed.to_string(), spec);
    let dev = BackendSpec::parse(&spec).unwrap().open(true).unwrap();
    assert!(dev.read_only());
    assert!(matches!(dev.write_at(0, b"x"), Err(Error::ReadOnly)));

    // Alias canonicalizes to the canonical cipher name.
    let alias = BackendSpec::parse(&format!(
        "aead@chacha20poly1305:\"hex:{}\":(mem:{})",
        "22".repeat(32),
        AEAD_RECORD_SIZE * 2
    ))
    .unwrap();
    assert_eq!(
        alias.to_string(),
        format!(
            "aead@chacha20-poly1305:\"hex:{}\":(mem:{})",
            "22".repeat(32),
            AEAD_RECORD_SIZE * 2
        )
    );
    assert!(BackendSpec::parse("aead@aes-256-xts:\"hex:00\":(mem:1080)").is_err());
    assert!(BackendSpec::parse("aead@aes-256-gcm:\"hex:00\":(mem:1080)")
        .unwrap()
        .open(false)
        .is_err());
}

#[test]
fn aead_inside_escrow_is_meaningful_against_one_bad_copy() {
    let key = key(0x44);
    let records = 4u64;
    let backing_size = records * AEAD_RECORD_SIZE as u64;
    let members = [mem(backing_size), mem(backing_size), mem(backing_size)];
    let escrow = Escrow::new(members.iter().map(as_dev).collect()).unwrap();
    let dev = Aead::new(Arc::new(escrow), "aes-256-gcm", &key).unwrap();
    dev.initialize().unwrap();
    let data = pattern(0x5151, 1024);
    dev.write_at(512, &data).unwrap();

    // Corrupt one physical copy of sector 1's record: escrow's majority vote
    // repairs the ciphertext before AEAD verification, so the read succeeds.
    let mut good = vec![0u8; backing_size as usize];
    members[2].read_at(0, &mut good).unwrap();
    let mut bad = good.clone();
    bad[AEAD_RECORD_SIZE + AEAD_NONCE_LEN + 5] ^= 0xff;
    members[0].write_at(0, &bad).unwrap();
    let mut got = vec![0u8; data.len()];
    dev.read_at(512, &mut got).unwrap();
    assert_eq!(got, data);

    // Corrupt two copies the same way: majority produces the bad record and
    // AEAD rejects it rather than accepting tampered plaintext.
    members[1].write_at(0, &bad).unwrap();
    assert!(dev.read_at(512, &mut got).is_err());
}
