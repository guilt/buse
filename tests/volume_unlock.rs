//! Encrypted-volume unlock tests for LUKS1/LUKS2, BitLocker and Apple
//! CoreStorage/FileVault 2. Only built with the `crypto` feature. The fixtures
//! under `tests/fixtures/` are small synthetic volumes; LUKS and BitLocker
//! fixtures were validated against independent cryptsetup/atlas implementations
//! when generated.

#![cfg(feature = "crypto")]

use buse::backends::{BackendSpec, DriverKind, MemoryBackend};
use buse::BlockDevice;
use std::sync::Arc;

fn fixture(name: &str) -> Arc<MemoryBackend> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    Arc::new(MemoryBackend::from_bytes(bytes, false))
}

fn fixture_spec(driver: &str, key: &str, name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    format!("{driver}:\"{key}\":(file:{})", path.display())
}

#[test]
fn luks1_and_luks2_unlock_read_write_and_errors() {
    let luks1_plain: Vec<u8> = (0..3 * 512).map(|i| (i as u8) ^ 0x3c).collect();
    let luks2_plain: Vec<u8> = (0..4096).map(|i| (i as u8) ^ 0x3c).collect();

    for (name, expected) in [
        ("luks1.img", luks1_plain.as_slice()),
        ("luks2.img", luks2_plain.as_slice()),
    ] {
        let spec = fixture_spec("luks", "utf8:luks-TEST", name);
        let parsed = BackendSpec::parse(&spec).unwrap();
        match &parsed {
            BackendSpec::Driver(d) => {
                assert_eq!(d.kind, DriverKind::Luks);
                assert_eq!(d.members.len(), 1);
            }
            other => panic!("expected luks driver, got {other:?}"),
        }
        let printed = parsed.to_string();
        assert!(
            printed.starts_with("luks:\"utf8:luks-TEST\":("),
            "{printed}"
        );
        assert_eq!(BackendSpec::parse(&printed).unwrap(), parsed);

        // Read-only open (as `buse info` uses).
        let ro = parsed.open(true).unwrap();
        assert!(ro.read_only());
        assert_eq!(ro.size(), expected.len() as u64);
        let mut got = vec![0u8; expected.len()];
        ro.read_at(0, &mut got).unwrap();
        assert_eq!(got, expected, "decrypted payload mismatch for {name}");
        assert!(ro.write_at(0, b"x").is_err());

        // Writable open on an in-memory copy: writes re-encrypt the backing
        // image and read back, and a fresh unlock sees the persisted bytes.
        let member = fixture(name);
        let rw = buse::volumes::open_luks(member.clone(), b"luks-TEST", false).unwrap();
        assert!(!rw.read_only());
        let patch = b"updated through LUKS";
        rw.write_at(100, patch).unwrap();
        let mut got_patch = vec![0u8; patch.len()];
        rw.read_at(100, &mut got_patch).unwrap();
        assert_eq!(got_patch, patch);
        let reopened = buse::volumes::open_luks(member, b"luks-TEST", true).unwrap();
        let mut again = vec![0u8; patch.len()];
        reopened.read_at(100, &mut again).unwrap();
        assert_eq!(again, patch);
        // A wrong passphrase fails without leaking a device.
        let wrong = BackendSpec::parse(&fixture_spec("luks", "utf8:wrong", name))
            .unwrap()
            .open(true);
        assert!(wrong.is_err(), "wrong LUKS passphrase must fail for {name}");
    }

    // Environment key spec and unquoted grammar form.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/luks1.img");
    let env_name = format!("BUSE_TEST_LUKS_KEY_{}", std::process::id());
    std::env::set_var(&env_name, "luks-TEST");
    let dev = BackendSpec::parse(&format!("luks:env:{env_name}:(file:{})", path.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let mut buf = vec![0u8; 512];
    dev.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, luks1_plain[..512]);
    std::env::remove_var(&env_name);
}

fn integrity_pattern() -> Vec<u8> {
    (0..65536usize)
        .map(|i| ((i * 73 + (i >> 8) * 19 + 0x5a) & 0xff) as u8)
        .collect()
}

#[test]
fn luks2_integrity_hmac_gcm_read_write_and_tamper() {
    let pat = integrity_pattern();
    for (name, size, tag_flip) in [
        ("luks2-integrity-hmac.img", 5616u64 * 512, 0x122000usize),
        ("luks2-integrity-gcm.img", 5648u64 * 512, 0x122000usize),
        ("luks2-integrity-cmac.img", 5616u64 * 512, 0x12a000usize),
        ("luks2-integrity-ccm.img", 5616u64 * 512, 0x12a000usize),
        ("luks2-integrity-chacha.img", 5616u64 * 512, 0x122000usize),
        (
            "luks2-integrity-chacha-plain.img",
            5616u64 * 512,
            0x12a000usize,
        ),
    ] {
        let spec = fixture_spec("luks", "utf8:luks-TEST", name);
        let parsed = BackendSpec::parse(&spec).unwrap();
        let ro = parsed.open(true).unwrap();
        assert!(ro.read_only());
        assert_eq!(ro.size(), size, "{name}: payload size");
        assert_eq!(ro.block_size(), 4096);

        let mut start = vec![0u8; pat.len()];
        ro.read_at(0, &mut start).unwrap();
        assert_eq!(start, pat, "{name}: first pattern block");
        let mut end = vec![0u8; pat.len()];
        ro.read_at(size - 65536, &mut end).unwrap();
        let inverted: Vec<u8> = pat.iter().map(|b| b ^ 0xff).collect();
        assert_eq!(end, inverted, "{name}: last pattern block");

        // Partial-sector write on an in-memory copy; reopening read-only must
        // see the updated plaintext with a valid regenerated tag.
        let member = fixture(name);
        let rw = buse::volumes::open_luks(member.clone(), b"luks-TEST", false).unwrap();
        assert!(!rw.read_only());
        let patch = b"integrity sector update";
        let at = 4096 + 37;
        rw.write_at(at, patch).unwrap();
        let mut got = vec![0u8; patch.len()];
        rw.read_at(at, &mut got).unwrap();
        assert_eq!(got, patch);
        let reopened = buse::volumes::open_luks(member, b"luks-TEST", true).unwrap();
        let mut again = vec![0u8; patch.len()];
        reopened.read_at(at, &mut again).unwrap();
        assert_eq!(again, patch);

        // Wrong passphrase.
        assert!(
            BackendSpec::parse(&fixture_spec("luks", "utf8:wrong", name))
                .unwrap()
                .open(true)
                .is_err()
        );

        // A single changed byte in the dm-integrity tag area must fail
        // authentication rather than return corrupt plaintext.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[tag_flip] ^= 0x80;
        let tampered: Arc<dyn buse::BlockDevice> =
            Arc::new(MemoryBackend::from_bytes(bytes, false));
        let opened = buse::volumes::open_luks(tampered, b"luks-TEST", true).unwrap();
        let mut first = [0u8; 512];
        assert!(
            opened.read_at(0, &mut first).is_err(),
            "{name}: tampered tag must fail"
        );
    }
}

#[test]
fn luks2_serpent_xts_and_cbc_cipher_agility() {
    let pat = integrity_pattern();
    let size = 3_145_728u64;
    for name in ["luks2-serpent.img", "luks2-serpent-cbc.img"] {
        let parsed = BackendSpec::parse(&fixture_spec("luks", "utf8:luks-TEST", name)).unwrap();
        let ro = parsed.open(true).unwrap();
        assert_eq!(ro.size(), size, "{name}");
        let mut start = vec![0u8; pat.len()];
        ro.read_at(0, &mut start).unwrap();
        assert_eq!(start, pat, "{name} start");
        let mut end = vec![0u8; pat.len()];
        ro.read_at(size - 65536, &mut end).unwrap();
        let inverted: Vec<u8> = pat.iter().map(|b| b ^ 0xff).collect();
        assert_eq!(end, inverted, "{name} end");

        let member = fixture(name);
        let rw = buse::volumes::open_luks(member.clone(), b"luks-TEST", false).unwrap();
        let patch = b"cipher agility write";
        rw.write_at(4321, patch).unwrap();
        let mut got = vec![0u8; patch.len()];
        rw.read_at(4321, &mut got).unwrap();
        assert_eq!(got, patch, "{name} write");
        let reopened = buse::volumes::open_luks(member, b"luks-TEST", true).unwrap();
        let mut again = vec![0u8; patch.len()];
        reopened.read_at(4321, &mut again).unwrap();
        assert_eq!(again, patch, "{name} reopened");
        assert!(
            BackendSpec::parse(&fixture_spec("luks", "utf8:wrong", name))
                .unwrap()
                .open(true)
                .is_err(),
            "{name} wrong password"
        );
    }
}

#[test]
fn luks2_reencryption_init_metadata() {
    let pat = integrity_pattern();
    let size = 2 * 1024 * 1024u64;
    let name = "luks2-reencrypt.img";
    // The active segment is still the old encryption, while backup-previous
    // and backup-final segments plus the reencrypt keyslot are present.
    let spec = fixture_spec("luks", "utf8:luks-TEST", name);
    let parsed = BackendSpec::parse(&spec).unwrap();
    let ro = parsed.open(true).unwrap();
    assert_eq!(ro.size(), size);
    let mut start = vec![0u8; pat.len()];
    ro.read_at(0, &mut start).unwrap();
    assert_eq!(start, pat);
    let mut end = vec![0u8; pat.len()];
    ro.read_at(size - 65536, &mut end).unwrap();
    let inverted: Vec<u8> = pat.iter().map(|b| b ^ 0xff).collect();
    assert_eq!(end, inverted);

    // The new passphrase keyslot is unbound from the active segment until the
    // re-encryption actually starts, so it cannot unlock the current data.
    assert!(
        BackendSpec::parse(&fixture_spec("luks", "utf8:new-TEST", name))
            .unwrap()
            .open(true)
            .is_err()
    );

    let member = fixture(name);
    let rw = buse::volumes::open_luks(member.clone(), b"luks-TEST", false).unwrap();
    let patch = b"reencrypt active segment write";
    rw.write_at(1234, patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    rw.read_at(1234, &mut got).unwrap();
    assert_eq!(got, patch);
    let reopened = buse::volumes::open_luks(member, b"luks-TEST", true).unwrap();
    let mut again = vec![0u8; patch.len()];
    reopened.read_at(1234, &mut again).unwrap();
    assert_eq!(again, patch);
}

#[test]
fn luks2_reencryption_active_hotzone_segments() {
    let pat = integrity_pattern();
    let size = 2 * 1024 * 1024u64;
    let name = "luks2-reencrypt-active.img";
    let spec = fixture_spec("luks", "utf8:luks-TEST", name);
    let parsed = BackendSpec::parse(&spec).unwrap();
    let ro = parsed.open(true).unwrap();
    assert_eq!(ro.size(), size);
    let mut start = vec![0u8; pat.len()];
    ro.read_at(0, &mut start).unwrap();
    assert_eq!(start, pat);
    let mut end = vec![0u8; pat.len()];
    ro.read_at(size - 65536, &mut end).unwrap();
    let inverted: Vec<u8> = pat.iter().map(|b| b ^ 0xff).collect();
    assert_eq!(end, inverted);
    // The new passphrase keyslot is still unbound from active segments.
    assert!(
        BackendSpec::parse(&fixture_spec("luks", "utf8:new-TEST", name))
            .unwrap()
            .open(true)
            .is_err()
    );

    // A write crossing the boundary between the in-reencryption segment and
    // the old-cipher segment persists in both physical segments.
    let member = fixture(name);
    let rw = buse::volumes::open_luks(member.clone(), b"luks-TEST", false).unwrap();
    let boundary = size / 2;
    let patch = pattern(0x6a11, 300);
    rw.write_at(boundary - 150, &patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    rw.read_at(boundary - 150, &mut got).unwrap();
    assert_eq!(got, patch);
    let reopened = buse::volumes::open_luks(member, b"luks-TEST", true).unwrap();
    let mut again = vec![0u8; patch.len()];
    reopened.read_at(boundary - 150, &mut again).unwrap();
    assert_eq!(again, patch);
}

#[test]
fn luks2_reencryption_multikey_active_segments() {
    let pat = integrity_pattern();
    let size = 2 * 1024 * 1024u64;
    let name = "luks2-reencrypt-multikey.img";
    let spec = fixture_spec("luks", "utf8:luks-TEST", name);
    let parsed = BackendSpec::parse(&spec).unwrap();
    let ro = parsed.open(true).unwrap();
    assert_eq!(ro.size(), size);
    let mut start = vec![0u8; pat.len()];
    ro.read_at(0, &mut start).unwrap();
    assert_eq!(start, pat);
    let mut end = vec![0u8; pat.len()];
    ro.read_at(size - 65536, &mut end).unwrap();
    let inverted: Vec<u8> = pat.iter().map(|b| b ^ 0xff).collect();
    assert_eq!(end, inverted);
    assert!(
        BackendSpec::parse(&fixture_spec("luks", "utf8:wrong", name))
            .unwrap()
            .open(true)
            .is_err()
    );

    // The two active segments use different volume keys and ciphers; a write
    // crossing the segment boundary updates both.
    let member = fixture(name);
    let rw = buse::volumes::open_luks(member.clone(), b"luks-TEST", false).unwrap();
    let boundary = size / 2;
    let patch = pattern(0x6b22, 300);
    rw.write_at(boundary - 150, &patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    rw.read_at(boundary - 150, &mut got).unwrap();
    assert_eq!(got, patch);
    let reopened = buse::volumes::open_luks(member, b"luks-TEST", true).unwrap();
    let mut again = vec![0u8; patch.len()];
    reopened.read_at(boundary - 150, &mut again).unwrap();
    assert_eq!(again, patch);
}

#[test]
fn bitlocker_unlock_read_write_and_wrong_key() {
    let spec = fixture_spec("bitlocker", "utf8:atlas-test", "bitlocker.img");
    let parsed = BackendSpec::parse(&spec).unwrap();
    match &parsed {
        BackendSpec::Driver(d) => {
            assert_eq!(d.kind, DriverKind::BitLocker);
            assert_eq!(d.members.len(), 1);
        }
        other => panic!("expected bitlocker driver, got {other:?}"),
    }
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);

    let ro = parsed.open(true).unwrap();
    assert!(ro.read_only());
    assert_eq!(ro.size(), 128 * 1024);
    let mut boot = [0u8; 512];
    ro.read_at(0, &mut boot).unwrap();
    assert_eq!(&boot[3..11], b"NTFS    ");
    assert_eq!(&boot[510..512], &[0x55, 0xAA]);

    let member = fixture("bitlocker.img");
    let rw = buse::volumes::open_bitlocker(member.clone(), b"atlas-test", false).unwrap();
    assert!(!rw.read_only());
    let patch = b"BitLocker write test";
    rw.write_at(8192 + 37, patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    rw.read_at(8192 + 37, &mut got).unwrap();
    assert_eq!(got, patch);
    let reopened = buse::volumes::open_bitlocker(member, b"atlas-test", true).unwrap();
    let mut again = vec![0u8; patch.len()];
    reopened.read_at(8192 + 37, &mut again).unwrap();
    assert_eq!(again, patch);

    let wrong = BackendSpec::parse(&fixture_spec("bitlocker", "utf8:wrong", "bitlocker.img"))
        .unwrap()
        .open(true);
    assert!(wrong.is_err(), "wrong BitLocker password must fail");
}

#[test]
fn bitlocker_elephant_diffuser_and_clear_key() {
    for (name, sector) in [
        ("bitlocker-elephant.img", 512usize),
        ("bitlocker-elephant-4k.img", 4096usize),
    ] {
        let spec = fixture_spec("bitlocker", "utf8:atlas-test", name);
        let parsed = BackendSpec::parse(&spec).unwrap();
        assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
        let ro = parsed.open(true).unwrap();
        assert_eq!(ro.block_size(), sector as u32);
        let mut boot = [0u8; 512];
        ro.read_at(0, &mut boot).unwrap();
        assert_eq!(&boot[3..11], b"NTFS    ", "{name}");
        assert_eq!(&boot[510..512], &[0x55, 0xAA], "{name}");

        let member = fixture(name);
        let rw = buse::volumes::open_bitlocker(member.clone(), b"atlas-test", false).unwrap();
        let patch = b"Elephant diffuser write test";
        rw.write_at(8192 + 37, patch).unwrap();
        let mut got = vec![0u8; patch.len()];
        rw.read_at(8192 + 37, &mut got).unwrap();
        assert_eq!(got, patch, "{name}");
        let reopened = buse::volumes::open_bitlocker(member, b"atlas-test", true).unwrap();
        let mut again = vec![0u8; patch.len()];
        reopened.read_at(8192 + 37, &mut again).unwrap();
        assert_eq!(again, patch, "{name}");

        let wrong = BackendSpec::parse(&fixture_spec("bitlocker", "utf8:wrong", name))
            .unwrap()
            .open(true);
        assert!(
            wrong.is_err(),
            "wrong BitLocker password must fail for {name}"
        );
    }

    // Clear-key protected volume: no password is needed.
    let spec = fixture_spec("bitlocker", "utf8:unused", "bitlocker-clear.img");
    let parsed = BackendSpec::parse(&spec).unwrap();
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    let ro = parsed.open(true).unwrap();
    let mut boot = [0u8; 512];
    ro.read_at(0, &mut boot).unwrap();
    assert_eq!(&boot[3..11], b"NTFS    ");
    assert_eq!(&boot[510..512], &[0x55, 0xAA]);
    let member = fixture("bitlocker-clear.img");
    let rw = buse::volumes::open_bitlocker(member, b"", false).unwrap();
    let patch = b"BitLocker clear key write";
    rw.write_at(4096 + 9, patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    rw.read_at(4096 + 9, &mut got).unwrap();
    assert_eq!(got, patch);

    // Startup-key protected volume: unlock with the raw 32-byte external key
    // (as hex in the backend spec) or with the .BEK file bytes.
    let hex_key = "5c".repeat(32);
    let spec = format!(
        "bitlocker:hex:{hex_key}:(file:{})",
        veracrypt_fixture("bitlocker-startup.img")
    );
    let parsed = BackendSpec::parse(&spec).unwrap();
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    let ro = parsed.open(true).unwrap();
    let mut boot = [0u8; 512];
    ro.read_at(0, &mut boot).unwrap();
    assert_eq!(&boot[3..11], b"NTFS    ");
    assert_eq!(&boot[510..512], &[0x55, 0xAA]);

    let bek = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/bitlocker-startup.bek"),
    )
    .unwrap();
    let member = fixture("bitlocker-startup.img");
    let rw = buse::volumes::open_bitlocker(member, &bek, false).unwrap();
    let patch = b"Startup key write test";
    rw.write_at(8192 + 11, patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    rw.read_at(8192 + 11, &mut got).unwrap();
    assert_eq!(got, patch);
    // A wrong 32-byte startup key fails.
    let wrong = [0x11u8; 32];
    assert!(buse::volumes::open_bitlocker(fixture("bitlocker-startup.img"), &wrong, true).is_err());
}

#[test]
fn filevault_unlock_read_write_and_wrong_password() {
    let spec = fixture_spec("filevault", "utf8:correct horse", "filevault.img");
    let parsed = BackendSpec::parse(&spec).unwrap();
    match &parsed {
        BackendSpec::Driver(d) => {
            assert_eq!(d.kind, DriverKind::FileVault);
            assert_eq!(d.members.len(), 1);
        }
        other => panic!("expected filevault driver, got {other:?}"),
    }
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    // `corestorage` is an accepted alias for `filevault`.
    let alias = BackendSpec::parse(&fixture_spec(
        "corestorage",
        "utf8:correct horse",
        "filevault.img",
    ))
    .unwrap();
    assert_eq!(alias.to_string(), parsed.to_string());

    let ro = parsed.open(true).unwrap();
    assert!(ro.read_only());
    let mut got = vec![0u8; 29];
    ro.read_at(0, &mut got).unwrap();
    assert_eq!(&got, b"Hello from FileVault fixture\n");

    let member = fixture("filevault.img");
    let rw = buse::volumes::open_filevault(member.clone(), b"correct horse", false).unwrap();
    assert!(!rw.read_only());
    let patch = b"FileVault write test";
    rw.write_at(4096, patch).unwrap();
    let mut got_patch = vec![0u8; patch.len()];
    rw.read_at(4096, &mut got_patch).unwrap();
    assert_eq!(got_patch, patch);
    let reopened = buse::volumes::open_filevault(member, b"correct horse", true).unwrap();
    let mut again = vec![0u8; patch.len()];
    reopened.read_at(4096, &mut again).unwrap();
    assert_eq!(again, patch);

    let wrong = BackendSpec::parse(&fixture_spec(
        "filevault",
        "utf8:wrong password",
        "filevault.img",
    ))
    .unwrap()
    .open(true);
    assert!(wrong.is_err(), "wrong FileVault password must fail");
}

#[test]
fn veracrypt_unlock_read_write_and_wrong_password() {
    let spec = fixture_spec("veracrypt", "utf8:veracrypt-TEST", "veracrypt.img");
    let parsed = BackendSpec::parse(&spec).unwrap();
    match &parsed {
        BackendSpec::Driver(d) => {
            assert_eq!(d.kind, DriverKind::VeraCrypt);
            assert_eq!(d.members.len(), 1);
        }
        other => panic!("expected veracrypt driver, got {other:?}"),
    }
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    // `truecrypt` is an accepted alias.
    let alias = BackendSpec::parse(&fixture_spec(
        "truecrypt",
        "utf8:veracrypt-TEST",
        "veracrypt.img",
    ))
    .unwrap();
    assert_eq!(alias.to_string(), parsed.to_string());

    let ro = parsed.open(true).unwrap();
    assert!(ro.read_only());
    assert_eq!(ro.size(), 262144);
    let mut tag = [0u8; 16];
    ro.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"VERACRYPT-CANARY");
    let mut second = [0u8; 8];
    ro.read_at(512, &mut second).unwrap();
    assert_eq!(&second, b"SECOND!!");
    assert!(ro.write_at(0, b"x").is_err());

    let member = fixture("veracrypt.img");
    let rw = buse::volumes::open_veracrypt(member.clone(), b"veracrypt-TEST", false).unwrap();
    assert!(!rw.read_only());
    let patch = b"VeraCrypt write test";
    rw.write_at(1234, patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    rw.read_at(1234, &mut got).unwrap();
    assert_eq!(got, patch);
    let reopened = buse::volumes::open_veracrypt(member, b"veracrypt-TEST", true).unwrap();
    let mut again = vec![0u8; patch.len()];
    reopened.read_at(1234, &mut again).unwrap();
    assert_eq!(again, patch);

    let wrong = BackendSpec::parse(&format!(
        "veracrypt@hidden=normal:\"utf8:wrong password\":(file:{})",
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/veracrypt.img")
            .display()
    ))
    .unwrap()
    .open(true);
    assert!(wrong.is_err(), "wrong VeraCrypt password must fail");
}

fn veracrypt_system_pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let mut y = (i as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
            y ^= y >> 30;
            y = y.wrapping_mul(0xbf58_476d_1ce4_e5b9);
            y ^= y >> 27;
            y = y.wrapping_mul(0x94d0_49bb_1331_11eb);
            y ^= y >> 31;
            (y >> 56) as u8
        })
        .collect()
}

#[test]
fn veracrypt_system_extended_kdfs() {
    let expected = veracrypt_system_pattern(64 * 1024);
    for (name, password, kdf) in [
        ("veracrypt-system-blake2.img", "blake2-TEST", "blake2s"),
        (
            "veracrypt-system-whirlpool.img",
            "whirlpool-TEST",
            "whirlpool",
        ),
        ("veracrypt-system-streebog.img", "streebog-TEST", "streebog"),
    ] {
        let spec = format!(
            "veracrypt@kdf={kdf};pim=1:\"utf8:{password}\":(file:{})",
            veracrypt_fixture(name)
        );
        let parsed = BackendSpec::parse(&spec).unwrap();
        assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
        let dev = parsed.open(true).unwrap();
        assert_eq!(dev.size(), expected.len() as u64, "{name}");
        let mut got = vec![0u8; expected.len()];
        dev.read_at(0, &mut got).unwrap();
        assert_eq!(got, expected, "{name}");

        // Auto tries the remaining PBKDF2 PRFs (boot schedule on system volumes).
        let auto = format!(
            "veracrypt@kdf=auto;pim=1:\"utf8:{password}\":(file:{})",
            veracrypt_fixture(name)
        );
        let dev = BackendSpec::parse(&auto).unwrap().open(true).unwrap();
        let mut got = vec![0u8; expected.len()];
        dev.read_at(0, &mut got).unwrap();
        assert_eq!(got, expected, "{name} auto");
    }
}

#[test]
fn veracrypt_system_partial_volume_read_write() {
    let expected = veracrypt_system_pattern(64 * 1024);
    let spec = format!(
        "veracrypt@pim=1:\"utf8:partial-TEST\":(file:{})",
        veracrypt_fixture("veracrypt-system-partial.img")
    );
    let parsed = BackendSpec::parse(&spec).unwrap();
    let ro = parsed.open(true).unwrap();
    assert!(ro.read_only());
    assert_eq!(ro.size(), expected.len() as u64);
    let mut got = vec![0u8; expected.len()];
    ro.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);

    let member = fixture("veracrypt-system-partial.img");
    let options = buse::volumes::VeraCryptOptions::parse("pim=1").unwrap();
    let rw = buse::volumes::open_veracrypt_with_options(
        member.clone(),
        b"partial-TEST",
        false,
        &options,
    )
    .unwrap();
    assert!(!rw.read_only());
    let prefix = b"encrypted prefix write";
    let tail = b"plaintext tail write";
    rw.write_at(1234, prefix).unwrap();
    rw.write_at(40 * 1024, tail).unwrap();
    let mut buf = vec![0u8; prefix.len()];
    rw.read_at(1234, &mut buf).unwrap();
    assert_eq!(buf, prefix);
    let mut buf = vec![0u8; tail.len()];
    rw.read_at(40 * 1024, &mut buf).unwrap();
    assert_eq!(buf, tail);
    // The unencrypted tail of a partially encrypted volume is written raw.
    let mut raw = vec![0u8; tail.len()];
    member.read_at(1024 * 1024 + 40 * 1024, &mut raw).unwrap();
    assert_eq!(raw, tail);

    let reopened =
        buse::volumes::open_veracrypt_with_options(member, b"partial-TEST", true, &options)
            .unwrap();
    let mut buf = vec![0u8; prefix.len()];
    reopened.read_at(1234, &mut buf).unwrap();
    assert_eq!(buf, prefix);
    let mut buf = vec![0u8; tail.len()];
    reopened.read_at(40 * 1024, &mut buf).unwrap();
    assert_eq!(buf, tail);
}

#[test]
fn veracrypt_system_encrypted_volume_read_only_and_write() {
    let spec = format!(
        "veracrypt@pim=1:\"utf8:system-TEST\":(file:{})",
        veracrypt_fixture("veracrypt-system.img")
    );
    let parsed = BackendSpec::parse(&spec).unwrap();
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    let expected: Vec<u8> = (0..64 * 1024)
        .map(|i| {
            let mut y = (i as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
            y ^= y >> 30;
            y = y.wrapping_mul(0xbf58_476d_1ce4_e5b9);
            y ^= y >> 27;
            y = y.wrapping_mul(0x94d0_49bb_1331_11eb);
            y ^= y >> 31;
            (y >> 56) as u8
        })
        .collect();
    // Read-only open is enforced; a writable open updates the encrypted
    // system data area through the boot-sector KDF and sector offset.
    let ro = parsed.open(true).unwrap();
    assert!(ro.read_only());
    assert_eq!(ro.size(), 64 * 1024);
    let mut got = vec![0u8; ro.size() as usize];
    ro.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);
    assert!(ro.write_at(0, b"x").is_err());

    let member = fixture("veracrypt-system.img");
    let options = buse::volumes::VeraCryptOptions::parse("pim=1").unwrap();
    let rw =
        buse::volumes::open_veracrypt_with_options(member.clone(), b"system-TEST", false, &options)
            .unwrap();
    assert!(!rw.read_only());
    let patch = b"system volume write";
    rw.write_at(1234, patch).unwrap();
    let mut readback = vec![0u8; patch.len()];
    rw.read_at(1234, &mut readback).unwrap();
    assert_eq!(readback, patch);
    let reopened =
        buse::volumes::open_veracrypt_with_options(member, b"system-TEST", true, &options).unwrap();
    let mut again = vec![0u8; patch.len()];
    reopened.read_at(1234, &mut again).unwrap();
    assert_eq!(again, patch);

    let wrong = BackendSpec::parse(&format!(
        "veracrypt@pim=1:\"utf8:wrong\":(file:{})",
        veracrypt_fixture("veracrypt-system.img")
    ))
    .unwrap()
    .open(true);
    assert!(wrong.is_err());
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

fn veracrypt_fixture(name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
        .display()
        .to_string()
}

#[test]
fn veracrypt_argon2_fixture() {
    if cfg!(debug_assertions) {
        eprintln!("skipping Argon2id fixture test in debug builds (run with --release)");
        return;
    }
    // Argon2id (PIM 1 -> 64 MiB, 3 iterations).
    let argon = format!(
        "veracrypt@kdf=argon2;pim=1:\"utf8:argon2-TEST\":(file:{})",
        veracrypt_fixture("veracrypt-argon2.img")
    );
    let parsed = BackendSpec::parse(&argon).unwrap();
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    let dev = parsed.open(true).unwrap();
    let mut tag = [0u8; 16];
    dev.read_at(0, &mut tag).unwrap();
    assert_eq!(tag, pattern(0x9033, 16).as_slice());
    let auto = format!(
        "veracrypt@kdf=auto;pim=1:\"utf8:argon2-TEST\":(file:{})",
        veracrypt_fixture("veracrypt-argon2.img")
    );
    BackendSpec::parse(&auto).unwrap().open(true).unwrap();
    assert!(BackendSpec::parse(&format!(
        "veracrypt@pim=1:\"utf8:argon2-TEST\":(file:{})",
        veracrypt_fixture("veracrypt-argon2.img")
    ))
    .unwrap()
    .open(true)
    .is_err());
}

#[test]
fn veracrypt_pim_keyfiles_argon2_hidden_and_cascades() {
    // PIM.
    let pim = format!(
        "veracrypt@pim=123:\"utf8:pim-TEST\":(file:{})",
        veracrypt_fixture("veracrypt-pim.img")
    );
    let parsed = BackendSpec::parse(&pim).unwrap();
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    assert!(parsed.to_string().contains("veracrypt@pim=123:"));
    let dev = parsed.open(true).unwrap();
    assert_eq!(dev.size(), 32 * 1024);
    let mut tag = [0u8; 16];
    dev.read_at(0, &mut tag).unwrap();
    assert_eq!(tag, pattern(0x9011, 16).as_slice());
    assert!(BackendSpec::parse(&format!(
        "veracrypt@pim=1;hidden=normal:\"utf8:pim-TEST\":(file:{})",
        veracrypt_fixture("veracrypt-pim.img")
    ))
    .unwrap()
    .open(true)
    .is_err());

    // Keyfile. Build the option through the parser/formatter so Windows drive
    // paths are quoted and escaped in the backend-spec grammar.
    let keyfile = veracrypt_fixture("veracrypt-keyfile.bin");
    let keyfile_options =
        buse::volumes::VeraCryptOptions::parse(&format!("keyfile={keyfile}")).unwrap();
    let keyfile_spec = format!(
        "veracrypt@{}:\"utf8:keyfile-TEST\":(file:{})",
        keyfile_options.canonical().unwrap(),
        veracrypt_fixture("veracrypt-keyfile.img")
    );
    let parsed = BackendSpec::parse(&keyfile_spec).unwrap();
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    assert!(parsed.to_string().contains("veracrypt@keyfile="));
    let dev = parsed.open(true).unwrap();
    let mut tag = [0u8; 16];
    dev.read_at(0, &mut tag).unwrap();
    assert_eq!(tag, pattern(0x9022, 16).as_slice());
    assert!(BackendSpec::parse(&format!(
        "veracrypt@pim=1;hidden=normal:\"utf8:keyfile-TEST\":(file:{})",
        veracrypt_fixture("veracrypt-keyfile.img")
    ))
    .unwrap()
    .open(true)
    .is_err());

    // Cascades: AES-Twofish-Serpent (SHA-512) and Twofish-Serpent (SHA-256).
    for (name, password, seed) in [
        ("veracrypt-cascade.img", "cascade-TEST", 0x9044u64),
        ("veracrypt-cascade2.img", "cascade2-TEST", 0x9045u64),
    ] {
        let spec = format!(
            "veracrypt:\"utf8:{password}\":(file:{})",
            veracrypt_fixture(name)
        );
        let dev = BackendSpec::parse(&spec).unwrap().open(true).unwrap();
        let mut tag = [0u8; 16];
        dev.read_at(0, &mut tag).unwrap();
        assert_eq!(tag, pattern(seed, 16).as_slice(), "{name}");
    }

    // Hidden volume: normal and hidden headers share one container and are
    // selected by password; explicit hidden= modes restrict the choice.
    let hidden_path = veracrypt_fixture("veracrypt-hidden.img");
    let hidden_parsed = BackendSpec::parse(&format!(
        "veracrypt@hidden=hidden:\"utf8:hidden-TEST\":(file:{hidden_path})"
    ))
    .unwrap();
    assert_eq!(
        BackendSpec::parse(&hidden_parsed.to_string()).unwrap(),
        hidden_parsed
    );
    let hidden = hidden_parsed.open(true).unwrap();
    assert_eq!(hidden.size(), 16 * 1024);
    let mut tag = [0u8; 16];
    hidden.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"VERACRYPT-HIDDEN");

    let auto_hidden = BackendSpec::parse(&format!(
        "veracrypt:\"utf8:hidden-TEST\":(file:{hidden_path})"
    ))
    .unwrap()
    .open(true)
    .unwrap();
    let mut tag = [0u8; 16];
    auto_hidden.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"VERACRYPT-HIDDEN");

    let normal = BackendSpec::parse(&format!(
        "veracrypt@hidden=normal:\"utf8:normal-TEST\":(file:{hidden_path})"
    ))
    .unwrap()
    .open(true)
    .unwrap();
    assert_eq!(normal.size(), 64 * 1024);
    let mut tag = [0u8; 16];
    normal.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"VERACRYPT-NORMAL");

    assert!(BackendSpec::parse(&format!(
        "veracrypt@hidden=normal:\"utf8:hidden-TEST\":(file:{hidden_path})"
    ))
    .unwrap()
    .open(true)
    .is_err());
    assert!(BackendSpec::parse(&format!(
        "veracrypt@hidden=hidden:\"utf8:normal-TEST\":(file:{hidden_path})"
    ))
    .unwrap()
    .open(true)
    .is_err());

    // Hidden-volume write protection: open the outer volume with the hidden
    // password and reject writes overlapping the hidden volume's data range.
    let protected_spec = format!(
        "veracrypt@hidden=normal;protect=\"utf8:hidden-TEST\":\"utf8:normal-TEST\":(file:{hidden_path})"
    );
    let protected = BackendSpec::parse(&protected_spec).unwrap();
    assert_eq!(
        BackendSpec::parse(&protected.to_string()).unwrap(),
        protected
    );
    let ro = protected.open(true).unwrap();
    let mut tag = [0u8; 16];
    ro.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"VERACRYPT-NORMAL");
    let memory_options =
        buse::volumes::VeraCryptOptions::parse("hidden=normal;protect=\"utf8:hidden-TEST\"")
            .unwrap();
    let dev = buse::volumes::open_veracrypt_with_options(
        fixture("veracrypt-hidden.img"),
        b"normal-TEST",
        false,
        &memory_options,
    )
    .unwrap();
    assert!(!dev.read_only());
    dev.write_at(1000, b"outer ok").unwrap();
    let hidden_start = 180_224 - 131_072;
    let hidden_end = hidden_start + 16 * 1024;
    assert!(dev.write_at(hidden_start, b"blocked").is_err());
    assert!(dev.write_at(hidden_end - 4, b"cross").is_err());
    dev.write_at(hidden_start - 4, b"edge").unwrap();
    let wrong_protect = format!(
        "veracrypt@hidden=normal;protect=\"utf8:wrong\":\"utf8:normal-TEST\":(file:{hidden_path})"
    );
    assert!(BackendSpec::parse(&wrong_protect)
        .unwrap()
        .open(true)
        .is_err());
}

#[test]
fn veracrypt_partial_hidden_volume_read_write() {
    let name = "veracrypt-hidden-partial.img";
    let parsed = BackendSpec::parse(&format!(
        "veracrypt@hidden=hidden:\"utf8:hidden-TEST\":(file:{})",
        veracrypt_fixture(name)
    ))
    .unwrap();
    let ro = parsed.open(true).unwrap();
    assert_eq!(ro.size(), 16 * 1024);
    let mut tag = [0u8; 16];
    ro.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"VERACRYPT-HIDDEN");
    let tail_at = 8 * 1024 + 100;
    let mut tail = [0u8; 12];
    ro.read_at(tail_at, &mut tail).unwrap();
    assert_eq!(&tail, b"PARTIAL-TAIL");

    let member = fixture(name);
    let options = buse::volumes::VeraCryptOptions::parse("hidden=hidden").unwrap();
    let rw =
        buse::volumes::open_veracrypt_with_options(member.clone(), b"hidden-TEST", false, &options)
            .unwrap();
    assert!(!rw.read_only());
    // A write crossing the encrypted/plaintext boundary transforms the first
    // part and stores the tail raw in the container.
    let crossing = b"crossing-boundary-write";
    let start = 8 * 1024 - 8;
    rw.write_at(start, crossing).unwrap();
    let raw_tail_len = crossing.len() - 8;
    let mut raw = vec![0u8; raw_tail_len];
    let data_offset = 180_224;
    member.read_at(data_offset + 8 * 1024, &mut raw).unwrap();
    assert_eq!(raw, &crossing[8..]);
    let mut got = vec![0u8; crossing.len()];
    rw.read_at(start, &mut got).unwrap();
    assert_eq!(got, crossing);

    let tail_patch = b"plain hidden tail";
    rw.write_at(12 * 1024, tail_patch).unwrap();
    let mut raw = vec![0u8; tail_patch.len()];
    member.read_at(data_offset + 12 * 1024, &mut raw).unwrap();
    assert_eq!(raw, tail_patch);
    let reopened =
        buse::volumes::open_veracrypt_with_options(member, b"hidden-TEST", true, &options).unwrap();
    let mut got = vec![0u8; tail_patch.len()];
    reopened.read_at(12 * 1024, &mut got).unwrap();
    assert_eq!(got, tail_patch);
}

#[test]
fn unlocked_volumes_work_through_memory_backends_and_cli_info() {
    // Passing a MemoryBackend directly through the public unlock helpers.
    let luks = fixture("luks1.img");
    let dev = buse::volumes::open_luks(luks, b"luks-TEST", true).unwrap();
    let mut buf = [0u8; 512];
    dev.read_at(0, &mut buf).unwrap();
    assert_eq!(buf[0], 0x3c);

    // CLI info on an unlocked volume.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/luks2.img");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args([
            "info",
            &format!("luks:env:BUSE_CLI_LUKS_KEY:(file:{})", path.display()),
        ])
        .env("BUSE_CLI_LUKS_KEY", "luks-TEST")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("size: 4096 bytes"), "{stdout}");
    assert!(stdout.contains("read_only: true"), "{stdout}");

    // CLI info on an unlocked VeraCrypt volume.
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/veracrypt.img");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args([
            "info",
            &format!("veracrypt:env:BUSE_CLI_VC_KEY:(file:{})", path.display()),
        ])
        .env("BUSE_CLI_VC_KEY", "utf8:veracrypt-TEST")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("size: 262144 bytes"), "{stdout}");
    assert!(stdout.contains("read_only: true"), "{stdout}");
}

#[test]
fn veracrypt_backup_headers() {
    let fixture = veracrypt_fixture("veracrypt-pim.img");
    let mut bytes = std::fs::read(&fixture).unwrap();
    let backup_at = bytes.len() - 128 * 1024;
    let primary: Vec<u8> = bytes[..512].to_vec();
    bytes[backup_at..backup_at + 512].copy_from_slice(&primary);
    bytes[..512].fill(0);
    let path =
        std::env::temp_dir().join(format!("buse-veracrypt-backup-{}.img", std::process::id()));
    std::fs::write(&path, &bytes).unwrap();

    let fail = format!(
        "veracrypt@pim=123:\"utf8:pim-TEST\":(file:{})",
        path.display()
    );
    assert!(BackendSpec::parse(&fail).unwrap().open(true).is_err());

    let backup = format!(
        "veracrypt@pim=123;backup=backup:\"utf8:pim-TEST\":(file:{})",
        path.display()
    );
    let parsed = BackendSpec::parse(&backup).unwrap();
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    assert!(parsed.to_string().contains("backup=backup"));
    let dev = parsed.open(true).unwrap();
    let mut tag = [0u8; 16];
    dev.read_at(0, &mut tag).unwrap();
    assert_eq!(tag, pattern(0x9011, 16).as_slice());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn veracrypt_windows_option_path_grammar() {
    let spec = r#"veracrypt@keyfile="C:\\vols\\key.bin";pim=7:"utf8:secret":(file:vol.hc)"#;
    let parsed = BackendSpec::parse(spec).unwrap();
    let printed = parsed.to_string();
    assert!(
        printed.starts_with(r#"veracrypt@pim=7;keyfile="C:\\vols\\key.bin":"#),
        "{printed}"
    );
    assert_eq!(BackendSpec::parse(&printed).unwrap(), parsed);
}

#[test]
fn veracrypt_hidden_system_volume_read_write() {
    const DATA_LEN: usize = 0x1e0000;
    let expected: Vec<u8> = (0..DATA_LEN).map(|i| ((i * 17 + 9) & 0xff) as u8).collect();
    let name = "veracrypt-hidden-system.img";
    for spec in [
        format!(
            "veracrypt@hidden=hidden;pim=1:\"utf8:hidden-system-TEST\":(file:{})",
            veracrypt_fixture(name)
        ),
        format!(
            "veracrypt@hidden=hidden;backup=backup;pim=1:\"utf8:hidden-system-TEST\":(file:{})",
            veracrypt_fixture(name)
        ),
        format!(
            "veracrypt@pim=1:\"utf8:hidden-system-TEST\":(file:{})",
            veracrypt_fixture(name)
        ),
    ] {
        let ro = BackendSpec::parse(&spec).unwrap().open(true).unwrap();
        assert_eq!(ro.size(), DATA_LEN as u64, "{spec}");
        let mut got = vec![0u8; DATA_LEN];
        ro.read_at(0, &mut got).unwrap();
        assert_eq!(got, expected, "{spec}");
        assert!(ro.write_at(0, b"x").is_err());
    }
    assert!(BackendSpec::parse(&format!(
        "veracrypt@hidden=normal;pim=1:\"utf8:hidden-system-TEST\":(file:{})",
        veracrypt_fixture(name)
    ))
    .unwrap()
    .open(true)
    .is_err());

    let member = fixture(name);
    let options = buse::volumes::VeraCryptOptions::parse("hidden=hidden;pim=1").unwrap();
    let rw = buse::volumes::open_veracrypt_with_options(
        member.clone(),
        b"hidden-system-TEST",
        false,
        &options,
    )
    .unwrap();
    assert!(!rw.read_only());
    let patch = b"hidden system write";
    rw.write_at(1234, patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    rw.read_at(1234, &mut got).unwrap();
    assert_eq!(got, patch);
    let reopened =
        buse::volumes::open_veracrypt_with_options(member, b"hidden-system-TEST", true, &options)
            .unwrap();
    let mut again = vec![0u8; patch.len()];
    reopened.read_at(1234, &mut again).unwrap();
    assert_eq!(again, patch);
}

#[test]
fn luks2_reencryption_multikey_distinct_passwords() {
    let pat = integrity_pattern();
    let size = 2 * 1024 * 1024u64;
    let name = "luks2-reencrypt-multikey-pw.img";
    let inverted: Vec<u8> = pat.iter().map(|b| b ^ 0xff).collect();

    // Each single passphrase opens only one active segment.
    for password in ["luks-TEST", "other-TEST"] {
        let err = BackendSpec::parse(&fixture_spec("luks", &format!("utf8:{password}"), name))
            .unwrap()
            .open(true)
            .err()
            .expect("single password cannot cover both active segments");
        assert!(
            err.to_string()
                .contains("needs a keyslot unlocked by a different password"),
            "unexpected error for {password}: {err}"
        );
    }

    let spec = format!(
        "luks:\"utf8:luks-TEST\"+\"utf8:other-TEST\":(file:{})",
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
            .display()
    );
    let parsed = BackendSpec::parse(&spec).unwrap();
    assert!(parsed
        .to_string()
        .contains("\"utf8:luks-TEST\"+\"utf8:other-TEST\""));
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    let ro = parsed.open(true).unwrap();
    assert_eq!(ro.size(), size);
    let mut start = vec![0u8; pat.len()];
    ro.read_at(0, &mut start).unwrap();
    assert_eq!(start, pat);
    let mut end = vec![0u8; pat.len()];
    ro.read_at(size - 65536, &mut end).unwrap();
    assert_eq!(end, inverted);

    // Writable multi-key unlock crosses both active segments and persists.
    let member = fixture(name);
    let rw = buse::volumes::open_luks_multi(
        member.clone(),
        &[b"luks-TEST".as_slice(), b"other-TEST".as_slice()],
        false,
    )
    .unwrap();
    let boundary = size / 2;
    let patch = pattern(0x6c33, 300);
    rw.write_at(boundary - 150, &patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    rw.read_at(boundary - 150, &mut got).unwrap();
    assert_eq!(got, patch);
    let reopened = buse::volumes::open_luks_multi(
        member,
        &[b"luks-TEST".as_slice(), b"other-TEST".as_slice()],
        true,
    )
    .unwrap();
    let mut again = vec![0u8; patch.len()];
    reopened.read_at(boundary - 150, &mut again).unwrap();
    assert_eq!(again, patch);

    // Multiple key specs are LUKS-only and quoted `+` is required.
    assert!(BackendSpec::parse("bitlocker:\"utf8:atlas-test\"+\"utf8:other\":(mem:64K)").is_err());
    assert!(BackendSpec::parse("luks:\"utf8:one\"+\"utf8:two\":(mem:64K)").is_ok());
    assert!(BackendSpec::parse("luks:\"utf8:one\"+:(mem:64K)").is_err());
}
