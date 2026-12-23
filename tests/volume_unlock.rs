//! Encrypted-volume unlock tests for LUKS1/LUKS2, BitLocker and Apple
//! CoreStorage/FileVault 2. Only built with the `crypto` feature. The fixtures
//! under `tests/fixtures/` are small synthetic volumes; LUKS and BitLocker
//! fixtures were validated against independent cryptsetup/atlas implementations
//! when generated.

#![cfg(feature = "crypto")]

use buse::backends::{BackendSpec, DriverKind, MemoryBackend};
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

    let wrong = BackendSpec::parse(&fixture_spec(
        "veracrypt",
        "utf8:wrong password",
        "veracrypt.img",
    ))
    .unwrap()
    .open(true);
    assert!(wrong.is_err(), "wrong VeraCrypt password must fail");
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
