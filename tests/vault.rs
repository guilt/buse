//! Native `vault@` header/KDF/key-slot tests. RAM/file-backed only.
#![cfg(feature = "crypto")]

use buse::aead::AEAD_RECORD_SIZE;
use buse::backends::{BackendSpec, MemoryBackend};
use buse::drivers::Vault;
use buse::{BlockDevice, Error};
use std::sync::Arc;

const HEADER: u64 = 4096;

fn mem(size: u64) -> Arc<MemoryBackend> {
    Arc::new(MemoryBackend::new(size, false).unwrap())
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

#[test]
fn vault_passphrase_roundtrip_header_and_auth() {
    let backing_size = HEADER + 4 * AEAD_RECORD_SIZE as u64 + 77;
    let member = mem(backing_size);
    let dev = Vault::new(member.clone(), "aes-256-gcm", "pass", b"correct horse").unwrap();
    assert_eq!(dev.size(), 4 * 512);
    let mut buf = [0u8; 512];
    assert!(dev.read_at(0, &mut buf).is_err());
    dev.initialize().unwrap();
    dev.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [0u8; 512]);
    let data = pattern(0xAA, 900);
    dev.write_at(200, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    dev.read_at(200, &mut got).unwrap();
    assert_eq!(got, data);

    // Reopen through a read-only copy of the backing bytes.
    let mut bytes = vec![0u8; backing_size as usize];
    member.read_at(0, &mut bytes).unwrap();
    let ro = Arc::new(MemoryBackend::from_bytes(bytes.clone(), true));
    let reopened = Vault::new(ro.clone(), "aes-256-gcm", "pass", b"correct horse").unwrap();
    assert!(reopened.read_only());
    assert_eq!(reopened.size(), 4 * 512);
    let mut got = vec![0u8; data.len()];
    reopened.read_at(200, &mut got).unwrap();
    assert_eq!(got, data);
    assert!(matches!(reopened.write_at(0, b"x"), Err(Error::ReadOnly)));
    assert!(matches!(reopened.initialize(), Err(Error::ReadOnly)));

    // Wrong key kind, passphrase, cipher and unformatted read-only fail.
    assert!(Vault::new(member.clone(), "aes-256-gcm", "pass", b"wrong").is_err());
    assert!(Vault::new(
        member.clone(),
        "chacha20-poly1305",
        "pass",
        b"correct horse"
    )
    .is_err());
    assert!(Vault::new(member.clone(), "aes-256-gcm", "mlkem768", b"correct horse").is_err());
    let fresh_ro = Arc::new(MemoryBackend::new(backing_size, true).unwrap());
    assert!(Vault::new(fresh_ro, "aes-256-gcm", "pass", b"pw").is_err());

    // Header tampering (salt/prefix) fails opening; data tampering fails AEAD read.
    let tampered = MemoryBackend::from_bytes(bytes.clone(), false);
    let mut byte = [0u8; 1];
    tampered.read_at(70, &mut byte).unwrap();
    byte[0] ^= 1;
    tampered.write_at(70, &byte).unwrap();
    assert!(Vault::new(Arc::new(tampered), "aes-256-gcm", "pass", b"correct horse").is_err());

    let tampered = MemoryBackend::from_bytes(bytes.clone(), false);
    tampered.read_at(HEADER + 10, &mut byte).unwrap();
    byte[0] ^= 1;
    tampered.write_at(HEADER + 10, &byte).unwrap();
    let reopened = Vault::new(Arc::new(tampered), "aes-256-gcm", "pass", b"correct horse").unwrap();
    assert!(reopened.read_at(0, &mut buf).is_err());
}

#[test]
fn vault_mlkem768_key_slot_roundtrip() {
    let backing_size = HEADER + 3 * AEAD_RECORD_SIZE as u64;
    let seed = [0x5au8; 64];
    let member = mem(backing_size);
    let dev = Vault::new(member.clone(), "chacha20-poly1305", "mlkem768", &seed).unwrap();
    assert_eq!(dev.size(), 3 * 512);
    dev.initialize().unwrap();
    let data = pattern(0xBB, 700);
    dev.write_at(17, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    dev.read_at(17, &mut got).unwrap();
    assert_eq!(got, data);

    // Reopen with the same seed; a different seed or wrong length fails.
    let mut bytes = vec![0u8; backing_size as usize];
    member.read_at(0, &mut bytes).unwrap();
    let same = Vault::new(
        Arc::new(MemoryBackend::from_bytes(bytes.clone(), true)),
        "chacha20-poly1305",
        "mlkem768",
        &seed,
    )
    .unwrap();
    let mut got = vec![0u8; data.len()];
    same.read_at(17, &mut got).unwrap();
    assert_eq!(got, data);
    assert!(Vault::new(
        Arc::new(MemoryBackend::from_bytes(bytes.clone(), false)),
        "chacha20-poly1305",
        "mlkem768",
        &[0x5bu8; 64]
    )
    .is_err());
    assert!(Vault::new(
        Arc::new(MemoryBackend::from_bytes(bytes.clone(), false)),
        "chacha20-poly1305",
        "mlkem768",
        &seed[..63]
    )
    .is_err());

    // Tampering with the ML-KEM ciphertext slot fails opening.
    let tampered = MemoryBackend::from_bytes(bytes, false);
    let mut byte = [0u8; 1];
    tampered.read_at(225, &mut byte).unwrap();
    byte[0] ^= 1;
    tampered.write_at(225, &byte).unwrap();
    assert!(Vault::new(Arc::new(tampered), "chacha20-poly1305", "mlkem768", &seed).is_err());
}

#[test]
fn vault_spec_parse_and_cli_init() {
    let spec = "vault@aes-256-gcm:pass:\"utf8:secret\":(file:/tmp/vault.img)";
    let parsed = BackendSpec::parse(spec).unwrap();
    assert_eq!(
        parsed.to_string(),
        "vault@aes-256-gcm:pass:\"utf8:secret\":(/tmp/vault.img)"
    );
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);

    let seed_hex = "5a".repeat(64);
    let pq_spec =
        format!("vault@chacha20-poly1305:mlkem768:\"hex:{seed_hex}\":(file:/tmp/vault-pq.img)");
    let parsed = BackendSpec::parse(&pq_spec).unwrap();
    assert_eq!(
        parsed.to_string(),
        format!("vault@chacha20-poly1305:mlkem768:\"hex:{seed_hex}\":(/tmp/vault-pq.img)")
    );

    for bad in [
        "vault@aes-256-gcm:pass:(file:/tmp/x)",
        "vault@aes-256-gcm:unknown:\"utf8:pw\":(file:/tmp/x)",
        "vault@aes-256-xts:pass:\"utf8:pw\":(file:/tmp/x)",
        "vault@aes-256-gcm:pass:\"utf8:pw\":mem:4096,mem:4096",
    ] {
        assert!(BackendSpec::parse(bad).is_err(), "{bad} should fail");
    }

    // CLI `buse init` creates a header and initializes authenticated zero data.
    let dir = std::env::temp_dir().join(format!("buse-vault-init-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vol.img");
    let size = HEADER + 2 * AEAD_RECORD_SIZE as u64;
    std::fs::File::create(&path).unwrap().set_len(size).unwrap();
    let file_spec = format!(
        "vault@aes-256-gcm:pass:\"utf8:secret\":(file:{})",
        path.display()
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args(["init", &file_spec])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("initialized"));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args(["info", &file_spec])
        .output()
        .unwrap();
    assert!(out.status.success());
    let wrong = file_spec.replace("utf8:secret", "utf8:wrong");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args(["info", &wrong])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len() as u64, size);
    assert!(bytes[..HEADER as usize].iter().any(|&b| b != 0));
    let _ = std::fs::remove_dir_all(&dir);
}
