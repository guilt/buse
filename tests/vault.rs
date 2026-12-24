//! Native `vault@` header/KDF/key-slot tests. RAM/file-backed only.
#![cfg(feature = "crypto")]

use buse::aead::AEAD_RECORD_SIZE;
use buse::backends::{BackendSpec, MemoryBackend};
use buse::drivers::Vault;
use buse::{BlockDevice, Error};
use std::sync::Arc;

const HEADER: u64 = 8192;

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

#[test]
fn vault_hybrid_x25519_mlkem768_slot_roundtrip() {
    let backing_size = HEADER + 3 * AEAD_RECORD_SIZE as u64;
    let mut seed = [0u8; 96];
    seed[..64].fill(0x7a);
    seed[64..].fill(0x3b);
    let member = mem(backing_size);
    let dev = Vault::new(member.clone(), "aes-256-gcm", "x25519-mlkem768", &seed).unwrap();
    dev.initialize().unwrap();
    let data = pattern(0xCC, 600);
    dev.write_at(90, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    dev.read_at(90, &mut got).unwrap();
    assert_eq!(got, data);

    let mut bytes = vec![0u8; backing_size as usize];
    member.read_at(0, &mut bytes).unwrap();
    let same = Vault::new(
        Arc::new(MemoryBackend::from_bytes(bytes.clone(), true)),
        "aes-256-gcm",
        "x25519-mlkem768",
        &seed,
    )
    .unwrap();
    let mut got = vec![0u8; data.len()];
    same.read_at(90, &mut got).unwrap();
    assert_eq!(got, data);

    // Wrong X25519 secret or wrong ML-KEM seed fails opening.
    let mut bad_seed = seed;
    bad_seed[65] ^= 1;
    assert!(Vault::new(
        Arc::new(MemoryBackend::from_bytes(bytes.clone(), false)),
        "aes-256-gcm",
        "x25519-mlkem768",
        &bad_seed
    )
    .is_err());
    let mut bad_seed = seed;
    bad_seed[0] ^= 1;
    assert!(Vault::new(
        Arc::new(MemoryBackend::from_bytes(bytes.clone(), false)),
        "aes-256-gcm",
        "x25519-mlkem768",
        &bad_seed
    )
    .is_err());

    // Tampering with either hybrid parameter fails opening.
    let tampered = MemoryBackend::from_bytes(bytes.clone(), false);
    let mut byte = [0u8; 1];
    tampered.read_at(220, &mut byte).unwrap();
    byte[0] ^= 1;
    tampered.write_at(220, &byte).unwrap();
    assert!(Vault::new(Arc::new(tampered), "aes-256-gcm", "x25519-mlkem768", &seed).is_err());

    let tampered = MemoryBackend::from_bytes(bytes, false);
    tampered.read_at(1215, &mut byte).unwrap();
    byte[0] ^= 1;
    tampered.write_at(1215, &byte).unwrap();
    assert!(Vault::new(Arc::new(tampered), "aes-256-gcm", "x25519-mlkem768", &seed).is_err());
}

#[test]
fn vault_multi_slot_add_remove_and_cli_management() {
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!("buse-vault-slots-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vault.img");
    let size = HEADER + 3 * AEAD_RECORD_SIZE as u64;
    std::fs::File::create(&path).unwrap().set_len(size).unwrap();
    let old_spec = format!(
        "vault@aes-256-gcm:pass:\"utf8:old-pass\":(file:{})",
        path.display()
    );
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_buse"))
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["init", &old_spec]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ml_seed = "7b".repeat(64);
    let ml_arg = format!("hex:{ml_seed}");
    let out = run(&["vault", "add-slot", &old_spec, "mlkem768", &ml_arg]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ml_spec = format!(
        "vault@aes-256-gcm:mlkem768:\"hex:{ml_seed}\":(file:{})",
        path.display()
    );
    assert!(run(&["info", &old_spec]).status.success());
    assert!(run(&["info", &ml_spec]).status.success());

    // Remove the passphrase slot using its own spec; mlkem slot remains.
    let out = run(&["vault", "remove-slot", &old_spec]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!run(&["info", &old_spec]).status.success());
    assert!(run(&["info", &ml_spec]).status.success());
    // Removing the last remaining slot is refused.
    let out = run(&["vault", "remove-slot", &ml_spec]);
    assert!(!out.status.success());
    assert!(run(&["info", &ml_spec]).status.success());

    // Direct API: add a hybrid slot alongside the mlkem slot, then remove it.
    let mut bytes = std::fs::read(&path).unwrap();
    let member = Arc::new(MemoryBackend::from_bytes(std::mem::take(&mut bytes), false));
    let mut seed64 = [0u8; 64];
    seed64.fill(0x7b);
    let dev = Vault::new(
        Arc::clone(&member) as Arc<dyn BlockDevice>,
        "aes-256-gcm",
        "mlkem768",
        &seed64,
    )
    .unwrap();
    let mut hybrid = [0u8; 96];
    hybrid[..64].fill(0x11);
    hybrid[64..].fill(0x22);
    // Slot 0 (old passphrase) and slot 2 are free; adding reuses slot 0.
    assert_eq!(dev.add_slot("x25519-mlkem768", &hybrid).unwrap(), 0);
    assert_eq!(dev.add_slot("pass", b"third").unwrap(), 2);
    assert!(dev.add_slot("pass", b"overflow").is_err());
    let hybrid_dev = Vault::new(
        Arc::clone(&member) as Arc<dyn BlockDevice>,
        "aes-256-gcm",
        "x25519-mlkem768",
        &hybrid,
    )
    .unwrap();
    hybrid_dev.remove_current_slot().unwrap();
    assert!(Vault::new(
        Arc::clone(&member) as Arc<dyn BlockDevice>,
        "aes-256-gcm",
        "x25519-mlkem768",
        &hybrid
    )
    .is_err());
    let third = Vault::new(
        Arc::clone(&member) as Arc<dyn BlockDevice>,
        "aes-256-gcm",
        "pass",
        b"third",
    )
    .unwrap();
    third.remove_current_slot().unwrap();
    assert!(Vault::new(
        Arc::clone(&member) as Arc<dyn BlockDevice>,
        "aes-256-gcm",
        "mlkem768",
        &seed64
    )
    .is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vault_mldsa65_signature_slot_and_cli() {
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!("buse-vault-sig-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("signed.img");
    let size = HEADER + 2 * AEAD_RECORD_SIZE as u64;
    std::fs::File::create(&path).unwrap().set_len(size).unwrap();
    let spec = format!(
        "vault@aes-256-gcm:pass:\"utf8:sig-pass\":(file:{})",
        path.display()
    );
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_buse"))
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["init", &spec]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let seed_hex = "aa".repeat(32);
    let seed_arg = format!("hex:{seed_hex}");
    // No signature yet.
    assert!(!run(&["vault", "verify", &spec, &seed_arg]).status.success());
    let out = run(&["vault", "sign", &spec, &seed_arg]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["vault", "verify", &spec, &seed_arg]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Wrong verifying seed fails.
    let wrong_arg = format!("hex:{}", "bb".repeat(32));
    assert!(!run(&["vault", "verify", &spec, &wrong_arg])
        .status
        .success());

    // A 1952-byte encoded ML-DSA-65 verifying key also verifies.
    use ml_dsa::Keypair;
    let mut seed = [0u8; 32];
    seed.fill(0xaa);
    let vk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa_seed(seed))
        .verifying_key()
        .encode();
    let vk_hex = hex(vk.as_slice());
    let out = run(&["vault", "verify", &spec, &format!("hex:{vk_hex}")]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Tampering the signature field fails verification while data opens.
    let mut bytes = std::fs::read(&path).unwrap();
    let sig_byte = 3904usize + 8 + 10;
    bytes[sig_byte] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert!(!run(&["vault", "verify", &spec, &seed_arg]).status.success());

    // Adding a key slot clears the stale signature.
    let out = run(&["init", &spec]); // re-signable/initialized state already; ensure init doesn't fail
                                     // Note: init rewrites data records but leaves the header/signature; restore signature.
    assert!(out.status.success());
    let out = run(&["vault", "sign", &spec, &seed_arg]);
    assert!(out.status.success());
    let out = run(&["vault", "add-slot", &spec, "pass", "utf8:second"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!run(&["vault", "verify", &spec, &seed_arg]).status.success());

    // Signing with the wrong key length fails cleanly.
    assert!(!run(&["vault", "sign", &spec, "hex:00"]).status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

fn ml_dsa_seed(bytes: [u8; 32]) -> ml_dsa::Seed {
    let mut seed = ml_dsa::Seed::default();
    seed.copy_from_slice(&bytes);
    seed
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn vault_offline_header_backup_and_restore() {
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!("buse-vault-recover-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("recover.img");
    let backup = dir.join("header.bak");
    let size = HEADER + 2 * AEAD_RECORD_SIZE as u64;
    std::fs::File::create(&path).unwrap().set_len(size).unwrap();
    let spec = format!(
        "vault@aes-256-gcm:pass:\"utf8:recover-pass\":(file:{})",
        path.display()
    );
    let backing = format!("file:{}", path.display());
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_buse"))
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["init", &spec]).status.success());
    let out = run(&["vault", "backup-header", &spec, backup.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::metadata(&backup).unwrap().len(), HEADER);

    // Destroy the primary header magic; vault can no longer open.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[..8].fill(0);
    std::fs::write(&path, bytes).unwrap();
    assert!(!run(&["info", &spec]).status.success());

    // Restore from the offline header backup using the raw backing backend.
    let out = run(&[
        "vault",
        "restore-header",
        &backing,
        backup.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(run(&["info", &spec]).status.success());

    // Invalid/truncated header files are rejected without touching the device.
    let bad = dir.join("bad.bak");
    std::fs::write(&bad, b"not a header").unwrap();
    assert!(
        !run(&["vault", "restore-header", &backing, bad.to_str().unwrap()])
            .status
            .success()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vault_cli_accepts_json_and_uses_shared_parser() {
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!("buse-vault-json-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vault.img");
    let backup = dir.join("header.bak");
    let size = HEADER + 2 * AEAD_RECORD_SIZE as u64;
    std::fs::File::create(&path).unwrap().set_len(size).unwrap();
    let seed = "7b".repeat(64);
    let spec = format!(
        "vault@aes-256-gcm:mlkem768:\"hex:{seed}\":(file:{})",
        path.display()
    );
    let pass_spec = format!(
        "vault@aes-256-gcm:pass:\"utf8:second\":(file:{})",
        path.display()
    );
    let backing = format!("file:{}", path.display());
    let sign_seed = format!("hex:{}", "aa".repeat(32));
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_buse"))
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["init", &spec]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["vault", "add-slot", "--json", &spec, "pass", "utf8:second"],
            "{\"ok\":true,\"action\":\"add-slot\",\"kind\":\"pass\"}",
        ),
        (
            vec!["vault", "--json", "remove-slot", &pass_spec],
            "{\"ok\":true,\"action\":\"remove-slot\"}",
        ),
        (
            vec!["vault", "sign", &spec, &sign_seed, "--json"],
            "{\"ok\":true,\"action\":\"sign\"}",
        ),
        (
            vec!["vault", "verify", "--json", &spec, &sign_seed],
            "{\"ok\":true,\"action\":\"verify\"}",
        ),
        (
            vec![
                "vault",
                "backup-header",
                &spec,
                backup.to_str().unwrap(),
                "--json",
            ],
            "{\"ok\":true,\"action\":\"backup-header\"}",
        ),
        (
            vec![
                "vault",
                "restore-header",
                "--json",
                &backing,
                backup.to_str().unwrap(),
            ],
            "{\"ok\":true,\"action\":\"restore-header\"}",
        ),
    ];
    for (args, expected) in cases {
        let out = run(&args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected);
    }

    let out = run(&["vault", "--bogus"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown option: --bogus"), "{stderr}");

    let out = run(&["vault", "add-slot", "--json"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("missing value for <backend>"), "{stderr}");

    let out = run(&["vault", "add-slot", "--json=1"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("does not take a value"), "{stderr}");

    // `--` ends option parsing: `--json` is treated as a positional value.
    let out = run(&["vault", "add-slot", "--", "--json"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("unknown option"), "{stderr}");
    assert!(stderr.contains("missing value for <kind>"), "{stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}
