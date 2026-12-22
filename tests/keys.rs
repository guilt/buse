//! Key specification parsing/resolution and `enc` grammar tests (no crypto
//! feature required; encryption itself is tested in `tests/crypto.rs`).

use buse::backends::{BackendSpec, DriverKind};
use buse::keys::KeySpec;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn unique_name(prefix: &str) -> String {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    format!("{prefix}_{}_{}", std::process::id(), n)
}

fn key_hex(seed: u8, len: usize) -> String {
    let mut s = String::with_capacity(len * 2);
    for i in 0..len {
        s.push_str(&format!("{:02x}", seed.wrapping_add(i as u8)));
    }
    s
}

#[test]
fn key_spec_schemes_and_resolution() {
    assert_eq!(
        KeySpec::parse("hex:00ff10").unwrap().resolve().unwrap(),
        vec![0x00, 0xff, 0x10]
    );
    assert_eq!(
        KeySpec::parse("hex:0x00ff10").unwrap().resolve().unwrap(),
        vec![0x00, 0xff, 0x10]
    );
    assert_eq!(
        KeySpec::parse("base64:aGVsbG8=")
            .unwrap()
            .resolve()
            .unwrap(),
        b"hello"
    );
    assert_eq!(
        KeySpec::parse("b64:aGVsbG8").unwrap().resolve().unwrap(),
        b"hello"
    );
    // Plain hex / base64 are auto-detected.
    assert_eq!(
        KeySpec::parse("0011ff").unwrap().resolve().unwrap(),
        vec![0x00, 0x11, 0xff]
    );
    assert_eq!(
        KeySpec::parse("aGVsbG8=").unwrap().resolve().unwrap(),
        b"hello"
    );
    assert_eq!(
        KeySpec::parse("utf8:pass phrase")
            .unwrap()
            .resolve()
            .unwrap(),
        b"pass phrase"
    );
    assert!(KeySpec::parse("nope:abc").is_err());
    assert!(KeySpec::parse("hex:abc").is_err());
    assert!(KeySpec::parse("base64:!!!!").is_err());
    assert!(KeySpec::parse("").is_err());
}

#[test]
fn key_spec_env_and_file() {
    let name = unique_name("BUSE_TEST_KEY");
    std::env::set_var(&name, format!("hex:{}", key_hex(1, 32)));
    let resolved = KeySpec::parse(&format!("env:{name}"))
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(resolved.len(), 32);
    assert_eq!(resolved[0], 1);
    assert_eq!(resolved[31], 32);

    // Plain hex in the environment is auto-detected too.
    std::env::set_var(&name, key_hex(2, 16));
    let resolved = KeySpec::parse(&format!("env:{name}"))
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(resolved.len(), 16);
    assert_eq!(resolved[0], 2);

    // Raw UTF-8 fallback for an environment value that is not hex/base64.
    std::env::set_var(&name, "correct horse battery staple!");
    let resolved = KeySpec::parse(&format!("env:{name}"))
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(resolved, b"correct horse battery staple!");
    std::env::remove_var(&name);

    let missing = unique_name("BUSE_MISSING_KEY");
    std::env::remove_var(&missing);
    assert!(KeySpec::parse(&format!("env:{missing}"))
        .unwrap()
        .resolve()
        .is_err());

    // File key: raw bytes with a trailing newline stripped.
    let path = std::env::temp_dir().join(format!("{}.key", unique_name("buse-key")));
    let bytes: Vec<u8> = (0..32u8).collect();
    let mut with_newline = bytes.clone();
    with_newline.push(b'\n');
    std::fs::write(&path, &with_newline).unwrap();
    let resolved = KeySpec::parse(&format!("file:{}", path.display()))
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(resolved, bytes);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn enc_spec_parses_and_displays_in_grammar() {
    let key = key_hex(0x10, 64);
    let canonical = format!("enc@aes-256-xts:\"hex:{key}\":(mem:64K)");
    let parsed = BackendSpec::parse(&format!("enc@aes-256-xts:hex:{key}:(mem:64K)")).unwrap();
    assert_eq!(parsed.to_string(), canonical);
    assert_eq!(BackendSpec::parse(&canonical).unwrap(), parsed);
    match &parsed {
        BackendSpec::Driver(d) => {
            assert_eq!(d.kind, DriverKind::Enc);
            assert_eq!(d.cipher.as_deref(), Some("aes-256-xts"));
            assert_eq!(d.key, Some(KeySpec::Hex(key.clone())));
            assert_eq!(d.members, vec![BackendSpec::Memory(64 * 1024)]);
        }
        other => panic!("expected enc driver, got {other:?}"),
    }

    // Unquoted env/base64/plain forms and a quoted key with colons.
    for spec in [
        "enc@aes-256-xts:env:BUSE_KEY:(mem:64K)",
        "enc@aes-256-xts:base64:aGVsbG8=:(mem:64K)",
        "enc@aes-256-xts:00112233:(mem:64K)",
        "enc@aes-128-xts:\"utf8:pass:with:colons\":(mem:64K)",
    ] {
        let parsed = BackendSpec::parse(spec).unwrap_or_else(|e| panic!("{spec}: {e}"));
        let printed = parsed.to_string();
        assert_eq!(
            BackendSpec::parse(&printed).unwrap(),
            parsed,
            "roundtrip failed for {spec} -> {printed}"
        );
    }

    // Nested: encrypted mirrored pairs under RAID-0.
    let k1 = key_hex(0x20, 64);
    let k2 = key_hex(0x30, 64);
    let nested = format!(
        "raid0@4K:(enc@aes-256-xts:hex:{k1}:(raid1:mem:32K,mem:32K)),(enc@aes-256-xts:hex:{k2}:(raid1:mem:32K,mem:32K))"
    );
    let parsed = BackendSpec::parse(&nested).unwrap();
    let printed = parsed.to_string();
    assert_eq!(BackendSpec::parse(&printed).unwrap(), parsed);
    match &parsed {
        BackendSpec::Driver(d) => {
            assert_eq!(d.kind, DriverKind::Raid0);
            assert_eq!(d.members.len(), 2);
            for m in &d.members {
                match m {
                    BackendSpec::Driver(enc) => {
                        assert_eq!(enc.kind, DriverKind::Enc);
                        assert_eq!(enc.members.len(), 1);
                        assert!(matches!(enc.members[0], BackendSpec::Driver(_)));
                    }
                    other => panic!("expected nested enc, got {other:?}"),
                }
            }
        }
        other => panic!("expected raid0, got {other:?}"),
    }

    // Errors.
    for bad in [
        "enc@aes-256-xts:hex:0011:(mem:64K),mem:64K",
        "enc@aes-256-xts:hex:0011:",
        "enc@rot13:hex:0011:(mem:64K)",
        "enc:hex:0011:(mem:64K)",
        "enc@aes-256-xts::(mem:64K)",
        "enc@aes-256-xts:hex:0011:mem:64K,mem:64K",
        "raid0:enc@aes-256-xts:hex:0011:(mem:64K),(mem:64K)",
    ] {
        assert!(
            BackendSpec::parse(bad).is_err(),
            "expected parse error for {bad:?}"
        );
    }
}

#[test]
fn cipher_registry_names_parse_and_roundtrip() {
    use buse::ciphers::normalize;

    assert_eq!(normalize("AES-256-XTS").unwrap().name, "aes-256-xts");
    assert_eq!(normalize("aes256-xts").unwrap().name, "aes-256-xts");
    assert_eq!(
        normalize("camellia256-xts").unwrap().name,
        "camellia-256-xts"
    );
    assert!(normalize("rot13").is_err());

    for name in [
        "aes-128-xts",
        "aes-256-xts",
        "chacha20",
        "xchacha20",
        "camellia-128-xts",
        "camellia-192-xts",
        "camellia-256-xts",
        "aria-128-xts",
        "aria-192-xts",
        "aria-256-xts",
        "sm4-xts",
        "kuznyechik-xts",
        "belt-xts",
        "gift-128-xts",
        "serpent-128-xts",
        "serpent-256-xts",
        "twofish-256-xts",
        "cast6-256-xts",
        "rc6-128-xts",
    ] {
        let spec = BackendSpec::parse(&format!("enc@{name}:hex:00112233:(mem:64K)")).unwrap();
        let printed = spec.to_string();
        assert!(printed.starts_with(&format!("enc@{name}:")), "{printed}");
        assert_eq!(BackendSpec::parse(&printed).unwrap(), spec);
    }

    // Aliases canonicalize in Display.
    let alias = BackendSpec::parse("enc@sm4-128-xts:hex:00112233:(mem:64K)").unwrap();
    assert!(alias.to_string().starts_with("enc@sm4-xts:"));
}
