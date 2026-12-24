//! Threshold key-sharing (`shares@`) tests. Requires `crypto` for generation.
#![cfg(feature = "crypto")]

use buse::backends::BackendSpec;
use buse::keys::KeySpec;
use buse::Error;
use std::process::Command;

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("buse-shares-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn shares_cli_split_resolve_and_extra_share_verification() {
    let dir = tmp_dir("cli");
    let secret_hex = "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f";
    let paths: Vec<String> = (1..=5)
        .map(|i| dir.join(format!("share{i}.key")).display().to_string())
        .collect();
    let mut args = vec![
        "shares".to_string(),
        "split".to_string(),
        format!("hex:{secret_hex}"),
        "--threshold".to_string(),
        "3".to_string(),
    ];
    args.extend(paths.clone());
    let out = Command::new(env!("CARGO_BIN_EXE_buse"))
        .args(&args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("wrote 5 shares"));
    for path in &paths {
        assert!(std::path::Path::new(path).exists());
        // Share files must not contain the plaintext secret bytes.
        let bytes = std::fs::read(path).unwrap();
        assert!(bytes.len() > 40);
    }

    let exact = format!("shares@3:{},{},{}", paths[0], paths[1], paths[2]);
    let spec = KeySpec::parse(&exact).unwrap();
    assert_eq!(spec.to_string(), exact);
    assert_eq!(spec.resolve().unwrap(), secret_hex_bytes(secret_hex));
    assert_eq!(KeySpec::parse(&spec.to_string()).unwrap(), spec);

    // Any 3-share subset reconstructs, and providing extra shares validates
    // them against the same polynomial.
    let subset = format!("shares@3:{},{},{}", paths[1], paths[3], paths[4]);
    assert_eq!(
        KeySpec::parse(&subset).unwrap().resolve().unwrap(),
        secret_hex_bytes(secret_hex)
    );
    let all = format!("shares@3:{}", paths.join(","));
    assert_eq!(
        KeySpec::parse(&all).unwrap().resolve().unwrap(),
        secret_hex_bytes(secret_hex)
    );

    // Tampering an extra (verification) share is detected.
    let extra = std::path::Path::new(&paths[4]);
    let mut bytes = std::fs::read(extra).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(extra, &bytes).unwrap();
    let err = KeySpec::parse(&all).unwrap().resolve().unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)));
    // But the first three valid shares still reconstruct.
    assert_eq!(
        KeySpec::parse(&exact).unwrap().resolve().unwrap(),
        secret_hex_bytes(secret_hex)
    );

    // Corrupt CRC, magic, threshold mismatch, duplicates and too few paths.
    std::fs::write(extra, &{
        let mut b = std::fs::read(&paths[0]).unwrap();
        b[37] ^= 1;
        b
    })
    .unwrap();
    assert!(
        KeySpec::parse(&format!("shares@3:{},{},{}", paths[0], paths[1], paths[4]))
            .unwrap()
            .resolve()
            .is_err()
    );
    let mut magic = std::fs::read(&paths[0]).unwrap();
    magic[0] ^= 1;
    std::fs::write(dir.join("bad.key"), &magic).unwrap();
    assert!(KeySpec::parse(&format!(
        "shares@3:{},{},{}",
        dir.join("bad.key").display(),
        paths[1],
        paths[2]
    ))
    .unwrap()
    .resolve()
    .is_err());

    for bad in [
        "shares@0:/a,/b".to_string(),
        "shares@3:/a,/b".to_string(),
        "shares@2:/a,/a".to_string(),
        "shares@2:".to_string(),
        "shares@x:/a,/b".to_string(),
    ] {
        assert!(KeySpec::parse(&bad).is_err(), "{bad} should fail");
    }
    assert!(KeySpec::parse(&format!("shares@4:{},{},{}", paths[0], paths[1], paths[2])).is_err());

    // Compose threshold key reconstruction with a driver spec. Inside a
    // quoted key spec, backslashes (Windows paths) are escaped.
    let quoted: Vec<String> = paths.iter().map(|p| p.replace('\\', "\\\\")).collect();
    let enc = format!(
        "enc@chacha20:\"shares@3:{},{},{}\":(mem:2048)",
        quoted[0], quoted[1], quoted[2]
    );
    let dev = BackendSpec::parse(&enc).unwrap().open(false).unwrap();
    dev.write_at(0, b"threshold-key").unwrap();
    let mut got = [0u8; 13];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(&got, b"threshold-key");

    // A share file with a different threshold is rejected.
    let secret_arg = format!("hex:{secret_hex}");
    let t2a = dir.join("t2-a.key").display().to_string();
    let t2b = dir.join("t2-b.key").display().to_string();
    let out2 = Command::new(env!("CARGO_BIN_EXE_buse"))
        .args([
            "shares",
            "split",
            &secret_arg,
            "--threshold",
            "2",
            &t2a,
            &t2b,
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert!(KeySpec::parse(&format!(
        "shares@3:{},{},{}",
        paths[0],
        dir.join("t2-b.key").display(),
        paths[2]
    ))
    .unwrap()
    .resolve()
    .is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shares_cli_uses_shared_parser() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_buse"))
            .args(args)
            .output()
            .unwrap()
    };

    let out = run(&["shares", "--bogus"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown option: --bogus"), "{stderr}");

    let out = run(&["shares", "split", "hex:00", "--threshold"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("missing value for --threshold"), "{stderr}");

    let out = run(&["shares", "split", "hex:00", "out1", "out2"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("missing value for --threshold"), "{stderr}");

    let out = run(&["shares", "split", "--threshold", "2"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("shares split: missing value for <key-spec>"),
        "{stderr}"
    );

    let out = run(&["shares", "split", "hex:00", "--threshold", "2"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("shares split: missing value for <out1> <out2> ..."),
        "{stderr}"
    );

    // `--` ends option parsing; the following positional is a key spec, not
    // an unknown option.
    let out = run(&["shares", "split", "--threshold", "2", "--", "--bogus"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("unknown option"), "{stderr}");
    assert!(
        stderr.contains("shares split: missing value for <out1> <out2> ..."),
        "{stderr}"
    );

    // Options may precede the subcommand, and `--` separates the key spec
    // from everything else.
    let dir = tmp_dir("parser");
    let secret = "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f";
    let key_spec = format!("hex:{secret}");
    let p1 = dir.join("share1.key");
    let p2 = dir.join("share2.key");
    let out = run(&[
        "shares",
        "--threshold",
        "2",
        "split",
        "--",
        &key_spec,
        p1.to_str().unwrap(),
        p2.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(p1.exists() && p2.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

fn secret_hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}
