//! BSD native vnode-disk frontend tests (`mdconfig`/`vnconfig`/`vndconfig`).
//!
//! These tests need root (or `doas`) and are `#[ignore]` by default. Run on a
//! BSD host with:
//!
//! ```sh
//! sudo cargo test --test platform_bsd -- --ignored --test-threads=1 --nocapture
//! ```
#![cfg(any(
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Output};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("buse-test-bsd-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_buse"))
        .args(args)
        .output()
        .unwrap()
}

fn attached_device(out: &Output) -> String {
    assert!(
        out.status.success(),
        "attach failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let dev = stdout.lines().next().unwrap_or("").trim().to_string();
    assert!(
        dev.starts_with("/dev/"),
        "attach did not print a /dev node: {stdout:?}"
    );
    dev
}

#[test]
#[ignore]
fn bsd_attach_write_read_detach_roundtrip() {
    let dir = temp_dir("roundtrip");
    let image = dir.join("disk.raw");
    let image_arg = format!("file:{}", image.display());
    let out = run(&["create", image.to_str().unwrap(), "--size", "2M"]);
    assert!(
        out.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dev = attached_device(&run(&["attach", &image_arg]));
    let mut block = [0u8; 512];
    block[..15].copy_from_slice(b"buse-bsd-attach");
    {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&dev)
            .unwrap();
        // Raw block devices require sector-aligned writes.
        file.write_all(&block).unwrap();
        let _ = file.sync_all();
    }
    {
        let mut file = File::open(&dev).unwrap();
        let mut buf = [0u8; 512];
        file.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, &block[..]);
    }

    let out = run(&["detach", &dev]);
    assert!(
        out.status.success(),
        "detach failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let backing = std::fs::read(&image).unwrap();
    assert!(
        backing.starts_with(&block),
        "write did not persist to the backing image"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[test]
#[ignore]
fn bsd_read_only_attach_rejects_writes() {
    let dir = temp_dir("readonly");
    let image = dir.join("disk.raw");
    let out = run(&["create", image.to_str().unwrap(), "--size", "1M"]);
    assert!(out.status.success());
    let image_arg = format!("file:{}", image.display());
    let dev = attached_device(&run(&["attach", "--read-only", &image_arg]));

    let rejected = match OpenOptions::new().read(true).write(true).open(&dev) {
        Err(_) => true,
        Ok(mut file) => file.write_all(&[0xAAu8; 512]).is_err(),
    };
    assert!(rejected, "{dev} unexpectedly accepted a write");

    let out = run(&["detach", &dev]);
    assert!(
        out.status.success(),
        "detach failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(&image).unwrap()[0], 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(any(target_os = "dragonfly", target_os = "openbsd"))]
#[test]
#[ignore]
fn bsd_read_only_attach_is_rejected() {
    let dir = temp_dir("readonly");
    let image = dir.join("disk.raw");
    assert!(run(&["create", image.to_str().unwrap(), "--size", "1M"])
        .status
        .success());
    let image_arg = format!("file:{}", image.display());
    let out = run(&["attach", "--read-only", &image_arg]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no read-only attach mode"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn bsd_attach_rejects_composed_specs() {
    let dir = temp_dir("composed");
    let image = dir.join("disk.raw");
    assert!(run(&["create", image.to_str().unwrap(), "--size", "1M"])
        .status
        .success());
    let out = run(&[
        "attach",
        &format!("raid1:file:{},file:{}", image.display(), image.display()),
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("single raw/sparse image file"),
        "unexpected error: {stderr}"
    );
    // A missing image is reported before invoking the platform tool.
    let missing = dir.join("missing.raw");
    let out = run(&["attach", &format!("file:{}", missing.display())]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("image does not exist"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "freebsd")]
#[test]
#[ignore]
fn bsd_detach_rejects_bad_target() {
    let out = run(&["detach", "not-a-disk"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("FreeBSD detach expects"), "{stderr}");
}
