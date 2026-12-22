//! macOS platform frontend tests: real DiskImages attach/detach.
//!
//! These run on any macOS host (no root needed): `diskutil image attach`
//! creates a `/dev/diskN` whose raw character device `/dev/rdiskN` accepts
//! sector-aligned reads and writes, and the bytes land in the backing image.
#![cfg(target_os = "macos")]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn buse_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_buse"))
}

fn run(args: &[&str]) -> Output {
    Command::new(buse_bin())
        .args(args)
        .output()
        .expect("failed to run buse")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "buse-platform-macos-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// An attached disk image; detached automatically on drop.
struct Attachment {
    dev: String,
    attached: bool,
}

impl Attachment {
    fn from_stdout(out: &Output) -> Self {
        assert!(out.status.success(), "attach failed: {}", stderr(out));
        let dev = stdout(out)
            .lines()
            .flat_map(|l| l.split_whitespace())
            .find(|t| t.starts_with("/dev/disk"))
            .unwrap_or_else(|| panic!("attach printed no /dev/disk node: {:?}", stdout(out)))
            .to_string();
        Attachment {
            dev,
            attached: true,
        }
    }

    fn raw(&self) -> String {
        self.dev.replacen("/dev/disk", "/dev/rdisk", 1)
    }

    fn detach(mut self) -> Output {
        let out = run(&["detach", &self.dev]);
        self.attached = false;
        out
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        if self.attached {
            let _ = run(&["detach", &self.dev]);
        }
    }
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

fn write_raw(path: &str, offset: u64, data: &[u8]) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap_or_else(|e| panic!("open {path} for write: {e}"));
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(data).unwrap();
    // fsync is not supported on the raw character device (ENOTTY); writes to
    // block devices are not buffered through the page cache.
}

fn read_raw(path: &str, offset: u64, len: usize) -> Vec<u8> {
    let mut f = File::open(path).unwrap_or_else(|e| panic!("open {path} for read: {e}"));
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).unwrap();
    buf
}

fn read_file_at(path: &std::path::Path, offset: u64, len: usize) -> Vec<u8> {
    let mut f = File::open(path).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).unwrap();
    buf
}

fn wait_until_gone(dev: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::path::Path::new(dev).exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        !std::path::Path::new(dev).exists(),
        "{dev} still exists after detach"
    );
}

#[test]
fn macos_attach_write_read_detach_roundtrip() {
    let dir = TempDir::new("rw");
    let image = dir.0.join("disk.raw");
    let image_s = image.to_str().unwrap();

    let out = run(&["create", image_s, "--size", "8M"]);
    assert!(out.status.success(), "create failed: {}", stderr(&out));

    let out = run(&["attach", image_s]);
    let att = Attachment::from_stdout(&out);
    let raw = att.raw();
    assert!(
        std::path::Path::new(&att.dev).exists(),
        "missing {}",
        att.dev
    );
    assert!(std::path::Path::new(&raw).exists(), "missing {raw}");

    // Sector-aligned write through the OS block device lands in the image.
    let data = pattern(0xDA_CA_01, 8192);
    write_raw(&raw, 4096, &data);
    assert_eq!(
        read_file_at(&image, 4096, data.len()),
        data,
        "data written to {raw} did not land in the backing image at offset 4096"
    );
    assert_eq!(
        read_raw(&raw, 4096, data.len()),
        data,
        "readback through {raw} differs from what was written"
    );

    // Unwritten region stays zero (the image is sparse).
    assert_eq!(read_file_at(&image, 0, 4096), vec![0u8; 4096]);

    let dev = att.dev.clone();
    let out = att.detach();
    assert!(out.status.success(), "detach failed: {}", stderr(&out));
    wait_until_gone(&dev);

    // Re-attach: data persists across detach/attach cycles.
    let out = run(&["attach", image_s]);
    let att = Attachment::from_stdout(&out);
    let raw = att.raw();
    assert_eq!(read_raw(&raw, 4096, data.len()), data);
    let out = att.detach();
    assert!(
        out.status.success(),
        "second detach failed: {}",
        stderr(&out)
    );
}

#[test]
fn macos_read_only_attach_rejects_writes() {
    let dir = TempDir::new("ro");
    let image = dir.0.join("disk.raw");
    let image_s = image.to_str().unwrap();
    let out = run(&["create", image_s, "--size", "4M"]);
    assert!(out.status.success(), "create failed: {}", stderr(&out));

    let out = run(&["attach", "--read-only", image_s]);
    let att = Attachment::from_stdout(&out);
    let raw = att.raw();

    // Reading an attached read-only image works.
    let zeros = read_raw(&raw, 0, 4096);
    assert_eq!(zeros, vec![0u8; 4096]);

    // Writing through the raw device is denied.
    let mut f = OpenOptions::new().read(true).write(true).open(&raw);
    match f.as_mut() {
        Ok(f) => {
            f.seek(SeekFrom::Start(0)).unwrap();
            let err = f
                .write_all(&pattern(1, 4096))
                .expect_err("write to read-only attached image unexpectedly succeeded");
            assert!(
                matches!(
                    err.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::WriteZero
                ) || err.raw_os_error() == Some(13),
                "unexpected error kind: {err:?}"
            );
        }
        Err(e) => {
            assert_eq!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied,
                "unexpected open error: {e}"
            );
        }
    }

    let out = att.detach();
    assert!(out.status.success(), "detach failed: {}", stderr(&out));
    // Image is untouched.
    assert_eq!(read_file_at(&image, 0, 4096), vec![0u8; 4096]);
}

#[test]
fn macos_attach_rejects_non_file_backends() {
    for spec in ["mem:4M", "raid5@4K:mem:64K,mem:64K,mem:64K"] {
        let out = run(&["attach", spec]);
        assert!(!out.status.success(), "attach {spec} should fail on macOS");
        let err = stderr(&out);
        assert!(
            err.contains("NBD") || err.contains("raw image file"),
            "unexpected error for {spec}: {err}"
        );
    }

    let dir = TempDir::new("missing");
    let missing = dir.0.join("nope.raw");
    let out = run(&["attach", missing.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("does not exist"));
}

#[test]
fn macos_detach_rejects_bad_target() {
    let out = run(&["detach", "/dev/null"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("/dev/disk"));
}
