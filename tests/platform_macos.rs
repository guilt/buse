//! macOS platform frontend tests: real DiskImages attach/detach.
//!
//! These run on any macOS host (no root needed): `diskutil image attach`
//! creates a `/dev/diskN` whose raw character device `/dev/rdiskN` accepts
//! sector-aligned reads and writes, and the bytes land in the backing image.
//! With `--features iscsi`, an optional test drives `buse iscsi` through
//! iSCSIKit when its signed dext and `iscsikitd` are available, and skips
//! otherwise (macOS has no built-in host iSCSI initiator).
#![cfg(target_os = "macos")]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

static SEQ: AtomicU32 = AtomicU32::new(0);
/// DiskImages attach/detach is a global system operation; serialize tests so
/// parallel tests do not race device readiness or disk-number reuse.
static SERIAL: Mutex<()> = Mutex::new(());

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

fn open_raw_wait(path: &str, writable: bool) -> File {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let opened = if writable {
            OpenOptions::new().read(true).write(true).open(path)
        } else {
            File::open(path)
        };
        match opened {
            Ok(file) => return file,
            Err(e)
                if std::time::Instant::now() < deadline
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                    ) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => panic!("open {path}: {e}"),
        }
    }
}

fn write_raw(path: &str, offset: u64, data: &[u8]) {
    let mut f = open_raw_wait(path, true);
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(data).unwrap();
    // fsync is not supported on the raw character device (ENOTTY); writes to
    // block devices are not buffered through the page cache.
}

fn read_raw(path: &str, offset: u64, len: usize) -> Vec<u8> {
    let mut f = open_raw_wait(path, false);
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
    let _serial = SERIAL.lock().unwrap();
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
    let _serial = SERIAL.lock().unwrap();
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
    let _serial = SERIAL.lock().unwrap();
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

#[cfg(feature = "iscsi")]
struct ProcessGuard {
    child: std::process::Child,
    graceful: bool,
}

#[cfg(feature = "iscsi")]
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        if self.graceful {
            unsafe extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            unsafe {
                kill(self.child.id() as i32, 2); // SIGINT
            }
        } else {
            let _ = self.child.kill();
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(feature = "iscsi")]
fn iscsikitd_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("BUSE_ISCISIKITD") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    let app = PathBuf::from(
        "/Applications/iSCSIKit.app/Contents/Library/iSCSIKitDaemon.app/Contents/MacOS/iSCSIKitDaemon",
    );
    if app.is_file() {
        return Some(app);
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("iscsikitd");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(feature = "iscsi")]
fn iscsikit_ready() -> bool {
    Command::new("/usr/sbin/ioreg")
        .args(["-l", "-w0"])
        .output()
        .map(|out| {
            out.status.success()
                && String::from_utf8_lossy(&out.stdout).contains("com.taunais.iscsi-initiator.dext")
        })
        .unwrap_or(false)
}

#[cfg(feature = "iscsi")]
fn disk_nodes() -> Vec<String> {
    let mut nodes = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/dev") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(rest) = name.strip_prefix("disk") {
                if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                    nodes.push(name);
                }
            }
        }
    }
    nodes.sort();
    nodes
}

#[cfg(feature = "iscsi")]
fn first_new_disk(before: &[String]) -> Option<String> {
    disk_nodes()
        .into_iter()
        .find(|node| {
            !before.contains(node) && std::path::Path::new(&format!("/dev/r{node}")).exists()
        })
        .map(|node| format!("/dev/{node}"))
}

#[cfg(feature = "iscsi")]
#[test]
fn macos_iscsi_iscsikit_roundtrip() {
    let _serial = SERIAL.lock().unwrap();
    use std::net::TcpListener;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let Some(initiator) = iscsikitd_path() else {
        eprintln!("skipping macOS iSCSI test: iscsikitd is not installed");
        return;
    };
    if !iscsikit_ready() {
        eprintln!(
            "skipping macOS iSCSI test: iSCSIKit dext is not installed/activated (approve it in System Settings)"
        );
        return;
    }

    let dir = TempDir::new("iscsi");
    let image = dir.0.join("iscsi.raw");
    let image_data = pattern(0x15C1, 1024 * 1024);
    std::fs::write(&image, &image_data).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    drop(listener);
    let target = format!("iqn.2026-12.buse:macos-test-{}", std::process::id());
    let spec = format!("file:{}", image.display());
    let mut buse = ProcessGuard {
        child: Command::new(buse_bin())
            .args([
                "iscsi", &spec, "--listen", &addr, "--target", &target, "--quiet",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn buse iscsi"),
        graceful: false,
    };

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if std::net::TcpStream::connect(&addr).is_ok() {
            break;
        }
        if let Ok(Some(status)) = buse.child.try_wait() {
            let mut stderr = String::new();
            if let Some(pipe) = buse.child.stderr.as_mut() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("buse iscsi exited early ({status}): {stderr}");
        }
        assert!(
            Instant::now() < deadline,
            "buse iscsi did not listen on {addr}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let before = disk_nodes();
    let url = format!("iscsi://{addr}/{target}/0");
    let mut daemon = ProcessGuard {
        child: Command::new(&initiator)
            .args(["serve", &url])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn iscsikitd"),
        graceful: true,
    };

    let deadline = Instant::now() + Duration::from_secs(15);
    let dev = loop {
        if let Some(dev) = first_new_disk(&before) {
            break dev;
        }
        if let Ok(Some(_)) = daemon.child.try_wait() {
            let mut stderr = String::new();
            if let Some(pipe) = daemon.child.stderr.as_mut() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            if stderr.contains("service not found") || stderr.contains("not installed") {
                eprintln!("skipping macOS iSCSI test: {stderr}");
                return;
            }
            panic!("iscsikitd exited before a disk appeared: {stderr}");
        }
        assert!(
            Instant::now() < deadline,
            "iSCSIKit disk did not appear on the host"
        );
        std::thread::sleep(Duration::from_millis(100));
    };

    let raw = dev.replacen("/dev/disk", "/dev/rdisk", 1);
    let mut file = match File::open(&raw) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("skipping macOS iSCSI test: {raw} is not readable by this user: {e}");
            return;
        }
        Err(e) => panic!("open {raw}: {e}"),
    };
    file.seek(SeekFrom::Start(4096)).unwrap();
    let mut got = vec![0u8; 8192];
    file.read_exact(&mut got).unwrap();
    assert_eq!(&got[..], &image_data[4096..4096 + 8192]);
}

#[test]
fn macos_detach_rejects_bad_target() {
    let _serial = SERIAL.lock().unwrap();
    let out = run(&["detach", "/dev/null"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("/dev/disk"));
}
