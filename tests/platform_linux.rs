//! Linux platform frontend tests: real ublk attach/detach through the kernel.
//!
//! These need root, the `ublk_drv` kernel module, and the `ublk` tool from
//! ublksrv on `PATH` (plus `mkfs.ext4`/`mount` for the filesystem test), so
//! they are `#[ignore]`d for ordinary `cargo test` runs. The iSCSI test also
//! needs `--features iscsi`, `open-iscsi` (`iscsiadm`), and the `iscsi_tcp`
//! module. Run them with:
//!
//! ```sh
//! sudo env PATH="$PATH" cargo test --test platform_linux --features iscsi -- --ignored --test-threads=1
//! ```
//!
//! or use `scripts/vm-test-linux-platform.sh`, which boots an Ubuntu cloud image
//! under QEMU and runs this file against a real kernel. The `BUSE_BIN`
//! environment variable can point at a prebuilt `buse` binary (useful inside
//! a VM where the build directory does not exist).
#![cfg(target_os = "linux")]

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicU32 = AtomicU32::new(0);

const SIGTERM: i32 = 15;

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

fn buse_bin() -> PathBuf {
    match std::env::var_os("BUSE_BIN") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(env!("CARGO_BIN_EXE_buse")),
    }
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
            "buse-platform-linux-{}-{}-{}",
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

/// A running `buse attach` process. On drop it is asked to stop (SIGTERM),
/// which makes buse delete its ublk device and exit.
struct Attach {
    child: Child,
    dev: String,
    stopped: bool,
}

impl Attach {
    fn spawn(args: &[&str]) -> Self {
        let mut child = Command::new(buse_bin())
            .arg("attach")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn buse attach");

        // `buse attach` prints the device node as its first stdout line once
        // the ublk device has been created. Rust's stdout is line-buffered, so
        // this arrives even though stdout is a pipe.
        let out = child.stdout.take().unwrap();
        let mut reader = BufReader::new(out);
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap_or(0);
        let dev = line.trim().to_string();
        if n == 0 || !dev.starts_with("/dev/ublkb") {
            let _ = child.kill();
            let status = child.wait().ok();
            panic!(
                "buse attach {:?} printed no /dev/ublkbN (status {status:?})",
                args
            );
        }
        assert!(Path::new(&dev).exists(), "attach reported missing {dev}");
        Attach {
            child,
            dev,
            stopped: false,
        }
    }

    fn id(&self) -> &str {
        self.dev.trim_start_matches("/dev/ublkb")
    }

    /// Stop buse with SIGTERM; buse deletes its ublk device on the way out.
    fn stop(mut self) {
        self.stop_inner();
        self.stopped = true;
    }

    fn stop_inner(&mut self) {
        if self.stopped {
            return;
        }
        unsafe {
            kill(self.child.id() as i32, SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    assert!(status.success(), "buse attach exited with {status}");
                    break;
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                other => panic!("buse attach did not stop on SIGTERM: {other:?}"),
            }
        }
        wait_gone(&self.dev);
        self.stopped = true;
    }
}

impl Drop for Attach {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn wait_gone(dev: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Path::new(dev).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!Path::new(dev).exists(), "{dev} still exists after detach");
}

fn sysfs(dev: &str, attr: &str) -> String {
    let name = dev.trim_start_matches("/dev/");
    fs::read_to_string(format!("/sys/block/{name}/{attr}"))
        .unwrap_or_else(|e| panic!("read /sys/block/{name}/{attr}: {e}"))
        .trim()
        .to_string()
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

fn write_dev(dev: &str, offset: u64, data: &[u8]) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev)
        .unwrap_or_else(|e| panic!("open {dev} for write: {e}"));
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(data).unwrap();
    f.sync_all().unwrap();
}

fn read_dev(dev: &str, offset: u64, len: usize) -> Vec<u8> {
    let mut f = File::open(dev).unwrap_or_else(|e| panic!("open {dev} for read: {e}"));
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).unwrap();
    buf
}

fn require_root() {
    let uid = Command::new("id").arg("-u").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&uid.stdout).trim(),
        "0",
        "platform_linux tests must run as root"
    );
}

fn require_root_ublk() {
    require_root();
    // Load ublk_drv on demand (Ubuntu ships it as a module).
    let _ = Command::new("modprobe").arg("ublk_drv").output();
    let list = Command::new("ublk").arg("list").output();
    match list {
        Ok(out) if out.status.success() => {}
        Ok(out) => panic!(
            "`ublk list` failed (is ublk_drv loaded?): {}",
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(e) => panic!("`ublk` tool not found on PATH: {e}"),
    }
}

#[cfg(feature = "iscsi")]
fn iscsiadm(args: &[&str]) -> Output {
    Command::new("iscsiadm")
        .args(args)
        .output()
        .expect("failed to run iscsiadm")
}

#[cfg(feature = "iscsi")]
fn require_root_iscsi() -> bool {
    require_root();
    let modprobe = Command::new("modprobe")
        .arg("iscsi_tcp")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !modprobe {
        eprintln!("skipping iSCSI test: unable to load iscsi_tcp");
        return false;
    }
    match Command::new("iscsiadm").arg("--version").output() {
        Ok(out) if out.status.success() => true,
        _ => {
            eprintln!("skipping iSCSI test: iscsiadm (open-iscsi) is not installed");
            false
        }
    }
}

#[cfg(feature = "iscsi")]
struct IscsiServer {
    child: Child,
    addr: String,
    target: String,
}

#[cfg(feature = "iscsi")]
impl IscsiServer {
    fn spawn(read_only: bool) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        drop(listener);
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let target = format!("iqn.2026-12.buse:linux-test-{}-{n}", std::process::id());
        let mut cmd = Command::new(buse_bin());
        cmd.args([
            "iscsi", "mem:1M", "--listen", &addr, "--target", &target, "--quiet",
        ]);
        if read_only {
            cmd.arg("--read-only");
        }
        let mut child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn buse iscsi");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if std::net::TcpStream::connect(&addr).is_ok() {
                break;
            }
            if let Some(status) = child.try_wait().unwrap() {
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stderr.take() {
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
        Self {
            child,
            addr,
            target,
        }
    }
}

#[cfg(feature = "iscsi")]
impl Drop for IscsiServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(feature = "iscsi")]
struct IscsiSession {
    addr: String,
    target: String,
}

#[cfg(feature = "iscsi")]
impl Drop for IscsiSession {
    fn drop(&mut self) {
        let _ = iscsiadm(&[
            "-m",
            "node",
            "-T",
            &self.target,
            "-p",
            &self.addr,
            "--logout",
        ]);
        let _ = iscsiadm(&[
            "-m",
            "node",
            "-T",
            &self.target,
            "-p",
            &self.addr,
            "-o",
            "delete",
        ]);
    }
}

#[cfg(feature = "iscsi")]
fn find_iscsi_device(target: &str) -> Option<String> {
    if Path::new("/dev/disk/by-path").is_dir() {
        if let Ok(entries) = fs::read_dir("/dev/disk/by-path") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.contains(&format!("iscsi-{target}-lun-0")) {
                    if let Ok(path) = fs::canonicalize(entry.path()) {
                        return Some(path.to_string_lossy().into_owned());
                    }
                }
            }
        }
        return None;
    }
    let out = iscsiadm(&["-m", "session", "-P", "3"]);
    if out.status.success() {
        let text = stdout(&out);
        for line in text.lines() {
            if line.contains("Attached scsi disk") {
                let words: Vec<&str> = line.split_whitespace().collect();
                if let Some(pos) = words.iter().position(|w| *w == "disk") {
                    if let Some(dev) = words.get(pos + 1) {
                        let path = format!("/dev/{dev}");
                        if Path::new(&path).exists() {
                            return Some(path);
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(feature = "iscsi")]
fn open_dev_wait(dev: &str) -> File {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match OpenOptions::new().read(true).write(true).open(dev) {
            Ok(file) => return file,
            Err(e) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
                let _ = e;
            }
            Err(e) => panic!("open {dev}: {e}"),
        }
    }
}

#[cfg(feature = "iscsi")]
#[test]
#[ignore = "requires root, open-iscsi (iscsiadm), and the iscsi_tcp module"]
fn linux_iscsi_open_iscsi_initiator_roundtrip() {
    if !require_root_iscsi() {
        return;
    }
    let server = IscsiServer::spawn(false);
    let _session = IscsiSession {
        addr: server.addr.clone(),
        target: server.target.clone(),
    };

    let out = iscsiadm(&["-m", "discovery", "-t", "sendtargets", "-p", &server.addr]);
    assert!(
        out.status.success(),
        "iSCSI discovery failed: {}",
        stderr(&out)
    );
    assert!(
        stdout(&out).contains(&server.target),
        "discovery did not report target {}: {}",
        server.target,
        stdout(&out)
    );

    let out = iscsiadm(&[
        "-m",
        "node",
        "-T",
        &server.target,
        "-p",
        &server.addr,
        "--login",
    ]);
    assert!(
        out.status.success(),
        "iSCSI login failed: {}{}",
        stdout(&out),
        stderr(&out)
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let dev = loop {
        if let Some(dev) = find_iscsi_device(&server.target) {
            if Path::new(&dev).exists() {
                break dev;
            }
        }
        assert!(
            Instant::now() < deadline,
            "iSCSI block device did not appear"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let data = pattern(0x77, 4096);
    let mut file = open_dev_wait(&dev);
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(&data).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let mut file = open_dev_wait(&dev);
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut got = vec![0u8; data.len()];
    file.read_exact(&mut got).unwrap();
    assert_eq!(got, data);
}

#[test]
#[ignore = "requires root, ublk_drv and the ublk tool"]
fn linux_ublk_raid5_attach_write_read_detach() {
    require_root_ublk();
    // 3 x 4 MiB members with 64 KiB chunks -> (3-1) * 4 MiB = 8 MiB.
    let att = Attach::spawn(&["raid5@64K:mem:4M,mem:4M,mem:4M"]);
    let dev = att.dev.clone();
    assert_eq!(sysfs(&dev, "size"), (8 * 1024 * 1024u64 / 512).to_string());
    assert_eq!(sysfs(&dev, "ro"), "0");

    // Writes at several sector-aligned offsets, including crossing chunks.
    let a = pattern(0x11, 8192);
    let b = pattern(0x22, 512);
    let c = pattern(0x33, 65536 + 4096);
    write_dev(&dev, 4096, &a);
    write_dev(&dev, 1024 * 1024 - 512, &b);
    write_dev(&dev, 3 * 1024 * 1024 + 123 * 512, &c);
    assert_eq!(read_dev(&dev, 4096, a.len()), a);
    assert_eq!(read_dev(&dev, 1024 * 1024 - 512, b.len()), b);
    assert_eq!(read_dev(&dev, 3 * 1024 * 1024 + 123 * 512, c.len()), c);
    // Untouched region is still zero.
    assert_eq!(read_dev(&dev, 0, 4096), vec![0u8; 4096]);

    // Large sequential I/O across the whole device.
    let full = pattern(0x44, 8 * 1024 * 1024);
    write_dev(&dev, 0, &full);
    assert_eq!(read_dev(&dev, 0, full.len()), full);

    // SIGTERM makes buse delete the ublk device.
    let dev2 = att.dev.clone();
    att.stop();
    assert!(!Path::new(&dev2).exists());
}

#[test]
#[ignore = "requires root, ublk_drv and the ublk tool"]
fn linux_ublk_read_only_raidz_and_detach_command() {
    require_root_ublk();
    // N=4, sector=4096, members=1 MiB: S=6 data chunks, C=9 slots per cycle.
    // 256 chunks/disk * 4 = 1024 slots -> q=113 (1017 slots), rem=7 -> r=2
    // -> 113*6 + 2*3/2 = 681 logical chunks = 2,789,376 bytes.
    let att = Attach::spawn(&["--read-only", "raidz@4K:mem:1M,mem:1M,mem:1M,mem:1M"]);
    let dev = att.dev.clone();
    assert_eq!(sysfs(&dev, "size"), (681 * 4096u64 / 512).to_string());
    assert_eq!(sysfs(&dev, "ro"), "1");

    // Reads succeed (fresh RAM members are zero-filled).
    assert_eq!(read_dev(&dev, 0, 4096), vec![0u8; 4096]);

    // Writes are rejected by the read-only block device. Drop the handle
    // before detaching: the kernel waits for openers to close during delete.
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&dev);
        match f.as_mut() {
            Ok(f) => {
                f.seek(SeekFrom::Start(0)).unwrap();
                let err = f
                    .write_all(&pattern(0x55, 4096))
                    .expect_err("write to read-only ublk device unexpectedly succeeded");
                assert!(
                    matches!(
                        err.raw_os_error(),
                        Some(1) | Some(13) | Some(30) // EPERM, EACCES, EROFS
                    ),
                    "unexpected write error: {err:?}"
                );
            }
            Err(e) => assert!(
                matches!(e.raw_os_error(), Some(13) | Some(30)),
                "unexpected open error: {e:?}"
            ),
        }
    }

    // `buse list` reflects the live device.
    let listed = run(&["list"]);
    assert!(listed.status.success(), "list failed: {}", stderr(&listed));
    assert!(
        stdout(&listed).contains(&format!("dev id {}:", att.id())),
        "buse list did not show dev id {}: {}",
        att.id(),
        stdout(&listed)
    );

    // Detach through the CLI by device node; the attach process is then
    // stopped by the guard (its final `ublk del` may report the device is
    // already gone, which is harmless).
    let out = run(&["detach", &dev]);
    assert!(out.status.success(), "detach failed: {}", stderr(&out));
    wait_gone(&dev);
}

#[test]
#[ignore = "requires root, ublk_drv and the ublk tool"]
fn linux_ublk_escrow_attach_and_detach_by_id() {
    require_root_ublk();
    let att = Attach::spawn(&["escrow:mem:2M,mem:2M,mem:2M"]);
    let dev = att.dev.clone();
    let id = att.id().to_string();
    assert_eq!(sysfs(&dev, "size"), (2 * 1024 * 1024u64 / 512).to_string());

    let data = pattern(0x66, 16384);
    write_dev(&dev, 512 * 8, &data);
    assert_eq!(read_dev(&dev, 512 * 8, data.len()), data);

    let out = run(&["detach", &id]);
    assert!(out.status.success(), "detach {id} failed: {}", stderr(&out));
    wait_gone(&dev);
}

#[test]
#[ignore = "requires root, ublk_drv, ublk tool, e2fsprogs and mount"]
fn linux_ublk_ext4_filesystem_roundtrip() {
    require_root_ublk();
    let dir = TempDir::new("fs");
    let mnt = dir.0.join("mnt");
    fs::create_dir_all(&mnt).unwrap();

    // 3 x 4 MiB with 64 KiB chunks -> 8 MiB, enough for a small ext4.
    let att = Attach::spawn(&["raid5@64K:mem:4M,mem:4M,mem:4M"]);
    let dev = att.dev.clone();

    let mkfs = Command::new("mkfs.ext4")
        .args(["-q", "-F", &dev])
        .output()
        .expect("failed to run mkfs.ext4");
    assert!(
        mkfs.status.success(),
        "mkfs.ext4 failed: {} {}",
        stdout(&mkfs),
        stderr(&mkfs)
    );

    let mount = Command::new("mount")
        .arg(&dev)
        .arg(&mnt)
        .output()
        .expect("failed to run mount");
    assert!(mount.status.success(), "mount failed: {}", stderr(&mount));

    // A Drop guard that unmounts if an assertion below panics.
    struct Umount(PathBuf, bool);
    impl Drop for Umount {
        fn drop(&mut self) {
            if self.1 {
                let _ = Command::new("umount").arg(&self.0).output();
            }
        }
    }
    let mut guard = Umount(mnt.clone(), true);

    let payload = pattern(0x77, 256 * 1024);
    fs::write(mnt.join("payload.bin"), &payload).unwrap();
    fs::write(mnt.join("hello.txt"), b"hello from ublk\n").unwrap();
    let sync = Command::new("sync").output();
    assert!(sync.is_ok());
    assert_eq!(fs::read(mnt.join("payload.bin")).unwrap(), payload);
    assert_eq!(
        fs::read(mnt.join("hello.txt")).unwrap(),
        b"hello from ublk\n"
    );

    let umount = Command::new("umount").arg(&mnt).output().unwrap();
    assert!(
        umount.status.success(),
        "umount failed: {}",
        stderr(&umount)
    );
    guard.1 = false;

    // Remount: the data comes back through the driver's read path.
    let mount = Command::new("mount").arg(&dev).arg(&mnt).output().unwrap();
    assert!(
        mount.status.success(),
        "second mount failed: {}",
        stderr(&mount)
    );
    guard.1 = true;
    assert_eq!(fs::read(mnt.join("payload.bin")).unwrap(), payload);
    assert_eq!(
        fs::read(mnt.join("hello.txt")).unwrap(),
        b"hello from ublk\n"
    );

    let umount = Command::new("umount").arg(&mnt).output().unwrap();
    assert!(
        umount.status.success(),
        "final umount failed: {}",
        stderr(&umount)
    );
    guard.1 = false;
}
