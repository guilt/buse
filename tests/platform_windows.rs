//! Windows platform frontend tests: real VHD attach/detach through
//! `virtdisk.dll` (Virtual Disk API).
//!
//! These require an **elevated** (Administrator) shell, the Virtual Disk
//! service, and Windows 7 / Server 2008 R2 or later (VHDX needs Windows 8 /
//! Server 2012+), so they are `#[ignore]`d for ordinary `cargo test` runs.
//! Run them from an Administrator prompt with:
//!
//! ```powershell
//! cargo test --test platform_windows -- --ignored --test-threads=1
//! ```
//!
//! On Windows Vista (which has no `virtdisk.dll`) the attach tests skip
//! themselves and `windows_without_virtdisk_reports_unsupported` checks that
//! `buse attach` reports a clean unsupported error instead.
//!
//! The `BUSE_BIN` environment variable can point at a prebuilt `buse.exe`.
#![cfg(target_os = "windows")]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicU32 = AtomicU32::new(0);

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

fn ps(script: &str) -> Output {
    Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("failed to run powershell")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "buse-platform-windows-{}-{}-{}",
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

fn require_admin() {
    // `net session` succeeds only in an elevated shell and, unlike
    // PowerShell, exists on Windows Vista too.
    let out = Command::new("net")
        .arg("session")
        .output()
        .expect("failed to run net");
    assert!(
        out.status.success(),
        "platform_windows tests must run from an elevated (Administrator) shell"
    );
}

/// `virtdisk.dll` exists on Windows 7 / Server 2008 R2 and later. Windows
/// Vista has no Virtual Disk API, so attach/detach cannot work there.
fn has_virtdisk() -> bool {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join("virtdisk.dll").exists()
}

/// An attached VHD; detached automatically on drop.
struct VhdAttach {
    vhd: PathBuf,
    physical: String,
    attached: bool,
}

impl VhdAttach {
    fn attach(vhd: &Path, extra: &[&str]) -> Self {
        let vhd_s = vhd.to_str().unwrap();
        let mut args: Vec<&str> = vec!["attach"];
        args.extend_from_slice(extra);
        args.push(vhd_s);
        let out = run(&args);
        assert!(
            out.status.success(),
            "attach {vhd_s} failed: {}",
            stderr(&out)
        );
        let text = stdout(&out);
        let physical = text
            .lines()
            .flat_map(|l| l.split_whitespace())
            .find(|t| t.contains("PhysicalDrive"))
            .unwrap_or_else(|| {
                panic!(
                    "attach printed no \\\\.\\PhysicalDriveN path: {text:?} (stderr: {})",
                    stderr(&out)
                )
            })
            .to_string();
        assert!(
            physical.starts_with(r"\\.\") || physical.starts_with(r"\\?\"),
            "unexpected physical path: {physical:?}"
        );
        VhdAttach {
            vhd: vhd.to_path_buf(),
            physical,
            attached: true,
        }
    }

    fn disk_number(&self) -> String {
        self.physical
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .chars()
            .rev()
            .collect()
    }

    fn detach(mut self) -> Output {
        let out = run(&["detach", self.vhd.to_str().unwrap()]);
        self.attached = false;
        out
    }
}

impl Drop for VhdAttach {
    fn drop(&mut self) {
        if self.attached {
            let _ = run(&["detach", self.vhd.to_str().unwrap()]);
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

fn write_physical(path: &str, offset: u64, data: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    f.write_all(data)?;
    f.flush()?;
    Ok(())
}

fn read_physical(path: &str, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_file_at(path: &Path, offset: u64, len: usize) -> Vec<u8> {
    let mut f = File::open(path).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).unwrap();
    buf
}

fn disk_size(number: &str) -> Option<u64> {
    let out = ps(&format!(
        "$d = Get-Disk -Number {number} -ErrorAction SilentlyContinue; \
         if ($d) {{ [string]$d.Size }}"
    ));
    if !out.status.success() {
        return None;
    }
    stdout(&out).trim().parse::<u64>().ok()
}

fn disk_is_read_only(number: &str) -> Option<bool> {
    let out = ps(&format!(
        "$d = Get-Disk -Number {number} -ErrorAction SilentlyContinue; \
         if ($d) {{ [string]$d.IsReadOnly }}"
    ));
    if !out.status.success() {
        return None;
    }
    match stdout(&out).trim() {
        "True" => Some(true),
        "False" => Some(false),
        _ => None,
    }
}

fn wait_disk_gone(number: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while disk_size(number).is_some() {
        if Instant::now() >= deadline {
            panic!("disk {number} is still present after detach");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn create_vhd(dir: &Path, name: &str, size: &str) -> PathBuf {
    let path = dir.join(name);
    let out = run(&["create", path.to_str().unwrap(), "--size", size, "--vhd"]);
    assert!(
        out.status.success(),
        "create --vhd failed: {}",
        stderr(&out)
    );
    path
}

#[test]
#[ignore = "requires Administrator, virtdisk and the Virtual Disk service"]
fn windows_vhd_attach_write_read_detach_roundtrip() {
    require_admin();
    if !has_virtdisk() {
        eprintln!("skipping: virtdisk.dll not present (Windows Vista or earlier)");
        return;
    }
    let dir = TempDir::new("rw");
    let vhd = create_vhd(&dir.0, "disk.vhd", "16M");

    let att = VhdAttach::attach(&vhd, &[]);
    let number = att.disk_number();
    assert_eq!(disk_size(&number), Some(16 * 1024 * 1024));

    // Sector-aligned write through the OS physical drive.
    let data = pattern(0xD1_5C_01, 8192);
    write_physical(&att.physical, 4096, &data).expect("write to attached physical drive");
    assert_eq!(
        read_physical(&att.physical, 4096, data.len()).unwrap(),
        data,
        "readback through {} differs",
        att.physical
    );
    // A fixed VHD stores its data starting at offset 0 in the file.
    assert_eq!(
        read_file_at(&vhd, 4096, data.len()),
        data,
        "data written through {} did not land in the VHD file",
        att.physical
    );
    assert_eq!(read_file_at(&vhd, 0, 4096), vec![0u8; 4096]);

    // No handles may remain open on the physical drive while detaching.
    let out = att.detach();
    assert!(out.status.success(), "detach failed: {}", stderr(&out));
    wait_disk_gone(&number);

    // Re-attach: the data persisted in the VHD.
    let att = VhdAttach::attach(&vhd, &[]);
    assert_eq!(
        read_physical(&att.physical, 4096, data.len()).unwrap(),
        data
    );
    let out = att.detach();
    assert!(
        out.status.success(),
        "second detach failed: {}",
        stderr(&out)
    );
    wait_disk_gone(&number);
}

#[test]
#[ignore = "requires Administrator, virtdisk and the Virtual Disk service"]
fn windows_read_only_attach_rejects_writes() {
    require_admin();
    if !has_virtdisk() {
        eprintln!("skipping: virtdisk.dll not present (Windows Vista or earlier)");
        return;
    }
    let dir = TempDir::new("ro");
    let vhd = create_vhd(&dir.0, "disk.vhd", "8M");

    let att = VhdAttach::attach(&vhd, &["--read-only"]);
    let number = att.disk_number();
    assert_eq!(disk_size(&number), Some(8 * 1024 * 1024));
    assert_eq!(disk_is_read_only(&number), Some(true));

    // Reads work.
    assert_eq!(
        read_physical(&att.physical, 0, 4096).unwrap(),
        vec![0u8; 4096]
    );

    // Writes are rejected: either opening for write or the write itself fails.
    let err = write_physical(&att.physical, 0, &pattern(1, 4096))
        .expect_err("write to read-only attached VHD unexpectedly succeeded");
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::WriteZero
        ) || err.raw_os_error().is_some(),
        "unexpected write error: {err:?}"
    );

    let out = att.detach();
    assert!(out.status.success(), "detach failed: {}", stderr(&out));
    wait_disk_gone(&number);
    // The VHD is untouched.
    assert_eq!(read_file_at(&vhd, 0, 4096), vec![0u8; 4096]);
}

#[test]
#[ignore = "requires Administrator, virtdisk and the Virtual Disk service"]
fn windows_make_vhd_and_attach() {
    require_admin();
    if !has_virtdisk() {
        eprintln!("skipping: virtdisk.dll not present (Windows Vista or earlier)");
        return;
    }
    let dir = TempDir::new("mkvhd");
    let raw = dir.0.join("disk.raw");
    let vhd = dir.0.join("disk.vhd");
    let out = run(&["create", raw.to_str().unwrap(), "--size", "8M"]);
    assert!(out.status.success(), "create raw failed: {}", stderr(&out));
    let out = run(&["make-vhd", raw.to_str().unwrap(), vhd.to_str().unwrap()]);
    assert!(out.status.success(), "make-vhd failed: {}", stderr(&out));

    let att = VhdAttach::attach(&vhd, &[]);
    let number = att.disk_number();
    let data = pattern(0x99, 4096);
    write_physical(&att.physical, 0x1000, &data).unwrap();
    assert_eq!(
        read_physical(&att.physical, 0x1000, data.len()).unwrap(),
        data
    );
    assert_eq!(read_file_at(&vhd, 0x1000, data.len()), data);
    let out = att.detach();
    assert!(out.status.success(), "detach failed: {}", stderr(&out));
    wait_disk_gone(&number);
}

#[test]
#[ignore = "requires Administrator, virtdisk and the Virtual Disk service"]
fn windows_attach_rejects_bad_backends() {
    // These checks do not need a working attach, but the test lives with the
    // platform tests and is run elevated like the others.
    require_admin();

    let out = run(&["attach", "mem:4M"]);
    assert!(!out.status.success(), "attach mem: should fail on Windows");
    assert!(
        stderr(&out).contains("VHD"),
        "unexpected error for mem: {}",
        stderr(&out)
    );

    let dir = TempDir::new("bad");
    let raw = dir.0.join("disk.raw");
    let out = run(&["create", raw.to_str().unwrap(), "--size", "4M"]);
    assert!(out.status.success());
    let out = run(&["attach", raw.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "attach raw image should fail on Windows"
    );
    let err = stderr(&out);
    assert!(
        err.contains(".vhd") || err.contains("make-vhd"),
        "unexpected error for raw image: {err}"
    );

    let missing = dir.0.join("nope.vhd");
    let out = run(&["attach", missing.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("does not exist"),
        "stderr: {}",
        stderr(&out)
    );

    let out = run(&["detach", missing.to_str().unwrap()]);
    assert!(!out.status.success());
}

#[test]
#[ignore = "requires Administrator; only exercises Windows Vista (no virtdisk.dll)"]
fn windows_without_virtdisk_reports_unsupported() {
    require_admin();
    if has_virtdisk() {
        eprintln!("skipping: virtdisk.dll is present, so attach is supported here");
        return;
    }
    let dir = TempDir::new("vista");
    let vhd = create_vhd(&dir.0, "disk.vhd", "4M");

    // The CLI works on Vista, but attach/detach need the Virtual Disk API.
    let out = run(&["attach", vhd.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "attach should be unsupported without virtdisk.dll"
    );
    let err = stderr(&out);
    assert!(
        err.contains("Windows 7") || err.contains("Virtual Disk API"),
        "expected a clear Windows 7+ error, got: {err}"
    );

    let out = run(&["detach", vhd.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "detach should be unsupported without virtdisk.dll"
    );
    let err = stderr(&out);
    assert!(
        err.contains("Windows 7") || err.contains("Virtual Disk API"),
        "expected a clear Windows 7+ error, got: {err}"
    );
}
