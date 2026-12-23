//! Windows platform frontend tests: real VHD attach/detach through
//! `virtdisk.dll` (Virtual Disk API) and, with `--features iscsi`, arbitrary
//! backends through the built-in iSCSI Initiator.
//!
//! These require an **elevated** (Administrator) shell, the Virtual Disk
//! service, and Windows 7 / Server 2008 R2 or later (VHDX needs Windows 8 /
//! Server 2012+), so they are `#[ignore]`d for ordinary `cargo test` runs.
//! Run them from an Administrator prompt with:
//!
//! ```powershell
//! cargo test --test platform_windows --features iscsi -- --ignored --test-threads=1
//! ```
//!
//! The iSCSI tests also need the `MSiSCSI` service and the `iscsi` feature.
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

/// The Windows iSCSI Initiator service is optional (some Arm64/Server Core
/// images do not ship it), so iSCSI tests skip themselves when it is absent.
#[cfg(feature = "iscsi")]
fn has_msiscsi() -> bool {
    Command::new("sc.exe")
        .args(["query", "MSiSCSI"])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

#[cfg(feature = "iscsi")]
fn require_iscsi() -> bool {
    require_admin();
    if !has_msiscsi() {
        eprintln!("skipping iSCSI test: the MSiSCSI (iSCSI Initiator) service is not installed");
        return false;
    }
    true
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

/// An attached iSCSI volume; detached automatically on drop.
#[cfg(feature = "iscsi")]
struct IscsiAttach {
    spec: String,
    physical: String,
    attached: bool,
}

#[cfg(feature = "iscsi")]
impl IscsiAttach {
    fn attach(spec: &str, extra: &[&str]) -> Self {
        let mut args: Vec<&str> = vec!["attach"];
        args.extend_from_slice(extra);
        args.push(spec);
        let out = run(&args);
        assert!(
            out.status.success(),
            "attach {spec} failed: {}",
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
            physical.starts_with(r"\\.\"),
            "unexpected physical path: {physical:?}"
        );
        IscsiAttach {
            spec: spec.to_string(),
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
        let out = run(&["detach", &self.spec]);
        self.attached = false;
        out
    }

    fn detach_by(mut self, target: &str) -> Output {
        let out = run(&["detach", target]);
        self.attached = false;
        out
    }
}

#[cfg(feature = "iscsi")]
impl Drop for IscsiAttach {
    fn drop(&mut self) {
        if self.attached {
            let _ = run(&["detach", &self.spec]);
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

#[cfg(feature = "iscsi")]
fn files_equal_prefix(a: &Path, b: &Path, len: u64) -> bool {
    let mut fa = File::open(a).unwrap();
    let mut fb = File::open(b).unwrap();
    let mut ba = vec![0u8; 1024 * 1024];
    let mut bb = vec![0u8; 1024 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let n = remaining.min(ba.len() as u64) as usize;
        fa.read_exact(&mut ba[..n]).unwrap();
        fb.read_exact(&mut bb[..n]).unwrap();
        if ba[..n] != bb[..n] {
            return false;
        }
        remaining -= n as u64;
    }
    true
}

#[cfg(feature = "iscsi")]
fn format_disk_fat32(number: &str) -> char {
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; \
         Initialize-Disk -Number {number} -PartitionStyle MBR -Confirm:$false | Out-Null; \
         $p = New-Partition -DiskNumber {number} -UseMaximumSize -AssignDriveLetter; \
         Format-Volume -DriveLetter $p.DriveLetter -FileSystem FAT32 -NewFileSystemLabel BUSETEST -Confirm:$false -Force | Out-Null; \
         Write-Output ([string]$p.DriveLetter)"
    );
    let out = ps(&script);
    assert!(
        out.status.success(),
        "format FAT32 on disk {number} failed: {} {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    let letter = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.len() == 1 && line.chars().all(|c| c.is_ascii_alphabetic()))
        .unwrap_or_else(|| panic!("format printed no drive letter: {text:?}"));
    letter.chars().next().unwrap()
}

#[cfg(feature = "iscsi")]
fn wait_drive_letter(number: &str) -> char {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let script = format!(
            "$p = Get-Partition -DiskNumber {number} -ErrorAction SilentlyContinue | \
             Where-Object {{ $_.DriveLetter }} | Select-Object -First 1; \
             if ($p) {{ Write-Output ([string]$p.DriveLetter) }}"
        );
        let out = ps(&script);
        if out.status.success() {
            let text = stdout(&out);
            if let Some(c) = text
                .lines()
                .rev()
                .map(str::trim)
                .find_map(|line| line.chars().next().filter(|c| c.is_ascii_alphabetic()))
            {
                return c;
            }
        }
        if Instant::now() >= deadline {
            panic!("partition on disk {number} never got a drive letter");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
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
    let dir = TempDir::new("bad");

    #[cfg(not(feature = "iscsi"))]
    {
        let out = run(&["attach", "mem:4M"]);
        assert!(!out.status.success(), "attach mem: should fail on Windows");
        assert!(
            stderr(&out).contains("VHD"),
            "unexpected error for mem: {}",
            stderr(&out)
        );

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
    }

    #[cfg(feature = "iscsi")]
    {
        // Raw images and mem: disks are valid iSCSI backends now; missing
        // files still fail during backend validation.
        let raw = dir.0.join("missing.raw");
        let out = run(&["attach", raw.to_str().unwrap()]);
        assert!(
            !out.status.success(),
            "attach missing raw image should fail"
        );
    }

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

#[cfg(feature = "iscsi")]
#[test]
#[ignore = "requires Administrator, MSiSCSI service and --features iscsi"]
fn windows_iscsi_mem_attach_write_read_detach_roundtrip() {
    if !require_iscsi() {
        return;
    }
    let att = IscsiAttach::attach("mem:16M", &[]);
    let number = att.disk_number();
    assert_eq!(disk_size(&number), Some(16 * 1024 * 1024));

    let data = pattern(0xAB, 8192);
    write_physical(&att.physical, 4096, &data).expect("write to attached iSCSI disk");
    assert_eq!(
        read_physical(&att.physical, 4096, data.len()).unwrap(),
        data,
        "readback through {} differs",
        att.physical
    );

    // Detach by physical drive path.
    let physical = att.physical.clone();
    let out = att.detach_by(&physical);
    assert!(out.status.success(), "detach failed: {}", stderr(&out));
    wait_disk_gone(&number);

    // Attach again and detach by backend spec.
    let att = IscsiAttach::attach("mem:16M", &[]);
    let number = att.disk_number();
    assert_eq!(disk_size(&number), Some(16 * 1024 * 1024));
    let out = att.detach();
    assert!(
        out.status.success(),
        "detach by spec failed: {}",
        stderr(&out)
    );
    wait_disk_gone(&number);
}

#[cfg(feature = "iscsi")]
#[test]
#[ignore = "requires Administrator, MSiSCSI service and --features iscsi"]
fn windows_iscsi_read_only_attach_rejects_writes() {
    if !require_iscsi() {
        return;
    }
    let att = IscsiAttach::attach("mem:8M", &["--read-only"]);
    let number = att.disk_number();
    assert_eq!(disk_size(&number), Some(8 * 1024 * 1024));
    assert_eq!(disk_is_read_only(&number), Some(true));
    assert_eq!(
        read_physical(&att.physical, 0, 4096).unwrap(),
        vec![0u8; 4096]
    );
    let err = write_physical(&att.physical, 0, &pattern(1, 4096))
        .expect_err("write to read-only iSCSI disk unexpectedly succeeded");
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

    // A later read-write attach must not inherit a stale per-disk read-only
    // flag from the read-only attachment above.
    let att = IscsiAttach::attach("mem:8M", &[]);
    let number = att.disk_number();
    assert_eq!(disk_is_read_only(&number), Some(false));
    let data = pattern(0x5A, 4096);
    write_physical(&att.physical, 0, &data).expect("write to read-write iSCSI disk");
    assert_eq!(read_physical(&att.physical, 0, data.len()).unwrap(), data);
    let out = att.detach();
    assert!(out.status.success(), "detach failed: {}", stderr(&out));
    wait_disk_gone(&number);
}

#[cfg(feature = "iscsi")]
#[test]
#[ignore = "requires Administrator, MSiSCSI service and --features iscsi"]
fn windows_iscsi_raid1_over_vhds_roundtrip() {
    if !require_iscsi() {
        return;
    }
    let dir = TempDir::new("iscsi-raid1");
    let a = create_vhd(&dir.0, "raid1-a.vhd", "64M");
    let b = create_vhd(&dir.0, "raid1-b.vhd", "64M");
    let spec = format!("raid1:(vhd:{}),(vhd:{})", a.display(), b.display());
    let data_len = 64 * 1024 * 1024u64;

    let att = IscsiAttach::attach(&spec, &[]);
    let number = att.disk_number();
    assert_eq!(disk_size(&number), Some(data_len));
    let drive = format_disk_fat32(&number);
    let file = format!("{drive}:\\hello.txt");
    fs::write(&file, b"hello raid1").unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "hello raid1");

    let out = att.detach();
    assert!(out.status.success(), "detach failed: {}", stderr(&out));
    wait_disk_gone(&number);
    assert!(
        files_equal_prefix(&a, &b, data_len),
        "RAID1 members differ after detach"
    );

    // Re-attach: the FAT32 filesystem and file persist, and edits are
    // mirrored to both members.
    let att = IscsiAttach::attach(&spec, &[]);
    let number = att.disk_number();
    assert_eq!(disk_size(&number), Some(data_len));
    let drive = wait_drive_letter(&number);
    let file = format!("{drive}:\\hello.txt");
    assert_eq!(fs::read_to_string(&file).unwrap(), "hello raid1");
    let mut f = OpenOptions::new().append(true).open(&file).unwrap();
    f.write_all(b"\nedited").unwrap();
    f.flush().unwrap();
    drop(f);
    assert_eq!(fs::read_to_string(&file).unwrap(), "hello raid1\nedited");

    let physical = att.physical.clone();
    let out = att.detach_by(&physical);
    assert!(
        out.status.success(),
        "second detach failed: {}",
        stderr(&out)
    );
    wait_disk_gone(&number);
    assert!(
        files_equal_prefix(&a, &b, data_len),
        "RAID1 members differ after second detach"
    );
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
