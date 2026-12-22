//! Container image format backends (VHD, VHDX, qcow2, VMDK) and their layering
//! with partition parsers. Tests that need to synthesize qemu images are
//! skipped when `qemu-img` is not installed.

use buse::backends::{BackendSpec, MemoryBackend};
use buse::formats;
use buse::vhd;
use buse::BlockDevice;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("buse-formats-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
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

fn qemu_img() -> bool {
    Command::new("qemu-img")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn qemu_create(path: &Path, format: &str, size: &str, extra: &[&str]) -> bool {
    let mut cmd = Command::new("qemu-img");
    cmd.arg("create").arg("-f").arg(format);
    for opt in extra {
        cmd.arg("-o").arg(opt);
    }
    cmd.arg(path).arg(size);
    cmd.output().is_ok_and(|o| o.status.success())
}

fn qemu_check(path: &Path) {
    let out = Command::new("qemu-img")
        .args(["check", &path.to_string_lossy()])
        .output()
        .unwrap();
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("does not support checks") {
            return;
        }
        panic!("qemu-img check failed for {}: {stderr}", path.display());
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn write_simple_gpt(dev: &dyn BlockDevice, sector_size: u64, part_start: u64, part_sectors: u64) {
    let total_lbas = dev.size() / sector_size;
    let entry_count = 128usize;
    let entry_size = 128usize;
    let entries_len = entry_count * entry_size;
    let entry_lbas = entries_len as u64 / sector_size;
    let last_usable = total_lbas - 2 - entry_lbas;

    let mut mbr = vec![0u8; sector_size as usize];
    mbr[446 + 4] = 0xEE;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&(total_lbas as u32 - 1).to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    dev.write_at(0, &mbr).unwrap();

    assert!(part_start >= 2 + entry_lbas && part_start + part_sectors - 1 <= last_usable);
    let mut entries = vec![0u8; entries_len];
    let e = &mut entries[0..entry_size];
    let linux = [
        0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d,
        0xe4,
    ];
    e[0..16].copy_from_slice(&linux);
    e[16..32].fill(0x11);
    e[32..40].copy_from_slice(&part_start.to_le_bytes());
    e[40..48].copy_from_slice(&(part_start + part_sectors - 1).to_le_bytes());
    for (j, u) in "data".encode_utf16().enumerate() {
        e[56 + j * 2..58 + j * 2].copy_from_slice(&u.to_le_bytes());
    }
    let entries_crc = crc32(&entries);
    dev.write_at(2 * sector_size, &entries).unwrap();

    let mut header = vec![0u8; sector_size as usize];
    header[0..8].copy_from_slice(b"EFI PART");
    header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    header[12..16].copy_from_slice(&92u32.to_le_bytes());
    header[24..32].copy_from_slice(&1u64.to_le_bytes());
    header[32..40].copy_from_slice(&(total_lbas - 1).to_le_bytes());
    header[40..48].copy_from_slice(&(2 + entry_lbas).to_le_bytes());
    header[48..56].copy_from_slice(&last_usable.to_le_bytes());
    header[56..72].copy_from_slice(&[0xAB; 16]);
    header[72..80].copy_from_slice(&2u64.to_le_bytes());
    header[80..84].copy_from_slice(&(entry_count as u32).to_le_bytes());
    header[84..88].copy_from_slice(&(entry_size as u32).to_le_bytes());
    header[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let mut for_crc = header[..92].to_vec();
    for_crc[16..20].fill(0);
    let header_crc = crc32(&for_crc);
    header[16..20].copy_from_slice(&header_crc.to_le_bytes());
    dev.write_at(sector_size, &header).unwrap();
}

fn exercise(dev: &dyn BlockDevice, size: u64) {
    let offsets = [0u64, 4096, size / 2, size - 8192];
    let mut model = vec![0u8; size as usize];
    for (i, &off) in offsets.iter().enumerate() {
        let data = pattern(0x100 + i as u64, 4096);
        dev.write_at(off, &data).unwrap();
        model[off as usize..off as usize + data.len()].copy_from_slice(&data);
        if off != 0 {
            // Overlap partial sector with the previous write to catch RMW bugs.
            let patch = pattern(0x900 + i as u64, 333);
            dev.write_at(off + 7, &patch).unwrap();
            model[off as usize + 7..off as usize + 7 + patch.len()].copy_from_slice(&patch);
        }
    }
    dev.flush().unwrap();
    let mut got = vec![0u8; size as usize];
    dev.read_at(0, &mut got).unwrap();
    if got != model {
        let at = got
            .iter()
            .zip(model.iter())
            .position(|(a, b)| a != b)
            .unwrap_or(0);
        panic!(
            "mismatch at offset {at}: got {:#x?} expected {:#x?}",
            &got[at..at + 16.min(got.len() - at)],
            &model[at..at + 16.min(model.len() - at)]
        );
    }
}

#[test]
fn fixed_vhd_backend_and_grammar() {
    let dir = temp_dir("fixed-vhd");
    let path = dir.join("disk.vhd");
    let disk_size = vhd::create_empty_fixed_vhd(&path, 128 * 1024).unwrap();
    assert_eq!(disk_size, 128 * 1024);

    let spec = BackendSpec::parse(&format!("vhd:{}", path.display())).unwrap();
    assert_eq!(spec.to_string(), format!("vhd:{}", path.display()));
    let dev = spec.open(false).unwrap();
    assert_eq!(dev.size(), 128 * 1024);
    let size = dev.size();
    exercise(&*dev, size);

    // Footer still intact and data is on the backing file.
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len() as u64, size + 512);
    assert_eq!(&bytes[size as usize..size as usize + 8], b"conectix");
    let mut direct = vec![0u8; 4096];
    std::fs::File::open(&path)
        .unwrap()
        .read_exact_at_compat(4096, &mut direct)
        .unwrap();
    let mut via = vec![0u8; 4096];
    dev.read_at(4096, &mut via).unwrap();
    assert_eq!(direct, via);

    // Read-only opens propagate.
    let ro = spec.open(true).unwrap();
    assert!(ro.read_only());
    assert!(ro.write_at(0, b"x").is_err());

    // open_auto detects fixed VHD through the footer cookie.
    let raw = Arc::new(MemoryBackend::from_bytes(bytes, false));
    let auto = formats::open_auto(raw).unwrap();
    assert_eq!(auto.size(), size);

    let _ = std::fs::remove_dir_all(&dir);
}

trait ReadAtCompat {
    fn read_exact_at_compat(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()>;
}

impl ReadAtCompat for std::fs::File {
    #[cfg(unix)]
    fn read_exact_at_compat(&self, mut offset: u64, mut buf: &mut [u8]) -> std::io::Result<()> {
        use std::os::unix::fs::FileExt;
        while !buf.is_empty() {
            let n = self.read_at(buf, offset)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "short read",
                ));
            }
            offset += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }
    #[cfg(windows)]
    fn read_exact_at_compat(&self, mut offset: u64, mut buf: &mut [u8]) -> std::io::Result<()> {
        use std::os::windows::fs::FileExt;
        while !buf.is_empty() {
            let n = self.seek_read(buf, offset)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "short read",
                ));
            }
            offset += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

#[test]
fn qemu_generated_formats_roundtrip_and_layering() {
    if !qemu_img() {
        eprintln!("skipping qemu format tests: qemu-img not installed");
        return;
    }
    let dir = temp_dir("qemu");
    let cases: [(&str, &str, &str, &[&str]); 5] = [
        ("q.qcow2", "qcow2", "qcow2", &[]),
        ("v.vmdk", "vmdk", "vmdk", &[]),
        ("d.vhd", "vpc", "vhd", &["subformat=dynamic"]),
        ("f.vhd", "vpc", "vhd", &["subformat=fixed"]),
        ("x.vhdx", "vhdx", "vhdx", &[]),
    ];
    for (file, qemu_format, driver, opts) in cases {
        let path = dir.join(file);
        assert!(
            qemu_create(&path, qemu_format, "4M", opts),
            "failed to create {file}"
        );
        let spec = format!("{driver}:{}", path.display());
        let parsed = BackendSpec::parse(&spec).unwrap();
        let dev = parsed.open(false).unwrap_or_else(|e| panic!("{spec}: {e}"));
        assert!(!dev.read_only());
        let size = dev.size();
        assert!(size >= 4 * 1024 * 1024 - 8192, "{file} size {size}");
        exercise(&*dev, size);
        qemu_check(&path);

        // open_auto detects the same format.
        let raw = Arc::new(buse::backends::FileBackend::open(&path, false).unwrap());
        let auto = formats::open_auto(raw).unwrap();
        assert_eq!(auto.size(), size);

        // Re-open after close sees persisted data.
        let reopened = BackendSpec::parse(&spec).unwrap().open(true).unwrap();
        assert_eq!(reopened.size(), size);
        let mut first = [0u8; 16];
        reopened.read_at(0, &mut first).unwrap();
        assert_eq!(&first, &pattern(0x100, 16)[..]);
    }

    // Layering: GPT inside a qcow2 virtual disk, sliced through gpt@1.
    let layered = dir.join("layered.qcow2");
    assert!(qemu_create(&layered, "qcow2", "4M", &[]));
    let disk = BackendSpec::parse(&format!("qcow2:{}", layered.display()))
        .unwrap()
        .open(false)
        .unwrap();
    write_simple_gpt(&*disk, 512, 512, 2048);
    let part = BackendSpec::parse(&format!("gpt@1:(qcow2:{})", layered.display()))
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(part.size(), 2048 * 512);
    let payload = pattern(0xFEED, 8192);
    part.write_at(1024, &payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    part.read_at(1024, &mut got).unwrap();
    assert_eq!(got, payload);
    // The write landed inside the virtual disk at partition start + offset.
    // (Re-open the outer image so its cached view sees the grown file.)
    let disk = BackendSpec::parse(&format!("qcow2:{}", layered.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let mut raw = vec![0u8; payload.len()];
    disk.read_at(512 * 512 + 1024, &mut raw).unwrap();
    assert_eq!(raw, payload);
    qemu_check(&layered);

    // `buse parts` works through an image format wrapper.
    let out = Command::new(env!("CARGO_BIN_EXE_buse"))
        .args(["parts", &format!("qcow2:{}", layered.display())])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("scheme: gpt"), "{stdout}");
    assert!(stdout.contains("name=data"), "{stdout}");

    // QCOW2 backing chain: inherit data from a relative backing file, COW on
    // partial write, and leave the backing file unchanged.
    let base = dir.join("base.qcow2");
    assert!(qemu_create(&base, "qcow2", "1M", &[]));
    let base_dev = BackendSpec::parse(&format!("qcow2:{}", base.display()))
        .unwrap()
        .open(false)
        .unwrap();
    let base_data = pattern(0xBEEF, 8192);
    base_dev.write_at(0, &base_data).unwrap();
    base_dev.flush().unwrap();
    drop(base_dev);

    let overlay = dir.join("overlay.qcow2");
    let out = Command::new("qemu-img")
        .current_dir(&dir)
        .args([
            "create",
            "-f",
            "qcow2",
            "-b",
            "base.qcow2",
            "-F",
            "qcow2",
            "overlay.qcow2",
            "1M",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "qemu-img overlay failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let overlay_dev = BackendSpec::parse(&format!("qcow2:{}", overlay.display()))
        .unwrap()
        .open(false)
        .unwrap();
    let mut inherited = vec![0u8; base_data.len()];
    overlay_dev.read_at(0, &mut inherited).unwrap();
    assert_eq!(inherited, base_data, "overlay did not inherit backing data");

    let patch = pattern(0xCAFE, 333);
    overlay_dev.write_at(1000, &patch).unwrap();
    let mut cluster = vec![0u8; base_data.len()];
    overlay_dev.read_at(0, &mut cluster).unwrap();
    assert_eq!(&cluster[..1000], &base_data[..1000]);
    assert_eq!(&cluster[1000..1333], &patch[..]);
    assert_eq!(&cluster[1333..], &base_data[1333..]);
    assert_eq!(overlay_dev.size(), base_data.len() as u64 * 128);
    drop(overlay_dev);
    qemu_check(&overlay);

    let base_again = BackendSpec::parse(&format!("qcow2:{}", base.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let mut base_got = vec![0u8; base_data.len()];
    base_again.read_at(0, &mut base_got).unwrap();
    assert_eq!(base_got, base_data, "backing file was modified");

    let _ = std::fs::remove_dir_all(&dir);
}
