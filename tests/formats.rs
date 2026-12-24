//! Container image format backends (VHD, VHDX, qcow2, VMDK) and their layering
//! with partition parsers. Tests that need to synthesize qemu images are
//! skipped when `qemu-img` is not installed.

use buse::backends::{BackendSpec, MemoryBackend};
use buse::formats;
use buse::vhd;
use buse::BlockDevice;
use std::io::{Read, Seek, SeekFrom, Write};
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

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

fn patch_vhdx_differencing(child: &Path, parent_name: &str) {
    let file_parameters = [
        0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7,
        0x6b,
    ];
    let bat_guid = [
        0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a,
        0x08,
    ];
    let metadata_guid = [
        0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88,
        0x6e,
    ];
    let parent_guid = [
        0x2d, 0x5f, 0xd3, 0xa8, 0x0b, 0xb3, 0x4d, 0x45, 0xab, 0xf7, 0xd3, 0xd8, 0x48, 0x34, 0xab,
        0x0c,
    ];
    let locator_type = [
        0xb7, 0xef, 0x4a, 0xb0, 0x9e, 0xd1, 0x81, 0x4a, 0xb7, 0x89, 0x25, 0xb8, 0xe9, 0x44, 0x59,
        0x13,
    ];
    let mut table = [0u8; 64 * 1024];
    file_read_at(child, 192 * 1024, &mut table);
    let count = u32::from_le_bytes(table[8..12].try_into().unwrap()) as usize;
    let mut bat_offset = 0u64;
    let mut md_offset = 0u64;
    let mut md_len = 0usize;
    for i in 0..count {
        let entry = &table[16 + i * 32..48 + i * 32];
        let off = u64::from_le_bytes(entry[16..24].try_into().unwrap());
        let len = u32::from_le_bytes(entry[24..28].try_into().unwrap()) as usize;
        if entry[0..16] == bat_guid {
            bat_offset = off;
        } else if entry[0..16] == metadata_guid {
            md_offset = off;
            md_len = len;
        }
    }
    assert_ne!(bat_offset, 0);
    assert!(md_len >= 64 * 1024);
    let mut md = vec![0u8; md_len];
    file_read_at(child, md_offset, &mut md);
    assert_eq!(&md[0..8], b"metadata");
    let n = u16::from_le_bytes(md[10..12].try_into().unwrap()) as usize;
    let mut file_params_offset = None;
    let mut free = 64 * 1024usize;
    for i in 0..n {
        let entry = &md[32 + i * 32..64 + i * 32];
        let off = u32::from_le_bytes(entry[16..20].try_into().unwrap()) as usize;
        let len = u32::from_le_bytes(entry[20..24].try_into().unwrap()) as usize;
        if entry[0..16] == file_parameters {
            file_params_offset = Some(off);
        }
        free = free.max((off + len + 7) & !7);
    }
    let fp = file_params_offset.unwrap();
    let flags = u32::from_le_bytes(md[fp + 4..fp + 8].try_into().unwrap()) | 2;
    md[fp + 4..fp + 8].copy_from_slice(&flags.to_le_bytes());

    let key = utf16le("relative_path");
    let value = utf16le(parent_name);
    let key_off = 32u32;
    let val_off = 32 + key.len() as u32;
    let mut blob = vec![0u8; 32 + key.len() + value.len()];
    blob[0..16].copy_from_slice(&locator_type);
    blob[18..20].copy_from_slice(&1u16.to_le_bytes());
    blob[20..24].copy_from_slice(&key_off.to_le_bytes());
    blob[24..28].copy_from_slice(&val_off.to_le_bytes());
    blob[28..30].copy_from_slice(&(key.len() as u16).to_le_bytes());
    blob[30..32].copy_from_slice(&(value.len() as u16).to_le_bytes());
    blob[32..32 + key.len()].copy_from_slice(&key);
    blob[32 + key.len()..].copy_from_slice(&value);
    md[free..free + blob.len()].copy_from_slice(&blob);
    let e = &mut md[32 + n * 32..64 + n * 32];
    e.fill(0);
    e[0..16].copy_from_slice(&parent_guid);
    e[16..20].copy_from_slice(&(free as u32).to_le_bytes());
    e[20..24].copy_from_slice(&(blob.len() as u32).to_le_bytes());
    e[24..28].copy_from_slice(&6u32.to_le_bytes());
    md[10..12].copy_from_slice(&((n + 1) as u16).to_le_bytes());
    file_write_at(child, md_offset, &md);
    // Leave the single payload block NOT_PRESENT so reads fall back to parent.
    file_write_at(child, bat_offset, &0u64.to_le_bytes());
}

#[test]
fn vhdx_differencing_parent_chain() {
    if !qemu_img() {
        eprintln!("skipping vhdx differencing test: qemu-img not installed");
        return;
    }
    let dir = temp_dir("vhdx-diff");
    let parent = dir.join("parent.vhdx");
    assert!(qemu_create(&parent, "vhdx", "4M", &[]));
    let size = 4 * 1024 * 1024usize;
    let base = pattern(0x71D1, size);
    let parent_dev = BackendSpec::parse(&format!("vhdx:{}", parent.display()))
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(parent_dev.size(), size as u64);
    parent_dev.write_at(0, &base).unwrap();
    parent_dev.flush().unwrap();
    drop(parent_dev);
    let parent_before = std::fs::read(&parent).unwrap();

    let child = dir.join("child.vhdx");
    assert!(qemu_create(&child, "vhdx", "4M", &[]));
    patch_vhdx_differencing(&child, "parent.vhdx");

    let child_dev = BackendSpec::parse(&format!("vhdx:{}", child.display()))
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(child_dev.size(), size as u64);
    let mut inherited = vec![0u8; size];
    child_dev.read_at(0, &mut inherited).unwrap();
    assert_eq!(inherited, base, "VHDX child did not inherit parent");

    let patch = pattern(0x7222, 70_000);
    child_dev.write_at(123_456, &patch).unwrap();
    child_dev.flush().unwrap();
    drop(child_dev);
    let mut expected = base.clone();
    expected[123_456..123_456 + patch.len()].copy_from_slice(&patch);
    let reopened = BackendSpec::parse(&format!("vhdx:{}", child.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let mut after = vec![0u8; size];
    reopened.read_at(0, &mut after).unwrap();
    assert_eq!(after, expected, "VHDX differencing write mismatch");
    assert_eq!(
        std::fs::read(&parent).unwrap(),
        parent_before,
        "VHDX parent was modified"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn qcow2_refcount_orders() {
    if !qemu_img() {
        eprintln!("skipping qcow2 refcount-order tests: qemu-img not installed");
        return;
    }
    let dir = temp_dir("qcow2-refcounts");
    for bits in [1u32, 2, 4, 8, 16, 32, 64] {
        let path = dir.join(format!("rc{bits}.qcow2"));
        let opt = format!("refcount_bits={bits}");
        assert!(
            qemu_create(&path, "qcow2", "4M", &[opt.as_str()]),
            "failed to create refcount_bits={bits} image"
        );
        let spec = format!("qcow2:{}", path.display());
        let dev = BackendSpec::parse(&spec).unwrap().open(false).unwrap();
        let size = dev.size();
        exercise(&*dev, size);
        drop(dev);
        qemu_check(&path);

        let reopened = BackendSpec::parse(&spec).unwrap().open(true).unwrap();
        let mut got = vec![0u8; 4096];
        reopened.read_at(0, &mut got).unwrap();
        assert_eq!(got, pattern(0x100, 4096), "refcount_bits={bits}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vmdk_vmfs_extent() {
    if !qemu_img() {
        eprintln!("skipping vmdk vmfs-extent test: qemu-img not installed");
        return;
    }
    let dir = temp_dir("vmdk-vmfs");
    let path = dir.join("vmfs.vmdk");
    assert!(qemu_create(
        &path,
        "vmdk",
        "4M",
        &["subformat=monolithicFlat"]
    ));
    let text = std::fs::read_to_string(&path).unwrap();
    let patched = text.replace(" FLAT ", " VMFS ");
    assert_ne!(patched, text, "descriptor had no FLAT extent");
    std::fs::write(&path, patched).unwrap();
    let dev = BackendSpec::parse(&format!("vmdk:{}", path.display()))
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(dev.size(), 4 * 1024 * 1024);
    exercise(&*dev, dev.size());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vmdk_descriptor_extents_flat_and_split() {
    if !qemu_img() {
        eprintln!("skipping vmdk descriptor tests: qemu-img not installed");
        return;
    }
    let dir = temp_dir("vmdk-extents");
    for subformat in [
        "monolithicFlat",
        "twoGbMaxExtentFlat",
        "twoGbMaxExtentSparse",
    ] {
        let path = dir.join(format!("{subformat}.vmdk"));
        let opt = format!("subformat={subformat}");
        assert!(
            qemu_create(&path, "vmdk", "4M", &[opt.as_str()]),
            "failed to create {subformat} vmdk"
        );
        let spec = format!("vmdk:{}", path.display());
        let parsed = BackendSpec::parse(&spec).unwrap();
        let dev = parsed.open(false).unwrap_or_else(|e| panic!("{spec}: {e}"));
        assert_eq!(dev.size(), 4 * 1024 * 1024, "{subformat}");
        let size = dev.size();
        exercise(&*dev, size);
        drop(dev);
        qemu_check(&path);

        let reopened = parsed.open(true).unwrap();
        let mut got = vec![0u8; 4096];
        reopened.read_at(0, &mut got).unwrap();
        assert_eq!(got, pattern(0x100, 4096), "{subformat}");

        // Auto-detection sees the descriptor text as VMDK.
        let raw = BackendSpec::parse(&format!("file:{}", path.display()))
            .unwrap()
            .open(true)
            .unwrap();
        let auto = formats::open_auto(raw).unwrap();
        let mut got = vec![0u8; 4096];
        auto.read_at(0, &mut got).unwrap();
        assert_eq!(got, pattern(0x100, 4096), "{subformat} auto-detect");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn file_read_at(path: &Path, offset: u64, buf: &mut [u8]) {
    let mut f = std::fs::File::open(path).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.read_exact(buf).unwrap();
}

fn file_write_at(path: &Path, offset: u64, buf: &[u8]) {
    let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(buf).unwrap();
}

#[test]
fn vhdx_partial_block_sector_bitmap() {
    if !qemu_img() {
        eprintln!("skipping vhdx partial-block test: qemu-img not installed");
        return;
    }
    let dir = temp_dir("vhdx-partial");
    let path = dir.join("partial.vhdx");
    assert!(qemu_create(&path, "vhdx", "4M", &[]));

    // Read the BAT region location from the primary region table.
    let mut region_table = [0u8; 64 * 1024];
    file_read_at(&path, 192 * 1024, &mut region_table);
    assert_eq!(&region_table[0..4], b"regi");
    let region_count = u32::from_le_bytes(region_table[8..12].try_into().unwrap()) as usize;
    let mut bat_offset = 0u64;
    for i in 0..region_count {
        let entry = &region_table[16 + i * 32..48 + i * 32];
        if entry[0..16]
            == [
                0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd,
                0x4a, 0x08,
            ]
        {
            bat_offset = u64::from_le_bytes(entry[16..24].try_into().unwrap());
        }
    }
    assert_ne!(bat_offset, 0);

    // Append a payload block (state 7) and a 1 MiB sector bitmap block (state 6).
    let file_len = std::fs::metadata(&path).unwrap().len();
    let payload_offset = file_len.div_ceil(1024 * 1024) * 1024 * 1024;
    let block_size = 8 * 1024 * 1024u64;
    let bitmap_offset = payload_offset + block_size;
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.set_len(bitmap_offset + 1024 * 1024).unwrap();
    let payload = pattern(0x5157, block_size as usize);
    file_write_at(&path, payload_offset, &payload);
    let mut bitmap = vec![0u8; 1024 * 1024];
    // Present sectors (LSB-first within each bitmap byte): 0, 10, 11 and 8191.
    for sec in [0usize, 10, 11, 8191] {
        bitmap[sec / 8] |= 1 << (sec % 8);
    }
    file_write_at(&path, bitmap_offset, &bitmap);
    file_write_at(&path, bat_offset, &(payload_offset | 7).to_le_bytes());
    let bitmap_entry = bat_offset + 512 * 8;
    file_write_at(&path, bitmap_entry, &(bitmap_offset | 6).to_le_bytes());

    let spec = format!("vhdx:{}", path.display());
    let dev = BackendSpec::parse(&spec).unwrap().open(false).unwrap();
    assert_eq!(dev.size(), 4 * 1024 * 1024);
    let mut got = vec![0u8; 4 * 1024 * 1024];
    dev.read_at(0, &mut got).unwrap();
    let mut expected = vec![0u8; got.len()];
    for sec in [0usize, 10, 11, 8191] {
        let start = sec * 512;
        expected[start..start + 512].copy_from_slice(&payload[start..start + 512]);
    }
    assert_eq!(got, expected);

    // Writing a partial block materializes any absent sectors as zeros.
    let patch = pattern(0x7777, 600);
    dev.write_at(10 * 512 + 100, &patch).unwrap();
    let mut after = vec![0u8; 4 * 1024 * 1024];
    dev.read_at(0, &mut after).unwrap();
    expected[10 * 512 + 100..10 * 512 + 700].copy_from_slice(&patch);
    assert_eq!(after, expected);

    // BAT payload entry is now fully present (state 6).
    let mut bat_entry = [0u8; 8];
    file_read_at(&path, bat_offset, &mut bat_entry);
    assert_eq!(u64::from_le_bytes(bat_entry) & 7, 6);

    let _ = std::fs::remove_dir_all(&dir);
}

fn vhd_checksum(bytes: &[u8], skip_at: usize, skip_len: usize) -> u32 {
    let mut sum = 0u32;
    for (i, &b) in bytes.iter().enumerate() {
        if i >= skip_at && i < skip_at + skip_len {
            continue;
        }
        sum = sum.wrapping_add(u32::from(b));
    }
    !sum
}

/// Build a minimal modern macOS bookmark blob (what a `Max ` VHD parent
/// locator carries) pointing at the absolute POSIX `path`.
fn build_bookmark_locator(path: &Path) -> Vec<u8> {
    fn push_item(data: &mut Vec<u8>, typecode: u32, body: &[u8]) -> u32 {
        // Bookmarks store item offsets relative to the 48-byte header; the
        // first item begins after the 4-byte first-TOC pointer at offset 48.
        let offset = (data.len() - 48) as u32;
        data.extend_from_slice(&(body.len() as u32).to_le_bytes());
        data.extend_from_slice(&typecode.to_le_bytes());
        data.extend_from_slice(body);
        offset
    }
    fn string_item(data: &mut Vec<u8>, text: &str) -> u32 {
        push_item(data, 0x0101, text.as_bytes())
    }
    let mut data = vec![0u8; 52];
    data[0..4].copy_from_slice(b"book");
    data[8..12].copy_from_slice(&0x1004_0000u32.to_le_bytes());
    data[12..16].copy_from_slice(&48u32.to_le_bytes());
    let components: Vec<&str> = path
        .to_str()
        .unwrap()
        .split('/')
        .filter(|component| !component.is_empty())
        .collect();
    let child_offsets: Vec<u32> = components
        .iter()
        .map(|component| string_item(&mut data, component))
        .collect();
    let array_body: Vec<u8> = child_offsets
        .iter()
        .flat_map(|offset| offset.to_le_bytes())
        .collect();
    let path_offset = push_item(&mut data, 0x0601, &array_body);
    let volume_path = string_item(&mut data, "/");
    let volume_url = string_item(&mut data, "file:///");
    let volume_root = push_item(&mut data, 0x0501, &[]);
    let mut entries = vec![
        (0x1004u32, path_offset),
        (0x2002, volume_path),
        (0x2005, volume_url),
        (0x2030, volume_root),
    ];
    entries.sort_by_key(|entry| entry.0);
    let toc_offset = (data.len() - 48) as u32;
    data[48..52].copy_from_slice(&toc_offset.to_le_bytes());
    data.extend_from_slice(&((entries.len() as u32 * 12 - 8).to_le_bytes()));
    data.extend_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (id, offset) in entries {
        data.extend_from_slice(&id.to_le_bytes());
        data.extend_from_slice(&offset.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
    }
    let len = data.len() as u32;
    data[4..8].copy_from_slice(&len.to_le_bytes());
    data
}

fn build_differencing_vhd(parent: &Path, child: &Path, size: u64) {
    let path_bytes: Vec<u8> = "parent.vhd"
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .collect();
    build_differencing_vhd_locator(parent, child, size, b"W2ru", &path_bytes, true);
}

fn build_differencing_vhd_locator(
    parent: &Path,
    child: &Path,
    size: u64,
    platform: &[u8; 4],
    payload: &[u8],
    include_parent_name: bool,
) {
    let parent_bytes = std::fs::read(parent).unwrap();
    let parent_footer = &parent_bytes[parent_bytes.len() - 512..];
    let mut buf = vec![0u8; 4096];
    // Dynamic header at offset 512.
    let hdr = &mut buf[512..1536];
    hdr[0..8].copy_from_slice(b"cxsparse");
    hdr[8..16].copy_from_slice(&u64::MAX.to_be_bytes());
    hdr[16..24].copy_from_slice(&1536u64.to_be_bytes());
    hdr[24..28].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    let blocks = size.div_ceil(2 * 1024 * 1024) as u32;
    hdr[28..32].copy_from_slice(&blocks.to_be_bytes());
    hdr[32..36].copy_from_slice(&(2 * 1024 * 1024u32).to_be_bytes());
    hdr[40..56].copy_from_slice(&parent_footer[68..84]);
    hdr[56..60].copy_from_slice(&parent_footer[24..28]);
    if include_parent_name {
        for (i, u) in "parent.vhd".encode_utf16().enumerate() {
            hdr[64 + i * 2..66 + i * 2].copy_from_slice(&u.to_be_bytes());
        }
    }
    hdr[576..580].copy_from_slice(platform);
    let data_space = payload.len().div_ceil(512).max(1);
    hdr[580..584].copy_from_slice(&(data_space as u32).to_be_bytes());
    hdr[584..588].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    hdr[592..600].copy_from_slice(&2048u64.to_be_bytes());
    let hdr_crc = vhd_checksum(hdr, 36, 4);
    hdr[36..40].copy_from_slice(&hdr_crc.to_be_bytes());
    // BAT: all blocks unallocated (read from parent).
    for i in 0..blocks as usize {
        buf[1536 + i * 4..1540 + i * 4].copy_from_slice(&u32::MAX.to_be_bytes());
    }
    buf[2048..2048 + payload.len()].copy_from_slice(payload);
    // Footer at end and copy at start.
    let mut footer = vec![0u8; 512];
    footer[0..8].copy_from_slice(b"conectix");
    footer[8..12].copy_from_slice(&2u32.to_be_bytes());
    footer[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    footer[16..24].copy_from_slice(&512u64.to_be_bytes());
    footer[28..32].copy_from_slice(b"test");
    footer[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    footer[36..40].copy_from_slice(b"Wi2k");
    footer[40..48].copy_from_slice(&size.to_be_bytes());
    footer[48..56].copy_from_slice(&size.to_be_bytes());
    footer[60..64].copy_from_slice(&4u32.to_be_bytes());
    footer[68..84].copy_from_slice(&[0x22; 16]);
    let crc = vhd_checksum(&footer, 64, 4);
    footer[64..68].copy_from_slice(&crc.to_be_bytes());
    buf[0..512].copy_from_slice(&footer);
    buf[3584..4096].copy_from_slice(&footer);
    std::fs::write(child, &buf).unwrap();
}

#[test]
fn vhd_macx_parent_locator() {
    if !qemu_img() {
        eprintln!("skipping vhd differencing test: qemu-img not installed");
        return;
    }
    let dir = temp_dir("vhd-macx");
    let parent = dir.join("parent one.vhd");
    assert!(qemu_create(&parent, "vpc", "4M", &["subformat=dynamic"]));
    let parent_abs = parent.canonicalize().unwrap();
    let parent_dev = BackendSpec::parse(&format!("vhd:{}", parent_abs.display()))
        .unwrap()
        .open(false)
        .unwrap();
    let parent_size = parent_dev.size();
    let base = pattern(0x4d41_4358, 4096);
    parent_dev.write_at(0, &base).unwrap();
    parent_dev.flush().unwrap();
    drop(parent_dev);
    let child = dir.join("child.vhd");
    let url = format!(
        "file://{}",
        parent_abs
            .to_str()
            .unwrap()
            .replace('%', "%25")
            .replace(' ', "%20")
    );
    build_differencing_vhd_locator(
        &parent_abs,
        &child,
        parent_size,
        b"MacX",
        url.as_bytes(),
        false,
    );
    let dev = BackendSpec::parse(&format!("vhd:{}", child.display()))
        .unwrap()
        .open(true)
        .unwrap();
    assert_eq!(dev.size(), parent_size);
    let mut got = vec![0u8; base.len()];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, base, "MacX parent locator was not resolved");

    // The `Max ` platform code carries a Mac alias/bookmark blob; a bookmark
    // generated by modern macOS resolves the same parent path.
    let child_max = dir.join("child-max.vhd");
    let bookmark = build_bookmark_locator(&parent_abs);
    build_differencing_vhd_locator(
        &parent_abs,
        &child_max,
        parent_size,
        b"Max ",
        &bookmark,
        false,
    );
    let dev = BackendSpec::parse(&format!("vhd:{}", child_max.display()))
        .unwrap()
        .open(true)
        .unwrap();
    assert_eq!(dev.size(), parent_size);
    let mut got = vec![0u8; base.len()];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, base, "Max parent locator was not resolved");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vhd_differencing_parent_chain() {
    if !qemu_img() {
        eprintln!("skipping vhd differencing test: qemu-img not installed");
        return;
    }
    let dir = temp_dir("vhd-diff");
    let parent = dir.join("parent.vhd");
    assert!(qemu_create(&parent, "vpc", "4M", &["subformat=dynamic"]));
    let parent_dev = BackendSpec::parse(&format!("vhd:{}", parent.display()))
        .unwrap()
        .open(false)
        .unwrap();
    let parent_size = parent_dev.size();
    assert!(parent_size > 4 * 1024 * 1024);
    let base = pattern(0xA1A1, parent_size as usize);
    parent_dev.write_at(0, &base).unwrap();
    parent_dev.flush().unwrap();
    drop(parent_dev);
    let parent_before = std::fs::read(&parent).unwrap();

    let child = dir.join("child.vhd");
    build_differencing_vhd(&parent, &child, parent_size);
    let dev = BackendSpec::parse(&format!("vhd:{}", child.display()))
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(dev.size(), parent_size);
    let mut got = vec![0u8; parent_size as usize];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, base);

    // Partial write allocates the block, inheriting parent data elsewhere.
    let patch = pattern(0xC0C0, 1000);
    dev.write_at(70_000, &patch).unwrap();
    let mut after = vec![0u8; parent_size as usize];
    dev.read_at(0, &mut after).unwrap();
    let mut expected = base.clone();
    expected[70_000..71_000].copy_from_slice(&patch);
    assert_eq!(after, expected);
    dev.flush().unwrap();
    drop(dev);

    assert_eq!(
        std::fs::read(&parent).unwrap(),
        parent_before,
        "parent image was modified"
    );
    let reopened = BackendSpec::parse(&format!("vhd:{}", child.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let mut persisted = vec![0u8; 1000];
    reopened.read_at(70_000, &mut persisted).unwrap();
    assert_eq!(persisted, patch);

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "crypto")]
#[test]
fn qcow2_internal_aes_encryption() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/qcow2-aes.qcow2");
    let fixture_str = fixture.display().to_string();
    let spec = format!("qcow2@key:\"utf8:buse-test-key\":file:{fixture_str}");
    let parsed = BackendSpec::parse(&spec).unwrap();
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    let dev = parsed.open(true).unwrap();
    assert_eq!(dev.size(), 1024 * 1024);
    let mut sector = vec![0u8; 512];
    dev.read_at(0, &mut sector).unwrap();
    assert!(sector.iter().all(|&b| b == 0x41));
    let mut mid = vec![0u8; 1024];
    dev.read_at(4096, &mut mid).unwrap();
    assert!(mid.iter().all(|&b| b == 0x42));
    dev.read_at(65536, &mut sector).unwrap();
    assert!(sector.iter().all(|&b| b == 0x43));
    // The rest of the allocated cluster is encrypted zero plaintext.
    dev.read_at(65536 + 512, &mut sector).unwrap();
    assert!(sector.iter().all(|&b| b == 0));
    dev.read_at(1048064, &mut sector).unwrap();
    assert!(sector.iter().all(|&b| b == 0x44));
    dev.read_at(262144, &mut sector).unwrap();
    assert!(sector.iter().all(|&b| b == 0), "unallocated zero");

    // A plain qcow2 spec must explain that a key is required.
    let missing = BackendSpec::parse(&format!("qcow2:file:{fixture_str}"))
        .unwrap()
        .open(true);
    assert!(missing.is_err());

    // Writable path on a copy: partial sector write into an existing cluster,
    // a write into an unallocated cluster (which must stay zero outside the
    // written bytes), and persistence across reopen.
    let dir = temp_dir("qcow2-aes");
    let copy = dir.join("enc.qcow2");
    std::fs::copy(&fixture, &copy).unwrap();
    let copy_spec = format!("qcow2@key:\"utf8:buse-test-key\":file:{}", copy.display());
    let parsed = BackendSpec::parse(&copy_spec).unwrap();
    let rw = parsed.open(false).unwrap();
    let patch = pattern(0x51, 600);
    rw.write_at(4096 + 300, &patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    rw.read_at(4096 + 300, &mut got).unwrap();
    assert_eq!(got, patch);
    // Bytes before and after the patch in the same sectors are preserved.
    let mut before = vec![0u8; 300];
    rw.read_at(4096, &mut before).unwrap();
    assert!(before.iter().all(|&b| b == 0x42));
    let mut after = vec![0u8; 1024 - 300 - 600];
    rw.read_at(4096 + 900, &mut after).unwrap();
    assert!(after.iter().all(|&b| b == 0x42));

    let small = vec![0x55u8; 100];
    rw.write_at(262144 + 1000, &small).unwrap();
    drop(rw);
    let reopened = BackendSpec::parse(&copy_spec).unwrap().open(true).unwrap();
    let mut sector = vec![0u8; 512];
    reopened.read_at(262144, &mut sector).unwrap();
    assert!(sector.iter().all(|&b| b == 0));
    let mut got = vec![0u8; 100];
    reopened.read_at(262144 + 1000, &mut got).unwrap();
    assert_eq!(got, small);
    let mut cluster = vec![0u8; 512];
    reopened.read_at(262144 + 2048, &mut cluster).unwrap();
    assert!(cluster.iter().all(|&b| b == 0));
    drop(reopened);

    // If qemu-io is available, let QEMU decrypt and verify what we wrote.
    if qemu_img() {
        let image_opts = format!(
            "driver=qcow2,file.driver=file,file.filename={},encrypt.format=aes,encrypt.key-secret=sec0",
            copy.display()
        );
        for check in ["read -P 0x55 263144 100", "read -P 0x00 262144 1000"] {
            let out = Command::new("qemu-io")
                .args([
                    "--object",
                    "secret,id=sec0,data=buse-test-key",
                    "--image-opts",
                    "-c",
                    check,
                    &image_opts,
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "qemu-io {check} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn qcow2_internal_snapshot_selection() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/qcow2-snapshot.qcow2");
    let size = 256 * 1024usize;
    let base: Vec<u8> = (0..size)
        .map(|i| ((i * 37 + (i >> 8) * 11 + 0x5a) & 0xff) as u8)
        .collect();

    // The active image was overwritten after creating snapshot "s1" (id 1).
    for spec in [
        format!("qcow2:{}", fixture.display()),
        format!("qcow2@s1:{}", fixture.display()),
        format!("qcow2@1:{}", fixture.display()),
    ] {
        let parsed = BackendSpec::parse(&spec).unwrap();
        assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
        let dev = parsed.open(false).unwrap();
        assert_eq!(dev.size(), size as u64);
        let mut got = vec![0u8; size];
        dev.read_at(0, &mut got).unwrap();
        if spec.starts_with("qcow2@") {
            assert!(dev.read_only(), "{spec}");
            assert_eq!(got, base, "{spec}");
            assert!(matches!(dev.write_at(0, b"x"), Err(buse::Error::ReadOnly)));
        } else {
            assert!(!dev.read_only());
            assert!(got.iter().all(|&b| b == 0xEE), "active image overwritten");
        }
    }

    let missing = BackendSpec::parse(&format!("qcow2@nope:{}", fixture.display()))
        .unwrap()
        .open(true);
    assert!(missing.is_err());
}

#[test]
fn qcow2_compressed_clusters_and_snapshots() {
    if !qemu_img() {
        eprintln!("skipping qcow2 compressed/snapshot tests: qemu-img not installed");
        return;
    }
    let dir = temp_dir("qcow2-compressed");
    let size = 2 * 1024 * 1024usize;
    let raw_data = pattern(0xC011, size);
    let raw_path = dir.join("raw.bin");
    std::fs::write(&raw_path, &raw_data).unwrap();
    let comp = dir.join("comp.qcow2");
    let out = Command::new("qemu-img")
        .args(["convert", "-f", "raw", "-O", "qcow2", "-c"])
        .arg(&raw_path)
        .arg(&comp)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "qemu-img convert -c failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dev = BackendSpec::parse(&format!("qcow2:{}", comp.display()))
        .unwrap()
        .open(false)
        .unwrap();
    let mut got = vec![0u8; size];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, raw_data, "compressed read mismatch");

    // Writing to a compressed image replaces the compressed cluster with a
    // standard COW cluster while keeping the rest intact.
    let patch = pattern(0xD00D, 150_000);
    dev.write_at(40_000, &patch).unwrap();
    dev.flush().unwrap();
    drop(dev);
    qemu_check(&comp);
    let mut expected = raw_data.clone();
    expected[40_000..190_000].copy_from_slice(&patch);
    let reopened = BackendSpec::parse(&format!("qcow2:{}", comp.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let mut after = vec![0u8; size];
    reopened.read_at(0, &mut after).unwrap();
    assert_eq!(after, expected, "compressed COW mismatch");

    // Internal snapshot: active reads see new writes, snapshot is preserved
    // and can be restored by qemu-img after buse writes.
    let snap = dir.join("snap.qcow2");
    assert!(qemu_create(&snap, "qcow2", "2M", &[]));
    let base = pattern(0x5A5A, size);
    let dev = BackendSpec::parse(&format!("qcow2:{}", snap.display()))
        .unwrap()
        .open(false)
        .unwrap();
    dev.write_at(0, &base).unwrap();
    dev.flush().unwrap();
    drop(dev);
    let out = Command::new("qemu-img")
        .args(["snapshot", "-c", "snap1", &snap.to_string_lossy()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "snapshot create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dev = BackendSpec::parse(&format!("qcow2:{}", snap.display()))
        .unwrap()
        .open(false)
        .unwrap();
    let patch = pattern(0x9999, 70_000);
    dev.write_at(123_456, &patch).unwrap();
    // Also allocate a previously unallocated cluster in a new L2 table.
    let tail = pattern(0x8888, 4096);
    dev.write_at((size - 4096) as u64, &tail).unwrap();
    dev.flush().unwrap();
    drop(dev);
    qemu_check(&snap);

    let mut expected = base.clone();
    expected[123_456..193_456].copy_from_slice(&patch);
    expected[size - 4096..].copy_from_slice(&tail);
    let dev = BackendSpec::parse(&format!("qcow2:{}", snap.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let mut got = vec![0u8; size];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected, "active image after snapshot write");
    drop(dev);

    let out = Command::new("qemu-img")
        .args(["snapshot", "-a", "snap1", &snap.to_string_lossy()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "snapshot apply failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    qemu_check(&snap);
    let dev = BackendSpec::parse(&format!("qcow2:{}", snap.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let mut got = vec![0u8; size];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, base, "snapshot content was modified");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn qcow2_external_data_file() {
    if !qemu_img() {
        eprintln!("skipping qcow2 external-data-file test: qemu-img not installed");
        return;
    }
    let dir = temp_dir("qcow2-extdata");
    let out = Command::new("qemu-img")
        .current_dir(&dir)
        .args([
            "create",
            "-f",
            "qcow2",
            "-o",
            "data_file=ext.raw",
            "ext.qcow2",
            "2M",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "qemu-img create data_file failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let img = dir.join("ext.qcow2");
    let dev = BackendSpec::parse(&format!("qcow2:{}", img.display()))
        .unwrap()
        .open(false)
        .unwrap();
    let size = 2 * 1024 * 1024usize;
    assert_eq!(dev.size(), size as u64);
    let mut model = vec![0u8; size];
    // Write cluster 0 (external offset 0), a middle cluster, and tail data.
    for (off, len, seed) in [
        (0usize, 5000usize, 0xE1),
        (70_000, 300_000, 0xE2),
        (size - 4096, 4096, 0xE3),
    ] {
        let data = pattern(seed, len);
        dev.write_at(off as u64, &data).unwrap();
        model[off..off + len].copy_from_slice(&data);
    }
    // Partial-sector overwrite in a fresh cluster.
    let patch = pattern(0xE4, 333);
    dev.write_at(600_000, &patch).unwrap();
    model[600_000..600_333].copy_from_slice(&patch);
    dev.flush().unwrap();
    drop(dev);

    let mut got = vec![0u8; size];
    let reopened = BackendSpec::parse(&format!("qcow2:{}", img.display()))
        .unwrap()
        .open(true)
        .unwrap();
    reopened.read_at(0, &mut got).unwrap();
    assert_eq!(got, model);

    let out = Command::new("qemu-img")
        .current_dir(&dir)
        .args(["check", &img.to_string_lossy()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "qemu-img check failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // Guest data really lives in the external raw file.
    let ext = std::fs::read(dir.join("ext.raw")).unwrap();
    assert_eq!(&ext[..5000], &model[..5000]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vmdk_stream_optimized_and_differencing() {
    if !qemu_img() {
        eprintln!("skipping vmdk stream/differencing test: qemu-img not installed");
        return;
    }
    let dir = temp_dir("vmdk-stream-diff");
    let size = 4 * 1024 * 1024usize;
    let raw = pattern(0x51A1, size);
    let raw_path = dir.join("raw.bin");
    std::fs::write(&raw_path, &raw).unwrap();
    let stream = dir.join("stream.vmdk");
    let out = Command::new("qemu-img")
        .args([
            "convert",
            "-f",
            "raw",
            "-O",
            "vmdk",
            "-o",
            "subformat=streamOptimized",
        ])
        .arg(&raw_path)
        .arg(&stream)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "qemu-img streamOptimized convert failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dev = BackendSpec::parse(&format!("vmdk:{}", stream.display()))
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(dev.size(), size as u64);
    assert!(dev.read_only());
    let mut got = vec![0u8; size];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, raw, "streamOptimized read mismatch");
    assert!(dev.write_at(0, b"x").is_err());
    drop(dev);
    let raw_auto = BackendSpec::parse(&format!("file:{}", stream.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let auto = formats::open_auto(raw_auto).unwrap();
    let mut got = vec![0u8; size];
    auto.read_at(0, &mut got).unwrap();
    assert_eq!(got, raw, "streamOptimized auto-detect mismatch");

    // Differencing child with embedded descriptor and parentFileNameHint.
    let parent = dir.join("parent.vmdk");
    assert!(qemu_create(&parent, "vmdk", "4M", &[]));
    let base = pattern(0xD1FF, size);
    let parent_dev = BackendSpec::parse(&format!("vmdk:{}", parent.display()))
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(parent_dev.size(), size as u64);
    parent_dev.write_at(0, &base).unwrap();
    parent_dev.flush().unwrap();
    drop(parent_dev);
    let parent_before = std::fs::read(&parent).unwrap();

    let child = dir.join("child.vmdk");
    let out = Command::new("qemu-img")
        .current_dir(&dir)
        .args([
            "create",
            "-f",
            "vmdk",
            "-b",
            "parent.vmdk",
            "-F",
            "vmdk",
            "child.vmdk",
            "4M",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "qemu-img differencing vmdk failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let child_dev = BackendSpec::parse(&format!("vmdk:{}", child.display()))
        .unwrap()
        .open(false)
        .unwrap();
    let mut inherited = vec![0u8; size];
    child_dev.read_at(0, &mut inherited).unwrap();
    assert_eq!(inherited, base, "differencing child did not inherit parent");

    let patch = pattern(0xC1D, 70_000);
    child_dev.write_at(123_456, &patch).unwrap();
    child_dev.flush().unwrap();
    drop(child_dev);
    let mut expected = base.clone();
    expected[123_456..123_456 + patch.len()].copy_from_slice(&patch);
    let reopened = BackendSpec::parse(&format!("vmdk:{}", child.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let mut after = vec![0u8; size];
    reopened.read_at(0, &mut after).unwrap();
    assert_eq!(after, expected, "differencing child write mismatch");
    assert_eq!(
        std::fs::read(&parent).unwrap(),
        parent_before,
        "VMDK parent was modified"
    );

    let _ = std::fs::remove_dir_all(&dir);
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

#[cfg(feature = "crypto")]
#[test]
fn qcow2_internal_luks_encryption() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/qcow2-luks.qcow2");
    let spec = format!("qcow2@key:\"utf8:luks-pass\":file:{}", fixture.display());
    let parsed = BackendSpec::parse(&spec).unwrap();
    let dev = parsed.open(true).unwrap();
    assert_eq!(dev.size(), 1024 * 1024);
    let mut sector = vec![0u8; 512];
    dev.read_at(0, &mut sector).unwrap();
    assert!(sector.iter().all(|&b| b == 0x51));
    let mut mid = vec![0u8; 1024];
    dev.read_at(4096, &mut mid).unwrap();
    assert!(mid.iter().all(|&b| b == 0x52));
    dev.read_at(65536, &mut sector).unwrap();
    assert!(sector.iter().all(|&b| b == 0x53));
    dev.read_at(1048064, &mut sector).unwrap();
    assert!(sector.iter().all(|&b| b == 0x54));
    dev.read_at(262144, &mut sector).unwrap();
    assert!(sector.iter().all(|&b| b == 0));
    assert!(BackendSpec::parse(&format!(
        "qcow2@key:\"utf8:wrong\":file:{}",
        fixture.display()
    ))
    .unwrap()
    .open(true)
    .is_err());
    let missing = BackendSpec::parse(&format!("qcow2:file:{}", fixture.display()))
        .unwrap()
        .open(true);
    assert!(missing.is_err());

    let dir = temp_dir("qcow2-luks");
    let copy = dir.join("enc.qcow2");
    std::fs::copy(&fixture, &copy).unwrap();
    let copy_spec = format!("qcow2@key:\"utf8:luks-pass\":file:{}", copy.display());
    let parsed = BackendSpec::parse(&copy_spec).unwrap();
    let rw = parsed.open(false).unwrap();
    let patch = vec![0x5Au8; 100];
    rw.write_at(262144 + 1000, &patch).unwrap();
    rw.write_at(4096 + 300, &pattern(0x77, 600)).unwrap();
    drop(rw);
    let reopened = BackendSpec::parse(&copy_spec).unwrap().open(true).unwrap();
    let mut got = vec![0u8; 100];
    reopened.read_at(262144 + 1000, &mut got).unwrap();
    assert_eq!(got, patch);
    let mut cluster = vec![0u8; 512];
    reopened.read_at(262144, &mut cluster).unwrap();
    assert!(cluster.iter().all(|&b| b == 0));
    let mut got = vec![0u8; 600];
    reopened.read_at(4096 + 300, &mut got).unwrap();
    assert_eq!(got, pattern(0x77, 600));
    drop(reopened);
    if qemu_img() {
        let image_opts = format!(
            "driver=qcow2,file.driver=file,file.filename={},encrypt.format=luks,encrypt.key-secret=sec0",
            copy.display()
        );
        for check in ["read -P 0x5a 263144 100", "read -P 0x00 262144 1000"] {
            let out = Command::new("qemu-io")
                .args([
                    "--object",
                    "secret,id=sec0,data=luks-pass",
                    "--image-opts",
                    "-c",
                    check,
                    &image_opts,
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "qemu-io {check} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vhdx_log_replay_read_only_and_writable() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vhdx-log-dirty.img");
    let original = std::fs::read(&fixture).unwrap();
    let expected: Vec<u8> = (0..4096).map(|i| (i & 0xff) as u8).collect();

    let ro = BackendSpec::parse(&format!("vhdx:file:{}", fixture.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let mut got = vec![0u8; 4096];
    ro.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);
    let mut zero = vec![0xFFu8; 512];
    ro.read_at(8192, &mut zero).unwrap();
    assert!(zero.iter().all(|&b| b == 0));
    drop(ro);
    // Read-only open must not modify a single byte of the image.
    assert_eq!(std::fs::read(&fixture).unwrap(), original);

    let dir = temp_dir("vhdx-log");
    let copy = dir.join("dirty.vhdx");
    std::fs::copy(&fixture, &copy).unwrap();
    let rw = BackendSpec::parse(&format!("vhdx:file:{}", copy.display()))
        .unwrap()
        .open(false)
        .unwrap();
    let mut got = vec![0u8; 4096];
    rw.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);
    let mut zero = vec![0xFFu8; 512];
    rw.read_at(8192, &mut zero).unwrap();
    assert!(zero.iter().all(|&b| b == 0));
    drop(rw);
    let replayed = std::fs::read(&copy).unwrap();
    assert_eq!(&replayed[0x800000..0x801000], expected.as_slice());
    assert!(replayed[0x802000..0x803000].iter().all(|&b| b == 0));
    // Log GUID cleared in both headers.
    assert!(replayed[64 * 1024 + 48..64 * 1024 + 64]
        .iter()
        .all(|&b| b == 0));
    assert!(replayed[128 * 1024 + 48..128 * 1024 + 64]
        .iter()
        .all(|&b| b == 0));
    // Reopen read-only after replay: no active log remains.
    let reopened = BackendSpec::parse(&format!("vhdx:file:{}", copy.display()))
        .unwrap()
        .open(true)
        .unwrap();
    let mut got = vec![0u8; 4096];
    reopened.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vmdk_sesparse_extent_read_only() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sesparse.vmdk");
    let before = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sesparse-extent.vmdk"),
    )
    .unwrap();
    let dev = BackendSpec::parse(&format!("vmdk:file:{}", path.display()))
        .unwrap()
        .open(false)
        .unwrap();
    assert!(dev.read_only());
    assert_eq!(dev.size(), 1024 * 1024);
    let mut grain = vec![0u8; 4096];
    dev.read_at(0, &mut grain).unwrap();
    let g0: Vec<u8> = (0..4096).map(|i| ((i * 13 + 7) & 0xff) as u8).collect();
    assert_eq!(grain, g0);
    dev.read_at(4096, &mut grain).unwrap();
    assert!(grain.iter().all(|&b| b == 0));
    dev.read_at(8192, &mut grain).unwrap();
    let g1: Vec<u8> = (0..4096).map(|i| ((i * 29 + 3) & 0xff) as u8).collect();
    assert_eq!(grain, g1);
    dev.read_at(12288, &mut grain).unwrap();
    assert!(grain.iter().all(|&b| b == 0));
    // Unaligned read crossing two grains.
    let mut cross = vec![0u8; 32];
    dev.read_at(4096 - 16, &mut cross).unwrap();
    assert_eq!(&cross[..16], &g0[4080..]);
    assert!(cross[16..].iter().all(|&b| b == 0));
    assert!(dev.write_at(0, b"x").is_err());
    let after = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sesparse-extent.vmdk"),
    )
    .unwrap();
    assert_eq!(before, after);
}
