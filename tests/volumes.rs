//! Partition table parsers (GPT/MBR/APM), slice devices and the new grammar
//! drivers. Everything is exercised with RAM-backed synthetic images.

use buse::backends::{BackendSpec, DriverKind, MemoryBackend};
use buse::volumes::{self, PartitionScheme, SliceDevice};
use buse::BlockDevice;
use std::sync::Arc;

fn mem(size: u64) -> Arc<MemoryBackend> {
    Arc::new(MemoryBackend::new(size, false).unwrap())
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

fn guid_bytes(d1: u32, d2: u16, d3: u16, rest: [u8; 8]) -> [u8; 16] {
    let mut g = [0u8; 16];
    g[0..4].copy_from_slice(&d1.to_le_bytes());
    g[4..6].copy_from_slice(&d2.to_le_bytes());
    g[6..8].copy_from_slice(&d3.to_le_bytes());
    g[8..16].copy_from_slice(&rest);
    g
}

struct GptPart<'a> {
    name: &'a str,
    start_lba: u64,
    end_lba: u64,
}

fn write_gpt(dev: &dyn BlockDevice, sector_size: u64, parts: &[GptPart<'_>]) {
    let total_lbas = dev.size() / sector_size;
    assert!(total_lbas >= 68);
    let entry_count = 128usize;
    let entry_size = 128usize;
    let entries_len = entry_count * entry_size;
    let entry_lbas = entries_len as u64 / sector_size;
    let first_usable = 2 + entry_lbas;
    let last_usable = total_lbas - 2 - entry_lbas;

    // Protective MBR at LBA 0.
    let mut mbr = vec![0u8; sector_size as usize];
    mbr[446 + 4] = 0xEE;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16]
        .copy_from_slice(&(total_lbas.saturating_sub(1).min(u32::MAX as u64) as u32).to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    dev.write_at(0, &mbr).unwrap();

    // Entry array (128 entries).
    let mut entries = vec![0u8; entries_len];
    for (i, p) in parts.iter().enumerate() {
        assert!(p.start_lba >= first_usable && p.end_lba <= last_usable);
        let e = &mut entries[i * entry_size..(i + 1) * entry_size];
        // Linux filesystem data type GUID.
        let linux = guid_bytes(
            0x0fc63daf,
            0x8483,
            0x4772,
            [0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4],
        );
        e[0..16].copy_from_slice(&linux);
        let unique = guid_bytes(0x1111_0000 + i as u32, 0, 0, [0; 8]);
        e[16..32].copy_from_slice(&unique);
        e[32..40].copy_from_slice(&p.start_lba.to_le_bytes());
        e[40..48].copy_from_slice(&p.end_lba.to_le_bytes());
        e[48..56].copy_from_slice(&0u64.to_le_bytes());
        for (j, unit) in p.name.encode_utf16().take(36).enumerate() {
            e[56 + j * 2..58 + j * 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    let entries_crc = crc32(&entries);
    let entries_lba = 2u64;
    dev.write_at(entries_lba * sector_size, &entries).unwrap();

    // Primary header at LBA 1.
    let mut header = vec![0u8; sector_size as usize];
    header[0..8].copy_from_slice(b"EFI PART");
    header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    header[12..16].copy_from_slice(&92u32.to_le_bytes());
    header[24..32].copy_from_slice(&1u64.to_le_bytes());
    header[32..40].copy_from_slice(&(total_lbas - 1).to_le_bytes());
    header[40..48].copy_from_slice(&first_usable.to_le_bytes());
    header[48..56].copy_from_slice(&last_usable.to_le_bytes());
    header[56..72].copy_from_slice(&guid_bytes(0xdead_beef, 0x1234, 0x5678, [9; 8]));
    header[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    header[80..84].copy_from_slice(&(entry_count as u32).to_le_bytes());
    header[84..88].copy_from_slice(&(entry_size as u32).to_le_bytes());
    header[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let mut for_crc = header[..92].to_vec();
    for_crc[16..20].fill(0);
    let header_crc = crc32(&for_crc);
    header[16..20].copy_from_slice(&header_crc.to_le_bytes());
    dev.write_at(sector_size, &header).unwrap();
}

#[test]
fn gpt_parse_slicing_and_errors() {
    for sector_size in [512u64, 4096] {
        let dev = mem(4 * 1024 * 1024);
        write_gpt(
            &*dev,
            sector_size,
            &[
                GptPart {
                    name: "EFI System",
                    start_lba: 128,
                    end_lba: 383,
                },
                GptPart {
                    name: "Linux root",
                    start_lba: 512,
                    end_lba: 767,
                },
            ],
        );
        let table = volumes::parse_gpt(&*dev).unwrap().unwrap();
        assert_eq!(table.scheme, PartitionScheme::Gpt);
        assert_eq!(table.sector_size as u64, sector_size);
        assert_eq!(table.partitions.len(), 2);
        let p1 = &table.partitions[0];
        assert_eq!(p1.index, 1);
        assert_eq!(p1.start, 128 * sector_size);
        assert_eq!(p1.len, 256 * sector_size);
        assert_eq!(p1.type_name.as_deref(), Some("Linux filesystem"));
        assert_eq!(p1.name.as_deref(), Some("EFI System"));
        let p2 = &table.partitions[1];
        assert_eq!(p2.index, 2);
        assert_eq!(p2.start, 512 * sector_size);
        assert_eq!(p2.len, 256 * sector_size);
        assert_eq!(p2.name.as_deref(), Some("Linux root"));

        // Probe picks GPT over the protective MBR.
        let probed = volumes::probe(&*dev).unwrap();
        assert_eq!(probed, table);

        // Slice writes land at the partition offset on the parent device.
        let slice = volumes::open_partition(dev.clone(), PartitionScheme::Gpt, 2).unwrap();
        assert_eq!(slice.size(), 256 * sector_size);
        let payload = pattern(0x1234 + sector_size, 1000);
        slice.write_at(7, &payload).unwrap();
        let mut raw = vec![0u8; payload.len()];
        dev.read_at(512 * sector_size + 7, &mut raw).unwrap();
        assert_eq!(raw, payload);
        assert!(volumes::open_partition(dev.clone(), PartitionScheme::Gpt, 3).is_err());

        // Corrupting the header CRC is rejected.
        let mut hdr = vec![0u8; sector_size as usize];
        dev.read_at(sector_size, &mut hdr).unwrap();
        hdr[16] ^= 0xFF;
        dev.write_at(sector_size, &hdr).unwrap();
        assert!(volumes::parse_gpt(&*dev).is_err());
    }
}

fn write_mbr_entry(entry: &mut [u8], status: u8, typ: u8, start: u32, sectors: u32) {
    entry[0] = status;
    entry[4] = typ;
    entry[8..12].copy_from_slice(&start.to_le_bytes());
    entry[12..16].copy_from_slice(&sectors.to_le_bytes());
}

#[test]
fn mbr_primary_extended_logical_and_slicing() {
    let dev = mem(4 * 1024 * 1024); // 8192 sectors of 512 bytes
    let unit = 512u64;
    let mut mbr = [0u8; 512];
    mbr[440..444].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
    write_mbr_entry(&mut mbr[446..462], 0x80, 0x83, 64, 1024);
    write_mbr_entry(&mut mbr[462..478], 0, 0x0F, 2048, 4096);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    dev.write_at(0, &mbr).unwrap();

    // First logical partition inside the extended partition.
    let mut ebr1 = [0u8; 512];
    write_mbr_entry(&mut ebr1[446..462], 0, 0x07, 64, 512);
    write_mbr_entry(&mut ebr1[462..478], 0, 0x05, 1024, 1);
    ebr1[510] = 0x55;
    ebr1[511] = 0xAA;
    dev.write_at(2048 * unit, &ebr1).unwrap();

    // Second EBR (linked at ext_base + 1024).
    let mut ebr2 = [0u8; 512];
    write_mbr_entry(&mut ebr2[446..462], 0, 0x0B, 32, 256);
    ebr2[510] = 0x55;
    ebr2[511] = 0xAA;
    dev.write_at((2048 + 1024) * unit, &ebr2).unwrap();

    let table = volumes::parse_mbr(&*dev).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Mbr);
    assert_eq!(table.sector_size, 512);
    assert_eq!(table.disk_id.as_deref(), Some("0xcafebabe"));
    let indices: Vec<usize> = table.partitions.iter().map(|p| p.index).collect();
    assert_eq!(indices, vec![1, 2, 5, 6]);
    let p1 = table.find(1).unwrap();
    assert_eq!(p1.start, 64 * unit);
    assert_eq!(p1.len, 1024 * unit);
    assert!(p1.bootable);
    assert_eq!(p1.type_name.as_deref(), Some("Linux"));
    let p5 = table.find(5).unwrap();
    assert_eq!(p5.start, (2048 + 64) * unit);
    assert_eq!(p5.len, 512 * unit);
    let p6 = table.find(6).unwrap();
    assert_eq!(p6.start, (3072 + 32) * unit);
    assert_eq!(p6.len, 256 * unit);
    assert_eq!(p6.type_name.as_deref(), Some("FAT32"));

    let slice = volumes::open_partition(dev.clone(), PartitionScheme::Mbr, 6).unwrap();
    assert_eq!(slice.size(), 256 * unit);
    slice.write_at(0, b"hello").unwrap();
    let mut raw = [0u8; 5];
    dev.read_at(p6.start, &mut raw).unwrap();
    assert_eq!(&raw, b"hello");
}

#[test]
fn apm_parse_and_slicing() {
    let dev = mem(1024 * 1024); // 2048 blocks of 512 bytes
    let block = 512u64;
    let mut ddm = [0u8; 512];
    ddm[0..2].copy_from_slice(b"ER");
    ddm[2..4].copy_from_slice(&(block as u16).to_be_bytes());
    ddm[4..8].copy_from_slice(&2048u32.to_be_bytes());
    dev.write_at(0, &ddm).unwrap();

    let entries: [(&str, &str, u32, u32); 3] = [
        ("Apple", "Apple_partition_map", 1, 2),
        ("Macintosh HD", "Apple_HFS", 4, 100),
        ("Data", "Apple_APFS", 104, 200),
    ];
    for (i, (name, typ, start, count)) in entries.iter().enumerate() {
        let mut e = [0u8; 512];
        e[0..2].copy_from_slice(b"PM");
        e[4..8].copy_from_slice(&(entries.len() as u32).to_be_bytes());
        e[8..12].copy_from_slice(&start.to_be_bytes());
        e[12..16].copy_from_slice(&count.to_be_bytes());
        e[16..16 + name.len()].copy_from_slice(name.as_bytes());
        e[48..48 + typ.len()].copy_from_slice(typ.as_bytes());
        dev.write_at((i as u64 + 1) * block, &e).unwrap();
    }

    let table = volumes::parse_apm(&*dev).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Apm);
    assert_eq!(table.partitions.len(), 3);
    assert_eq!(
        table.partitions[0].type_name.as_deref(),
        Some("Apple partition map")
    );
    let p2 = &table.partitions[1];
    assert_eq!(p2.index, 2);
    assert_eq!(p2.name.as_deref(), Some("Macintosh HD"));
    assert_eq!(p2.type_id, "Apple_HFS");
    assert_eq!(p2.start, 4 * block);
    assert_eq!(p2.len, 100 * block);
    let p3 = table.find(3).unwrap();
    assert_eq!(p3.type_name.as_deref(), Some("APFS"));

    let slice = volumes::open_partition(dev.clone(), PartitionScheme::Apm, 3).unwrap();
    assert_eq!(slice.size(), 200 * block);
    slice.write_at(512, b"apfs").unwrap();
    let mut raw = [0u8; 4];
    dev.read_at(104 * block + 512, &mut raw).unwrap();
    assert_eq!(&raw, b"apfs");
}

#[test]
fn slice_device_bounds_and_io() {
    let parent = mem(64 * 1024);
    let slice = SliceDevice::new(parent.clone(), 4 * 1024, 8 * 1024).unwrap();
    assert_eq!(slice.offset(), 4096);
    assert_eq!(slice.len(), 8192);
    assert_eq!(slice.size(), 8192);
    let data = pattern(42, 1000);
    slice.write_at(100, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    slice.read_at(100, &mut got).unwrap();
    assert_eq!(got, data);
    let mut parent_buf = vec![0u8; data.len()];
    parent.read_at(4096 + 100, &mut parent_buf).unwrap();
    assert_eq!(parent_buf, data);
    assert!(slice.read_at(8191, &mut [0u8; 2]).is_err());
    assert!(SliceDevice::new(parent.clone(), 60 * 1024, 8 * 1024).is_err());
    assert!(SliceDevice::new(parent.clone(), 0, 0).is_err());

    // Read-only propagates from the parent.
    let ro_parent = Arc::new(MemoryBackend::new(8192, true).unwrap());
    let ro_slice = SliceDevice::new(ro_parent, 0, 4096).unwrap();
    assert!(ro_slice.read_only());
    assert!(ro_slice.write_at(0, b"x").is_err());
}

#[test]
fn volume_driver_grammar_roundtrip_and_open() {
    let s = "gpt@2:(file:/tmp/disk.img)";
    let parsed = BackendSpec::parse(s).unwrap();
    match &parsed {
        BackendSpec::Driver(d) => {
            assert_eq!(d.kind, DriverKind::Gpt);
            assert_eq!(d.selector.as_deref(), Some("2"));
            assert_eq!(d.members.len(), 1);
        }
        other => panic!("expected driver, got {other:?}"),
    }
    assert_eq!(parsed.to_string(), "gpt@2:/tmp/disk.img");
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);

    for s in [
        "mbr@5:(raid1:mem:64K,mem:64K)",
        "apm@3:(qcow2:disk.qcow2)",
        "disklabel@1:(mem:64K)",
        "disklabel64@1:(mem:64K)",
        "vtoc@1:(mem:64K)",
        "lvm@vg0/lv0:mem:64K,mem:64K",
        "slice@4K+8K:(mem:64K)",
        "vhd:disk.vhd",
        "vhdx:(file:disk.vhdx)",
        "qcow2:disk.qcow2",
        "qcow2@1:disk.qcow2",
        "vmdk:(file:disk.vmdk)",
    ] {
        let parsed = BackendSpec::parse(s).unwrap_or_else(|e| panic!("parse {s}: {e}"));
        let printed = parsed.to_string();
        assert_eq!(
            BackendSpec::parse(&printed).unwrap_or_else(|e| panic!("reparse {printed}: {e}")),
            parsed,
            "roundtrip {s} -> {printed}"
        );
    }

    // slice driver works through grammar on a memory device.
    let dev = BackendSpec::parse("slice@4K+8K:mem:64K")
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(dev.size(), 8192);

    // Errors: bad selectors, missing selector, multiple members.
    for bad in [
        "gpt:mem:64K",
        "gpt@0:mem:64K",
        "gpt@x:mem:64K",
        "gpt@1:mem:64K,mem:64K",
        "lvm:mem:64K",
        "lvm@vg0/lv0:",
        "slice@4K:mem:64K",
        "slice@4K+0:mem:64K",
        "qcow2@:disk.qcow2",
        "qcow2:disk1,disk2",
    ] {
        assert!(BackendSpec::parse(bad).is_err(), "expected error for {bad}");
    }
}

#[test]
fn volume_drivers_open_real_filesystem_slices() {
    let dir = std::env::temp_dir().join(format!("buse-volumes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let image = dir.join("disk.img");
    let size = 4 * 1024 * 1024u64;
    std::fs::write(&image, vec![0u8; size as usize]).unwrap();
    let spec = BackendSpec::parse(&format!("file:{}", image.display())).unwrap();
    let raw = spec.open(false).unwrap();
    write_gpt(
        &*raw,
        512,
        &[
            GptPart {
                name: "part-one",
                start_lba: 128,
                end_lba: 383,
            },
            GptPart {
                name: "part-two",
                start_lba: 512,
                end_lba: 1023,
            },
        ],
    );
    let p1 = BackendSpec::parse(&format!("gpt@1:file:{}", image.display()))
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(p1.size(), 256 * 512);
    p1.write_at(512, b"partition-one-data").unwrap();
    let p2 = BackendSpec::parse(&format!("gpt@2:file:{}", image.display()))
        .unwrap()
        .open(false)
        .unwrap();
    assert_eq!(p2.size(), 512 * 512);
    let mut got = [0u8; 18];
    p2.read_at(0, &mut got).unwrap();
    assert_eq!(&got, &[0u8; 18]);
    // Slice inside slice.
    let inner = BackendSpec::parse(&format!("slice@512+18:(gpt@1:file:{})", image.display()))
        .unwrap()
        .open(false)
        .unwrap();
    let mut b = [0u8; 18];
    inner.read_at(0, &mut b).unwrap();
    assert_eq!(&b, b"partition-one-data");

    // `buse parts` lists the GPT.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args(["parts", &format!("file:{}", image.display())])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("scheme: gpt"), "{stdout}");
    assert!(stdout.contains("part-one"), "{stdout}");
    assert!(stdout.contains("part-two"), "{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

fn put_u16_endian(buf: &mut [u8], off: usize, value: u16, big_endian: bool) {
    let bytes = if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    };
    buf[off..off + 2].copy_from_slice(&bytes);
}

fn put_u32_endian(buf: &mut [u8], off: usize, value: u32, big_endian: bool) {
    let bytes = if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    };
    buf[off..off + 4].copy_from_slice(&bytes);
}

fn write_disklabel(dev: &dyn BlockDevice, label_offset: u64, big_endian: bool) {
    let mut buf = [0u8; 404];
    put_u32_endian(&mut buf, 0, 0x8256_4557, big_endian);
    buf[24..32].copy_from_slice(b"testdisk");
    put_u32_endian(&mut buf, 40, 512, big_endian);
    put_u32_endian(&mut buf, 60, 2048, big_endian);
    put_u32_endian(&mut buf, 132, 0x8256_4557, big_endian);
    put_u16_endian(&mut buf, 138, 3, big_endian);
    let entries = [(100u32, 16u32, 7u8), (64, 128, 1), (2048, 0, 0)];
    for (i, (size, offset, fstype)) in entries.iter().enumerate() {
        let base = 148 + i * 16;
        put_u32_endian(&mut buf, base, *size, big_endian);
        put_u32_endian(&mut buf, base + 4, *offset, big_endian);
        buf[base + 12] = *fstype;
    }
    dev.write_at(label_offset, &buf).unwrap();
}

#[test]
fn disklabel_parse_and_slicing() {
    for (label_offset, big_endian) in [(512u64, false), (0, true)] {
        let dev = mem(1024 * 1024);
        write_disklabel(&*dev, label_offset, big_endian);
        let table = volumes::parse_disklabel(&*dev).unwrap().unwrap();
        assert_eq!(table.scheme, PartitionScheme::Disklabel);
        assert_eq!(table.sector_size, 512);
        assert_eq!(table.disk_id.as_deref(), Some("testdisk"));
        assert_eq!(table.partitions.len(), 3);
        let p1 = table.find(1).unwrap();
        assert_eq!(p1.name.as_deref(), Some("a"));
        assert_eq!(p1.start, 16 * 512);
        assert_eq!(p1.len, 100 * 512);
        assert_eq!(p1.type_name.as_deref(), Some("4.3BSD"));
        let p2 = table.find(2).unwrap();
        assert_eq!(p2.name.as_deref(), Some("b"));
        assert_eq!(p2.type_name.as_deref(), Some("swap"));
        let p3 = table.find(3).unwrap();
        assert_eq!(p3.start, 0);
        assert_eq!(p3.len, 1024 * 1024);

        assert_eq!(volumes::probe(&*dev).unwrap(), table);
        assert_eq!(
            PartitionScheme::parse("bsdlabel"),
            Some(PartitionScheme::Disklabel)
        );
        let slice = volumes::open_partition(dev.clone(), PartitionScheme::Disklabel, 1).unwrap();
        assert_eq!(slice.size(), 100 * 512);
        slice.write_at(7, b"bsd").unwrap();
        let mut raw = [0u8; 3];
        dev.read_at(16 * 512 + 7, &mut raw).unwrap();
        assert_eq!(&raw, b"bsd");

        let mut bad = [0u8; 4];
        dev.read_at(label_offset + 132, &mut bad).unwrap();
        bad[0] ^= 0xFF;
        dev.write_at(label_offset + 132, &bad).unwrap();
        assert!(volumes::parse_disklabel(&*dev).is_err());
    }
}

fn write_vtoc(dev: &dyn BlockDevice) {
    let mut label = [0u8; 512];
    label[132..136].copy_from_slice(b"VOL1");
    put_u32_endian(&mut label, 128, 1, true);
    put_u16_endian(&mut label, 140, 3, true);
    for (i, tag) in [2u16, 3, 5].iter().enumerate() {
        put_u16_endian(&mut label, 142 + i * 4, *tag, true);
    }
    put_u32_endian(&mut label, 188, 0x600D_DEEE, true);
    put_u16_endian(&mut label, 422, 10, true); // physical cylinders
    put_u16_endian(&mut label, 432, 8, true); // data cylinders
    put_u16_endian(&mut label, 434, 2, true); // alternate cylinders
    put_u16_endian(&mut label, 436, 8, true); // heads
    put_u16_endian(&mut label, 438, 32, true); // sectors per track
    let parts = [(1u32, 128u32), (2, 256), (0, 2048)];
    for (i, (cyl, sectors)) in parts.iter().enumerate() {
        let base = 444 + i * 8;
        put_u32_endian(&mut label, base, *cyl, true);
        put_u32_endian(&mut label, base + 4, *sectors, true);
    }
    put_u16_endian(&mut label, 144, 0x10, true); // s0: read-only
    put_u16_endian(&mut label, 148, 0x01, true); // s1: unmountable
    put_u16_endian(&mut label, 508, 0xDABE, true);
    let mut csum = 0u16;
    for chunk in label[0..510].as_chunks::<2>().0 {
        csum ^= u16::from_be_bytes(*chunk);
    }
    put_u16_endian(&mut label, 510, csum, true);
    dev.write_at(0, &label).unwrap();
}

#[test]
fn vtoc_parse_and_slicing() {
    let dev = mem(1024 * 1024);
    write_vtoc(&*dev);
    let table = volumes::parse_vtoc(&*dev).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Vtoc);
    assert_eq!(table.sector_size, 512);
    assert_eq!(table.disk_id.as_deref(), Some("VOL1"));
    assert_eq!(table.partitions.len(), 3);
    let p1 = table.find(1).unwrap();
    assert_eq!(p1.name.as_deref(), Some("s0"));
    assert_eq!(p1.start, 8 * 32 * 512);
    assert_eq!(p1.len, 128 * 512);
    assert_eq!(p1.type_id, "0x0002");
    assert_eq!(p1.type_name.as_deref(), Some("root"));
    assert_eq!(p1.flags, 0x10);
    let p2 = table.find(2).unwrap();
    assert_eq!(p2.type_name.as_deref(), Some("swap"));
    assert_eq!(p2.flags, 0x01);
    let p3 = table.find(3).unwrap();
    assert_eq!(p3.start, 0);
    assert_eq!(p3.len, 1024 * 1024);
    assert_eq!(p3.type_name.as_deref(), Some("backup (whole disk)"));

    assert_eq!(volumes::probe(&*dev).unwrap(), table);
    assert_eq!(PartitionScheme::parse("sun"), Some(PartitionScheme::Vtoc));
    let slice = volumes::open_partition(dev.clone(), PartitionScheme::Vtoc, 2).unwrap();
    assert_eq!(slice.size(), 256 * 512);
    slice.write_at(9, b"vtoc").unwrap();
    let mut raw = [0u8; 4];
    dev.read_at(2 * 8 * 32 * 512 + 9, &mut raw).unwrap();
    assert_eq!(&raw, b"vtoc");

    let mut label = [0u8; 512];
    dev.read_at(0, &mut label).unwrap();
    label[510] ^= 0xFF;
    dev.write_at(0, &label).unwrap();
    assert!(volumes::parse_vtoc(&*dev).is_err());
}

#[test]
fn vtoc_extended_tags_and_geometry() {
    let dev = mem(1024 * 1024);
    write_vtoc(&*dev);
    let mut label = [0u8; 512];
    dev.read_at(0, &mut label).unwrap();
    for (i, tag) in [0x0cu16, 0x0e, 0x0f, 0x18, 0x0904].iter().enumerate() {
        put_u16_endian(&mut label, 142 + i * 4, *tag, true);
    }
    put_u16_endian(&mut label, 140, 5, true);
    for i in 3..5u32 {
        let base = 444 + i as usize * 8;
        put_u32_endian(&mut label, base, 0, true);
        put_u32_endian(&mut label, base + 4, 64, true);
    }
    let mut csum = 0u16;
    for chunk in label[0..510].as_chunks::<2>().0 {
        csum ^= be_bytes(*chunk);
    }
    fn be_bytes(chunk: [u8; 2]) -> u16 {
        u16::from_be_bytes(chunk)
    }
    put_u16_endian(&mut label, 510, csum, true);
    dev.write_at(0, &label).unwrap();
    let table = volumes::parse_vtoc(&*dev).unwrap().unwrap();
    let names: Vec<_> = table
        .partitions
        .iter()
        .map(|p| p.type_name.as_deref())
        .collect();
    assert_eq!(
        names,
        vec![
            Some("system"),
            Some("vxvm public"),
            Some("vxvm private"),
            Some("BIOS boot"),
            Some("FreeBSD ZFS"),
        ]
    );

    // The correct geometry fields are heads (436) and sectors/track (438).
    put_u16_endian(&mut label, 436, 0, true);
    let mut csum = 0u16;
    for chunk in label[0..510].as_chunks::<2>().0 {
        csum ^= u16::from_be_bytes(*chunk);
    }
    put_u16_endian(&mut label, 510, csum, true);
    dev.write_at(0, &label).unwrap();
    assert!(volumes::parse_vtoc(&*dev).is_err());
}

fn write_vtoc16(dev: &dyn BlockDevice) {
    let mut label = [0u8; 512];
    put_u32_endian(&mut label, 12, 0x600D_DEEE, false);
    put_u32_endian(&mut label, 16, 1, false);
    label[20..26].copy_from_slice(b"X86VOL");
    put_u16_endian(&mut label, 28, 512, false);
    put_u16_endian(&mut label, 30, 4, false);
    let parts = [
        (2u16, 0u16, 16u32, 128u32),
        (3, 1, 144, 64),
        (5, 0, 0, 2048),
        (4, 0, 208, 64),
    ];
    for (i, (tag, flag, start, size)) in parts.iter().enumerate() {
        let base = 72 + i * 12;
        put_u16_endian(&mut label, base, *tag, false);
        put_u16_endian(&mut label, base + 2, *flag, false);
        put_u32_endian(&mut label, base + 4, *start, false);
        put_u32_endian(&mut label, base + 8, *size, false);
    }
    put_u16_endian(&mut label, 508, 0xDABE, false);
    let mut csum = 0u16;
    for chunk in label[0..510].as_chunks::<2>().0 {
        csum ^= u16::from_le_bytes(*chunk);
    }
    put_u16_endian(&mut label, 510, csum, false);
    // The x86/illumos label lives in sector 1, after the MBR.
    dev.write_at(512, &label).unwrap();
}

#[test]
fn vtoc16_x86_parse_and_slicing() {
    let dev = mem(1024 * 1024);
    write_vtoc16(&*dev);
    let table = volumes::parse_vtoc(&*dev).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Vtoc);
    assert_eq!(table.sector_size, 512);
    assert_eq!(table.disk_id.as_deref(), Some("X86VOL"));
    assert_eq!(table.partitions.len(), 4);
    let p1 = table.find(1).unwrap();
    assert_eq!(p1.name.as_deref(), Some("s0"));
    assert_eq!(p1.start, 16 * 512);
    assert_eq!(p1.len, 128 * 512);
    assert_eq!(p1.type_id, "0x0002");
    assert_eq!(p1.type_name.as_deref(), Some("root"));
    let p2 = table.find(2).unwrap();
    assert_eq!(p2.start, 144 * 512);
    assert_eq!(p2.len, 64 * 512);
    assert_eq!(p2.type_name.as_deref(), Some("swap"));
    assert_eq!(p2.flags, 1);
    let p3 = table.find(3).unwrap();
    assert_eq!(p3.start, 0);
    assert_eq!(p3.len, 1024 * 1024);
    assert_eq!(p3.type_name.as_deref(), Some("backup (whole disk)"));
    assert_eq!(volumes::probe(&*dev).unwrap(), table);

    let slice = volumes::open_partition(dev.clone(), PartitionScheme::Vtoc, 1).unwrap();
    slice.write_at(7, b"x86vtoc").unwrap();
    let mut raw = [0u8; 7];
    dev.read_at(16 * 512 + 7, &mut raw).unwrap();
    assert_eq!(&raw, b"x86vtoc");

    // Bad checksum on the sector-1 label is rejected.
    let mut label = [0u8; 512];
    dev.read_at(512, &mut label).unwrap();
    label[510] ^= 0xFF;
    dev.write_at(512, &label).unwrap();
    assert!(volumes::parse_vtoc(&*dev).is_err());
}

const LVM_PV_SIZE: usize = 4 * 1024 * 1024;

fn lvm_pv_image(uuid: &str, metadata: &str) -> Vec<u8> {
    assert_eq!(uuid.len(), 32);
    let mut img = vec![0u8; LVM_PV_SIZE];
    let label = 512usize;
    img[label..label + 8].copy_from_slice(b"LABELONE");
    img[label + 8..label + 16].copy_from_slice(&1u64.to_le_bytes());
    img[label + 20..label + 24].copy_from_slice(&32u32.to_le_bytes());
    img[label + 24..label + 32].copy_from_slice(b"LVM2 001");
    let pvh = label + 32;
    img[pvh..pvh + 32].copy_from_slice(uuid.as_bytes());
    img[pvh + 32..pvh + 40].copy_from_slice(&(LVM_PV_SIZE as u64).to_le_bytes());
    img[pvh + 40..pvh + 48].copy_from_slice(&1_048_576u64.to_le_bytes());
    img[pvh + 48..pvh + 56].copy_from_slice(&3_145_728u64.to_le_bytes());
    let meta_pair = pvh + 72;
    img[meta_pair..meta_pair + 8].copy_from_slice(&4096u64.to_le_bytes());
    img[meta_pair + 8..meta_pair + 16].copy_from_slice(&4096u64.to_le_bytes());

    let mda = 4096usize;
    img[mda + 4..mda + 20].copy_from_slice(b" LVM2 x[5A%r0N*>");
    img[mda + 20..mda + 24].copy_from_slice(&1u32.to_le_bytes());
    img[mda + 24..mda + 32].copy_from_slice(&(mda as u64).to_le_bytes());
    img[mda + 32..mda + 40].copy_from_slice(&4096u64.to_le_bytes());
    img[mda + 40..mda + 48].copy_from_slice(&512u64.to_le_bytes());
    img[mda + 48..mda + 56].copy_from_slice(&(metadata.len() as u64).to_le_bytes());
    let text = mda + 512;
    assert!(text + metadata.len() <= mda + 4096);
    img[text..text + metadata.len()].copy_from_slice(metadata.as_bytes());
    img
}

fn lvm_metadata(uuid_a: &str, uuid_b: &str) -> String {
    r#"contents = "Text Format Volume Group"
version = 1

vg0 {
    extent_size = 128
    physical_volumes {
        pv0 {
            id = "__A__"
            pe_start = 2048
            pe_count = 48
        }
        pv1 {
            id = "__B__"
            pe_start = 2048
            pe_count = 48
        }
    }
    logical_volumes {
        lv0 {
            segment1 {
                start_extent = 0
                extent_count = 8
                type = "striped"
                stripe_count = 1
                stripes = [ "pv0", 2 ]
            }
            segment2 {
                start_extent = 8
                extent_count = 4
                type = "striped"
                stripe_count = 1
                stripes = [ "pv1", 1 ]
            }
        }
    }
}
"#
    .replace("__A__", uuid_a)
    .replace("__B__", uuid_b)
}

#[test]
fn lvm_linear_lv_open_read_write() {
    let uuid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let uuid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let metadata = lvm_metadata(uuid_a, uuid_b);
    let dev_a: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(
        lvm_pv_image(uuid_a, &metadata),
        false,
    ));
    let dev_b: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(
        lvm_pv_image(uuid_b, &metadata),
        false,
    ));
    let extent = 128 * 512u64;
    let lv = volumes::LvmDevice::open(vec![dev_a.clone(), dev_b.clone()], "vg0/lv0").unwrap();
    assert_eq!(lv.size(), 12 * extent);
    assert!(!lv.read_only());

    let payload = pattern(0x77, 2000);
    let start = 8 * extent - 1000;
    lv.write_at(start, &payload).unwrap();
    let mut first = vec![0u8; 1000];
    dev_a
        .read_at(1_048_576 + 2 * extent + (8 * extent - 1000), &mut first)
        .unwrap();
    assert_eq!(first, payload[..1000]);
    let mut second = vec![0u8; 1000];
    dev_b.read_at(1_048_576 + extent, &mut second).unwrap();
    assert_eq!(second, payload[1000..]);
    let mut got = vec![0u8; payload.len()];
    lv.read_at(start, &mut got).unwrap();
    assert_eq!(got, payload);
    lv.write_at(0, b"lvm-linear").unwrap();
    let mut head = [0u8; 10];
    lv.read_at(0, &mut head).unwrap();
    assert_eq!(&head, b"lvm-linear");
    assert!(lv.read_at(lv.size() - 1, &mut [0u8; 2]).is_err());

    // Grammar + real file-backed open path.
    let dir = std::env::temp_dir().join(format!("buse-lvm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pa = dir.join("a.pv");
    let pb = dir.join("b.pv");
    std::fs::write(&pa, lvm_pv_image(uuid_a, &metadata)).unwrap();
    std::fs::write(&pb, lvm_pv_image(uuid_b, &metadata)).unwrap();
    let spec_text = format!("lvm@vg0/lv0:file:{},file:{}", pa.display(), pb.display());
    let parsed = BackendSpec::parse(&spec_text).unwrap();
    let canonical = format!("lvm@vg0/lv0:{},{}", pa.display(), pb.display());
    assert_eq!(parsed.to_string(), canonical);
    assert_eq!(BackendSpec::parse(&canonical).unwrap(), parsed);
    let spec_lv = parsed.open(false).unwrap();
    assert_eq!(spec_lv.size(), 12 * extent);
    spec_lv.write_at(0, b"via-spec").unwrap();
    let mut got = [0u8; 8];
    spec_lv.read_at(0, &mut got).unwrap();
    assert_eq!(&got, b"via-spec");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(volumes::LvmDevice::open(vec![dev_a.clone()], "vg0/lv0").is_err());
    assert!(volumes::LvmDevice::open(vec![dev_a.clone(), dev_b.clone()], "vg0/nope").is_err());
    assert!(volumes::LvmDevice::open(vec![dev_a, dev_b], "nope/lv0").is_err());
}

fn lvm_striped_metadata(uuid_a: &str, uuid_b: &str) -> String {
    r#"contents = "Text Format Volume Group"
version = 1

vg0 {
    extent_size = 128
    physical_volumes {
        pv0 {
            id = "__A__"
            pe_start = 2048
            pe_count = 48
        }
        pv1 {
            id = "__B__"
            pe_start = 2048
            pe_count = 48
        }
    }
    logical_volumes {
        lv0 {
            segment1 {
                start_extent = 0
                extent_count = 4
                type = "striped"
                stripe_count = 1
                stripes = [ "pv0", 20 ]
            }
            segment2 {
                start_extent = 4
                extent_count = 8
                type = "striped"
                stripe_count = 2
                stripe_size = 16
                stripes = [ "pv0", 24, "pv1", 4 ]
            }
        }
    }
}
"#
    .replace("__A__", uuid_a)
    .replace("__B__", uuid_b)
}

#[test]
fn lvm_striped_lv_open_read_write() {
    let uuid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let uuid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let metadata = lvm_striped_metadata(uuid_a, uuid_b);
    let dev_a: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(
        lvm_pv_image(uuid_a, &metadata),
        false,
    ));
    let dev_b: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(
        lvm_pv_image(uuid_b, &metadata),
        false,
    ));
    let extent = 128 * 512u64;
    let stripe = 16 * 512u64;
    let lv = volumes::LvmDevice::open(vec![dev_a.clone(), dev_b.clone()], "vg0/lv0").unwrap();
    assert_eq!(lv.size(), 12 * extent);

    let payload = pattern(0x33, lv.size() as usize);
    lv.write_at(0, &payload).unwrap();

    // Segment 1 is linear on pv0 starting at PE 20.
    let linear_off = 1_048_576 + 20 * extent;
    let mut raw = vec![0u8; (4 * extent) as usize];
    dev_a.read_at(linear_off, &mut raw).unwrap();
    assert_eq!(raw, payload[..(4 * extent) as usize]);

    // Segment 2 stripes 8 extents across pv0 (PE 24) and pv1 (PE 4) in
    // 8 KiB chunks.
    let seg2 = &payload[(4 * extent) as usize..];
    let mut raw0 = vec![0u8; (4 * extent) as usize];
    let mut raw1 = vec![0u8; (4 * extent) as usize];
    dev_a.read_at(1_048_576 + 24 * extent, &mut raw0).unwrap();
    dev_b.read_at(1_048_576 + 4 * extent, &mut raw1).unwrap();
    let mut expected0 = vec![0u8; (4 * extent) as usize];
    let mut expected1 = vec![0u8; (4 * extent) as usize];
    let chunks = seg2.len() / stripe as usize;
    for k in 0..chunks {
        let src = &seg2[k * stripe as usize..(k + 1) * stripe as usize];
        let dst_chunk = (k / 2) * stripe as usize;
        if k % 2 == 0 {
            expected0[dst_chunk..dst_chunk + stripe as usize].copy_from_slice(src);
        } else {
            expected1[dst_chunk..dst_chunk + stripe as usize].copy_from_slice(src);
        }
    }
    assert_eq!(raw0, expected0);
    assert_eq!(raw1, expected1);

    let mut got = vec![0u8; payload.len()];
    lv.read_at(0, &mut got).unwrap();
    assert_eq!(got, payload);

    // Reads and writes crossing stripe chunk boundaries.
    let cross = 4 * extent + stripe - 5;
    let mut head = [0u8; 10];
    lv.read_at(cross, &mut head).unwrap();
    assert_eq!(&head, &payload[cross as usize..cross as usize + 10]);
    lv.write_at(cross, b"0123456789").unwrap();
    let mut head = [0u8; 10];
    lv.read_at(cross, &mut head).unwrap();
    assert_eq!(&head, b"0123456789");

    // Whole-LV writes crossing a segment boundary.
    let tail = pattern(0x44, 2 * extent as usize);
    lv.write_at(4 * extent - extent, &tail).unwrap();
    let mut got = vec![0u8; tail.len()];
    lv.read_at(4 * extent - extent, &mut got).unwrap();
    assert_eq!(got, tail);
    assert!(lv.read_at(lv.size() - 1, &mut [0u8; 2]).is_err());
    assert!(lv.write_at(lv.size() - 1, b"xy").is_err());
}

fn write_disklabel64(dev: &dyn BlockDevice) {
    let mut buf = [0u8; 2048];
    put_u32_endian(&mut buf, 512, 0xc446_4c59, false);
    put_u32_endian(&mut buf, 520, 512, false);
    put_u32_endian(&mut buf, 524, 2, false);
    let size = dev.size();
    buf[544..552].copy_from_slice(&size.to_le_bytes());
    buf[552..560].copy_from_slice(&0u64.to_le_bytes());
    buf[560..568].copy_from_slice(&32768u64.to_le_bytes());
    buf[568..576].copy_from_slice(&size.to_le_bytes());
    buf[576..584].copy_from_slice(&0u64.to_le_bytes());
    buf[584..590].copy_from_slice(b"test64");
    let parts = [(32768u64, 65536u64, 7u8), (131072, 131072, 1)];
    for (i, (offset, len, fstype)) in parts.iter().enumerate() {
        let base = 712 + i * 64;
        buf[base..base + 8].copy_from_slice(&offset.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&len.to_le_bytes());
        buf[base + 16] = *fstype;
    }
    let crc_end = 712 + parts.len() * 64;
    let mut crc_buf = buf[512..crc_end].to_vec();
    crc_buf[4..8].fill(0);
    let crc = crc32(&crc_buf);
    put_u32_endian(&mut buf, 516, crc, false);
    dev.write_at(0, &buf).unwrap();
}

#[test]
fn disklabel64_parse_and_slicing() {
    let dev = mem(1024 * 1024);
    write_disklabel64(&*dev);
    let table = volumes::parse_disklabel64(&*dev).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Disklabel64);
    assert_eq!(table.sector_size, 512);
    assert_eq!(table.disk_id.as_deref(), Some("test64"));
    assert_eq!(table.partitions.len(), 2);
    let p1 = table.find(1).unwrap();
    assert_eq!(p1.name.as_deref(), Some("a"));
    assert_eq!(p1.start, 32768);
    assert_eq!(p1.len, 65536);
    assert_eq!(p1.type_name.as_deref(), Some("4.3BSD"));
    let p2 = table.find(2).unwrap();
    assert_eq!(p2.name.as_deref(), Some("b"));
    assert_eq!(p2.type_name.as_deref(), Some("swap"));

    assert_eq!(volumes::probe(&*dev).unwrap(), table);
    assert_eq!(
        PartitionScheme::parse("bsdlabel64"),
        Some(PartitionScheme::Disklabel64)
    );
    let slice = volumes::open_partition(dev.clone(), PartitionScheme::Disklabel64, 1).unwrap();
    assert_eq!(slice.size(), 65536);
    slice.write_at(11, b"bsd64").unwrap();
    let mut raw = [0u8; 5];
    dev.read_at(32768 + 11, &mut raw).unwrap();
    assert_eq!(&raw, b"bsd64");

    let mut crc = [0u8; 4];
    dev.read_at(516, &mut crc).unwrap();
    crc[0] ^= 0xFF;
    dev.write_at(516, &crc).unwrap();
    assert!(volumes::parse_disklabel64(&*dev).is_err());
}

#[test]
fn lvm_rejects_unsupported_and_malformed_metadata() {
    let uuid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let uuid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let base = lvm_metadata(uuid_a, uuid_b);
    let open_metadata = |metadata: &str| {
        let dev_a: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(
            lvm_pv_image(uuid_a, metadata),
            false,
        ));
        let dev_b: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(
            lvm_pv_image(uuid_b, metadata),
            false,
        ));
        volumes::LvmDevice::open(vec![dev_a, dev_b], "vg0/lv0")
    };

    let unsupported = base.replace("type = \"striped\"", "type = \"cache\"");
    let err = open_metadata(&unsupported)
        .err()
        .expect("unsupported LV type should fail");
    assert!(
        err.to_string().contains("unsupported segment type"),
        "{err}"
    );

    let striped = lvm_striped_metadata(uuid_a, uuid_b);
    let open_striped = |metadata: &str| {
        let dev_a: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(
            lvm_pv_image(uuid_a, metadata),
            false,
        ));
        let dev_b: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(
            lvm_pv_image(uuid_b, metadata),
            false,
        ));
        volumes::LvmDevice::open(vec![dev_a, dev_b], "vg0/lv0")
    };

    let missing_stripe_size = striped.replace("stripe_size = 16", "");
    let err = open_striped(&missing_stripe_size)
        .err()
        .expect("missing stripe_size should fail");
    assert!(err.to_string().contains("stripe_size"), "{err}");

    let bad_stripe_size = striped.replace("stripe_size = 16", "stripe_size = 24");
    let err = open_striped(&bad_stripe_size)
        .err()
        .expect("non-power-of-two stripe_size should fail");
    assert!(err.to_string().contains("stripe_size"), "{err}");

    let bad_stripe_count = striped.replace("stripe_count = 2", "stripe_count = 3");
    let err = open_striped(&bad_stripe_count)
        .err()
        .expect("stripe_count mismatch should fail");
    assert!(err.to_string().contains("does not match"), "{err}");

    let not_divisible = striped.replace("extent_count = 8", "extent_count = 7");
    let err = open_striped(&not_divisible)
        .err()
        .expect("extent_count not divisible by stripe_count should fail");
    assert!(err.to_string().contains("not divisible"), "{err}");

    let stripe_beyond_pv = striped.replace("\"pv1\", 4", "\"pv1\", 46");
    let err = open_striped(&stripe_beyond_pv)
        .err()
        .expect("stripe beyond PV pe_count should fail");
    assert!(err.to_string().contains("pe_count"), "{err}");

    let gapped = base.replace("start_extent = 8", "start_extent = 9");
    let err = open_metadata(&gapped).err().expect("gapped LV should fail");
    assert!(err.to_string().contains("contiguous"), "{err}");

    let unknown_pv = base.replace("\"pv1\", 1", "\"pv9\", 1");
    let err = open_metadata(&unknown_pv)
        .err()
        .expect("unknown PV should fail");
    assert!(err.to_string().contains("unknown PV"), "{err}");

    let beyond_pv = base.replace("\"pv0\", 2", "\"pv0\", 46");
    let err = open_metadata(&beyond_pv)
        .err()
        .expect("out-of-range PE should fail");
    assert!(err.to_string().contains("pe_count"), "{err}");

    let malformed = base.replace("logical_volumes {", "logical_volumes ");
    assert!(open_metadata(&malformed).is_err());

    let mut no_label = lvm_pv_image(uuid_a, &base);
    no_label[512..520].fill(0);
    let dev_a: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(no_label, false));
    let dev_b: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(
        lvm_pv_image(uuid_b, &base),
        false,
    ));
    assert!(volumes::LvmDevice::open(vec![dev_a, dev_b], "vg0/lv0").is_err());

    let mut no_mda_a = lvm_pv_image(uuid_a, &base);
    no_mda_a[4096 + 4..4096 + 20].fill(0);
    let mut no_mda_b = lvm_pv_image(uuid_b, &base);
    no_mda_b[4096 + 4..4096 + 20].fill(0);
    let dev_a: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(no_mda_a, false));
    let dev_b: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(no_mda_b, false));
    assert!(volumes::LvmDevice::open(vec![dev_a, dev_b], "vg0/lv0").is_err());

    // Read-only members propagate to the assembled LV.
    let ro_a: Arc<dyn BlockDevice> =
        Arc::new(MemoryBackend::from_bytes(lvm_pv_image(uuid_a, &base), true));
    let ro_b: Arc<dyn BlockDevice> =
        Arc::new(MemoryBackend::from_bytes(lvm_pv_image(uuid_b, &base), true));
    let lv = volumes::LvmDevice::open(vec![ro_a, ro_b], "vg0/lv0").unwrap();
    assert!(lv.read_only());
    assert!(lv.write_at(0, b"x").is_err());
}
