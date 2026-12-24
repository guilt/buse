//! Golden "canary" fixtures for the partition-table and LVM parsers.
//!
//! These fixtures are intentionally committed as bytes so a parser change
//! cannot silently drift from the expected on-disk interpretation. They are
//! paired with malformed-input checks to make sure hostile or truncated
//! images fail cleanly instead of panicking.

use buse::backends::{BackendSpec, MemoryBackend};
use buse::volumes::{self, LvmDevice, PartitionScheme};
use buse::BlockDevice;
use std::path::PathBuf;
use std::sync::Arc;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/partitions")
        .join(name)
}

fn open_fixture(name: &str) -> Arc<dyn BlockDevice> {
    let path = fixture(name);
    let spec = BackendSpec::parse(&format!("file:{}", path.display())).unwrap();
    spec.open(true).unwrap()
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

fn mem(bytes: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBackend::from_bytes(bytes, false))
}

#[test]
fn canary_disklabel_le_and_be() {
    let le = open_fixture("disklabel-le.img");
    let table = volumes::parse_disklabel(&*le).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Disklabel);
    assert_eq!(table.sector_size, 512);
    assert_eq!(table.disk_id.as_deref(), Some("canary-le"));
    assert_eq!(table.partitions.len(), 3);
    let a = table.find(1).unwrap();
    assert_eq!(a.name.as_deref(), Some("a"));
    assert_eq!(a.start, 8 * 512);
    assert_eq!(a.len, 32 * 512);
    assert_eq!(a.type_name.as_deref(), Some("4.3BSD"));
    let b = table.find(2).unwrap();
    assert_eq!(b.name.as_deref(), Some("b"));
    assert_eq!(b.start, 48 * 512);
    assert_eq!(b.len, 16 * 512);
    assert_eq!(b.type_name.as_deref(), Some("swap"));
    let c = table.find(3).unwrap();
    assert_eq!(c.start, 0);
    assert_eq!(c.len, 64 * 1024);
    assert_eq!(c.type_name.as_deref(), Some("unused"));
    assert_eq!(volumes::probe(&*le).unwrap(), table);

    let slice = volumes::open_partition(le.clone(), PartitionScheme::Disklabel, 1).unwrap();
    let mut tag = [0u8; 11];
    slice.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-LE-A");
    let slice_b = volumes::open_partition(le, PartitionScheme::Disklabel, 2).unwrap();
    let mut tag = [0u8; 11];
    slice_b.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-LE-B");

    let be = open_fixture("disklabel-be.img");
    let table = volumes::parse_disklabel(&*be).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Disklabel);
    assert_eq!(table.disk_id.as_deref(), Some("canary-be"));
    assert_eq!(table.partitions.len(), 2);
    let a = table.find(1).unwrap();
    assert_eq!(a.name.as_deref(), Some("a"));
    assert_eq!(a.start, 16 * 512);
    assert_eq!(a.len, 24 * 512);
    assert_eq!(a.type_name.as_deref(), Some("4.3BSD"));
    let b = table.find(2).unwrap();
    assert_eq!(b.name.as_deref(), Some("b"));
    assert_eq!(b.start, 64 * 512);
    assert_eq!(b.len, 32 * 512);
    assert_eq!(b.type_name.as_deref(), Some("ISO9660"));
    assert_eq!(volumes::probe(&*be).unwrap(), table);
}

#[test]
fn canary_freebsd_native_disklabel() {
    // Generated inside a FreeBSD 15.2 arm64 cloud guest with `gpart create -s
    // BSD`, `gpart add -t freebsd-ufs/freebsd-swap`, and raw tags written to
    // each slice.  This is the native FreeBSD encoding (not hand-built).
    let dev = open_fixture("freebsd-disklabel.img");
    let table = volumes::parse_disklabel(&*dev).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Disklabel);
    assert_eq!(table.sector_size, 512);
    assert_eq!(table.disk_id, None);
    assert_eq!(table.partitions.len(), 3);
    let a = table.find(1).unwrap();
    assert_eq!(a.name.as_deref(), Some("a"));
    assert_eq!(a.start, 16 * 512);
    assert_eq!(a.len, 32768 * 512);
    assert_eq!(a.type_name.as_deref(), Some("4.3BSD"));
    let b = table.find(2).unwrap();
    assert_eq!(b.name.as_deref(), Some("b"));
    assert_eq!(b.start, 32784 * 512);
    assert_eq!(b.len, 16384 * 512);
    assert_eq!(b.type_name.as_deref(), Some("swap"));
    let c = table.find(3).unwrap();
    assert_eq!(c.start, 0);
    assert_eq!(c.len, 64 * 1024 * 1024);
    assert_eq!(c.type_name.as_deref(), Some("unused"));
    assert_eq!(volumes::probe(&*dev).unwrap(), table);

    let slice = volumes::open_partition(dev.clone(), PartitionScheme::Disklabel, 1).unwrap();
    let mut tag = [0u8; 13];
    slice.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-FBSD-A");
    let slice = volumes::open_partition(dev, PartitionScheme::Disklabel, 2).unwrap();
    let mut tag = [0u8; 13];
    slice.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-FBSD-B");
}

#[test]
fn canary_disklabel64() {
    let dev = open_fixture("disklabel64.img");
    let table = volumes::parse_disklabel64(&*dev).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Disklabel64);
    assert_eq!(table.sector_size, 512);
    assert_eq!(table.disk_id.as_deref(), Some("canary64"));
    assert_eq!(table.partitions.len(), 2);
    let a = table.find(1).unwrap();
    assert_eq!(a.name.as_deref(), Some("a"));
    assert_eq!(a.start, 32768);
    assert_eq!(a.len, 16384);
    assert_eq!(a.type_name.as_deref(), Some("4.3BSD"));
    let b = table.find(2).unwrap();
    assert_eq!(b.name.as_deref(), Some("b"));
    assert_eq!(b.start, 49152);
    assert_eq!(b.len, 16384);
    assert_eq!(b.type_name.as_deref(), Some("swap"));
    assert_eq!(volumes::probe(&*dev).unwrap(), table);

    let slice = volumes::open_partition(dev.clone(), PartitionScheme::Disklabel64, 1).unwrap();
    let mut tag = [0u8; 11];
    slice.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-64-A");
    let slice = volumes::open_partition(dev, PartitionScheme::Disklabel64, 2).unwrap();
    let mut tag = [0u8; 11];
    slice.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-64-B");
}

#[test]
fn canary_dragonfly_native_disklabel64() {
    // Generated inside a DragonFly BSD 6.4.2 guest with vnconfig and
    // disklabel64, with packid "canary" and raw tags written to slices a/b.
    let dev = open_fixture("dragonfly-disklabel64.img");
    let table = volumes::parse_disklabel64(&*dev).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Disklabel64);
    assert_eq!(table.sector_size, 512);
    assert_eq!(table.disk_id.as_deref(), Some("canary"));
    assert_eq!(table.partitions.len(), 2);
    let a = table.find(1).unwrap();
    assert_eq!(a.name.as_deref(), Some("a"));
    assert_eq!(a.start, 2 * 1024 * 1024);
    assert_eq!(a.len, 16 * 1024 * 1024);
    assert_eq!(a.type_id, "0x07");
    assert_eq!(a.type_name.as_deref(), Some("4.3BSD"));
    let b = table.find(2).unwrap();
    assert_eq!(b.name.as_deref(), Some("b"));
    assert_eq!(b.start, 18 * 1024 * 1024);
    assert_eq!(b.len, 8 * 1024 * 1024);
    assert_eq!(b.type_id, "0x01");
    assert_eq!(b.type_name.as_deref(), Some("swap"));
    assert_eq!(volumes::probe(&*dev).unwrap(), table);

    let slice = volumes::open_partition(dev.clone(), PartitionScheme::Disklabel64, 1).unwrap();
    let mut tag = [0u8; 12];
    slice.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-D64-A");
    let slice = volumes::open_partition(dev, PartitionScheme::Disklabel64, 2).unwrap();
    let mut tag = [0u8; 12];
    slice.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-D64-B");
}

#[test]
fn canary_vtoc() {
    let dev = open_fixture("vtoc.img");
    let table = volumes::parse_vtoc(&*dev).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Vtoc);
    assert_eq!(table.sector_size, 512);
    assert_eq!(table.disk_id.as_deref(), Some("CANARY"));
    assert_eq!(table.partitions.len(), 3);
    let s0 = table.find(1).unwrap();
    assert_eq!(s0.name.as_deref(), Some("s0"));
    assert_eq!(s0.start, 16 * 1024);
    assert_eq!(s0.len, 8 * 1024);
    assert_eq!(s0.type_id, "0x0002");
    assert_eq!(s0.type_name.as_deref(), Some("root"));
    let s1 = table.find(2).unwrap();
    assert_eq!(s1.name.as_deref(), Some("s1"));
    assert_eq!(s1.start, 32 * 1024);
    assert_eq!(s1.len, 16 * 1024);
    assert_eq!(s1.type_name.as_deref(), Some("swap"));
    let s2 = table.find(3).unwrap();
    assert_eq!(s2.name.as_deref(), Some("s2"));
    assert_eq!(s2.start, 0);
    assert_eq!(s2.len, 64 * 1024);
    assert_eq!(s2.type_name.as_deref(), Some("backup (whole disk)"));
    assert_eq!(volumes::probe(&*dev).unwrap(), table);

    let slice = volumes::open_partition(dev.clone(), PartitionScheme::Vtoc, 1).unwrap();
    let mut tag = [0u8; 13];
    slice.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-VTOC-A");
    let slice = volumes::open_partition(dev, PartitionScheme::Vtoc, 2).unwrap();
    let mut tag = [0u8; 13];
    slice.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-VTOC-B");
}

#[test]
fn canary_openindiana_native_vtoc() {
    // Generated inside an OpenIndiana Hipster cloud guest with
    // `lofiadm -l -a`, `fmthard`, and raw tags written to slices s0/s1. This
    // is the native x86/illumos VTOC_16 layout (little-endian, sector 1).
    let dev = open_fixture("openindiana-vtoc.img");
    let table = volumes::parse_vtoc(&*dev).unwrap().unwrap();
    assert_eq!(table.scheme, PartitionScheme::Vtoc);
    assert_eq!(table.sector_size, 512);
    assert_eq!(table.disk_id.as_deref(), Some("CANARY"));
    assert_eq!(table.partitions.len(), 3);
    let s0 = table.find(1).unwrap();
    assert_eq!(s0.name.as_deref(), Some("s0"));
    assert_eq!(s0.start, 2048 * 512);
    assert_eq!(s0.len, 32768 * 512);
    assert_eq!(s0.type_id, "0x0002");
    assert_eq!(s0.type_name.as_deref(), Some("root"));
    let s1 = table.find(2).unwrap();
    assert_eq!(s1.name.as_deref(), Some("s1"));
    assert_eq!(s1.start, 34816 * 512);
    assert_eq!(s1.len, 16384 * 512);
    assert_eq!(s1.type_id, "0x0003");
    assert_eq!(s1.type_name.as_deref(), Some("swap"));
    assert_eq!(s1.flags, 1);
    let s2 = table.find(3).unwrap();
    assert_eq!(s2.name.as_deref(), Some("s2"));
    assert_eq!(s2.start, 0);
    assert_eq!(s2.len, 126976 * 512);
    assert_eq!(s2.type_name.as_deref(), Some("backup (whole disk)"));
    assert_eq!(volumes::probe(&*dev).unwrap(), table);

    let slice = volumes::open_partition(dev.clone(), PartitionScheme::Vtoc, 1).unwrap();
    let mut tag = [0u8; 13];
    slice.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-VTOC-A");
    let slice = volumes::open_partition(dev, PartitionScheme::Vtoc, 2).unwrap();
    let mut tag = [0u8; 13];
    slice.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-VTOC-B");
}

#[test]
fn canary_lvm_linear_lv() {
    let pa = fixture("lvm-a.pv");
    let pb = fixture("lvm-b.pv");
    let raw_a = std::fs::read(&pa).unwrap();
    let raw_b = std::fs::read(&pb).unwrap();
    let dev_a = open_fixture("lvm-a.pv");
    let dev_b = open_fixture("lvm-b.pv");
    let lv = LvmDevice::open(vec![dev_a.clone(), dev_b.clone()], "vg0/lv0").unwrap();
    assert_eq!(lv.size(), 24 * 1024);
    assert!(lv.read_only());

    // First segment: pv0 starting at PE 2, 4 extents of 8 sectors each.
    let pv0_data = 128 * 512 + 2 * 8 * 512;
    let seg1 = &raw_a[pv0_data..pv0_data + 16 * 1024];
    let mut got = vec![0u8; 16 * 1024];
    lv.read_at(0, &mut got).unwrap();
    assert_eq!(got, seg1);

    // Second segment: pv1 starting at PE 1, 2 extents.
    let pv1_data = 128 * 512 + 8 * 512;
    let seg2 = &raw_b[pv1_data..pv1_data + 8 * 1024];
    let mut got = vec![0u8; 8 * 1024];
    lv.read_at(16 * 1024, &mut got).unwrap();
    assert_eq!(got, seg2);

    // Cross-segment read.
    let mut got = vec![0u8; 24 * 1024];
    lv.read_at(0, &mut got).unwrap();
    assert_eq!(&got[..16 * 1024], seg1);
    assert_eq!(&got[16 * 1024..], seg2);

    let spec = format!("lvm@vg0/lv0:file:{},file:{}", pa.display(), pb.display());
    let via_spec = BackendSpec::parse(&spec).unwrap().open(true).unwrap();
    assert_eq!(via_spec.size(), 24 * 1024);
    let mut got = vec![0u8; 24 * 1024];
    via_spec.read_at(0, &mut got).unwrap();
    assert_eq!(&got[..16 * 1024], seg1);
    assert_eq!(&got[16 * 1024..], seg2);
}

#[test]
fn canary_lvm_striped_lv() {
    // Generated by real LVM2 tools (pvcreate/vgcreate/lvcreate -i 2 -I 8K)
    // on two 4 MiB loop devices inside a Linux guest, with tags written
    // through /dev/vg0/lv0. The segment stripes 8 extents (8 KiB chunks)
    // across pv0 and pv1.
    let dev_a = open_fixture("lvm-striped-a.pv");
    let dev_b = open_fixture("lvm-striped-b.pv");
    let lv = LvmDevice::open(vec![dev_a.clone(), dev_b.clone()], "vg0/lv0").unwrap();
    assert_eq!(lv.size(), 8 * 64 * 1024);
    assert!(lv.read_only());

    for (off, tag) in [
        (0u64, b"CANARY-STRIPE-A".as_slice()),
        (8192, b"CANARY-STRIPE-B".as_slice()),
        (16384, b"CANARY-STRIPE-C".as_slice()),
    ] {
        let mut got = [0u8; 15];
        lv.read_at(off, &mut got).unwrap();
        assert_eq!(&got, tag, "logical offset {off}");
    }

    // Raw tags land on the expected stripes and chunks.
    let mut tag = [0u8; 15];
    dev_a.read_at(1024 * 1024, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-STRIPE-A");
    dev_b.read_at(1024 * 1024, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-STRIPE-B");
    dev_a.read_at(1024 * 1024 + 8192, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-STRIPE-C");

    // A read that crosses the 8 KiB stripe chunk boundary.
    let mut cross = [0u8; 8];
    lv.read_at(8192 - 4, &mut cross).unwrap();
    assert_eq!(&cross, b"\0\0\0\0CANA");

    let pa = fixture("lvm-striped-a.pv");
    let pb = fixture("lvm-striped-b.pv");
    let spec = format!("lvm@vg0/lv0:file:{},file:{}", pa.display(), pb.display());
    let via_spec = BackendSpec::parse(&spec).unwrap().open(true).unwrap();
    assert_eq!(via_spec.size(), 512 * 1024);
}

#[test]
fn canary_lvm_thin_pool_and_snapshot() {
    // Native LVM2 thin pool on two 8 MiB loop devices (1 MiB extents, 64 KiB
    // thin chunks), a 2 MiB thin LV and a snapshot:
    //   thinlv: chunk 0 = pat(3), chunk 1 unmapped, chunk 2 = pat(2)
    //   snap:   chunk 0 = pat(1), chunk 1 = pat(4), chunk 2 = pat(2)
    let pat = |seed: u64| -> Vec<u8> {
        (0..65536usize)
            .map(|i| ((i * 31 + seed as usize * 17 + (i >> 8) * 7) & 0xff) as u8)
            .collect()
    };
    let a = mem(fixture_bytes("lvm-thin-a.pv"));
    let b = mem(fixture_bytes("lvm-thin-b.pv"));
    let lv = LvmDevice::open(vec![a.clone(), b.clone()], "vgthin2/thinlv").unwrap();
    assert_eq!(lv.size(), 2 * 1024 * 1024);
    assert!(!lv.read_only());
    let mut got = vec![0u8; lv.size() as usize];
    lv.read_at(0, &mut got).unwrap();
    assert_eq!(&got[..65536], pat(3).as_slice());
    assert!(got[65536..2 * 65536].iter().all(|&b| b == 0));
    assert_eq!(&got[2 * 65536..3 * 65536], pat(2).as_slice());
    assert!(got[3 * 65536..].iter().all(|&b| b == 0));
    // Partial read across a chunk boundary (mapped -> unmapped).
    let mut cross = vec![0xAAu8; 32];
    lv.read_at(65536 - 16, &mut cross).unwrap();
    assert_eq!(&cross[..16], &pat(3)[65520..]);
    assert!(cross[16..].iter().all(|&b| b == 0));

    // Snapshot shares the unchanged blocks and has its own COW blocks.
    let snap = LvmDevice::open(vec![a.clone(), b.clone()], "vgthin2/snap").unwrap();
    assert_eq!(snap.size(), 2 * 1024 * 1024);
    assert!(!snap.read_only());
    let mut got = vec![0u8; snap.size() as usize];
    snap.read_at(0, &mut got).unwrap();
    assert_eq!(&got[..65536], pat(1).as_slice());
    assert_eq!(&got[65536..2 * 65536], pat(4).as_slice());
    assert_eq!(&got[2 * 65536..3 * 65536], pat(2).as_slice());
    assert!(got[3 * 65536..].iter().all(|&b| b == 0));

    // Backend spec selects among VGs/LVs and propagates writability.
    let pa = fixture("lvm-thin-a.pv");
    let pb = fixture("lvm-thin-b.pv");
    let spec = format!(
        "lvm@vgthin2/snap:file:{},file:{}",
        pa.display(),
        pb.display()
    );
    let via_spec = BackendSpec::parse(&spec).unwrap().open(false).unwrap();
    assert!(!via_spec.read_only());
    let mut tag = vec![0u8; 65536];
    via_spec.read_at(65536, &mut tag).unwrap();
    assert_eq!(tag, pat(4));
}

#[test]
fn canary_lvm_thin_write_allocation_and_snapshot_cow() {
    // Writes allocate unmapped chunks, COW shared snapshot blocks, update the
    // dm-thin mappings/details/bitmap space maps, and survive a fresh open.
    let pat = |seed: u64| -> Vec<u8> {
        (0..65536usize)
            .map(|i| ((i * 31 + seed as usize * 17 + (i >> 8) * 7) & 0xff) as u8)
            .collect()
    };
    let a = mem(fixture_bytes("lvm-thin-a.pv"));
    let b = mem(fixture_bytes("lvm-thin-b.pv"));
    let lv = LvmDevice::open(vec![a.clone(), b.clone()], "vgthin2/thinlv").unwrap();
    let snap = LvmDevice::open(vec![a.clone(), b.clone()], "vgthin2/snap").unwrap();
    assert!(!lv.read_only());

    // Allocate a previously unmapped chunk (chunk 1) through the thin pool.
    let new_chunk = pat(7);
    lv.write_at(65536, &new_chunk).unwrap();
    let mut got = vec![0u8; 65536];
    lv.read_at(65536, &mut got).unwrap();
    assert_eq!(got, new_chunk);

    // Chunk 2 shares data block 1 with the snapshot; writing it COWs the
    // origin, leaving the snapshot's chunk 2 unchanged.
    let origin_patch = pat(11);
    lv.write_at(2 * 65536, &origin_patch).unwrap();
    let mut got = vec![0u8; 65536];
    lv.read_at(2 * 65536, &mut got).unwrap();
    assert_eq!(got, origin_patch);
    let mut snap_got = vec![0u8; 65536];
    snap.read_at(2 * 65536, &mut snap_got).unwrap();
    assert_eq!(snap_got, pat(2));

    // Writing the snapshot COWs only snapshot-owned/shared data and leaves the
    // origin's mappings and contents intact.
    let snap_patch = pat(13);
    snap.write_at(0, &snap_patch[..4096]).unwrap();
    let mut snap_got = vec![0u8; 4096];
    snap.read_at(0, &mut snap_got).unwrap();
    assert_eq!(snap_got, &snap_patch[..4096]);
    let mut origin_got = vec![0u8; 65536];
    lv.read_at(0, &mut origin_got).unwrap();
    assert_eq!(origin_got, pat(3));

    // Every change is committed in the dm-thin metadata/data areas and is
    // visible to a fresh open after dropping the old handles.
    drop(lv);
    drop(snap);
    let lv = LvmDevice::open(vec![a.clone(), b.clone()], "vgthin2/thinlv").unwrap();
    let mut got = vec![0u8; 3 * 65536];
    lv.read_at(0, &mut got).unwrap();
    assert_eq!(&got[..65536], pat(3).as_slice());
    assert_eq!(&got[65536..2 * 65536], new_chunk.as_slice());
    assert_eq!(&got[2 * 65536..], origin_patch.as_slice());
    let snap = LvmDevice::open(vec![a.clone(), b.clone()], "vgthin2/snap").unwrap();
    let mut snap_got = vec![0u8; 3 * 65536];
    snap.read_at(0, &mut snap_got).unwrap();
    assert_eq!(&snap_got[..4096], &snap_patch[..4096]);
    assert_eq!(&snap_got[65536..2 * 65536], pat(4).as_slice());
    assert_eq!(&snap_got[2 * 65536..3 * 65536], pat(2).as_slice());

    // Read-only opens never mutate metadata or data.
    let before_a = fixture_bytes("lvm-thin-a.pv");
    let before_b = fixture_bytes("lvm-thin-b.pv");
    let ro_a = Arc::new(MemoryBackend::from_bytes(before_a.clone(), true));
    let ro_b = Arc::new(MemoryBackend::from_bytes(before_b.clone(), true));
    let ro = LvmDevice::open(
        vec![
            ro_a.clone() as Arc<dyn BlockDevice>,
            ro_b.clone() as Arc<dyn BlockDevice>,
        ],
        "vgthin2/thinlv",
    )
    .unwrap();
    assert!(ro.read_only());
    let mut ro_read = vec![0u8; 65536];
    ro.read_at(65536, &mut ro_read).unwrap();
    assert!(ro.write_at(65536, b"x").is_err());
    let mut after_a = vec![0u8; before_a.len()];
    ro_a.read_at(0, &mut after_a).unwrap();
    assert_eq!(after_a, before_a);
    let mut after_b = vec![0u8; before_b.len()];
    ro_b.read_at(0, &mut after_b).unwrap();
    assert_eq!(after_b, before_b);
}

#[test]
fn canary_lvm_mirror_lv() {
    // Native LVM2 mirror LV created with `lvcreate --type mirror -m 1
    // --mirrorlog core` on two 8 MiB loop devices in a Linux guest. The two
    // mirror images live on pv0 and pv1 at PE 0.
    let a = mem(fixture_bytes("lvm-mirror-a.pv"));
    let b = mem(fixture_bytes("lvm-mirror-b.pv"));
    let lv = LvmDevice::open(vec![a.clone(), b.clone()], "vg0/lv0").unwrap();
    assert_eq!(lv.size(), 1024 * 1024);
    assert!(!lv.read_only());

    let mut tag = [0u8; 19];
    lv.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-LVM-MIRROR-A");
    let mut tag = [0u8; 19];
    lv.read_at(512, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-LVM-MIRROR-B");

    let patch = b"LVM mirror write";
    lv.write_at(1234, patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    lv.read_at(1234, &mut got).unwrap();
    assert_eq!(got, patch);
    for dev in [&a, &b] {
        let mut raw = vec![0u8; patch.len()];
        dev.read_at(1024 * 1024 + 1234, &mut raw).unwrap();
        assert_eq!(raw, patch, "both mirror images must be updated");
    }
}

#[test]
fn canary_lvm_raid1_lv() {
    // Native LVM2 RAID1 LV created with `lvcreate --type raid1 -m 1` on two
    // 16 MiB loop devices in a Linux guest. Data images are on pv0/pv1 at PE 1
    // (PE 0 holds the RAID metadata sub-LVs).
    let a = mem(fixture_bytes("lvm-raid1-a.pv"));
    let b = mem(fixture_bytes("lvm-raid1-b.pv"));
    let lv = LvmDevice::open(vec![a.clone(), b.clone()], "vg0/lv0").unwrap();
    assert_eq!(lv.size(), 1024 * 1024);
    assert!(!lv.read_only());

    let mut tag = [0u8; 18];
    lv.read_at(0, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-LVM-RAID1-A");
    let mut tag = [0u8; 18];
    lv.read_at(512, &mut tag).unwrap();
    assert_eq!(&tag, b"CANARY-LVM-RAID1-B");

    let patch = b"LVM raid1 write";
    lv.write_at(1234, patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    lv.read_at(1234, &mut got).unwrap();
    assert_eq!(got, patch);
    for dev in [&a, &b] {
        let mut raw = vec![0u8; patch.len()];
        dev.read_at(1024 * 1024 + 64 * 1024 + 1234, &mut raw)
            .unwrap();
        assert_eq!(raw, patch, "both RAID1 images must be updated");
    }
}

fn lv_pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(31).wrapping_add((i >> 8).wrapping_mul(7)) & 0xff) as u8)
        .collect()
}

#[test]
fn canary_lvm_raid5_and_raid6_lvs() {
    // Native LVM2 RAID5 (3 devices, 2 MiB LV) and RAID6 (5 devices, 3 MiB LV)
    // logical volumes created with `lvcreate --type raid5/raid6` on 6 MiB
    // loop devices (1 MiB extents, 64 KiB stripes). The deterministic pattern
    // was written through /dev/vgfix5/r5 and /dev/vgfix6/r6.
    let r5_names = ["lvm-raid5-a.pv", "lvm-raid5-b.pv", "lvm-raid5-c.pv"];
    let r5_devs: Vec<Arc<dyn BlockDevice>> =
        r5_names.iter().map(|n| mem(fixture_bytes(n))).collect();
    let r5 = LvmDevice::open(r5_devs.clone(), "vgfix5/r5").unwrap();
    assert_eq!(r5.size(), 2 * 1024 * 1024);
    let expected5 = lv_pattern(2 * 1024 * 1024);
    let mut got5 = vec![0u8; expected5.len()];
    r5.read_at(0, &mut got5).unwrap();
    assert_eq!(got5, expected5, "RAID5 canary read");

    // Partial-sector overwrite crossing several stripes; check data and the
    // XOR-zero parity invariant on the raw member images afterwards.
    let patch5: Vec<u8> = (0..70_000).map(|i| ((i * 13) ^ 0x5a) as u8).collect();
    r5.write_at(40_000, &patch5).unwrap();
    let mut got5 = vec![0u8; patch5.len()];
    r5.read_at(40_000, &mut got5).unwrap();
    assert_eq!(got5, patch5);
    // rimage data begins at PE 1 (offset 2 MiB) in each 6 MiB PV.
    let data_at = 2 * 1024 * 1024usize;
    for off in (0..1024 * 1024).step_by(512) {
        let mut parity = [0u8; 512];
        for dev in &r5_devs {
            let mut sec = [0u8; 512];
            dev.read_at((data_at + off) as u64, &mut sec).unwrap();
            for i in 0..512 {
                parity[i] ^= sec[i];
            }
        }
        assert!(
            parity.iter().all(|&b| b == 0),
            "RAID5 parity mismatch at member offset {off}"
        );
    }

    let r6_names = [
        "lvm-raid6-a.pv",
        "lvm-raid6-b.pv",
        "lvm-raid6-c.pv",
        "lvm-raid6-d.pv",
        "lvm-raid6-e.pv",
    ];
    let r6_devs: Vec<Arc<dyn BlockDevice>> =
        r6_names.iter().map(|n| mem(fixture_bytes(n))).collect();
    let r6 = LvmDevice::open(r6_devs.clone(), "vgfix6/r6").unwrap();
    assert_eq!(r6.size(), 3 * 1024 * 1024);
    let mut expected6 = lv_pattern(3 * 1024 * 1024);
    let mut got6 = vec![0u8; expected6.len()];
    r6.read_at(0, &mut got6).unwrap();
    assert_eq!(got6, expected6, "RAID6 canary read");

    fn gf_pow_two(mut exp: usize) -> u8 {
        let mut v = 1u8;
        while exp > 0 {
            v = gf_mul(v, 2);
            exp -= 1;
        }
        v
    }
    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1d;
            }
            b >>= 1;
        }
        p
    }
    let check_r6_parity = |model: &[u8]| {
        let data_at = 2 * 1024 * 1024u64;
        let chunks = model.len() / 512;
        for logical in 0..chunks as u64 {
            let chunk = logical / 128;
            let within = logical % 128;
            let stripe = chunk / 3;
            let dd0 = (chunk % 3) as usize;
            let pd = (stripe % 5) as usize;
            let qd = (pd + 1) % 5;
            let dd = if pd == 4 {
                dd0 + 1
            } else if dd0 >= pd {
                dd0 + 2
            } else {
                dd0
            };
            let member_sector = stripe * 128 + within;
            let mut sectors = [[0u8; 512]; 5];
            for (role, sec) in sectors.iter_mut().enumerate() {
                r6_devs[role]
                    .read_at(data_at + (member_sector * 512), sec)
                    .unwrap();
            }
            let expected_data = &model[logical as usize * 512..(logical as usize + 1) * 512];
            assert_eq!(&sectors[dd], expected_data, "RAID6 raw data role {dd}");
            let mut p = [0u8; 512];
            let mut q = [0u8; 512];
            for (role, sec) in sectors.iter().enumerate() {
                if role == pd || role == qd {
                    continue;
                }
                let coeff = gf_pow_two(role);
                for i in 0..512 {
                    p[i] ^= sec[i];
                    q[i] ^= gf_mul(sec[i], coeff);
                }
            }
            assert_eq!(
                sectors[pd], p,
                "RAID6 P mismatch at logical sector {logical}"
            );
            assert_eq!(
                sectors[qd], q,
                "RAID6 Q mismatch at logical sector {logical}"
            );
        }
    };
    check_r6_parity(&expected6);

    let patch6: Vec<u8> = (0..50_000).map(|i| ((i * 17) ^ 0xa5) as u8).collect();
    r6.write_at(100_000, &patch6).unwrap();
    expected6[100_000..150_000].copy_from_slice(&patch6);
    let mut got6 = vec![0u8; patch6.len()];
    r6.read_at(100_000, &mut got6).unwrap();
    assert_eq!(got6, patch6);
    check_r6_parity(&expected6);
}

#[test]
fn cli_parts_canaries() {
    for (name, expected) in [
        (
            "disklabel-le.img",
            [
                "scheme: disklabel",
                "disk_id: canary-le",
                "name=a start=4096",
            ],
        ),
        (
            "disklabel-be.img",
            [
                "scheme: disklabel",
                "disk_id: canary-be",
                "name=a start=8192",
            ],
        ),
        (
            "disklabel64.img",
            [
                "scheme: disklabel64",
                "disk_id: canary64",
                "name=a start=32768",
            ],
        ),
        (
            "dragonfly-disklabel64.img",
            [
                "scheme: disklabel64",
                "disk_id: canary",
                "name=a start=2097152",
            ],
        ),
        (
            "freebsd-disklabel.img",
            [
                "scheme: disklabel",
                "name=a start=8192",
                "name=b start=16785408",
            ],
        ),
        (
            "vtoc.img",
            ["scheme: vtoc", "disk_id: CANARY", "name=s0 start=16384"],
        ),
        (
            "openindiana-vtoc.img",
            [
                "scheme: vtoc",
                "name=s0 start=1048576",
                "2: type=0x0003 (swap) name=s1 start=17825792 size=8388608 (8.00 MiB) flags=0x1",
            ],
        ),
    ] {
        let path = fixture(name);
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
            .args(["parts", &format!("file:{}", path.display())])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        for needle in expected {
            assert!(
                text.contains(needle),
                "{name}: missing {needle:?} in:\n{text}"
            );
        }
    }
}

#[test]
fn partition_canaries_reject_corruption() {
    // BSD disklabel: bad second magic and out-of-range partition.
    let mut bytes = fixture_bytes("disklabel-le.img");
    bytes[512 + 132] ^= 0xFF;
    assert!(volumes::parse_disklabel(&*mem(bytes)).is_err());

    let mut bytes = fixture_bytes("disklabel-le.img");
    bytes[512 + 148..512 + 152].copy_from_slice(&1000u32.to_le_bytes());
    assert!(volumes::parse_disklabel(&*mem(bytes)).is_err());

    // disklabel64: bad CRC, bad partition count, out-of-range partition.
    let mut bytes = fixture_bytes("disklabel64.img");
    bytes[516] ^= 0xFF;
    assert!(volumes::parse_disklabel64(&*mem(bytes)).is_err());

    let mut bytes = fixture_bytes("disklabel64.img");
    bytes[524..528].copy_from_slice(&17u32.to_le_bytes());
    assert!(volumes::parse_disklabel64(&*mem(bytes)).is_err());

    let mut bytes = fixture_bytes("disklabel64.img");
    bytes[712 + 8..712 + 16].copy_from_slice(&(1024u64 * 1024).to_le_bytes());
    let end = 712 + 2 * 64;
    let mut crc_buf = bytes[512..end].to_vec();
    crc_buf[4..8].fill(0);
    let crc = crc32(&crc_buf);
    bytes[516..520].copy_from_slice(&crc.to_le_bytes());
    assert!(volumes::parse_disklabel64(&*mem(bytes)).is_err());

    // Sun VTOC: bad checksum, bad magic, and a checksum-correct out-of-range slice.
    let mut bytes = fixture_bytes("vtoc.img");
    bytes[510] ^= 0xFF;
    assert!(volumes::parse_vtoc(&*mem(bytes)).is_err());

    let mut bytes = fixture_bytes("vtoc.img");
    bytes[508] ^= 0xFF;
    assert!(volumes::parse_vtoc(&*mem(bytes)).unwrap().is_none());

    let mut bytes = fixture_bytes("vtoc.img");
    bytes[444 + 4..444 + 8].copy_from_slice(&1000u32.to_be_bytes());
    let csum = vtoc_checksum(&bytes[..512]);
    bytes[510..512].copy_from_slice(&csum.to_be_bytes());
    assert!(volumes::parse_vtoc(&*mem(bytes)).is_err());

    // x86 VTOC_16 label at sector 1: bad checksum and out-of-range slice.
    let mut bytes = fixture_bytes("openindiana-vtoc.img");
    bytes[512 + 510] ^= 0xFF;
    assert!(volumes::parse_vtoc(&*mem(bytes)).is_err());

    let mut bytes = fixture_bytes("openindiana-vtoc.img");
    let base = 512 + 72;
    bytes[base + 8..base + 12].copy_from_slice(&1_000_000u32.to_le_bytes());
    let mut csum = 0u16;
    for chunk in bytes[512..1024].as_chunks::<2>().0 {
        csum ^= u16::from_le_bytes(*chunk);
    }
    bytes[512 + 510..512 + 512].copy_from_slice(&csum.to_le_bytes());
    assert!(volumes::parse_vtoc(&*mem(bytes)).is_err());
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn vtoc_checksum(label: &[u8]) -> u16 {
    let mut csum = 0u16;
    for chunk in label[..510].as_chunks::<2>().0 {
        csum ^= u16::from_be_bytes(*chunk);
    }
    csum
}

#[test]
fn partition_parsers_survive_truncated_and_random_inputs() {
    let mut seed = 0x1234_5678_9abc_def0u64;
    for len in [0usize, 1, 511, 512, 1023, 2048, 4096, 65536] {
        let mut bytes = vec![0u8; len];
        for b in &mut bytes {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = seed as u8;
        }
        let dev = mem(bytes.clone());
        let _ = volumes::parse_disklabel(&*dev);
        let _ = volumes::parse_disklabel64(&*dev);
        let _ = volumes::parse_vtoc(&*dev);
        let _ = volumes::probe(&*dev);
    }
    // Magic bytes with otherwise garbage payloads must not panic either.
    for (off, magic) in [(0usize, 0x8256_4557u32), (512usize, 0xc446_4c59u32)] {
        let mut bytes = vec![0u8; 4096];
        bytes[off..off + 4].copy_from_slice(&magic.to_le_bytes());
        let dev = mem(bytes);
        let _ = volumes::parse_disklabel(&*dev);
        let _ = volumes::parse_disklabel64(&*dev);
    }
}
