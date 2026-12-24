//! Linux md RAID superblock parsing and assembled array I/O tests.

use buse::backends::{BackendSpec, DriverKind, MemoryBackend};
use buse::volumes::MdDevice;
use buse::BlockDevice;
use std::sync::Arc;

#[derive(Clone, Copy, Debug)]
enum Meta {
    V11,
    V12,
    V10,
    V090,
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

fn checksum_v1(buf: &mut [u8], max_dev: usize) {
    let needed = 256 + max_dev * 2;
    buf[216..220].fill(0);
    let mut sum = 0u64;
    let mut i = 0usize;
    while i + 4 <= needed {
        sum = sum.wrapping_add(u64::from(u32::from_le_bytes(
            buf[i..i + 4].try_into().unwrap(),
        )));
        i += 4;
    }
    if needed - i == 2 {
        sum = sum.wrapping_add(u64::from(u16::from_le_bytes(
            buf[i..i + 2].try_into().unwrap(),
        )));
    }
    let csum = ((sum & 0xffff_ffff) + (sum >> 32)) as u32;
    buf[216..220].copy_from_slice(&csum.to_le_bytes());
}

fn checksum_v0(buf: &mut [u8]) {
    buf[152..156].fill(0);
    let mut sum = 0u64;
    for chunk in buf[..4096].as_chunks::<4>().0 {
        sum = sum.wrapping_add(u64::from(u32::from_le_bytes(*chunk)));
    }
    let csum = ((sum & 0xffff_ffff) + (sum >> 32)) as u32;
    buf[152..156].copy_from_slice(&csum.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn make_member(
    meta: Meta,
    dev_number: usize,
    role: u16,
    level: i32,
    layout: u32,
    raid_disks: usize,
    chunk_sectors: u32,
    component_sectors: u64,
) -> MemoryBackend {
    let dev_sectors: u64 = if matches!(meta, Meta::V090) { 256 } else { 64 };
    let data_offset: u64 = match meta {
        Meta::V11 | Meta::V12 => 16,
        Meta::V10 => 0,
        Meta::V090 => 0,
    };
    let mut image = vec![0u8; (dev_sectors * 512) as usize];
    let mut sb = vec![0u8; 4096];
    let super_offset = match meta {
        Meta::V11 => 0u64,
        Meta::V12 => 8u64,
        Meta::V10 => (dev_sectors - 16) & !7,
        Meta::V090 => (dev_sectors & !127) - 128,
    };
    match meta {
        Meta::V11 | Meta::V12 | Meta::V10 => {
            sb[0..4].copy_from_slice(&0xa92b_4efcu32.to_le_bytes());
            sb[4..8].copy_from_slice(&1u32.to_le_bytes());
            sb[16..32].fill(0xAB);
            sb[32..39].copy_from_slice(b"testmd0");
            sb[72..76].copy_from_slice(&(level as u32).to_le_bytes());
            sb[76..80].copy_from_slice(&layout.to_le_bytes());
            sb[80..88].copy_from_slice(&component_sectors.to_le_bytes());
            sb[88..92].copy_from_slice(&chunk_sectors.to_le_bytes());
            sb[92..96].copy_from_slice(&(raid_disks as u32).to_le_bytes());
            sb[128..136].copy_from_slice(&data_offset.to_le_bytes());
            sb[136..144].copy_from_slice(&component_sectors.to_le_bytes());
            sb[144..152].copy_from_slice(&super_offset.to_le_bytes());
            sb[160..164].copy_from_slice(&(dev_number as u32).to_le_bytes());
            sb[220..224].copy_from_slice(&(raid_disks as u32).to_le_bytes());
            sb[256 + dev_number * 2..258 + dev_number * 2].copy_from_slice(&role.to_le_bytes());
            checksum_v1(&mut sb, raid_disks);
        }
        Meta::V090 => {
            sb[0..4].copy_from_slice(&0xa92b_4efcu32.to_le_bytes());
            sb[4..8].copy_from_slice(&0u32.to_le_bytes());
            sb[8..12].copy_from_slice(&90u32.to_le_bytes());
            sb[20..24].copy_from_slice(&0x1111_1111u32.to_le_bytes());
            sb[28..32].copy_from_slice(&(level as u32).to_le_bytes());
            sb[32..36].copy_from_slice(&((component_sectors / 2) as u32).to_le_bytes());
            sb[40..44].copy_from_slice(&(raid_disks as u32).to_le_bytes());
            sb[52..56].copy_from_slice(&0x2222_2222u32.to_le_bytes());
            sb[56..60].copy_from_slice(&0x3333_3333u32.to_le_bytes());
            sb[60..64].copy_from_slice(&0x4444_4444u32.to_le_bytes());
            sb[256..260].copy_from_slice(&layout.to_le_bytes());
            sb[260..264].copy_from_slice(&(chunk_sectors * 512).to_le_bytes());
            let this_disk = 3968usize;
            sb[this_disk..this_disk + 4].copy_from_slice(&(dev_number as u32).to_le_bytes());
            sb[this_disk + 12..this_disk + 16].copy_from_slice(&(role as u32).to_le_bytes());
            sb[this_disk + 16..this_disk + 20].copy_from_slice(&6u32.to_le_bytes());
            checksum_v0(&mut sb);
        }
    }
    let off = (super_offset * 512) as usize;
    image[off..off + 4096].copy_from_slice(&sb);
    MemoryBackend::from_bytes(image, false)
}

fn build_array(
    meta: Meta,
    level: i32,
    layout: u32,
    raid_disks: usize,
    chunk_sectors: u32,
    component_sectors: u64,
) -> (MdDevice, Vec<Arc<MemoryBackend>>) {
    let mut members = Vec::new();
    for role in 0..raid_disks {
        let m = make_member(
            meta,
            role,
            role as u16,
            level,
            layout,
            raid_disks,
            chunk_sectors,
            component_sectors,
        );
        members.push(Arc::new(m));
    }
    let devs: Vec<Arc<dyn BlockDevice>> = members.iter().map(|m| m.clone() as _).collect();
    let md = MdDevice::assemble(devs).unwrap();
    (md, members)
}

fn data_offset_bytes(meta: Meta) -> u64 {
    match meta {
        Meta::V11 | Meta::V12 => 16 * 512,
        Meta::V10 | Meta::V090 => 0,
    }
}

#[test]
fn md_raid0_raid1_linear_and_versions() {
    for meta in [Meta::V11, Meta::V12, Meta::V10, Meta::V090] {
        let (dev, members) = build_array(meta, 1, 0, 2, 0, 16);
        assert_eq!(dev.size(), 16 * 512);
        let data = pattern(0x11, 8192);
        dev.write_at(0, &data).unwrap();
        let mut got = vec![0u8; data.len()];
        dev.read_at(0, &mut got).unwrap();
        assert_eq!(got, data);
        // Both mirrors hold identical bytes at the member data offset.
        for member in &members {
            let mut raw = vec![0u8; 8192];
            member.read_at(data_offset_bytes(meta), &mut raw).unwrap();
            assert_eq!(raw, data);
        }
    }

    let (dev, members) = build_array(Meta::V12, 0, 0, 2, 4, 16);
    assert_eq!(dev.size(), 32 * 512);
    let data = pattern(0x22, 32 * 512);
    dev.write_at(0, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
    // RAID0 stripes 4-sector chunks across the two members.
    let mut chunk = vec![0u8; 4 * 512];
    members[0].read_at(16 * 512, &mut chunk).unwrap();
    assert_eq!(chunk, data[..4 * 512]);
    members[1].read_at(16 * 512, &mut chunk).unwrap();
    assert_eq!(chunk, data[4 * 512..8 * 512]);

    // Linear concatenates role 0 then role 1 with unequal member sizes.
    let m0 = Arc::new(make_member(Meta::V12, 0, 0, -1, 0, 2, 0, 8));
    let m1 = Arc::new(make_member(Meta::V12, 1, 1, -1, 0, 2, 0, 16));
    let devs: Vec<Arc<dyn BlockDevice>> = vec![m0.clone(), m1.clone()];
    let linear = MdDevice::assemble(devs).unwrap();
    assert_eq!(linear.size(), 24 * 512);
    let data = pattern(0x33, 24 * 512);
    linear.write_at(0, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    linear.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
    let mut raw0 = vec![0u8; 8 * 512];
    m0.read_at(16 * 512, &mut raw0).unwrap();
    assert_eq!(raw0, data[..8 * 512]);
    let mut raw1 = vec![0u8; 16 * 512];
    m1.read_at(16 * 512, &mut raw1).unwrap();
    assert_eq!(raw1, data[8 * 512..]);
}

fn verify_parity_raid4(
    members: &[Arc<MemoryBackend>],
    meta: Meta,
    stripes: usize,
    chunk_sectors: u64,
    chunk_bytes: usize,
) {
    let off = data_offset_bytes(meta) as usize;
    let data_disks = members.len() - 1;
    for stripe in 0..stripes {
        let mut parity = vec![0u8; chunk_bytes];
        for member in members.iter().take(data_disks) {
            let mut buf = vec![0u8; chunk_bytes];
            let at = off + ((stripe as u64 * chunk_sectors) * 512) as usize;
            member.read_at(at as u64, &mut buf).unwrap();
            for (p, b) in parity.iter_mut().zip(&buf) {
                *p ^= b;
            }
        }
        let mut stored = vec![0u8; chunk_bytes];
        let at = off + ((stripe as u64 * chunk_sectors) * 512) as usize;
        members[data_disks].read_at(at as u64, &mut stored).unwrap();
        assert_eq!(stored, parity, "raid4 parity mismatch in stripe {stripe}");
    }
}

fn verify_parity_raid5_ls(
    members: &[Arc<MemoryBackend>],
    meta: Meta,
    stripes: usize,
    chunk_sectors: u64,
    chunk_bytes: usize,
) {
    let off = data_offset_bytes(meta) as usize;
    let n = members.len();
    let data_disks = n - 1;
    for stripe in 0..stripes {
        let pd_idx = data_disks - (stripe % n);
        let mut parity = vec![0u8; chunk_bytes];
        for (disk, member) in members.iter().enumerate().take(n) {
            if disk == pd_idx {
                continue;
            }
            let mut buf = vec![0u8; chunk_bytes];
            let at = off + ((stripe as u64 * chunk_sectors) * 512) as usize;
            member.read_at(at as u64, &mut buf).unwrap();
            for (p, b) in parity.iter_mut().zip(&buf) {
                *p ^= b;
            }
        }
        let mut stored = vec![0u8; chunk_bytes];
        let at = off + ((stripe as u64 * chunk_sectors) * 512) as usize;
        members[pd_idx].read_at(at as u64, &mut stored).unwrap();
        assert_eq!(stored, parity, "raid5 parity mismatch in stripe {stripe}");
    }
}

#[test]
fn md_raid4_raid5_raid6_roundtrip_and_parity() {
    // RAID4: last member is dedicated parity.
    let (dev, members) = build_array(Meta::V12, 4, 0, 3, 4, 16);
    assert_eq!(dev.size(), 2 * 16 * 512);
    let data = pattern(0x44, (2 * 16 * 512) as usize);
    dev.write_at(0, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
    verify_parity_raid4(&members, Meta::V12, 4, 4, 4 * 512);

    // Partial-sector write updates data and parity via RMW.
    let patch = pattern(0x45, 777);
    dev.write_at(123, &patch).unwrap();
    let mut p = vec![0u8; patch.len()];
    dev.read_at(123, &mut p).unwrap();
    assert_eq!(p, patch);
    verify_parity_raid4(&members, Meta::V12, 4, 4, 4 * 512);

    // RAID5 default layout is left-symmetric (2).
    let (dev, members) = build_array(Meta::V12, 5, 2, 3, 4, 16);
    assert_eq!(dev.size(), 2 * 16 * 512);
    let data = pattern(0x55, (2 * 16 * 512) as usize);
    dev.write_at(0, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
    verify_parity_raid5_ls(&members, Meta::V12, 4, 4, 4 * 512);
    let patch = pattern(0x56, 1500);
    dev.write_at(4096 - 700, &patch).unwrap();
    let mut p = vec![0u8; patch.len()];
    dev.read_at(4096 - 700, &mut p).unwrap();
    assert_eq!(p, patch);
    verify_parity_raid5_ls(&members, Meta::V12, 4, 4, 4 * 512);

    // RAID6 (4 disks, 2 data + P + Q), default left-symmetric layout.
    let (dev, members) = build_array(Meta::V12, 6, 2, 4, 4, 8);
    assert_eq!(dev.size(), 2 * 8 * 512);
    let data = pattern(0x66, (2 * 8 * 512) as usize);
    dev.write_at(0, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
    // P is the XOR of the two data chunks in each stripe.
    let off = data_offset_bytes(Meta::V12) as usize;
    for stripe in 0..2u64 {
        let pd = 3 - (stripe as usize % 4);
        let qd = (pd + 1) % 4;
        let mut p_expected = vec![0u8; 4 * 512];
        for (disk, member) in members.iter().enumerate().take(4) {
            if disk == pd || disk == qd {
                continue;
            }
            let mut buf = vec![0u8; 4 * 512];
            member
                .read_at(off as u64 + stripe * 4 * 512, &mut buf)
                .unwrap();
            for (p, b) in p_expected.iter_mut().zip(&buf) {
                *p ^= b;
            }
        }
        let mut stored = vec![0u8; 4 * 512];
        members[pd]
            .read_at(off as u64 + stripe * 4 * 512, &mut stored)
            .unwrap();
        assert_eq!(stored, p_expected, "raid6 P mismatch in stripe {stripe}");
    }
    let patch = pattern(0x67, 999);
    dev.write_at(333, &patch).unwrap();
    let mut p = vec![0u8; patch.len()];
    dev.read_at(333, &mut p).unwrap();
    assert_eq!(p, patch);

    // Read-only propagation from any member.
    let ro_members: Vec<Arc<dyn BlockDevice>> = (0..3)
        .map(|role| {
            let m = make_member(Meta::V12, role, role as u16, 5, 2, 3, 4, 16);
            let mut bytes = vec![0u8; m.size() as usize];
            m.read_at(0, &mut bytes).unwrap();
            Arc::new(MemoryBackend::from_bytes(bytes, true)) as Arc<dyn BlockDevice>
        })
        .collect();
    let ro_md = MdDevice::assemble(ro_members).unwrap();
    assert!(ro_md.read_only());
    assert!(ro_md.write_at(0, b"x").is_err());
}

#[test]
fn md_clustered_feature_metadata() {
    let mut first_dev: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(1, true).unwrap());
    for role in 0..2usize {
        let m = make_member(Meta::V12, role, role as u16, 1, 0, 2, 0, 16);
        let mut bytes = vec![0u8; m.size() as usize];
        m.read_at(0, &mut bytes).unwrap();
        bytes[4096 + 8..4096 + 12].copy_from_slice(&(1u32 << 8).to_le_bytes());
        let sb = &mut bytes[4096..8192];
        checksum_v1(sb, 2);
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(bytes, false));
        if role == 0 {
            first_dev = dev;
            continue;
        }
        let md = MdDevice::assemble(vec![first_dev.clone(), dev]).unwrap();
        let data = pattern(0xC1, 16 * 512);
        md.write_at(0, &data).unwrap();
        let mut got = vec![0u8; data.len()];
        md.read_at(0, &mut got).unwrap();
        assert_eq!(got, data);
    }
}

#[test]
fn md_journal_member_metadata() {
    let mut devs: Vec<Arc<dyn BlockDevice>> = Vec::new();
    let (base, members) = build_array(Meta::V12, 1, 0, 2, 0, 16);
    let data = pattern(0x71, 16 * 512);
    base.write_at(0, &data).unwrap();
    for m in members.iter().take(2) {
        let m = m.clone();
        let mut bytes = vec![0u8; m.size() as usize];
        m.read_at(0, &mut bytes).unwrap();
        bytes[4096 + 8..4096 + 12].copy_from_slice(&(1u32 << 9).to_le_bytes());
        checksum_v1(&mut bytes[4096..8192], 2);
        devs.push(Arc::new(MemoryBackend::from_bytes(bytes, false)));
    }
    // Journal member: role 0xfffd, same array UUID, feature JOURNAL set.
    let j = make_member(Meta::V12, 0, 0xfffd, 1, 0, 2, 0, 16);
    let mut jb = vec![0u8; j.size() as usize];
    j.read_at(0, &mut jb).unwrap();
    jb[4096 + 8..4096 + 12].copy_from_slice(&(1u32 << 9).to_le_bytes());
    jb[4096 + 16..4096 + 32].copy_from_slice(&[0xAB; 16]);
    jb[4096 + 256..4096 + 258].copy_from_slice(&0xfffdu16.to_le_bytes());
    checksum_v1(&mut jb[4096..8192], 2);
    devs.push(Arc::new(MemoryBackend::from_bytes(jb, false)));
    let md = MdDevice::assemble(devs).unwrap();
    let mut got = vec![0u8; data.len()];
    md.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
}

#[test]
fn md_raid10_near_roundtrip_and_degraded() {
    // 4-disk classic RAID10 and 3-disk RAID1E both use near=2 (layout 0x102).
    for raid_disks in [4usize, 3] {
        let (dev, members) = build_array(Meta::V12, 10, 0x102, raid_disks, 4, 16);
        let expected_chunks = (16 / 4) * raid_disks / 2;
        assert_eq!(dev.size(), (expected_chunks * 4 * 512) as u64);
        let data = pattern(0x90 + raid_disks as u64, dev.size() as usize);
        dev.write_at(0, &data).unwrap();
        let mut got = vec![0u8; data.len()];
        dev.read_at(0, &mut got).unwrap();
        assert_eq!(got, data);

        // Drop one member: every chunk still has at least one copy.
        let present: Vec<Arc<dyn BlockDevice>> = members
            .iter()
            .skip(1)
            .map(|m| m.clone() as Arc<dyn BlockDevice>)
            .collect();
        let degraded = MdDevice::assemble(present).unwrap();
        assert_eq!(degraded.size(), dev.size());
        let mut got = vec![0u8; data.len()];
        degraded.read_at(0, &mut got).unwrap();
        assert_eq!(got, data);
        let patch = pattern(0x9A + raid_disks as u64, data.len());
        degraded.write_at(0, &patch).unwrap();
        let mut got = vec![0u8; patch.len()];
        degraded.read_at(0, &mut got).unwrap();
        assert_eq!(got, patch);
    }

    // Removing both copies of the first chunk makes only that chunk unreadable.
    let (dev, members) = build_array(Meta::V12, 10, 0x102, 4, 4, 16);
    let data = pattern(0xBB, dev.size() as usize);
    dev.write_at(0, &data).unwrap();
    let present: Vec<Arc<dyn BlockDevice>> = members
        .iter()
        .skip(2)
        .map(|m| m.clone() as Arc<dyn BlockDevice>)
        .collect();
    let degraded = MdDevice::assemble(present).unwrap();
    let mut chunk0 = vec![0u8; 4 * 512];
    assert!(degraded.read_at(0, &mut chunk0).is_err());
    let mut chunk1 = vec![0u8; 4 * 512];
    degraded.read_at(4 * 512, &mut chunk1).unwrap();
    assert_eq!(chunk1, data[4 * 512..8 * 512]);
}

#[test]
fn md_degraded_raid1_raid5_and_raid6() {
    // RAID1 with one of two mirrors missing.
    let (dev, members) = build_array(Meta::V12, 1, 0, 2, 0, 16);
    let data = pattern(0xCC, (16 * 512) as usize);
    dev.write_at(0, &data).unwrap();
    let present = vec![members[1].clone() as Arc<dyn BlockDevice>];
    let degraded = MdDevice::assemble(present).unwrap();
    assert_eq!(degraded.size(), dev.size());
    let mut got = vec![0u8; data.len()];
    degraded.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
    let patch = pattern(0xCD, data.len());
    degraded.write_at(0, &patch).unwrap();
    let mut got = vec![0u8; patch.len()];
    degraded.read_at(0, &mut got).unwrap();
    assert_eq!(got, patch);
    let mut raw = vec![0u8; patch.len()];
    members[1]
        .read_at(data_offset_bytes(Meta::V12), &mut raw)
        .unwrap();
    assert_eq!(raw, patch);

    // RAID5 with one missing member (data or parity depending on stripe).
    for drop_role in 0..3usize {
        let (dev, members) = build_array(Meta::V12, 5, 2, 3, 4, 16);
        let data = pattern(0xDD, dev.size() as usize);
        dev.write_at(0, &data).unwrap();
        let present: Vec<Arc<dyn BlockDevice>> = members
            .iter()
            .enumerate()
            .filter(|(role, _)| *role != drop_role)
            .map(|(_, m)| m.clone() as Arc<dyn BlockDevice>)
            .collect();
        let degraded = MdDevice::assemble(present).unwrap();
        let mut got = vec![0u8; data.len()];
        degraded.read_at(0, &mut got).unwrap();
        assert_eq!(got, data, "RAID5 read with role {drop_role} missing");
        let patch = pattern(0xE0 + drop_role as u64, data.len());
        degraded.write_at(0, &patch).unwrap();
        let mut got = vec![0u8; patch.len()];
        degraded.read_at(0, &mut got).unwrap();
        assert_eq!(got, patch, "RAID5 write with role {drop_role} missing");
        // Reassembling the same degraded member set still sees the new data.
        let present: Vec<Arc<dyn BlockDevice>> = members
            .iter()
            .enumerate()
            .filter(|(role, _)| *role != drop_role)
            .map(|(_, m)| m.clone() as Arc<dyn BlockDevice>)
            .collect();
        let again = MdDevice::assemble(present).unwrap();
        let mut got = vec![0u8; patch.len()];
        again.read_at(0, &mut got).unwrap();
        assert_eq!(
            got, patch,
            "RAID5 reassembled with role {drop_role} missing"
        );
    }

    // RAID6 with any two missing members (up to two data disks reconstructed
    // from P and Q, or one data disk reconstructed from the remaining parity).
    for drop in [(0usize, 1usize), (0, 2), (2, 3)] {
        let (dev, members) = build_array(Meta::V12, 6, 2, 4, 4, 8);
        let data = pattern(0xEE, dev.size() as usize);
        dev.write_at(0, &data).unwrap();
        let present: Vec<Arc<dyn BlockDevice>> = members
            .iter()
            .enumerate()
            .filter(|(role, _)| *role != drop.0 && *role != drop.1)
            .map(|(_, m)| m.clone() as Arc<dyn BlockDevice>)
            .collect();
        let degraded = MdDevice::assemble(present).unwrap();
        let mut got = vec![0u8; data.len()];
        degraded.read_at(0, &mut got).unwrap();
        assert_eq!(got, data, "RAID6 read with roles {drop:?} missing");
        let patch = pattern(0xF0 + drop.0 as u64, data.len());
        degraded.write_at(0, &patch).unwrap();
        let mut got = vec![0u8; patch.len()];
        degraded.read_at(0, &mut got).unwrap();
        assert_eq!(got, patch, "RAID6 write with roles {drop:?} missing");
        let present: Vec<Arc<dyn BlockDevice>> = members
            .iter()
            .enumerate()
            .filter(|(role, _)| *role != drop.0 && *role != drop.1)
            .map(|(_, m)| m.clone() as Arc<dyn BlockDevice>)
            .collect();
        let again = MdDevice::assemble(present).unwrap();
        let mut got = vec![0u8; patch.len()];
        again.read_at(0, &mut got).unwrap();
        assert_eq!(got, patch, "RAID6 reassembled with roles {drop:?} missing");
    }
}

fn fixture(name: &str) -> Arc<MemoryBackend> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/md")
        .join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    Arc::new(MemoryBackend::from_bytes(bytes, false))
}

#[test]
fn md_raid10_far_sets_mode_1_and_2() {
    // layout = (far_sets << 17) | (far << 8) | near.
    for (far_sets, raid_disks) in [(1u32, 5usize), (1, 6), (2, 4)] {
        let layout = (far_sets << 17) | (2 << 8) | 1;
        let (dev, members) = build_array(Meta::V12, 10, layout, raid_disks, 4, 16);
        assert!(dev.size() > 0);
        let data = pattern(
            0xFA0 + far_sets as u64 + raid_disks as u64,
            dev.size() as usize,
        );
        dev.write_at(0, &data).unwrap();
        let mut got = vec![0u8; data.len()];
        dev.read_at(0, &mut got).unwrap();
        assert_eq!(got, data, "far_sets={far_sets} disks={raid_disks}");

        // One missing member still leaves a readable copy of every chunk.
        let present: Vec<Arc<dyn BlockDevice>> = members
            .iter()
            .skip(1)
            .map(|m| m.clone() as Arc<dyn BlockDevice>)
            .collect();
        let degraded = MdDevice::assemble(present).unwrap();
        let mut got = vec![0u8; data.len()];
        degraded.read_at(0, &mut got).unwrap();
        assert_eq!(got, data, "degraded far_sets={far_sets}");
        let patch = pattern(0xFB0 + far_sets as u64, data.len());
        degraded.write_at(0, &patch).unwrap();
        let mut got = vec![0u8; patch.len()];
        degraded.read_at(0, &mut got).unwrap();
        assert_eq!(got, patch, "degraded write far_sets={far_sets}");
    }
}

#[test]
fn md_native_raid10_fixture_full_and_degraded() {
    // Generated by mdadm 4.5 (metadata 1.2, 64K chunks, near=2) on four
    // 4 MiB loop devices in a Linux guest, with tags written through /dev/md0.
    let members: Vec<Arc<dyn BlockDevice>> = (0..4)
        .map(|i| fixture(&format!("r10-{i}.img")) as Arc<dyn BlockDevice>)
        .collect();
    let md = MdDevice::assemble(members.clone()).unwrap();
    assert_eq!(md.size(), 6 * 1024 * 1024);
    for (offset, tag) in [
        (0u64, b"CANARY-MD10-A".as_slice()),
        (65536, b"CANARY-MD10-B".as_slice()),
        (131072, b"CANARY-MD10-C".as_slice()),
    ] {
        let mut got = [0u8; 13];
        md.read_at(offset, &mut got).unwrap();
        assert_eq!(&got, tag, "logical offset {offset}");
    }

    // Drop role 0: every chunk still has a copy on role 1 or roles 2/3.
    let degraded_members = vec![members[1].clone(), members[2].clone(), members[3].clone()];
    let degraded = MdDevice::assemble(degraded_members).unwrap();
    let mut got = [0u8; 13];
    degraded.read_at(0, &mut got).unwrap();
    assert_eq!(&got, b"CANARY-MD10-A");
    degraded.write_at(0, b"CANARY-MD10-X").unwrap();
    degraded.read_at(0, &mut got).unwrap();
    assert_eq!(&got, b"CANARY-MD10-X");
    // The write went to the surviving copy on role 1.
    let mut raw = [0u8; 13];
    members[1].read_at(1024 * 1024, &mut raw).unwrap();
    assert_eq!(&raw, b"CANARY-MD10-X");
}

#[test]
fn md_native_raid10_far_and_offset_fixtures() {
    // mdadm 4.5 on four 2 MiB loop devices: far=2 (layout 0x201) and
    // offset=2 (layout 0x10201), metadata 1.2, 64K chunks.
    let cases: [(&str, &[u8]); 2] = [
        ("far", b"CANARY-R10-far-A"),
        ("offset", b"CANARY-R10-offset-A"),
    ];
    for (prefix, tag_a) in cases {
        let members: Vec<Arc<dyn BlockDevice>> = (0..4)
            .map(|i| fixture(&format!("r10-{prefix}-{i}.img")) as Arc<dyn BlockDevice>)
            .collect();
        let md = MdDevice::assemble(members.clone()).unwrap();
        assert_eq!(md.size(), 2 * 1024 * 1024, "{prefix} array size");
        for (offset, suffix) in [(0u64, b'A'), (65536, b'B'), (131072, b'C')] {
            let mut expected = tag_a.to_vec();
            *expected.last_mut().unwrap() = suffix;
            let mut got = vec![0u8; expected.len()];
            md.read_at(offset, &mut got).unwrap();
            assert_eq!(got, expected, "{prefix} logical offset {offset}");
        }

        // Drop role 0: far and offset copies remain readable and writable.
        let degraded = MdDevice::assemble(members.iter().skip(1).cloned().collect()).unwrap();
        let mut got = vec![0u8; tag_a.len()];
        degraded.read_at(0, &mut got).unwrap();
        assert_eq!(got, tag_a);
        let patch = b"CANARY-R10-DEGRADED";
        degraded.write_at(0, patch).unwrap();
        let mut got = vec![0u8; patch.len()];
        degraded.read_at(0, &mut got).unwrap();
        assert_eq!(got, patch);
    }
}

#[test]
fn md_native_active_reshape_fixture() {
    // Native mdadm RAID5 reshape from 3 to 4 disks (64K chunk, metadata 1.2)
    // frozen mid-reshape at reshape_position=1920 sectors. The members were
    // copied while the kernel had the array paused, so sectors before 1920 use
    // the new 4-disk geometry and sectors from 1920 on use the old 3-disk
    // geometry with the old data offset.
    let members: Vec<Arc<dyn BlockDevice>> = (0..4)
        .map(|i| fixture(&format!("reshape5-{i}.img")) as Arc<dyn BlockDevice>)
        .collect();
    let md = MdDevice::assemble(members).unwrap();
    let size = 6 * 1024 * 1024u64;
    assert_eq!(
        md.size(),
        size,
        "capacity remains the old size while reshaping"
    );
    let block: Vec<u8> = (0..(1usize << 20))
        .map(|i| ((i * 73 + (i >> 9) * 13 + 0x5a) & 0xff) as u8)
        .collect();
    let mut expected = vec![0u8; size as usize];
    for (chunk, dst) in expected.chunks_mut(1 << 20).enumerate() {
        let _ = chunk;
        dst.copy_from_slice(&block);
    }
    let mut got = vec![0u8; size as usize];
    md.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected, "reshape maps both old and new geometry");

    // Writes on each side of reshape_position must update the correct layout.
    for at in [12345u64, 1920 * 512 + 777] {
        let patch = pattern(at, 900);
        md.write_at(at, &patch).unwrap();
        let mut got = vec![0u8; patch.len()];
        md.read_at(at, &mut got).unwrap();
        assert_eq!(got, patch, "write during reshape at offset {at}");
    }
}

#[test]
fn md_native_active_reshape_degraded_reads() {
    // Drop one member mid-reshape: the new 4-disk geometry before
    // reshape_position and old 3-disk geometry after it can both reconstruct.
    let members: Vec<Arc<dyn BlockDevice>> = (1..4)
        .map(|i| fixture(&format!("reshape5-{i}.img")) as Arc<dyn BlockDevice>)
        .collect();
    let md = MdDevice::assemble(members).unwrap();
    assert_eq!(md.size(), 6 * 1024 * 1024);
    let block: Vec<u8> = (0..(1usize << 20))
        .map(|i| ((i * 73 + (i >> 9) * 13 + 0x5a) & 0xff) as u8)
        .collect();
    let mut expected = vec![0u8; 6 * 1024 * 1024];
    for dst in expected.chunks_mut(1 << 20) {
        dst.copy_from_slice(&block);
    }
    let mut got = vec![0u8; expected.len()];
    md.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);
}

#[test]
fn md_active_reshape_level_change() {
    // Old 2-disk RAID0 after reshape_position, new 2-disk RAID1 before it.
    // The new offset keeps the regions physically separate during reshape.
    let mut members = Vec::new();
    for role in 0..2usize {
        let m = make_member(Meta::V12, role, role as u16, 0, 0, 2, 4, 16);
        let mut buf = vec![0u8; m.size() as usize];
        m.read_at(0, &mut buf).unwrap();
        let sb = &mut buf[4096..8192];
        let feature_map = (1u32 << 2) | (1u32 << 6); // RESHAPE_ACTIVE | NEW_OFFSET
        sb[8..12].copy_from_slice(&feature_map.to_le_bytes());
        sb[100..104].copy_from_slice(&1u32.to_le_bytes()); // new_level = RAID1
        sb[104..112].copy_from_slice(&8u64.to_le_bytes()); // reshape_position
        sb[112..116].copy_from_slice(&0u32.to_le_bytes()); // delta_disks = 0
        sb[116..120].copy_from_slice(&0u32.to_le_bytes()); // new_layout
        sb[120..124].copy_from_slice(&4u32.to_le_bytes()); // new_chunk = 4 sectors
        sb[124..128].copy_from_slice(&16u32.to_le_bytes()); // new_offset = 16 sectors
        checksum_v1(sb, 2);
        m.write_at(0, &buf).unwrap();
        members.push(m);
    }
    let old_data = 16u64 * 512;
    let new_data = 32u64 * 512;
    let expected = pattern(0xAC, 32 * 512);
    for sector in 0..32u64 {
        let expect = &expected[sector as usize * 512..(sector as usize + 1) * 512];
        if sector < 8 {
            // New RAID1 geometry mirrors every logical sector directly.
            for member in &members {
                member.write_at(new_data + sector * 512, expect).unwrap();
            }
        } else {
            // Old RAID0 geometry: 4-sector chunks striped over both members.
            let within = sector % 4;
            let chunk = sector / 4;
            let role = (chunk % 2) as usize;
            let member_sector = (chunk / 2) * 4 + within;
            members[role]
                .write_at(old_data + member_sector * 512, expect)
                .unwrap();
        }
    }
    let devs: Vec<Arc<dyn BlockDevice>> = members
        .into_iter()
        .map(|m| Arc::new(m) as Arc<dyn BlockDevice>)
        .collect();
    let md = MdDevice::assemble(devs).unwrap();
    assert_eq!(md.size(), 32 * 512);
    let mut got = vec![0u8; expected.len()];
    md.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);

    // A write before the reshape position updates both new mirrors; a write
    // after it updates the old striped member.
    let patch = pattern(0xC3, 512);
    md.write_at(0, &patch).unwrap();
    let mut got = vec![0u8; 512];
    md.read_at(0, &mut got).unwrap();
    assert_eq!(got, patch);
    let tail_off = 20 * 512;
    let tail_patch = pattern(0x7E, 512);
    md.write_at(tail_off, &tail_patch).unwrap();
    let mut got = vec![0u8; 512];
    md.read_at(tail_off, &mut got).unwrap();
    assert_eq!(got, tail_patch);
}

#[test]
fn md_rejects_invalid_metadata_and_grammar() {
    // Grammar and canonical Display.
    let parsed = BackendSpec::parse("md:mem:64K,mem:64K").unwrap();
    match &parsed {
        BackendSpec::Driver(d) => {
            assert_eq!(d.kind, DriverKind::Md);
            assert_eq!(d.members.len(), 2);
        }
        other => panic!("expected md driver, got {other:?}"),
    }
    assert_eq!(parsed.to_string(), "md:mem:64K,mem:64K");
    assert_eq!(BackendSpec::parse(&parsed.to_string()).unwrap(), parsed);
    assert!(BackendSpec::parse("md@4K:mem:64K,mem:64K").is_err());
    // Opening plain memory members without md metadata fails cleanly.
    assert!(parsed.open(false).is_err());

    // Corrupt checksum.
    let bad = Arc::new(make_member(Meta::V12, 0, 0, 1, 0, 2, 0, 16));
    let mut bytes = vec![0u8; bad.size() as usize];
    bad.read_at(0, &mut bytes).unwrap();
    bytes[4096 + 216] ^= 0xff;
    let bad_member = Arc::new(MemoryBackend::from_bytes(bytes, false));
    let good = Arc::new(make_member(Meta::V12, 1, 1, 1, 0, 2, 0, 16));
    let devs: Vec<Arc<dyn BlockDevice>> = vec![bad_member, good.clone()];
    assert!(MdDevice::assemble(devs).is_err());

    // Missing role for RAID0 (which cannot degrade).
    let only0 = Arc::new(make_member(Meta::V12, 0, 0, 0, 0, 2, 4, 16));
    let devs: Vec<Arc<dyn BlockDevice>> = vec![only0];
    assert!(MdDevice::assemble(devs).is_err());

    // Duplicate role.
    let dup = Arc::new(make_member(Meta::V12, 0, 1, 1, 0, 2, 0, 16));
    let devs: Vec<Arc<dyn BlockDevice>> = vec![good.clone(), dup];
    assert!(MdDevice::assemble(devs).is_err());

    // Spare member.
    let spare = Arc::new(make_member(Meta::V12, 1, 0xffff, 1, 0, 2, 0, 16));
    let devs: Vec<Arc<dyn BlockDevice>> = vec![good.clone(), spare];
    assert!(MdDevice::assemble(devs).is_err());

    // Unknown RAID10 far-sets mode 3 is rejected.
    let bad_layout = (3 << 17) | 0x102;
    let r10_0 = Arc::new(make_member(Meta::V12, 0, 0, 10, bad_layout, 4, 4, 16));
    let r10_1 = Arc::new(make_member(Meta::V12, 1, 1, 10, bad_layout, 4, 4, 16));
    let devs: Vec<Arc<dyn BlockDevice>> = vec![r10_0, r10_1];
    assert!(MdDevice::assemble(devs).is_err());

    // Unequal member sizes for RAID0.
    let a = Arc::new(make_member(Meta::V12, 0, 0, 0, 0, 2, 4, 16));
    let b = Arc::new(make_member(Meta::V12, 1, 1, 0, 0, 2, 4, 8));
    let devs: Vec<Arc<dyn BlockDevice>> = vec![a, b];
    assert!(MdDevice::assemble(devs).is_err());
}

fn journal_fixture_bytes(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/md")
        .join(name);
    std::fs::read(path).unwrap()
}

fn journal_members(read_only: bool, skip: Option<&str>) -> Vec<Arc<MemoryBackend>> {
    [
        "journal-0.img",
        "journal-1.img",
        "journal-2.img",
        "journal-j.img",
    ]
    .iter()
    .filter(|name| skip != Some(**name))
    .map(|name| {
        let bytes = journal_fixture_bytes(name);
        Arc::new(MemoryBackend::from_bytes(bytes, read_only))
    })
    .collect()
}

#[test]
fn md_native_write_intent_journal_replay_read_only_and_degraded() {
    let expected: Vec<u8> = (0..32 * 4096)
        .map(|i| ((i * 37 + 11) & 0xff) as u8)
        .collect();
    let before: Vec<Vec<u8>> = [
        "journal-0.img",
        "journal-1.img",
        "journal-2.img",
        "journal-j.img",
    ]
    .iter()
    .map(|name| journal_fixture_bytes(name))
    .collect();

    // Read-only opens expose the pending logged data through memory only.
    let ro_members = journal_members(true, None);
    let ro: Vec<Arc<dyn BlockDevice>> = ro_members.iter().map(|m| m.clone() as _).collect();
    let md = MdDevice::assemble(ro).unwrap();
    assert!(md.read_only());
    let mut got = vec![0u8; expected.len()];
    md.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);
    assert!(md.write_at(0, b"x").is_err());
    // The raw backing bytes of every member (including superblocks and the
    // journal) are untouched.
    for (i, member) in ro_members.iter().enumerate() {
        let mut raw = vec![0u8; before[i].len()];
        member.read_at(0, &mut raw).unwrap();
        assert_eq!(raw, before[i], "read-only member {i} changed");
    }

    // Missing data role 0 in read-only mode: replay must recompute parity in
    // the overlay so degraded reconstruction returns the logged data.
    let degraded_ro = journal_members(true, Some("journal-0.img"));
    let devs: Vec<Arc<dyn BlockDevice>> = degraded_ro.iter().map(|m| m.clone() as _).collect();
    let md = MdDevice::assemble(devs).unwrap();
    let mut got = vec![0u8; expected.len()];
    md.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);
}

#[test]
fn md_native_write_intent_journal_replay_writable_clears_log() {
    let expected: Vec<u8> = (0..32 * 4096)
        .map(|i| ((i * 37 + 11) & 0xff) as u8)
        .collect();
    let members = journal_members(false, None);
    let devs: Vec<Arc<dyn BlockDevice>> = members.iter().map(|m| m.clone() as _).collect();
    let md = MdDevice::assemble(devs).unwrap();
    assert!(!md.read_only());
    let mut got = vec![0u8; expected.len()];
    md.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);

    // The replay wrote the logged pages and recomputed parity to the member
    // devices, then invalidated the journal (new tail + rewritten superblocks).
    let mut journal_sb = vec![0u8; 4096];
    members[3].read_at(4096, &mut journal_sb).unwrap();
    let new_tail = u64::from_le_bytes(journal_sb[152..160].try_into().unwrap());
    assert_ne!(new_tail, 8);
    let mut meta = vec![0u8; 4096];
    members[3]
        .read_at((2048 + new_tail) * 512, &mut meta)
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(meta[0..4].try_into().unwrap()),
        0x6433_c509
    );
    assert_eq!(
        u64::from_le_bytes(meta[24..32].try_into().unwrap()),
        new_tail
    );

    // A write after replay must survive reassembly: the cleared journal does
    // not overwrite it.
    let patch = pattern(0x5A, 4096);
    md.write_at(4096 * 7, &patch).unwrap();
    drop(md);
    let devs: Vec<Arc<dyn BlockDevice>> = members.iter().map(|m| m.clone() as _).collect();
    let again = MdDevice::assemble(devs).unwrap();
    let mut got = vec![0u8; expected.len()];
    again.read_at(0, &mut got).unwrap();
    let mut want = expected.clone();
    want[4096 * 7..4096 * 8].copy_from_slice(&patch);
    assert_eq!(got, want);

    // Degraded replay path: replay from a fresh copy omitting data role 0,
    // then assemble the remaining members and reconstruct role 0 from parity.
    let degraded = journal_members(false, Some("journal-0.img"));
    let devs: Vec<Arc<dyn BlockDevice>> = degraded.iter().map(|m| m.clone() as _).collect();
    let replayed = MdDevice::assemble(devs).unwrap();
    let mut got = vec![0u8; expected.len()];
    replayed.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);
    drop(replayed);
    let devs: Vec<Arc<dyn BlockDevice>> = degraded.iter().map(|m| m.clone() as _).collect();
    let reassembled = MdDevice::assemble(devs).unwrap();
    let mut got = vec![0u8; expected.len()];
    reassembled.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);
}

fn crc32c_raw(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
        }
    }
    crc
}

fn journal_seed(bytes: &[u8]) -> u32 {
    crc32c_raw(0xffff_ffff, &bytes[4096 + 16..4096 + 32])
}

fn journal_checksum_v1(sb: &mut [u8]) {
    let max_dev = u32::from_le_bytes(sb[220..224].try_into().unwrap()) as usize;
    checksum_v1(sb, max_dev);
}

#[test]
fn md_native_journal_flush_and_parity_payloads() {
    // Appending a valid FLUSH meta block after the native data-page meta blocks
    // drops all pending pages: raw member data (zeros) is exposed instead.
    let mut jb = journal_fixture_bytes("journal-j.img");
    let seed = journal_seed(&jb);
    let last_seq = {
        let at = (2048 + 152) * 512;
        u64::from_le_bytes(jb[at + 16..at + 24].try_into().unwrap())
    };
    let mut meta = [0u8; 4096];
    meta[0..4].copy_from_slice(&0x6433_c509u32.to_le_bytes());
    meta[8] = 1;
    let flush = (0..16u64).map(|i| i * 8).collect::<Vec<_>>();
    let meta_size = 32 + 8 + flush.len() * 8;
    meta[12..16].copy_from_slice(&(meta_size as u32).to_le_bytes());
    meta[16..24].copy_from_slice(&(last_seq + 1).to_le_bytes());
    meta[24..32].copy_from_slice(&288u64.to_le_bytes());
    meta[32..34].copy_from_slice(&2u16.to_le_bytes()); // R5LOG_PAYLOAD_FLUSH
    meta[34..36].fill(0);
    meta[36..40].copy_from_slice(&((flush.len() * 8) as u32).to_le_bytes());
    for (i, stripe) in flush.iter().enumerate() {
        let at = 40 + i * 8;
        meta[at..at + 8].copy_from_slice(&stripe.to_le_bytes());
    }
    let crc = crc32c_raw(seed, &meta);
    meta[4..8].copy_from_slice(&crc.to_le_bytes());
    let at = (2048 + 288) * 512;
    jb[at..at + 4096].copy_from_slice(&meta);

    let mut members: Vec<Arc<dyn BlockDevice>> = Vec::new();
    for name in ["journal-0.img", "journal-1.img", "journal-2.img"] {
        members.push(Arc::new(MemoryBackend::from_bytes(
            journal_fixture_bytes(name),
            true,
        )));
    }
    members.push(Arc::new(MemoryBackend::from_bytes(jb, true)));
    let md = MdDevice::assemble(members).unwrap();
    let mut got = vec![1u8; 32 * 4096];
    md.read_at(0, &mut got).unwrap();
    assert!(got.iter().all(|&b| b == 0), "FLUSH must clear logged pages");

    // A synthetic log at a fresh tail containing one PARITY payload. With data
    // role 0 missing, reading logical sector 0 reconstructs it from the
    // replayed parity page in the read-only overlay.
    let mut jb = journal_fixture_bytes("journal-j.img");
    let seed = journal_seed(&jb);
    let parity_pattern: Vec<u8> = (0..4096).map(|i| ((i * 53 + 5) & 0xff) as u8).collect();
    let pos = 1024u64;
    let mut meta = [0u8; 4096];
    meta[0..4].copy_from_slice(&0x6433_c509u32.to_le_bytes());
    meta[8] = 1;
    let meta_size = 32 + 16 + 4;
    meta[12..16].copy_from_slice(&(meta_size as u32).to_le_bytes());
    meta[16..24].copy_from_slice(&0x1234_5678u64.to_le_bytes());
    meta[24..32].copy_from_slice(&pos.to_le_bytes());
    meta[32..34].copy_from_slice(&1u16.to_le_bytes()); // R5LOG_PAYLOAD_PARITY
    meta[34..36].fill(0);
    meta[36..40].copy_from_slice(&8u32.to_le_bytes());
    meta[40..48].copy_from_slice(&0u64.to_le_bytes());
    meta[48..52].copy_from_slice(&crc32c_raw(seed, &parity_pattern).to_le_bytes());
    let crc = crc32c_raw(seed, &meta);
    meta[4..8].copy_from_slice(&crc.to_le_bytes());
    let at = ((2048 + pos) * 512) as usize;
    jb[at..at + 4096].copy_from_slice(&meta);
    let payload_at = ((2048 + pos + 8) * 512) as usize;
    jb[payload_at..payload_at + 4096].copy_from_slice(&parity_pattern);
    jb[4096 + 152..4096 + 160].copy_from_slice(&pos.to_le_bytes());
    journal_checksum_v1(&mut jb[4096..8192]);

    let mut members: Vec<Arc<dyn BlockDevice>> = Vec::new();
    for name in ["journal-1.img", "journal-2.img"] {
        members.push(Arc::new(MemoryBackend::from_bytes(
            journal_fixture_bytes(name),
            true,
        )));
    }
    members.push(Arc::new(MemoryBackend::from_bytes(jb, true)));
    let md = MdDevice::assemble(members).unwrap();
    assert!(md.read_only());
    let mut got = vec![0u8; 512];
    md.read_at(0, &mut got).unwrap();
    assert_eq!(got, parity_pattern[..512]);
}

#[test]
fn md_linear_expanded_member_role_topology() {
    // Growing a linear array with `mdadm --grow --add` bumps raid_disks and
    // adds the next contiguous role without any reshape flag.
    let sizes = [8u64, 16, 4];
    let members: Vec<Arc<MemoryBackend>> = sizes
        .iter()
        .enumerate()
        .map(|(role, &sectors)| {
            Arc::new(make_member(
                Meta::V12,
                role,
                role as u16,
                -1,
                0,
                3,
                0,
                sectors,
            ))
        })
        .collect();
    let total: u64 = sizes.iter().sum();
    let devs: Vec<Arc<dyn BlockDevice>> = members.iter().map(|m| m.clone() as _).collect();
    let md = MdDevice::assemble(devs).unwrap();
    assert_eq!(md.size(), total * 512);
    let data = pattern(0xB7, (total * 512) as usize);
    md.write_at(0, &data).unwrap();
    let mut got = vec![0u8; data.len()];
    md.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
    let base = data_offset_bytes(Meta::V12) as usize;
    let mut cursor = 0usize;
    for (role, size) in sizes.iter().enumerate() {
        let len = (*size * 512) as usize;
        let mut raw = vec![0u8; len];
        members[role].read_at(base as u64, &mut raw).unwrap();
        assert_eq!(raw, data[cursor..cursor + len], "linear role {role}");
        cursor += len;
    }
}
