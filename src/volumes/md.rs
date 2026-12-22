//! Linux md RAID superblock parser and array assembly.
//!
//! Assembles an array from its member [`BlockDevice`]s by reading the on-disk
//! md metadata (version 0.90 and 1.0/1.1/1.2). Supported personalities are
//! linear, RAID-0, RAID-1, RAID-4, RAID-5 and RAID-6; writes to parity levels
//! update parity in place. Degraded assembly and RAID-10 are not implemented.

use crate::block::{check_bounds, BlockDevice, SECTOR_SIZE};
use crate::error::{Error, Result};
use std::sync::{Arc, Mutex};

const MD_MAGIC: u32 = 0xa92b_4efc;
const SECTOR: u64 = SECTOR_SIZE;
const ROLE_SPARE: u16 = 0xffff;
const ROLE_FAULTY: u16 = 0xfffe;
const ROLE_JOURNAL: u16 = 0xfffd;
const ROLE_MAX: u16 = 0xff00;
const MD_SUPER_BYTES: usize = 4096;

const FEATURE_RESHAPE_ACTIVE: u32 = 1 << 2;
const FEATURE_NEW_OFFSET: u32 = 1 << 6;
const FEATURE_CLUSTERED: u32 = 1 << 8;
const FEATURE_JOURNAL: u32 = 1 << 9;

fn le_u16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn fold_checksum(sum: u64) -> u32 {
    ((sum & 0xffff_ffff) + (sum >> 32)) as u32
}

fn checksum_v1(buf: &[u8], max_dev: usize) -> Result<u32> {
    let needed = 256usize
        .checked_add(
            max_dev
                .checked_mul(2)
                .ok_or_else(|| Error::invalid("md: max_dev overflows"))?,
        )
        .ok_or_else(|| Error::invalid("md: superblock size overflows"))?;
    if needed > buf.len() {
        return Err(Error::invalid(format!(
            "md: superblock needs {needed} bytes, only {} available",
            buf.len()
        )));
    }
    let mut sum = 0u64;
    let mut i = 0usize;
    while i + 4 <= needed {
        let word = if i == 216 { 0 } else { le_u32(&buf[i..i + 4]) };
        sum = sum.wrapping_add(u64::from(word));
        i += 4;
    }
    if needed - i == 2 {
        sum = sum.wrapping_add(u64::from(le_u16(&buf[i..i + 2])));
    }
    Ok(fold_checksum(sum))
}

fn checksum_v0(buf: &[u8]) -> u32 {
    let mut sum = 0u64;
    let mut i = 0usize;
    while i + 4 <= MD_SUPER_BYTES {
        let word = if i == 152 { 0 } else { le_u32(&buf[i..i + 4]) };
        sum = sum.wrapping_add(u64::from(word));
        i += 4;
    }
    fold_checksum(sum)
}

#[derive(Debug, Clone)]
struct Superblock {
    major: u8,
    uuid: [u8; 16],
    level: i32,
    layout: u32,
    chunk_sectors: u64,
    raid_disks: usize,
    data_offset_sectors: u64,
    component_sectors: u64,
    role: usize,
}

fn parse_superblock(buf: &[u8], offset: u64) -> Result<Option<Superblock>> {
    if buf.len() < 8 || le_u32(&buf[0..4]) != MD_MAGIC {
        return Ok(None);
    }
    match le_u32(&buf[4..8]) {
        1 => parse_v1(buf, offset).map(Some),
        0 => parse_v0(buf, offset).map(Some),
        other => Err(Error::unsupported(format!(
            "md: unsupported superblock major version {other}"
        ))),
    }
}

fn parse_v1(buf: &[u8], offset: u64) -> Result<Superblock> {
    let max_dev = le_u32(&buf[220..224]) as usize;
    if max_dev == 0 || max_dev > (MD_SUPER_BYTES - 256) / 2 {
        return Err(Error::invalid(format!(
            "md: invalid max_dev {max_dev} in superblock"
        )));
    }
    let stored = le_u32(&buf[216..220]);
    let computed = checksum_v1(buf, max_dev)?;
    if stored != computed {
        return Err(Error::invalid(format!(
            "md: superblock checksum mismatch (stored {stored:#010x}, computed {computed:#010x})"
        )));
    }
    let super_offset = le_u64(&buf[144..152]);
    if super_offset.saturating_mul(SECTOR) != offset {
        return Err(Error::invalid(format!(
            "md: superblock at byte {offset} claims super_offset {super_offset} sectors"
        )));
    }
    let feature_map = le_u32(&buf[8..12]);
    if feature_map & FEATURE_RESHAPE_ACTIVE != 0 {
        return Err(Error::unsupported(
            "md: active array reshape is not supported",
        ));
    }
    if feature_map & FEATURE_CLUSTERED != 0 {
        return Err(Error::unsupported("md: clustered arrays are not supported"));
    }
    if feature_map & FEATURE_JOURNAL != 0 {
        return Err(Error::unsupported("md: journal arrays are not supported"));
    }
    let new_offset = le_u32(&buf[124..128]) as i32;
    if feature_map & FEATURE_NEW_OFFSET != 0 && new_offset != 0 {
        return Err(Error::unsupported(
            "md: arrays with a pending offset change are not supported",
        ));
    }

    let level = le_u32(&buf[72..76]) as i32;
    let layout = le_u32(&buf[76..80]);
    let chunk_sectors = u64::from(le_u32(&buf[88..92]));
    let raid_disks = le_u32(&buf[92..96]) as usize;
    if raid_disks == 0 || raid_disks > max_dev {
        return Err(Error::invalid(format!(
            "md: invalid raid_disks {raid_disks} (max_dev {max_dev})"
        )));
    }
    let dev_number = le_u32(&buf[160..164]) as usize;
    if dev_number >= max_dev {
        return Err(Error::invalid(format!(
            "md: dev_number {dev_number} exceeds max_dev {max_dev}"
        )));
    }
    let role_raw = le_u16(&buf[256 + dev_number * 2..258 + dev_number * 2]);
    if role_raw >= ROLE_MAX {
        let kind = match role_raw {
            ROLE_SPARE => "spare",
            ROLE_FAULTY => "faulty",
            ROLE_JOURNAL => "journal",
            _ => "inactive",
        };
        return Err(Error::invalid(format!(
            "md: member is a {kind} device, not an active array member"
        )));
    }
    let role = role_raw as usize;
    if role >= raid_disks {
        return Err(Error::invalid(format!(
            "md: member role {role} is outside raid_disks {raid_disks}"
        )));
    }

    let size = le_u64(&buf[80..88]);
    let data_offset_sectors = le_u64(&buf[128..136]);
    let data_size = le_u64(&buf[136..144]);
    let component_sectors = if level <= 0 {
        if data_size > 0 {
            data_size
        } else {
            size
        }
    } else {
        size
    };
    if component_sectors == 0 {
        return Err(Error::invalid("md: member has zero usable size"));
    }
    validate_level(level, raid_disks, chunk_sectors)?;

    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[16..32]);
    Ok(Superblock {
        major: 1,
        uuid,
        level,
        layout,
        chunk_sectors,
        raid_disks,
        data_offset_sectors,
        component_sectors,
        role,
    })
}

fn parse_v0(buf: &[u8], _offset: u64) -> Result<Superblock> {
    if buf.len() < MD_SUPER_BYTES {
        return Err(Error::invalid("md: 0.90 superblock is truncated"));
    }
    let stored = le_u32(&buf[152..156]);
    let computed = checksum_v0(buf);
    if stored != computed {
        return Err(Error::invalid(format!(
            "md: 0.90 superblock checksum mismatch (stored {stored:#010x}, computed {computed:#010x})"
        )));
    }
    let level = le_u32(&buf[28..32]) as i32;
    let size_kib = u64::from(le_u32(&buf[32..36]));
    let component_sectors = size_kib
        .checked_mul(2)
        .ok_or_else(|| Error::invalid("md: 0.90 component size overflows"))?;
    if component_sectors == 0 {
        return Err(Error::invalid("md: member has zero usable size"));
    }
    let raid_disks = le_u32(&buf[40..44]) as usize;
    if raid_disks == 0 || raid_disks > 27 {
        return Err(Error::invalid(format!(
            "md: invalid 0.90 raid_disks {raid_disks}"
        )));
    }
    let layout = le_u32(&buf[256..260]);
    let chunk_bytes = u64::from(le_u32(&buf[260..264]));
    let chunk_sectors = if chunk_bytes == 0 {
        0
    } else if chunk_bytes.is_multiple_of(SECTOR) {
        chunk_bytes / SECTOR
    } else {
        return Err(Error::invalid(format!(
            "md: 0.90 chunk size {chunk_bytes} is not a multiple of {SECTOR}"
        )));
    };
    validate_level(level, raid_disks, chunk_sectors)?;

    let this_disk = 3968usize;
    let state = le_u32(&buf[this_disk + 16..this_disk + 20]);
    let role = le_u32(&buf[this_disk + 12..this_disk + 16]) as usize;
    if state & (1 << 0) != 0 {
        return Err(Error::invalid("md: member is marked faulty"));
    }
    if role >= raid_disks {
        return Err(Error::invalid(format!(
            "md: member role {role} is outside raid_disks {raid_disks} (spare/faulty)"
        )));
    }
    let mut uuid = [0u8; 16];
    uuid[0..4].copy_from_slice(&buf[20..24]);
    uuid[4..8].copy_from_slice(&buf[52..56]);
    uuid[8..12].copy_from_slice(&buf[56..60]);
    uuid[12..16].copy_from_slice(&buf[60..64]);
    Ok(Superblock {
        major: 0,
        uuid,
        level,
        layout,
        chunk_sectors,
        raid_disks,
        data_offset_sectors: 0,
        component_sectors,
        role,
    })
}

fn validate_level(level: i32, raid_disks: usize, chunk_sectors: u64) -> Result<()> {
    match level {
        -1 => {}
        0 | 4 | 5 | 6 => {
            if chunk_sectors == 0 {
                return Err(Error::invalid(format!(
                    "md: RAID level {level} has zero chunk size"
                )));
            }
            let need = if level == 6 { 3 } else { 2 };
            if raid_disks < need {
                return Err(Error::invalid(format!(
                    "md: RAID level {level} needs at least {need} devices"
                )));
            }
        }
        1 => {
            if raid_disks == 0 {
                return Err(Error::invalid("md: RAID1 needs at least one device"));
            }
        }
        10 => {
            return Err(Error::unsupported("md: RAID10 arrays are not supported"));
        }
        other => {
            return Err(Error::unsupported(format!(
                "md: unsupported RAID level {other}"
            )));
        }
    }
    Ok(())
}

fn find_superblock(dev: &dyn BlockDevice) -> Result<Superblock> {
    let size = dev.size();
    let sectors = size / SECTOR;
    let mut candidates = vec![0u64, 4096];
    if sectors >= 16 {
        let off = ((sectors - 16) & !7) * SECTOR;
        candidates.push(off);
    }
    if sectors >= 128 {
        let off = ((sectors & !127) - 128) * SECTOR;
        candidates.push(off);
    }
    candidates.sort_unstable();
    candidates.dedup();

    for offset in candidates {
        if offset + MD_SUPER_BYTES as u64 > size {
            continue;
        }
        let mut buf = vec![0u8; MD_SUPER_BYTES];
        dev.read_at(offset, &mut buf)?;
        if let Some(sb) = parse_superblock(&buf, offset)? {
            return Ok(sb);
        }
    }
    Err(Error::invalid(
        "md: no supported md superblock found (expected 0.90 or 1.x metadata)",
    ))
}

#[derive(Clone)]
struct Member {
    dev: Arc<dyn BlockDevice>,
    data_offset_sectors: u64,
    component_sectors: u64,
}

/// An assembled Linux md array exposed as a [`BlockDevice`].
pub struct MdDevice {
    members: Vec<Member>,
    level: i32,
    layout: u32,
    chunk_sectors: u64,
    raid_disks: usize,
    size: u64,
    read_only: bool,
    io_lock: Mutex<()>,
}

impl MdDevice {
    /// Assemble an md array from its member devices (any order).
    pub fn assemble(members: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        if members.is_empty() {
            return Err(Error::invalid("md: at least one member device is required"));
        }
        let mut infos = Vec::with_capacity(members.len());
        for (idx, dev) in members.iter().enumerate() {
            let sb = find_superblock(&**dev)?;
            let dev_sectors = dev.size() / SECTOR;
            let end = sb
                .data_offset_sectors
                .checked_add(sb.component_sectors)
                .ok_or_else(|| Error::invalid("md: member data range overflows"))?;
            if end > dev_sectors {
                return Err(Error::invalid(format!(
                    "md: member {idx} data range {}..{} sectors exceeds device size {dev_sectors} sectors",
                    sb.data_offset_sectors, end
                )));
            }
            infos.push((idx, sb));
        }
        let first = infos[0].1.clone();
        for (idx, sb) in &infos[1..] {
            if sb.major != first.major
                || sb.uuid != first.uuid
                || sb.level != first.level
                || sb.layout != first.layout
                || sb.chunk_sectors != first.chunk_sectors
                || sb.raid_disks != first.raid_disks
            {
                return Err(Error::invalid(format!(
                    "md: member {idx} metadata does not match the array metadata"
                )));
            }
        }
        validate_level(first.level, first.raid_disks, first.chunk_sectors)?;

        let mut roles: Vec<Option<Member>> = vec![None; first.raid_disks];
        for (idx, sb) in infos {
            if roles[sb.role].is_some() {
                return Err(Error::invalid(format!(
                    "md: duplicate member for role {}",
                    sb.role
                )));
            }
            roles[sb.role] = Some(Member {
                dev: members[idx].clone(),
                data_offset_sectors: sb.data_offset_sectors,
                component_sectors: sb.component_sectors,
            });
        }
        let missing: Vec<String> = roles
            .iter()
            .enumerate()
            .filter(|(_, m)| m.is_none())
            .map(|(r, _)| r.to_string())
            .collect();
        if !missing.is_empty() {
            return Err(Error::invalid(format!(
                "md: missing member role(s) {} (degraded assembly is not supported)",
                missing.join(", ")
            )));
        }
        let members_by_role: Vec<Member> = roles.into_iter().map(|m| m.expect("checked")).collect();

        let component_sectors = if first.level == -1 {
            0
        } else if first.level == 1 {
            members_by_role
                .iter()
                .map(|m| m.component_sectors)
                .min()
                .unwrap_or(0)
        } else {
            let common = members_by_role[0].component_sectors;
            if members_by_role
                .iter()
                .any(|m| m.component_sectors != common)
            {
                return Err(Error::unsupported(format!(
                    "md: unequal member sizes are not supported for RAID level {}",
                    first.level
                )));
            }
            match common.checked_div(first.chunk_sectors) {
                Some(chunks) => chunks * first.chunk_sectors,
                None => common,
            }
        };
        if first.level != -1 && component_sectors == 0 {
            return Err(Error::invalid(
                "md: array has zero usable member size after chunk alignment",
            ));
        }

        let array_sectors = match first.level {
            -1 => members_by_role
                .iter()
                .try_fold(0u64, |acc, m| acc.checked_add(m.component_sectors))
                .ok_or_else(|| Error::invalid("md: linear array size overflows"))?,
            0 => (first.raid_disks as u64)
                .checked_mul(component_sectors)
                .ok_or_else(|| Error::invalid("md: array size overflows"))?,
            1 => component_sectors,
            4 | 5 => ((first.raid_disks as u64) - 1)
                .checked_mul(component_sectors)
                .ok_or_else(|| Error::invalid("md: array size overflows"))?,
            6 => ((first.raid_disks as u64) - 2)
                .checked_mul(component_sectors)
                .ok_or_else(|| Error::invalid("md: array size overflows"))?,
            _ => unreachable!(),
        };
        let size = array_sectors
            .checked_mul(SECTOR)
            .ok_or_else(|| Error::invalid("md: array byte size overflows"))?;
        if size == 0 {
            return Err(Error::invalid("md: array has zero size"));
        }
        let read_only = members_by_role.iter().any(|m| m.dev.read_only());
        Ok(Self {
            members: members_by_role,
            level: first.level,
            layout: first.layout,
            chunk_sectors: first.chunk_sectors,
            raid_disks: first.raid_disks,
            size,
            read_only,
            io_lock: Mutex::new(()),
        })
    }

    fn member_offset(&self, role: usize, member_sector: u64) -> Result<u64> {
        let base = self.members[role]
            .data_offset_sectors
            .checked_mul(SECTOR)
            .ok_or_else(|| Error::invalid("md: member data offset overflows"))?;
        let off = member_sector
            .checked_mul(SECTOR)
            .ok_or_else(|| Error::invalid("md: member offset overflows"))?;
        base.checked_add(off)
            .ok_or_else(|| Error::invalid("md: member byte offset overflows"))
    }

    fn read_member(&self, role: usize, member_sector: u64, buf: &mut [u8; 512]) -> Result<()> {
        let off = self.member_offset(role, member_sector)?;
        self.members[role].dev.read_at(off, buf)
    }

    fn write_member(&self, role: usize, member_sector: u64, buf: &[u8; 512]) -> Result<()> {
        let off = self.member_offset(role, member_sector)?;
        self.members[role].dev.write_at(off, buf)
    }

    fn map_raid56(&self, sector: u64) -> Result<(usize, usize, usize, u64)> {
        let chunk = sector / self.chunk_sectors;
        let within = sector % self.chunk_sectors;
        let n = self.raid_disks;
        if self.level == 5 {
            let data_disks = n - 1;
            let stripe = chunk / data_disks as u64;
            let dd0 = (chunk % data_disks as u64) as usize;
            let s_mod = (stripe % n as u64) as usize;
            let (pd_idx, dd_idx) = match self.layout {
                0 => {
                    let pd = data_disks - s_mod;
                    let dd = if dd0 >= pd { dd0 + 1 } else { dd0 };
                    (pd, dd)
                }
                1 => {
                    let pd = s_mod;
                    let dd = if dd0 >= pd { dd0 + 1 } else { dd0 };
                    (pd, dd)
                }
                2 => {
                    let pd = data_disks - s_mod;
                    let dd = (pd + 1 + dd0) % n;
                    (pd, dd)
                }
                3 => {
                    let pd = s_mod;
                    let dd = (pd + 1 + dd0) % n;
                    (pd, dd)
                }
                4 => (0, dd0 + 1),
                5 => (data_disks, dd0),
                other => {
                    return Err(Error::unsupported(format!(
                        "md: unsupported RAID5 layout {other}"
                    )))
                }
            };
            let member_sector = stripe * self.chunk_sectors + within;
            Ok((dd_idx, pd_idx, 0, member_sector))
        } else {
            let data_disks = n - 2;
            let stripe = chunk / data_disks as u64;
            let dd0 = (chunk % data_disks as u64) as usize;
            let s_mod = (stripe % n as u64) as usize;
            let (pd_idx, qd_idx, dd_idx) = match self.layout {
                0 => {
                    let pd = n - 1 - s_mod;
                    let mut qd = pd + 1;
                    let dd = if pd == n - 1 {
                        qd = 0;
                        dd0 + 1
                    } else if dd0 >= pd {
                        dd0 + 2
                    } else {
                        dd0
                    };
                    (pd, qd, dd)
                }
                1 => {
                    let pd = s_mod;
                    let mut qd = pd + 1;
                    let dd = if pd == n - 1 {
                        qd = 0;
                        dd0 + 1
                    } else if dd0 >= pd {
                        dd0 + 2
                    } else {
                        dd0
                    };
                    (pd, qd, dd)
                }
                2 => {
                    let pd = n - 1 - s_mod;
                    let qd = (pd + 1) % n;
                    let dd = (pd + 2 + dd0) % n;
                    (pd, qd, dd)
                }
                3 => {
                    let pd = s_mod;
                    let qd = (pd + 1) % n;
                    let dd = (pd + 2 + dd0) % n;
                    (pd, qd, dd)
                }
                4 => (0, 1, dd0 + 2),
                5 => (data_disks, data_disks + 1, dd0),
                other => {
                    return Err(Error::unsupported(format!(
                        "md: unsupported RAID6 layout {other}"
                    )))
                }
            };
            let member_sector = stripe * self.chunk_sectors + within;
            Ok((dd_idx, pd_idx, qd_idx, member_sector))
        }
    }

    fn read_sector(&self, sector: u64, out: &mut [u8; 512]) -> Result<()> {
        match self.level {
            -1 => {
                let mut start = 0u64;
                for (role, m) in self.members.iter().enumerate() {
                    let end = start + m.component_sectors;
                    if sector < end {
                        return self.read_member(role, sector - start, out);
                    }
                    start = end;
                }
                Err(Error::invalid("md: linear sector out of range"))
            }
            0 => {
                let chunk = sector / self.chunk_sectors;
                let within = sector % self.chunk_sectors;
                let role = (chunk % self.raid_disks as u64) as usize;
                let member_sector = (chunk / self.raid_disks as u64) * self.chunk_sectors + within;
                self.read_member(role, member_sector, out)
            }
            1 => {
                let mut last_err = None;
                for role in 0..self.raid_disks {
                    match self.read_member(role, sector, out) {
                        Ok(()) => return Ok(()),
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(last_err.unwrap_or_else(|| Error::invalid("md: no readable mirror member")))
            }
            4 => {
                let chunk = sector / self.chunk_sectors;
                let within = sector % self.chunk_sectors;
                let data_disks = (self.raid_disks - 1) as u64;
                let role = (chunk % data_disks) as usize;
                let stripe = chunk / data_disks;
                self.read_member(role, stripe * self.chunk_sectors + within, out)
            }
            5 | 6 => {
                let (dd_idx, _, _, member_sector) = self.map_raid56(sector)?;
                self.read_member(dd_idx, member_sector, out)
            }
            _ => unreachable!(),
        }
    }

    fn raid6_coeff(&self, dd_idx: usize, pd_idx: usize, qd_idx: usize) -> u8 {
        let n = self.raid_disks;
        let d0 = if qd_idx == n - 1 { 0 } else { qd_idx + 1 };
        let mut disk = d0;
        let mut slot = 0usize;
        for _ in 0..n {
            if disk == pd_idx || disk == qd_idx {
                // skip parity disks
            } else if disk == dd_idx {
                let mut coeff = 1u8;
                for _ in 0..slot {
                    coeff = gf_mul(coeff, 2);
                }
                return coeff;
            } else {
                slot += 1;
            }
            disk = (disk + 1) % n;
        }
        0
    }

    fn write_sector(&self, sector: u64, data: &[u8; 512]) -> Result<()> {
        match self.level {
            -1 => {
                let mut start = 0u64;
                for (role, m) in self.members.iter().enumerate() {
                    let end = start + m.component_sectors;
                    if sector < end {
                        return self.write_member(role, sector - start, data);
                    }
                    start = end;
                }
                Err(Error::invalid("md: linear sector out of range"))
            }
            0 => {
                let chunk = sector / self.chunk_sectors;
                let within = sector % self.chunk_sectors;
                let role = (chunk % self.raid_disks as u64) as usize;
                let member_sector = (chunk / self.raid_disks as u64) * self.chunk_sectors + within;
                self.write_member(role, member_sector, data)
            }
            1 => {
                for role in 0..self.raid_disks {
                    self.write_member(role, sector, data)?;
                }
                Ok(())
            }
            4..=6 => {
                let (dd_idx, pd_idx, qd_idx, member_sector) = if self.level == 4 {
                    let chunk = sector / self.chunk_sectors;
                    let within = sector % self.chunk_sectors;
                    let data_disks = (self.raid_disks - 1) as u64;
                    let role = (chunk % data_disks) as usize;
                    let stripe = chunk / data_disks;
                    (
                        role,
                        self.raid_disks - 1,
                        0usize,
                        stripe * self.chunk_sectors + within,
                    )
                } else {
                    self.map_raid56(sector)?
                };
                let mut old = [0u8; 512];
                self.read_member(dd_idx, member_sector, &mut old)?;
                let mut delta = [0u8; 512];
                for i in 0..512 {
                    delta[i] = old[i] ^ data[i];
                }
                self.write_member(dd_idx, member_sector, data)?;

                let mut p = [0u8; 512];
                self.read_member(pd_idx, member_sector, &mut p)?;
                for i in 0..512 {
                    p[i] ^= delta[i];
                }
                self.write_member(pd_idx, member_sector, &p)?;

                if self.level == 6 {
                    let coeff = self.raid6_coeff(dd_idx, pd_idx, qd_idx);
                    let mut q = [0u8; 512];
                    self.read_member(qd_idx, member_sector, &mut q)?;
                    for i in 0..512 {
                        q[i] ^= gf_mul(delta[i], coeff);
                    }
                    self.write_member(qd_idx, member_sector, &q)?;
                }
                Ok(())
            }
            _ => unreachable!(),
        }
    }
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

impl BlockDevice for MdDevice {
    fn size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.io_lock.lock().expect("md lock poisoned");
        let mut pos = offset;
        let mut dst = buf;
        while !dst.is_empty() {
            let sector = pos / SECTOR;
            let within = (pos % SECTOR) as usize;
            let n = (SECTOR as usize - within).min(dst.len());
            let mut sec = [0u8; 512];
            self.read_sector(sector, &mut sec)?;
            dst[..n].copy_from_slice(&sec[within..within + n]);
            pos += n as u64;
            dst = &mut dst[n..];
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.io_lock.lock().expect("md lock poisoned");
        let mut pos = offset;
        let mut src = buf;
        while !src.is_empty() {
            let sector = pos / SECTOR;
            let within = (pos % SECTOR) as usize;
            let n = (SECTOR as usize - within).min(src.len());
            let mut sec = [0u8; 512];
            if within != 0 || n != SECTOR as usize {
                self.read_sector(sector, &mut sec)?;
            }
            sec[within..within + n].copy_from_slice(&src[..n]);
            self.write_sector(sector, &sec)?;
            pos += n as u64;
            src = &src[n..];
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        let _guard = self.io_lock.lock().expect("md lock poisoned");
        for m in &self.members {
            m.dev.flush()?;
        }
        Ok(())
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        Ok(())
    }
}
