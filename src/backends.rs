use crate::block::{check_bounds, BlockDevice, SECTOR_SIZE};
use crate::drivers::{Escrow, Raid0, Raid1, Raid4, Raid5, RaidZ};
use crate::error::{Error, Result};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// In-memory block device. Handy for tests and RAM disks.
pub struct MemoryBackend {
    data: RwLock<Vec<u8>>,
    read_only: bool,
}

impl MemoryBackend {
    pub fn new(size: u64, read_only: bool) -> Result<Self> {
        let size = usize::try_from(size)
            .map_err(|_| Error::invalid("size too large for a memory backend"))?;
        Ok(Self {
            data: RwLock::new(vec![0u8; size]),
            read_only,
        })
    }

    pub fn from_bytes(bytes: Vec<u8>, read_only: bool) -> Self {
        Self {
            data: RwLock::new(bytes),
            read_only,
        }
    }
}

impl BlockDevice for MemoryBackend {
    fn size(&self) -> u64 {
        self.data.read().expect("memory backend poisoned").len() as u64
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let data = self.data.read().expect("memory backend poisoned");
        check_bounds(data.len() as u64, offset, buf.len() as u64)?;
        let start = offset as usize;
        buf.copy_from_slice(&data[start..start + buf.len()]);
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let mut data = self.data.write().expect("memory backend poisoned");
        check_bounds(data.len() as u64, offset, buf.len() as u64)?;
        let start = offset as usize;
        data[start..start + buf.len()].copy_from_slice(buf);
        Ok(())
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let mut data = self.data.write().expect("memory backend poisoned");
        check_bounds(data.len() as u64, offset, len)?;
        let start = offset as usize;
        let end = start + len as usize;
        data[start..end].fill(0);
        Ok(())
    }
}

/// Raw file-backed block device (sparse files work on APFS/ext4/NTFS).
pub struct FileBackend {
    file: File,
    path: PathBuf,
    size: u64,
    read_only: bool,
}

impl FileBackend {
    /// Open an existing image file.
    pub fn open(path: impl AsRef<Path>, read_only: bool) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            file,
            path,
            size,
            read_only,
        })
    }

    /// Create a new (sparse) image file of `size` bytes.
    pub fn create(path: impl AsRef<Path>, size: u64, read_only: bool) -> Result<Self> {
        if size == 0 {
            return Err(Error::invalid("image size must be greater than zero"));
        }
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        file.set_len(size)?;
        Ok(Self {
            file,
            path,
            size,
            read_only,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(unix)]
fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.read_at(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short read from image file",
            ));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short read from image file",
            ));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(unix)]
fn write_all_at(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.write_at(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write to image file",
            ));
        }
        offset += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

#[cfg(windows)]
fn write_all_at(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write to image file",
            ));
        }
        offset += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

impl BlockDevice for FileBackend {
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
        read_exact_at(&self.file, offset, buf)?;
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        write_all_at(&self.file, offset, buf)?;
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        self.file.sync_all()?;
        Ok(())
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        // Advisory only for now; leave data intact.
        Ok(())
    }
}

/// The sample RAID/escrow drivers available through backend specs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverKind {
    Raid0,
    Raid1,
    Raid4,
    Raid5,
    RaidZ,
    Escrow,
}

impl DriverKind {
    pub fn name(self) -> &'static str {
        match self {
            DriverKind::Raid0 => "raid0",
            DriverKind::Raid1 => "raid1",
            DriverKind::Raid4 => "raid4",
            DriverKind::Raid5 => "raid5",
            DriverKind::RaidZ => "raidz",
            DriverKind::Escrow => "escrow",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "raid0" => Some(DriverKind::Raid0),
            "raid1" => Some(DriverKind::Raid1),
            "raid4" => Some(DriverKind::Raid4),
            "raid5" => Some(DriverKind::Raid5),
            "raidz" => Some(DriverKind::RaidZ),
            "escrow" => Some(DriverKind::Escrow),
            _ => None,
        }
    }
}

/// A composed driver backend: `<kind>[@<size>]:<member>,<member>,...`
#[derive(Debug, Clone)]
pub struct DriverSpec {
    pub kind: DriverKind,
    /// Chunk size for raid0/raid4/raid5, or sector size for raidz.
    pub param: Option<usize>,
    pub members: Vec<BackendSpec>,
}

/// A backend description parsed from the CLI: `file:<path>`, `mem:<size>`,
/// `raid5[@chunk]:<m>,<m>,...` driver specs, or a bare filesystem path.
#[derive(Debug, Clone)]
pub enum BackendSpec {
    File(PathBuf),
    Memory(u64),
    Driver(DriverSpec),
}

impl BackendSpec {
    pub fn parse(spec: &str) -> Result<Self> {
        if let Some(rest) = spec.strip_prefix("file:") {
            if rest.is_empty() {
                return Err(Error::invalid("empty path after 'file:'"));
            }
            return Ok(BackendSpec::File(PathBuf::from(rest)));
        }
        if let Some(rest) = spec.strip_prefix("mem:") {
            let size = parse_size(rest)?;
            if size == 0 {
                return Err(Error::invalid("memory backend size must be > 0"));
            }
            return Ok(BackendSpec::Memory(size));
        }
        if let Some(colon) = spec.find(':') {
            let head = &spec[..colon];
            let rest = &spec[colon + 1..];
            let (name, param_str) = match head.split_once('@') {
                Some((n, p)) => (n, Some(p)),
                None => (head, None),
            };
            if let Some(kind) = DriverKind::parse(name) {
                if rest.is_empty() {
                    return Err(Error::invalid(format!(
                        "{}: missing member devices",
                        kind.name()
                    )));
                }
                if param_str.is_some() && matches!(kind, DriverKind::Raid1 | DriverKind::Escrow) {
                    return Err(Error::invalid(format!(
                        "{}: does not accept an @size parameter",
                        kind.name()
                    )));
                }
                let param = match param_str {
                    Some(p) => {
                        let bytes = parse_size(p)?;
                        Some(usize::try_from(bytes).map_err(|_| {
                            Error::invalid(format!("{}: @size parameter is too large", kind.name()))
                        })?)
                    }
                    None => None,
                };
                let mut members = Vec::new();
                for part in rest.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        return Err(Error::invalid(format!(
                            "{}: empty member in device list",
                            kind.name()
                        )));
                    }
                    let member = BackendSpec::parse(part)?;
                    if matches!(member, BackendSpec::Driver(_)) {
                        return Err(Error::invalid(format!(
                            "{}: nested driver specs are not supported in the CLI syntax",
                            kind.name()
                        )));
                    }
                    members.push(member);
                }
                return Ok(BackendSpec::Driver(DriverSpec {
                    kind,
                    param,
                    members,
                }));
            }
        }
        Ok(BackendSpec::File(PathBuf::from(spec)))
    }

    /// Open the backend as a `BlockDevice`.
    pub fn open(&self, read_only: bool) -> Result<Arc<dyn BlockDevice>> {
        match self {
            BackendSpec::File(path) => Ok(Arc::new(FileBackend::open(path, read_only)?)),
            BackendSpec::Memory(size) => Ok(Arc::new(MemoryBackend::new(*size, read_only)?)),
            BackendSpec::Driver(d) => {
                let members: Vec<Arc<dyn BlockDevice>> = d
                    .members
                    .iter()
                    .map(|m| m.open(read_only))
                    .collect::<Result<Vec<_>>>()?;
                let dev: Arc<dyn BlockDevice> = match d.kind {
                    DriverKind::Raid0 => Arc::new(match d.param {
                        Some(chunk) => Raid0::with_chunk(members, chunk)?,
                        None => Raid0::new(members)?,
                    }),
                    DriverKind::Raid1 => Arc::new(Raid1::new(members)?),
                    DriverKind::Raid4 => Arc::new(match d.param {
                        Some(chunk) => Raid4::with_chunk(members, chunk)?,
                        None => Raid4::new(members)?,
                    }),
                    DriverKind::Raid5 => Arc::new(match d.param {
                        Some(chunk) => Raid5::with_chunk(members, chunk)?,
                        None => Raid5::new(members)?,
                    }),
                    DriverKind::RaidZ => Arc::new(match d.param {
                        Some(sector) => RaidZ::with_sector(members, sector)?,
                        None => RaidZ::new(members)?,
                    }),
                    DriverKind::Escrow => Arc::new(Escrow::new(members)?),
                };
                Ok(dev)
            }
        }
    }

    /// The image path if this is a single file backend.
    pub fn file_path(&self) -> Option<&Path> {
        match self {
            BackendSpec::File(p) => Some(p),
            BackendSpec::Memory(_) | BackendSpec::Driver(_) => None,
        }
    }
}

/// Parse a size like `64M`, `1G`, `512K`, `4096`, `10MiB`.
pub fn parse_size(input: &str) -> Result<u64> {
    let s = input.trim();
    if s.is_empty() {
        return Err(Error::invalid("empty size"));
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num_str, suffix) = s.split_at(split);
    if num_str.is_empty() {
        return Err(Error::invalid(format!("invalid size: {input}")));
    }
    let num: u64 = num_str
        .parse()
        .map_err(|_| Error::invalid(format!("invalid size: {input}")))?;
    let mult: u64 = match suffix.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024u64 * 1024 * 1024 * 1024,
        other => {
            return Err(Error::invalid(format!(
                "unknown size suffix '{other}' in '{input}'"
            )))
        }
    };
    num.checked_mul(mult)
        .ok_or_else(|| Error::invalid(format!("size out of range: {input}")))
}
