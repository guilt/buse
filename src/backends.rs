use crate::block::{check_bounds, BlockDevice, SECTOR_SIZE};
use crate::drivers::{Escrow, Raid0, Raid1, Raid4, Raid5, RaidZ};
use crate::error::{Error, Result};
use crate::formats;
use crate::keys::KeySpec;
use crate::volumes;
use std::fmt;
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

    fn resize_unchecked(&self, new_size: u64) -> Result<()> {
        let new_len = usize::try_from(new_size)
            .map_err(|_| Error::invalid("size too large for a memory backend"))?;
        let mut data = self.data.write().expect("memory backend poisoned");
        data.resize(new_len, 0);
        Ok(())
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

    fn resize(&self, new_size: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        self.resize_unchecked(new_size)
    }
}

/// Raw file-backed block device (sparse files work on APFS/ext4/NTFS).
pub struct FileBackend {
    file: File,
    path: PathBuf,
    size: RwLock<u64>,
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
            size: RwLock::new(size),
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
            size: RwLock::new(size),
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
        *self.size.read().expect("file backend size poisoned")
    }

    fn block_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size(), offset, buf.len() as u64)?;
        read_exact_at(&self.file, offset, buf)?;
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size(), offset, buf.len() as u64)?;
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
        check_bounds(self.size(), offset, len)?;
        // Advisory only for now; leave data intact.
        Ok(())
    }

    fn resize(&self, new_size: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        if new_size == 0 {
            return Err(Error::invalid("image size must be greater than zero"));
        }
        self.file.set_len(new_size)?;
        *self.size.write().expect("file backend size poisoned") = new_size;
        Ok(())
    }

    fn path(&self) -> Option<&Path> {
        Some(&self.path)
    }
}

/// Drivers available through backend specs: RAID/escrow transforms, sector
/// encryption, partition-table volume parsers/slicers and container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverKind {
    Raid0,
    Raid1,
    Raid4,
    Raid5,
    RaidZ,
    Escrow,
    Multipath,
    Cache,
    Enc,
    Aead,
    Split,
    Vault,
    Md,
    Luks,
    BitLocker,
    FileVault,
    VeraCrypt,
    Gpt,
    Mbr,
    Apm,
    Disklabel,
    Disklabel64,
    Vtoc,
    Lvm,
    Slice,
    Vhd,
    Vhdx,
    Qcow2,
    Vmdk,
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
            DriverKind::Multipath => "multipath",
            DriverKind::Cache => "cache",
            DriverKind::Enc => "enc",
            DriverKind::Aead => "aead",
            DriverKind::Split => "split",
            DriverKind::Vault => "vault",
            DriverKind::Md => "md",
            DriverKind::Luks => "luks",
            DriverKind::BitLocker => "bitlocker",
            DriverKind::FileVault => "filevault",
            DriverKind::VeraCrypt => "veracrypt",
            DriverKind::Gpt => "gpt",
            DriverKind::Mbr => "mbr",
            DriverKind::Apm => "apm",
            DriverKind::Disklabel => "disklabel",
            DriverKind::Disklabel64 => "disklabel64",
            DriverKind::Vtoc => "vtoc",
            DriverKind::Lvm => "lvm",
            DriverKind::Slice => "slice",
            DriverKind::Vhd => "vhd",
            DriverKind::Vhdx => "vhdx",
            DriverKind::Qcow2 => "qcow2",
            DriverKind::Vmdk => "vmdk",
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
            "multipath" => Some(DriverKind::Multipath),
            "cache" => Some(DriverKind::Cache),
            "enc" => Some(DriverKind::Enc),
            "aead" => Some(DriverKind::Aead),
            "split" => Some(DriverKind::Split),
            "vault" => Some(DriverKind::Vault),
            "md" => Some(DriverKind::Md),
            "luks" => Some(DriverKind::Luks),
            "bitlocker" => Some(DriverKind::BitLocker),
            "filevault" | "corestorage" => Some(DriverKind::FileVault),
            "veracrypt" | "truecrypt" => Some(DriverKind::VeraCrypt),
            "gpt" => Some(DriverKind::Gpt),
            "mbr" | "msdos" => Some(DriverKind::Mbr),
            "apm" => Some(DriverKind::Apm),
            "disklabel" | "bsdlabel" | "bsd" => Some(DriverKind::Disklabel),
            "disklabel64" | "bsdlabel64" | "bsd64" => Some(DriverKind::Disklabel64),
            "vtoc" | "sun" => Some(DriverKind::Vtoc),
            "lvm" => Some(DriverKind::Lvm),
            "slice" => Some(DriverKind::Slice),
            "vhd" => Some(DriverKind::Vhd),
            "vhdx" => Some(DriverKind::Vhdx),
            "qcow2" => Some(DriverKind::Qcow2),
            "vmdk" => Some(DriverKind::Vmdk),
            _ => None,
        }
    }

    pub fn is_partition_scheme(self) -> bool {
        matches!(
            self,
            DriverKind::Gpt
                | DriverKind::Mbr
                | DriverKind::Apm
                | DriverKind::Disklabel
                | DriverKind::Disklabel64
                | DriverKind::Vtoc
                | DriverKind::Slice
        )
    }

    pub fn is_image_format(self) -> bool {
        matches!(
            self,
            DriverKind::Vhd | DriverKind::Vhdx | DriverKind::Qcow2 | DriverKind::Vmdk
        )
    }

    pub fn is_single_member(self) -> bool {
        self == DriverKind::Enc
            || self == DriverKind::Aead
            || self == DriverKind::Vault
            || self == DriverKind::Cache
            || matches!(
                self,
                DriverKind::Luks
                    | DriverKind::BitLocker
                    | DriverKind::FileVault
                    | DriverKind::VeraCrypt
            )
            || self.is_partition_scheme()
            || self.is_image_format()
    }

    fn is_keyed_volume(self) -> bool {
        matches!(
            self,
            DriverKind::Luks
                | DriverKind::BitLocker
                | DriverKind::FileVault
                | DriverKind::VeraCrypt
        )
    }
}

/// A composed driver backend: `<kind>[@<param>]:<member>,<member>,...`
///
/// A member may itself be a parenthesized driver spec, so topologies can be
/// nested arbitrarily (up to [`MAX_TOPOLOGY_DEPTH`]).
#[derive(Debug, Clone, PartialEq)]
pub struct DriverSpec {
    pub kind: DriverKind,
    /// Chunk size for raid0/raid4/raid5, or sector size for raidz.
    pub param: Option<usize>,
    /// Selector argument for partition/slice drivers (`partition number`, or
    /// `offset+length` for `slice`). Image formats use none.
    pub selector: Option<String>,
    /// Cipher name for `enc` (e.g. `aes-256-xts`).
    pub cipher: Option<String>,
    /// Key specification for `enc` (or the first passphrase for `luks`).
    pub key: Option<KeySpec>,
    /// Additional passphrase specifications (`luks` active re-encryption with
    /// different keyslot passwords).
    pub extra_keys: Vec<KeySpec>,
    pub members: Vec<BackendSpec>,
}

/// A backend description parsed from the CLI: `file:<path>`, `mem:<size>`,
/// `nbd://host:port/export`, `raid5[@chunk]:<m>,<m>,...` driver specs, or a
/// bare filesystem path.
///
/// Nested driver specs are written in parentheses, for example a RAID-0 array
/// of RAID-1 pairs:
///
/// ```text
/// raid0:(raid1:mem:64K,mem:64K),(raid1:mem:64K,mem:64K)
/// ```
///
/// Paths containing commas, parentheses or whitespace can be double- or
/// single-quoted (`raid1:"/tmp/disk,1.img","/tmp/disk 2.img"`).
#[derive(Debug, Clone, PartialEq)]
pub enum BackendSpec {
    File(PathBuf),
    Memory(u64),
    Nbd {
        host: String,
        port: u16,
        export: String,
    },
    /// TLS NBD client (`nbds://`). `ca` is an optional PEM CA bundle,
    /// `server_name` overrides certificate hostname verification, and
    /// `client_cert`/`client_key` present a mutual-TLS client identity.
    Nbds {
        host: String,
        port: u16,
        export: String,
        ca: Option<PathBuf>,
        server_name: Option<String>,
        client_cert: Option<PathBuf>,
        client_key: Option<PathBuf>,
    },
    Driver(DriverSpec),
}

/// Maximum nesting depth of composed driver specs.
pub const MAX_TOPOLOGY_DEPTH: usize = 32;

impl BackendSpec {
    pub fn parse(spec: &str) -> Result<Self> {
        SpecParser::new(spec).parse_top()
    }

    /// Open the backend as a `BlockDevice`.
    pub fn open(&self, read_only: bool) -> Result<Arc<dyn BlockDevice>> {
        match self {
            BackendSpec::File(path) => Ok(Arc::new(FileBackend::open(path, read_only)?)),
            BackendSpec::Memory(size) => Ok(Arc::new(MemoryBackend::new(*size, read_only)?)),
            BackendSpec::Nbd { host, port, export } => Ok(Arc::new(
                crate::nbd_client::NbdClient::connect(host, *port, export, read_only)?,
            )),
            BackendSpec::Nbds {
                host,
                port,
                export,
                ca,
                server_name,
                client_cert,
                client_key,
            } => Ok(Arc::new(crate::nbd_client::NbdClient::connect_mtls(
                host,
                *port,
                export,
                read_only,
                ca.as_deref(),
                server_name.as_deref(),
                client_cert.as_deref(),
                client_key.as_deref(),
            )?)),
            BackendSpec::Driver(d) => {
                #[cfg(not(feature = "crypto"))]
                if d.kind == DriverKind::Enc
                    || d.kind == DriverKind::Aead
                    || d.kind == DriverKind::Split
                    || d.kind == DriverKind::Vault
                    || d.kind.is_keyed_volume()
                    || (d.kind == DriverKind::Qcow2 && d.key.is_some())
                {
                    let _ = read_only;
                    return Err(Error::unsupported(format!(
                        "{}: this build was compiled without the 'crypto' feature",
                        d.kind.name()
                    )));
                }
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
                    DriverKind::Raid1 => Arc::new(match d.param {
                        Some(quorum) => Raid1::with_quorum(members, quorum)?,
                        None => Raid1::new(members)?,
                    }),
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
                    DriverKind::Escrow => Arc::new(match d.param {
                        Some(quorum) => Escrow::with_quorum(members, quorum)?,
                        None => Escrow::new(members)?,
                    }),
                    DriverKind::Multipath => Arc::new(crate::drivers::Multipath::new(members)?),
                    DriverKind::Cache => {
                        let member = single_member(d.kind, members)?;
                        Arc::new(crate::drivers::Cache::new(
                            member,
                            d.param.unwrap_or(crate::drivers::DEFAULT_CACHE_SIZE),
                        )?)
                    }
                    DriverKind::Md => Arc::new(volumes::MdDevice::assemble(members)?),
                    #[cfg(feature = "crypto")]
                    DriverKind::Enc => {
                        let cipher = d
                            .cipher
                            .as_deref()
                            .ok_or_else(|| Error::invalid("enc: missing cipher"))?;
                        let key = zeroize::Zeroizing::new(
                            d.key
                                .as_ref()
                                .ok_or_else(|| Error::invalid("enc: missing key specification"))?
                                .resolve()?,
                        );
                        let member = members
                            .into_iter()
                            .next()
                            .ok_or_else(|| Error::invalid("enc: missing member device"))?;
                        if crate::aead::find(cipher).is_some() {
                            Arc::new(crate::drivers::Aead::new(member, cipher, &key)?)
                        } else {
                            Arc::new(crate::drivers::Enc::new(member, cipher, &key)?)
                        }
                    }
                    #[cfg(not(feature = "crypto"))]
                    DriverKind::Enc => unreachable!("checked above"),
                    #[cfg(feature = "crypto")]
                    DriverKind::Aead => {
                        let cipher = d
                            .cipher
                            .as_deref()
                            .ok_or_else(|| Error::invalid("aead: missing cipher"))?;
                        let key = zeroize::Zeroizing::new(
                            d.key
                                .as_ref()
                                .ok_or_else(|| Error::invalid("aead: missing key specification"))?
                                .resolve()?,
                        );
                        let member = single_member(d.kind, members)?;
                        Arc::new(crate::drivers::Aead::new(member, cipher, &key)?)
                    }
                    #[cfg(not(feature = "crypto"))]
                    DriverKind::Aead => unreachable!("checked above"),
                    #[cfg(feature = "crypto")]
                    DriverKind::Split => {
                        let threshold = d
                            .param
                            .ok_or_else(|| Error::invalid("split: missing threshold"))?;
                        Arc::new(crate::drivers::Split::new(members, threshold)?)
                    }
                    #[cfg(not(feature = "crypto"))]
                    DriverKind::Split => unreachable!("checked above"),
                    #[cfg(feature = "crypto")]
                    DriverKind::Vault => {
                        let cipher = d
                            .cipher
                            .as_deref()
                            .ok_or_else(|| Error::invalid("vault: missing cipher"))?;
                        let key_kind = d
                            .selector
                            .as_deref()
                            .ok_or_else(|| Error::invalid("vault: missing key kind"))?;
                        let key = zeroize::Zeroizing::new(
                            d.key
                                .as_ref()
                                .ok_or_else(|| Error::invalid("vault: missing key specification"))?
                                .resolve()?,
                        );
                        let member = single_member(d.kind, members)?;
                        Arc::new(crate::drivers::Vault::new(member, cipher, key_kind, &key)?)
                    }
                    #[cfg(not(feature = "crypto"))]
                    DriverKind::Vault => unreachable!("checked above"),
                    #[cfg(feature = "crypto")]
                    DriverKind::Luks
                    | DriverKind::BitLocker
                    | DriverKind::FileVault
                    | DriverKind::VeraCrypt => {
                        if d.kind != DriverKind::Luks && !d.extra_keys.is_empty() {
                            return Err(Error::invalid(format!(
                                "{}: multiple key specifications are only supported for luks",
                                d.kind.name()
                            )));
                        }
                        let key = zeroize::Zeroizing::new(
                            d.key
                                .as_ref()
                                .ok_or_else(|| {
                                    Error::invalid(format!(
                                        "{}: missing key specification",
                                        d.kind.name()
                                    ))
                                })?
                                .resolve()?,
                        );
                        let mut extra_resolved = Vec::with_capacity(d.extra_keys.len());
                        for extra in &d.extra_keys {
                            extra_resolved.push(zeroize::Zeroizing::new(extra.resolve()?));
                        }
                        let mut keys: Vec<&[u8]> = Vec::with_capacity(1 + extra_resolved.len());
                        keys.push(&key);
                        for extra in &extra_resolved {
                            keys.push(extra);
                        }
                        let member = single_member(d.kind, members)?;
                        match d.kind {
                            DriverKind::Luks => volumes::open_luks_multi(member, &keys, read_only)?,
                            DriverKind::BitLocker => {
                                volumes::open_bitlocker(member, &key, read_only)?
                            }
                            DriverKind::FileVault => {
                                volumes::open_filevault(member, &key, read_only)?
                            }
                            DriverKind::VeraCrypt => {
                                let options = match d.selector.as_deref() {
                                    Some(spec) => volumes::VeraCryptOptions::parse(spec)?,
                                    None => volumes::VeraCryptOptions::default(),
                                };
                                volumes::open_veracrypt_with_options(
                                    member, &key, read_only, &options,
                                )?
                            }
                            _ => unreachable!(),
                        }
                    }
                    #[cfg(not(feature = "crypto"))]
                    DriverKind::Luks
                    | DriverKind::BitLocker
                    | DriverKind::FileVault
                    | DriverKind::VeraCrypt => {
                        unreachable!("checked above")
                    }
                    DriverKind::Gpt
                    | DriverKind::Mbr
                    | DriverKind::Apm
                    | DriverKind::Disklabel
                    | DriverKind::Disklabel64
                    | DriverKind::Vtoc => {
                        let index: usize = d
                            .selector
                            .as_deref()
                            .ok_or_else(|| {
                                Error::invalid(format!(
                                    "{}: missing partition number (use {}@<n>:...)",
                                    d.kind.name(),
                                    d.kind.name()
                                ))
                            })?
                            .parse()
                            .map_err(|_| {
                                Error::invalid(format!(
                                    "{}: invalid partition number",
                                    d.kind.name()
                                ))
                            })?;
                        let member = single_member(d.kind, members)?;
                        let scheme = match d.kind {
                            DriverKind::Gpt => volumes::PartitionScheme::Gpt,
                            DriverKind::Mbr => volumes::PartitionScheme::Mbr,
                            DriverKind::Apm => volumes::PartitionScheme::Apm,
                            DriverKind::Disklabel => volumes::PartitionScheme::Disklabel,
                            DriverKind::Disklabel64 => volumes::PartitionScheme::Disklabel64,
                            DriverKind::Vtoc => volumes::PartitionScheme::Vtoc,
                            _ => unreachable!(),
                        };
                        Arc::new(volumes::open_partition(member, scheme, index)?)
                    }
                    DriverKind::Lvm => {
                        let selector = d.selector.as_deref().ok_or_else(|| {
                            Error::invalid("lvm: missing selector (use lvm@<vg>/<lv>:...)")
                        })?;
                        Arc::new(volumes::LvmDevice::open(members, selector)?)
                    }
                    DriverKind::Slice => {
                        let selector = d.selector.as_deref().ok_or_else(|| {
                            Error::invalid(
                                "slice: missing offset+length (use slice@<offset>+<len>:...)",
                            )
                        })?;
                        let (offset, len) = parse_slice_range(selector)?;
                        let member = single_member(d.kind, members)?;
                        Arc::new(volumes::SliceDevice::new(member, offset, len)?)
                    }
                    DriverKind::Vhd => {
                        Arc::new(formats::VhdBackend::open(single_member(d.kind, members)?)?)
                    }
                    DriverKind::Vhdx => {
                        Arc::new(formats::VhdxBackend::open(single_member(d.kind, members)?)?)
                    }
                    DriverKind::Qcow2 => {
                        #[cfg(feature = "crypto")]
                        let key = d
                            .key
                            .as_ref()
                            .map(|key| key.resolve().map(zeroize::Zeroizing::new))
                            .transpose()?;
                        #[cfg(feature = "crypto")]
                        let key_bytes: Option<&[u8]> = key.as_ref().map(|key| &key[..]);
                        #[cfg(not(feature = "crypto"))]
                        let key_bytes: Option<&[u8]> = None;
                        Arc::new(formats::Qcow2Backend::open_selected(
                            single_member(d.kind, members)?,
                            d.selector.as_deref(),
                            key_bytes,
                        )?)
                    }
                    DriverKind::Vmdk => {
                        Arc::new(formats::VmdkBackend::open(single_member(d.kind, members)?)?)
                    }
                };
                Ok(dev)
            }
        }
    }

    /// The image path if this is a single file backend.
    pub fn file_path(&self) -> Option<&Path> {
        match self {
            BackendSpec::File(p) => Some(p),
            BackendSpec::Memory(_)
            | BackendSpec::Nbd { .. }
            | BackendSpec::Nbds { .. }
            | BackendSpec::Driver(_) => None,
        }
    }
}

impl fmt::Display for BackendSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackendSpec::File(path) => write!(f, "{}", format_path(path)),
            BackendSpec::Memory(size) => write!(f, "mem:{}", format_size(*size)),
            BackendSpec::Nbd { host, port, export } => {
                if host.contains(':') {
                    write!(f, "nbd://[{host}]:{port}/{export}")
                } else {
                    write!(f, "nbd://{host}:{port}/{export}")
                }
            }
            BackendSpec::Nbds {
                host,
                port,
                export,
                ca,
                server_name,
                client_cert,
                client_key,
            } => {
                if host.contains(':') {
                    write!(f, "nbds://[{host}]:{port}/{export}")?;
                } else {
                    write!(f, "nbds://{host}:{port}/{export}")?;
                }
                let mut options = Vec::new();
                if let Some(ca) = ca {
                    options.push(("ca", ca.to_string_lossy().into_owned()));
                }
                if let Some(name) = server_name {
                    options.push(("name", name.clone()));
                }
                if let Some(cert) = client_cert {
                    options.push(("cert", cert.to_string_lossy().into_owned()));
                }
                if let Some(key) = client_key {
                    options.push(("key", key.to_string_lossy().into_owned()));
                }
                if !options.is_empty() {
                    write!(f, "?")?;
                    for (index, (key, value)) in options.iter().enumerate() {
                        if index > 0 {
                            write!(f, "&")?;
                        }
                        write!(f, "{key}={}", percent_encode(value))?;
                    }
                }
                Ok(())
            }
            BackendSpec::Driver(d) => write!(f, "{d}"),
        }
    }
}

impl fmt::Display for DriverSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.kind == DriverKind::Enc || self.kind == DriverKind::Aead {
            let cipher = self.cipher.as_deref().unwrap_or("");
            let key = self
                .key
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default();
            write!(f, "{}@{cipher}:{}:", self.kind.name(), quote_always(&key))?;
            if let Some(member) = self.members.first() {
                write!(f, "({member})")?;
            }
            return Ok(());
        }
        if self.kind == DriverKind::Split {
            write!(f, "{}@{}:", self.kind.name(), self.param.unwrap_or(0))?;
            write_members(f, &self.members)?;
            return Ok(());
        }
        if self.kind == DriverKind::Vault {
            let cipher = self.cipher.as_deref().unwrap_or("");
            let key_kind = self.selector.as_deref().unwrap_or("pass");
            let key = self
                .key
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default();
            write!(f, "vault@{cipher}:{key_kind}:{}:", quote_always(&key))?;
            if let Some(member) = self.members.first() {
                write!(f, "({member})")?;
            }
            return Ok(());
        }
        if self.kind.is_keyed_volume() {
            write!(f, "{}", self.kind.name())?;
            if let Some(selector) = &self.selector {
                write!(f, "@{selector}")?;
            }
            write!(f, ":")?;
            if let Some(key) = &self.key {
                write!(f, "{}", quote_always(&key.to_string()))?;
                for extra in &self.extra_keys {
                    write!(f, "+{}", quote_always(&extra.to_string()))?;
                }
                write!(f, ":")?;
            }
            if let Some(member) = self.members.first() {
                write!(f, "({member})")?;
            }
            return Ok(());
        }
        if self.kind == DriverKind::Lvm {
            write!(f, "{}", self.kind.name())?;
            if let Some(selector) = &self.selector {
                write!(f, "@{selector}")?;
            }
            write!(f, ":")?;
            for (i, member) in self.members.iter().enumerate() {
                if i > 0 {
                    write!(f, ",")?;
                }
                match member {
                    BackendSpec::Driver(_) => write!(f, "({member})")?,
                    _ => write!(f, "{member}")?,
                }
            }
            return Ok(());
        }
        if self.kind.is_partition_scheme() || self.kind.is_image_format() {
            if self.kind == DriverKind::Qcow2 && self.key.is_some() {
                write!(f, "qcow2@key:")?;
                if let Some(key) = &self.key {
                    write!(f, "{}:", quote_always(&key.to_string()))?;
                }
                if let Some(member) = self.members.first() {
                    match member {
                        BackendSpec::Driver(_) => write!(f, "({member})")?,
                        _ => write!(f, "{member}")?,
                    }
                }
                return Ok(());
            }
            write!(f, "{}", self.kind.name())?;
            if let Some(selector) = &self.selector {
                write!(f, "@{selector}")?;
            }
            write!(f, ":")?;
            if let Some(member) = self.members.first() {
                match member {
                    BackendSpec::Driver(_) => write!(f, "({member})")?,
                    _ => write!(f, "{member}")?,
                }
            }
            return Ok(());
        }
        write!(f, "{}", self.kind.name())?;
        if let Some(param) = self.param {
            if matches!(self.kind, DriverKind::Raid1 | DriverKind::Escrow) {
                write!(f, "@quorum={param}")?;
            } else {
                write!(f, "@{}", format_size(param as u64))?;
            }
        }
        write!(f, ":")?;
        write_members(f, &self.members)
    }
}

fn write_members(f: &mut fmt::Formatter<'_>, members: &[BackendSpec]) -> fmt::Result {
    for (i, member) in members.iter().enumerate() {
        if i > 0 {
            write!(f, ",")?;
        }
        match member {
            BackendSpec::Driver(_) => write!(f, "({member})")?,
            _ => write!(f, "{member}")?,
        }
    }
    Ok(())
}

fn quote_always(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_size(bytes: u64) -> String {
    const UNITS: [(u64, &str); 4] = [
        (1 << 40, "T"),
        (1 << 30, "G"),
        (1 << 20, "M"),
        (1 << 10, "K"),
    ];
    for (unit, suffix) in UNITS {
        if bytes >= unit && bytes.is_multiple_of(unit) {
            return format!("{}{}", bytes / unit, suffix);
        }
    }
    bytes.to_string()
}

fn format_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    let head = s.split(':').next().unwrap_or("");
    let (name, _) = split_driver_head(head);
    let needs_quotes = s.is_empty()
        || s.chars()
            .any(|c| matches!(c, ',' | '(' | ')' | '"' | '\'') || c.is_whitespace())
        || s.starts_with("file:")
        || s.starts_with("mem:")
        || DriverKind::parse(name).is_some();
    if !needs_quotes {
        return s.into_owned();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn single_member(
    kind: DriverKind,
    mut members: Vec<Arc<dyn BlockDevice>>,
) -> Result<Arc<dyn BlockDevice>> {
    if members.len() != 1 {
        return Err(Error::invalid(format!(
            "{}: expects exactly one member device",
            kind.name()
        )));
    }
    Ok(members.remove(0))
}

fn parse_slice_range(selector: &str) -> Result<(u64, u64)> {
    let (offset_str, len_str) = selector.split_once('+').ok_or_else(|| {
        Error::invalid(format!(
            "slice: expected <offset>+<length>, got '{selector}'"
        ))
    })?;
    let offset = parse_size(offset_str)?;
    let len = parse_size(len_str)?;
    if len == 0 {
        return Err(Error::invalid("slice: length must be greater than zero"));
    }
    offset
        .checked_add(len)
        .ok_or_else(|| Error::invalid("slice: offset + length overflows u64"))?;
    Ok((offset, len))
}

fn split_driver_head(head: &str) -> (&str, Option<&str>) {
    match head.split_once('@') {
        Some((name, param)) => (name.trim(), Some(param.trim())),
        None => (head.trim(), None),
    }
}

type NbdUrlParts = (String, u16, String, Option<String>);
type NbdsUrlParts = (
    String,
    u16,
    String,
    Option<PathBuf>,
    Option<String>,
    Option<PathBuf>,
    Option<PathBuf>,
);

fn parse_nbd_url_parts(raw: &str) -> Result<NbdUrlParts> {
    let (base, query) = match raw.split_once('?') {
        Some((base, query)) => (base, Some(query.to_string())),
        None => (raw, None),
    };
    let (authority, export) = base
        .split_once('/')
        .ok_or_else(|| Error::invalid("nbd: expected nbd(s)://<host>[:<port>]/<export>"))?;
    if authority.is_empty() {
        return Err(Error::invalid("nbd: missing host in NBD URL"));
    }
    if export.is_empty() {
        return Err(Error::invalid("nbd: missing export name in NBD URL"));
    }
    if export.contains('?') {
        return Err(Error::invalid("nbd: unexpected '?' in export name"));
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| Error::invalid("nbd: missing ']' in IPv6 host"))?;
        let port = if tail.is_empty() {
            10809
        } else if let Some(p) = tail.strip_prefix(':') {
            parse_nbd_port(p)?
        } else {
            return Err(Error::invalid("nbd: unexpected text after IPv6 host"));
        };
        (host.to_string(), port)
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return Err(Error::invalid("nbd: missing host in NBD URL"));
        }
        (host.to_string(), parse_nbd_port(port_str)?)
    } else {
        (authority.to_string(), 10809)
    };
    if host.is_empty() {
        return Err(Error::invalid("nbd: missing host in NBD URL"));
    }
    Ok((host, port, export.to_string(), query))
}

fn parse_nbd_url(raw: &str) -> Result<(String, u16, String)> {
    let (host, port, export, query) = parse_nbd_url_parts(raw)?;
    if query.is_some() {
        return Err(Error::invalid(
            "nbd: query options are only supported for nbds:// URLs",
        ));
    }
    Ok((host, port, export))
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &byte in raw.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/' | b':') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn percent_decode(raw: &str) -> Result<String> {
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(Error::invalid("nbd: truncated percent escape"));
                }
                let high = hex(bytes[i + 1])
                    .ok_or_else(|| Error::invalid("nbd: invalid percent escape"))?;
                let low = hex(bytes[i + 2])
                    .ok_or_else(|| Error::invalid("nbd: invalid percent escape"))?;
                out.push((high << 4) | low);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| Error::invalid("nbd: query value is not UTF-8"))
}

fn parse_nbds_url(raw: &str) -> Result<NbdsUrlParts> {
    let (host, port, export, query) = parse_nbd_url_parts(raw)?;
    let mut ca = None;
    let mut server_name = None;
    let mut client_cert = None;
    let mut client_key = None;
    if let Some(query) = query {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair
                .split_once('=')
                .ok_or_else(|| Error::invalid("nbd: query option must be key=value"))?;
            let value = percent_decode(value)?;
            match key {
                "ca" => {
                    if ca.is_some() {
                        return Err(Error::invalid("nbd: duplicate ca query option"));
                    }
                    if value.is_empty() {
                        return Err(Error::invalid("nbd: empty ca query option"));
                    }
                    ca = Some(PathBuf::from(value));
                }
                "name" => {
                    if server_name.is_some() {
                        return Err(Error::invalid("nbd: duplicate name query option"));
                    }
                    if value.is_empty() {
                        return Err(Error::invalid("nbd: empty name query option"));
                    }
                    server_name = Some(value);
                }
                "cert" => {
                    if client_cert.is_some() {
                        return Err(Error::invalid("nbd: duplicate cert query option"));
                    }
                    if value.is_empty() {
                        return Err(Error::invalid("nbd: empty cert query option"));
                    }
                    client_cert = Some(PathBuf::from(value));
                }
                "key" => {
                    if client_key.is_some() {
                        return Err(Error::invalid("nbd: duplicate key query option"));
                    }
                    if value.is_empty() {
                        return Err(Error::invalid("nbd: empty key query option"));
                    }
                    client_key = Some(PathBuf::from(value));
                }
                other => {
                    return Err(Error::invalid(format!(
                        "nbd: unknown query option '{other}' (use ca=, name=, cert= or key=)"
                    )))
                }
            }
        }
    }
    if client_cert.is_some() != client_key.is_some() {
        return Err(Error::invalid(
            "nbd: cert= and key= query options must be supplied together",
        ));
    }
    Ok((host, port, export, ca, server_name, client_cert, client_key))
}

fn parse_nbd_port(raw: &str) -> Result<u16> {
    raw.parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| Error::invalid(format!("nbd: invalid port '{raw}'")))
}

fn normalize_cipher(cipher: &str) -> Result<String> {
    crate::ciphers::normalize(cipher).map(|info| info.name.to_string())
}

fn normalize_enc_cipher(cipher: &str) -> Result<String> {
    if let Ok(name) = normalize_cipher(cipher) {
        return Ok(name);
    }
    if let Ok(info) = crate::aead::normalize(cipher) {
        return Ok(info.name.to_string());
    }
    Err(Error::invalid(format!(
        "enc: unknown cipher '{}' (use `buse ciphers` to list supported ciphers)",
        cipher.trim().to_ascii_lowercase()
    )))
}

/// Recursive-descent parser for backend specs.
///
/// Grammar:
/// ```text
/// spec   := "(" spec ")" | "file:" path | "mem:" size | driver | path
/// driver := name ["@" size] ":" member ("," member)*
/// member := "(" spec ")" | leaf
/// leaf   := "file:" path | "mem:" size | quoted-path | path
/// ```
///
/// A driver member that is itself a driver must be parenthesized, which makes
/// the comma/colon grammar unambiguous at every depth.
struct SpecParser<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> SpecParser<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(c) if c.is_whitespace()) {
            self.bump();
        }
    }

    fn parse_top(mut self) -> Result<BackendSpec> {
        self.skip_ws();
        if self.peek().is_none() {
            return Err(Error::invalid("empty backend spec"));
        }
        let spec = self.parse_spec(0)?;
        self.skip_ws();
        if let Some(c) = self.peek() {
            return Err(Error::invalid(format!(
                "unexpected '{c}' at byte {} of backend spec",
                self.pos
            )));
        }
        Ok(spec)
    }

    fn parse_spec(&mut self, depth: usize) -> Result<BackendSpec> {
        if depth > MAX_TOPOLOGY_DEPTH {
            return Err(Error::invalid(format!(
                "backend topology nesting is too deep (maximum {MAX_TOPOLOGY_DEPTH})"
            )));
        }
        self.skip_ws();
        match self.peek() {
            None => Err(Error::invalid("empty backend spec")),
            Some('(') => {
                self.bump();
                let spec = self.parse_spec(depth + 1)?;
                self.skip_ws();
                if self.bump() != Some(')') {
                    return Err(Error::invalid("missing closing ')' in backend spec"));
                }
                Ok(spec)
            }
            Some('"') | Some('\'') => {
                let path = self.parse_quoted()?;
                if path.is_empty() {
                    return Err(Error::invalid("empty quoted path in backend spec"));
                }
                Ok(BackendSpec::File(PathBuf::from(path)))
            }
            Some(_) => self.parse_unquoted(depth),
        }
    }

    fn parse_unquoted(&mut self, depth: usize) -> Result<BackendSpec> {
        if self.rest().starts_with("file:") {
            return self.parse_file_leaf();
        }
        if self.rest().starts_with("mem:") {
            return self.parse_mem_leaf();
        }
        if self.rest().starts_with("nbd://") || self.rest().starts_with("nbds://") {
            return self.parse_nbd_leaf();
        }
        if let Some(colon) = self.find_colon() {
            let head = self.input[self.pos..colon].trim();
            let (name, param_str) = split_driver_head(head);
            if let Some(kind) = DriverKind::parse(name) {
                self.pos = colon + 1;
                return self.parse_driver(kind, param_str, depth);
            }
        }
        let path = self.read_leaf_text();
        if path.is_empty() {
            return Err(Error::invalid("empty backend spec"));
        }
        Ok(BackendSpec::File(PathBuf::from(path)))
    }

    fn parse_driver(
        &mut self,
        kind: DriverKind,
        param_str: Option<&str>,
        depth: usize,
    ) -> Result<BackendSpec> {
        if kind == DriverKind::Enc || kind == DriverKind::Aead {
            let raw_cipher = param_str.ok_or_else(|| {
                Error::invalid(format!(
                    "{}: expected {0}@<cipher>:<key-spec>:<member>",
                    kind.name()
                ))
            })?;
            let cipher = if kind == DriverKind::Enc {
                normalize_enc_cipher(raw_cipher)?
            } else {
                crate::aead::normalize(raw_cipher)?.name.to_string()
            };
            let key = self.parse_key_spec(kind)?;
            let member = self.parse_member(kind, depth)?;
            self.skip_ws();
            if matches!(self.peek(), Some(',')) {
                return Err(Error::invalid(format!(
                    "{}: expects exactly one member device",
                    kind.name()
                )));
            }
            return Ok(BackendSpec::Driver(DriverSpec {
                kind,
                param: None,
                selector: None,
                cipher: Some(cipher),
                key: Some(key),
                extra_keys: Vec::new(),
                members: vec![member],
            }));
        }
        if kind == DriverKind::Vault {
            let raw_cipher = param_str.ok_or_else(|| {
                Error::invalid("vault: expected vault@<cipher>:<pass|mlkem768|x25519-mlkem768>:<key-spec>:<member>")
            })?;
            let cipher = crate::aead::normalize(raw_cipher)?.name.to_string();
            self.skip_ws();
            let colon = self.find_colon().ok_or_else(|| {
                Error::invalid("vault: expected ':' after key kind (pass or mlkem768)")
            })?;
            let key_kind = self.input[self.pos..colon].trim().to_string();
            if !matches!(key_kind.as_str(), "pass" | "mlkem768" | "x25519-mlkem768") {
                return Err(Error::invalid(format!(
                    "vault: unknown key kind '{key_kind}' (use pass, mlkem768 or x25519-mlkem768)"
                )));
            }
            self.pos = colon + 1;
            let key = self.parse_key_spec(kind)?;
            let member = self.parse_member(kind, depth)?;
            self.skip_ws();
            if matches!(self.peek(), Some(',')) {
                return Err(Error::invalid("vault: expects exactly one member device"));
            }
            return Ok(BackendSpec::Driver(DriverSpec {
                kind,
                param: None,
                selector: Some(key_kind),
                cipher: Some(cipher),
                key: Some(key),
                extra_keys: Vec::new(),
                members: vec![member],
            }));
        }
        if kind == DriverKind::Split {
            let raw = param_str.ok_or_else(|| {
                Error::invalid("split: expected split@<threshold>:<share>,(<share>)...")
            })?;
            let raw = raw.trim();
            let threshold: usize = raw
                .parse()
                .map_err(|_| Error::invalid(format!("split: invalid threshold '{raw}'")))?;
            let members = self.parse_members(kind, depth)?;
            if members.len() < 2 || members.len() > 255 {
                return Err(Error::invalid(format!(
                    "split: requires 2 to 255 member devices (got {})",
                    members.len()
                )));
            }
            if threshold == 0 || threshold > members.len() {
                return Err(Error::invalid(format!(
                    "split: threshold {threshold} must be between 1 and {}",
                    members.len()
                )));
            }
            return Ok(BackendSpec::Driver(DriverSpec {
                kind,
                param: Some(threshold),
                selector: None,
                cipher: None,
                key: None,
                extra_keys: Vec::new(),
                members,
            }));
        }
        if kind.is_keyed_volume() {
            let selector = if kind == DriverKind::VeraCrypt {
                match param_str {
                    Some(raw) if raw.trim().is_empty() => {
                        return Err(Error::invalid("veracrypt: empty @options parameter"))
                    }
                    Some(raw) => crate::volumes::VeraCryptOptions::parse(raw)?.canonical(),
                    None => None,
                }
            } else {
                if param_str.is_some() {
                    return Err(Error::invalid(format!(
                        "{}: does not accept an @parameter",
                        kind.name()
                    )));
                }
                None
            };
            let mut keys = self.parse_key_specs(kind)?;
            if kind != DriverKind::Luks && keys.len() != 1 {
                return Err(Error::invalid(format!(
                    "{}: multiple key specifications are only supported for luks",
                    kind.name()
                )));
            }
            let key = keys.remove(0);
            let member = self.parse_member(kind, depth)?;
            self.skip_ws();
            if matches!(self.peek(), Some(',')) {
                return Err(Error::invalid(format!(
                    "{}: expects exactly one member device",
                    kind.name()
                )));
            }
            return Ok(BackendSpec::Driver(DriverSpec {
                kind,
                param: None,
                selector,
                cipher: None,
                key: Some(key),
                extra_keys: keys,
                members: vec![member],
            }));
        }
        if kind == DriverKind::Qcow2 && param_str == Some("key") {
            let key = self.parse_key_spec(kind)?;
            let member = self.parse_member(kind, depth)?;
            self.skip_ws();
            if matches!(self.peek(), Some(',')) {
                return Err(Error::invalid("qcow2: expects exactly one member device"));
            }
            return Ok(BackendSpec::Driver(DriverSpec {
                kind,
                param: None,
                selector: None,
                cipher: None,
                key: Some(key),
                extra_keys: Vec::new(),
                members: vec![member],
            }));
        }
        if kind == DriverKind::Lvm {
            let raw = param_str
                .ok_or_else(|| Error::invalid("lvm: expected lvm@<vg>/<lv>:<pv>,<pv>,..."))?;
            let selector = raw.trim();
            let valid = !selector.is_empty()
                && match selector.split_once('/') {
                    Some((vg, lv)) => {
                        !vg.trim().is_empty() && !lv.trim().is_empty() && !lv.contains('/')
                    }
                    None => !selector.contains('/'),
                };
            if !valid {
                return Err(Error::invalid(format!(
                    "lvm: invalid selector '{selector}' (use lvm@<vg>/<lv>:...) "
                )));
            }
            let members = self.parse_members(kind, depth)?;
            return Ok(BackendSpec::Driver(DriverSpec {
                kind,
                param: None,
                selector: Some(selector.to_string()),
                cipher: None,
                key: None,
                extra_keys: Vec::new(),
                members,
            }));
        }
        if kind.is_partition_scheme() || kind.is_image_format() {
            let selector = match kind {
                DriverKind::Gpt
                | DriverKind::Mbr
                | DriverKind::Apm
                | DriverKind::Disklabel
                | DriverKind::Disklabel64
                | DriverKind::Vtoc => {
                    let raw = param_str.ok_or_else(|| {
                        Error::invalid(format!(
                            "{}: expected {}@<partition>:<disk>",
                            kind.name(),
                            kind.name()
                        ))
                    })?;
                    let index: usize = raw.trim().parse().map_err(|_| {
                        Error::invalid(format!("{}: invalid partition number '{raw}'", kind.name()))
                    })?;
                    if index == 0 {
                        return Err(Error::invalid(format!(
                            "{}: partition numbers are 1-based",
                            kind.name()
                        )));
                    }
                    Some(index.to_string())
                }
                DriverKind::Slice => {
                    let raw = param_str.ok_or_else(|| {
                        Error::invalid("slice: expected slice@<offset>+<length>:<disk>")
                    })?;
                    let (offset, len) = parse_slice_range(raw)?;
                    Some(format!("{}+{}", format_size(offset), format_size(len)))
                }
                DriverKind::Qcow2 => match param_str {
                    Some(raw) => {
                        let snapshot = raw.trim();
                        if snapshot.is_empty() {
                            return Err(Error::invalid("qcow2: empty snapshot selector"));
                        }
                        Some(snapshot.to_string())
                    }
                    None => None,
                },
                _ => {
                    if param_str.is_some() {
                        return Err(Error::invalid(format!(
                            "{}: does not accept an @parameter",
                            kind.name()
                        )));
                    }
                    None
                }
            };
            let members = self.parse_members(kind, depth)?;
            if members.len() != 1 {
                return Err(Error::invalid(format!(
                    "{}: expects exactly one member device",
                    kind.name()
                )));
            }
            return Ok(BackendSpec::Driver(DriverSpec {
                kind,
                param: None,
                selector,
                cipher: None,
                key: None,
                extra_keys: Vec::new(),
                members,
            }));
        }
        if matches!(kind, DriverKind::Raid1 | DriverKind::Escrow) {
            let quorum = match param_str {
                None => None,
                Some(raw) => {
                    let raw = raw.trim();
                    let value = raw.strip_prefix("quorum=").ok_or_else(|| {
                        Error::invalid(format!("{}: only @quorum=<n> is accepted", kind.name()))
                    })?;
                    let quorum: usize = value.trim().parse().map_err(|_| {
                        Error::invalid(format!("{}: invalid quorum '{value}'", kind.name()))
                    })?;
                    if quorum == 0 {
                        return Err(Error::invalid(format!(
                            "{}: quorum must be at least 1",
                            kind.name()
                        )));
                    }
                    Some(quorum)
                }
            };
            let members = self.parse_members(kind, depth)?;
            if let Some(quorum) = quorum {
                if quorum > members.len() {
                    return Err(Error::invalid(format!(
                        "{}: quorum {quorum} exceeds member count {}",
                        kind.name(),
                        members.len()
                    )));
                }
            }
            return Ok(BackendSpec::Driver(DriverSpec {
                kind,
                param: quorum,
                selector: None,
                cipher: None,
                key: None,
                extra_keys: Vec::new(),
                members,
            }));
        }
        if param_str.is_some() && matches!(kind, DriverKind::Md | DriverKind::Multipath) {
            return Err(Error::invalid(format!(
                "{}: does not accept an @parameter",
                kind.name()
            )));
        }
        let param = match param_str {
            Some(p) => {
                if p.is_empty() {
                    return Err(Error::invalid(format!(
                        "{}: empty @size parameter",
                        kind.name()
                    )));
                }
                let bytes = parse_size(p)?;
                Some(usize::try_from(bytes).map_err(|_| {
                    Error::invalid(format!("{}: @size parameter is too large", kind.name()))
                })?)
            }
            None => None,
        };
        let members = self.parse_members(kind, depth)?;
        Ok(BackendSpec::Driver(DriverSpec {
            kind,
            param,
            selector: None,
            cipher: None,
            key: None,
            extra_keys: Vec::new(),
            members,
        }))
    }

    /// Parse one or more key specifications of a keyed driver (`enc`, `luks`,
    /// `bitlocker`, `filevault`), terminated by the `:` that introduces its
    /// single member. Multiple quoted specifications (`"k1"+"k2"`) supply
    /// several passphrases for LUKS2 active re-encryption with different
    /// keyslot passwords.
    fn parse_key_specs(&mut self, kind: DriverKind) -> Result<Vec<KeySpec>> {
        self.skip_ws();
        let name = kind.name();
        match self.peek() {
            None => Err(Error::invalid(format!("{name}: missing key specification"))),
            Some('"') | Some('\'') => {
                let mut specs = Vec::new();
                loop {
                    let text = self.parse_quoted()?;
                    specs.push(KeySpec::parse(&text)?);
                    self.skip_ws();
                    if self.peek() == Some('+') {
                        self.bump();
                        self.skip_ws();
                        continue;
                    }
                    break;
                }
                if self.bump() != Some(':') {
                    return Err(Error::invalid(format!(
                        "{name}: expected ':' after key specification"
                    )));
                }
                Ok(specs)
            }
            Some(_) => {
                let start = self.pos;
                let first_colon = self.find_colon().ok_or_else(|| {
                    Error::invalid(format!("{name}: expected ':' after key specification"))
                })?;
                let token = self.input[start..first_colon].trim();
                let scheme = token.to_ascii_lowercase();
                let known_scheme = matches!(
                    scheme.as_str(),
                    "hex" | "base64" | "b64" | "env" | "file" | "utf8" | "text"
                );
                let text = if known_scheme {
                    self.pos = first_colon + 1;
                    let payload_start = self.pos;
                    let payload_colon = self.find_colon().ok_or_else(|| {
                        Error::invalid(format!("{name}: expected ':' after key specification"))
                    })?;
                    let payload = self.input[payload_start..payload_colon].trim();
                    self.pos = payload_colon + 1;
                    format!("{token}:{payload}")
                } else {
                    self.pos = first_colon + 1;
                    token.to_string()
                };
                Ok(vec![KeySpec::parse(&text)?])
            }
        }
    }

    fn parse_key_spec(&mut self, kind: DriverKind) -> Result<KeySpec> {
        let mut specs = self.parse_key_specs(kind)?;
        if specs.len() != 1 {
            return Err(Error::invalid(format!(
                "{}: multiple key specifications are only supported for luks",
                kind.name()
            )));
        }
        Ok(specs.remove(0))
    }

    fn parse_members(&mut self, kind: DriverKind, depth: usize) -> Result<Vec<BackendSpec>> {
        let mut members = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                None | Some(')') => {
                    if members.is_empty() {
                        return Err(Error::invalid(format!(
                            "{}: missing member devices",
                            kind.name()
                        )));
                    }
                    break;
                }
                _ => {}
            }
            let member = self.parse_member(kind, depth)?;
            members.push(member);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.bump();
                    self.skip_ws();
                    if matches!(self.peek(), None | Some(')')) {
                        return Err(Error::invalid(format!(
                            "{}: empty member in device list",
                            kind.name()
                        )));
                    }
                }
                Some(')') | None => {}
                Some(c) => {
                    return Err(Error::invalid(format!(
                        "{}: expected ',' or ')' in member list, found '{c}'",
                        kind.name()
                    )));
                }
            }
        }
        Ok(members)
    }

    fn parse_member(&mut self, kind: DriverKind, depth: usize) -> Result<BackendSpec> {
        self.skip_ws();
        match self.peek() {
            None => Err(Error::invalid(format!(
                "{}: empty member in device list",
                kind.name()
            ))),
            Some('(') => {
                self.bump();
                let member = self.parse_spec(depth + 1)?;
                self.skip_ws();
                if self.bump() != Some(')') {
                    return Err(Error::invalid("missing closing ')' in nested backend spec"));
                }
                Ok(member)
            }
            Some('"') | Some('\'') => {
                let path = self.parse_quoted()?;
                if path.is_empty() {
                    return Err(Error::invalid(format!(
                        "{}: empty member in device list",
                        kind.name()
                    )));
                }
                Ok(BackendSpec::File(PathBuf::from(path)))
            }
            Some(_) => {
                if self.rest().starts_with("file:") {
                    return self.parse_file_leaf();
                }
                if self.rest().starts_with("mem:") {
                    return self.parse_mem_leaf();
                }
                if self.rest().starts_with("nbd://") || self.rest().starts_with("nbds://") {
                    return self.parse_nbd_leaf();
                }
                if let Some(colon) = self.find_colon() {
                    let head = self.input[self.pos..colon].trim();
                    let (name, _) = split_driver_head(head);
                    if DriverKind::parse(name).is_some() {
                        return Err(Error::invalid(format!(
                            "{}: nested driver spec '{name}' must be parenthesized, e.g. ({name}:...)",
                            kind.name()
                        )));
                    }
                }
                let path = self.read_leaf_text();
                if path.is_empty() {
                    return Err(Error::invalid(format!(
                        "{}: empty member in device list",
                        kind.name()
                    )));
                }
                Ok(BackendSpec::File(PathBuf::from(path)))
            }
        }
    }

    fn parse_nbd_leaf(&mut self) -> Result<BackendSpec> {
        let nbds = self.rest().starts_with("nbds://");
        self.pos += if nbds {
            "nbds://".len()
        } else {
            "nbd://".len()
        };
        let start = self.pos;
        while let Some(c) = self.peek() {
            if matches!(c, ',' | ')' | '(') || c.is_whitespace() {
                break;
            }
            self.bump();
        }
        let raw = &self.input[start..self.pos];
        if nbds {
            let (host, port, export, ca, server_name, client_cert, client_key) =
                parse_nbds_url(raw)?;
            Ok(BackendSpec::Nbds {
                host,
                port,
                export,
                ca,
                server_name,
                client_cert,
                client_key,
            })
        } else {
            let (host, port, export) = parse_nbd_url(raw)?;
            Ok(BackendSpec::Nbd { host, port, export })
        }
    }

    fn parse_file_leaf(&mut self) -> Result<BackendSpec> {
        self.pos += "file:".len();
        self.skip_ws();
        if matches!(self.peek(), Some('"') | Some('\'')) {
            let path = self.parse_quoted()?;
            if path.is_empty() {
                return Err(Error::invalid("empty path after 'file:'"));
            }
            return Ok(BackendSpec::File(PathBuf::from(path)));
        }
        let path = self.read_leaf_text();
        if path.is_empty() {
            return Err(Error::invalid("empty path after 'file:'"));
        }
        Ok(BackendSpec::File(PathBuf::from(path)))
    }

    fn parse_mem_leaf(&mut self) -> Result<BackendSpec> {
        self.pos += "mem:".len();
        let size_str = self.read_leaf_text();
        if size_str.is_empty() {
            return Err(Error::invalid("empty size after 'mem:'"));
        }
        let size = parse_size(size_str)?;
        if size == 0 {
            return Err(Error::invalid("memory backend size must be > 0"));
        }
        Ok(BackendSpec::Memory(size))
    }

    /// Find the first `:` before a `,` or `)` at the current level.
    fn find_colon(&self) -> Option<usize> {
        let mut scan = self.pos;
        let mut quote: Option<char> = None;
        let mut escaped = false;
        while let Some(c) = self.input[scan..].chars().next() {
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            } else if c == '"' || c == '\'' {
                quote = Some(c);
            } else if c == ',' || c == ')' {
                return None;
            } else if c == ':' {
                return Some(scan);
            }
            scan += c.len_utf8();
        }
        None
    }

    /// Read a leaf token up to the next `,` or `)`, trimming whitespace.
    fn read_leaf_text(&mut self) -> &'a str {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == ',' || c == ')' {
                break;
            }
            self.pos += c.len_utf8();
        }
        self.input[start..self.pos].trim()
    }

    fn parse_quoted(&mut self) -> Result<String> {
        let quote = self
            .bump()
            .ok_or_else(|| Error::invalid("unterminated quoted path"))?;
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err(Error::invalid("unterminated quoted path")),
                Some(c) if c == quote => return Ok(out),
                Some('\\') => match self.bump() {
                    None => return Err(Error::invalid("unterminated escape in quoted path")),
                    Some(escaped) => out.push(escaped),
                },
                Some(c) => out.push(c),
            }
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
