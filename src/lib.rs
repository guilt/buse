//! buse — a cross-platform userspace block device framework.
//!
//! `buse` is to block devices roughly what FUSE is to filesystems: a small
//! portable core (`BlockDevice` + NBD server) with OS-specific frontends:
//!
//! * Linux  — `ublk` (via `ublk add -t nbd ...`)
//! * macOS  — DiskImages / `diskutil image attach` (raw/sparse image file)
//! * FreeBSD / DragonFly / NetBSD / OpenBSD — vnode disks via `mdconfig` /
//!   `vnconfig` / `vndconfig` (raw/sparse image file)
//! * illumos / Solaris — lofi loopback devices via `lofiadm` (raw/sparse
//!   image file)
//! * Windows — Virtual Disk API (`virtdisk.dll`: VHD/VHDX attach) and,
//!   with the optional `iscsi` feature, a local iSCSI target for any backend
//!
//! Embedding it in a Rust program is a one-liner:
//!
//! ```no_run
//! # fn main() -> buse::Result<()> {
//! let dev = buse::open("file:disk.img", true)?; // read-only
//! let mut sector = [0u8; 512];
//! dev.read_at(0, &mut sector)?;
//! # Ok(())
//! # }
//! ```

pub mod aead;
pub mod backends;
pub mod block;
pub mod ciphers;
mod crc32c;
pub mod drivers;
pub mod error;
pub mod formats;
mod gf256;
#[cfg(feature = "iscsi")]
pub mod iscsi;
pub mod keys;
pub mod nbd;
pub mod nbd_client;
#[cfg(feature = "tls")]
mod nbd_tls;
pub mod platform;
pub mod vhd;
pub mod volumes;

pub use backends::BackendSpec;
pub use block::BlockDevice;
#[cfg(feature = "crypto")]
pub use drivers::{Aead, Enc, Split, Vault};
pub use drivers::{Cache, Escrow, Multipath, Raid0, Raid1, Raid4, Raid5, RaidZ};
pub use error::{Error, Result};
pub use keys::KeySpec;
pub use nbd::{NbdListener, NbdServer};
pub use nbd_client::NbdClient;
use std::sync::Arc;

/// Parse a backend spec and open it as a block device.
///
/// This is the convenience entry point for embedding `buse`: it accepts the
/// same spec grammar as the CLI (`file:`, `mem:`, `nbd://`, `raid1:`,
/// `vault@...`, nested parenthesized topologies, ...). Pass `read_only = true`
/// for inspection so no backing bytes or driver metadata are modified.
///
/// ```no_run
/// # fn main() -> buse::Result<()> {
/// let dev = buse::open("raid1:file:a.img,file:b.img", true)?;
/// println!("{} bytes, read_only={}", dev.size(), dev.read_only());
/// # Ok(())
/// # }
/// ```
pub fn open(spec: &str, read_only: bool) -> Result<Arc<dyn BlockDevice>> {
    BackendSpec::parse(spec)?.open(read_only)
}
