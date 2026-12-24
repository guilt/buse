//! buse — a cross-platform userspace block device framework.
//!
//! `buse` is to block devices roughly what FUSE is to filesystems: a small
//! portable core (`BlockDevice` + NBD server) with OS-specific frontends:
//!
//! * Linux  — `ublk` (via `ublk add -t nbd ...`)
//! * macOS  — DiskImages / `diskutil image attach` (raw/sparse image file)
//! * Windows — Virtual Disk API (`virtdisk.dll`: VHD/VHDX attach) and,
//!   with the optional `iscsi` feature, a local iSCSI target for any backend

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
