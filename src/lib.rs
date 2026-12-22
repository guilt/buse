//! buse — a cross-platform userspace block device framework.
//!
//! `buse` is to block devices roughly what FUSE is to filesystems: a small
//! portable core (`BlockDevice` + NBD server) with OS-specific frontends:
//!
//! * Linux  — `ublk` (via `ublk add -t nbd ...`)
//! * macOS  — DiskImages / `diskutil image attach` (raw/sparse image file)
//! * Windows — Virtual Disk API (`virtdisk.dll`: VHD/VHDX attach)

pub mod backends;
pub mod block;
pub mod drivers;
pub mod error;
pub mod nbd;
pub mod platform;
pub mod vhd;

pub use backends::BackendSpec;
pub use block::BlockDevice;
pub use drivers::{Escrow, Raid0, Raid1, Raid4, Raid5, RaidZ};
pub use error::{Error, Result};
pub use nbd::{NbdListener, NbdServer};
