//! Sample userspace block-device drivers built on [`BlockDevice`](crate::block::BlockDevice).
//!
//! | Driver | Redundancy | Layout |
//! |---|---|---|
//! | [`Raid0`] | none | chunk-striped across N members |
//! | [`Raid1`] | N-way mirror | identical copy on every member |
//! | [`Raid4`] | 1 dedicated parity disk | block stripes + XOR parity on last member |
//! | [`Raid5`] | 1 distributed parity chunk | rotating parity disk, block stripes |
//! | [`RaidZ`] | 1 distributed parity chunk | ZFS-style variable stripe width + ring allocation |
//! | [`Escrow`] | k-way bit replication | every bit stored on k members, majority vote on read; configurable write quorum |
//! | `enc` (crypto feature) | none | raw 512-byte sector encryption via the cipher registry |
//! | [`Aead`] (crypto feature) | none | authenticated per-sector encryption with random nonces and tags |
//! | [`Split`] (crypto feature) | threshold secret sharing | Shamir shares over GF(2^8), any `t` of `n` reconstruct |
//!
//! All drivers compose arbitrary [`BlockDevice`](crate::block::BlockDevice) members (file images, RAM
//! disks, or other drivers) and implement the same trait, so they can be served
//! over NBD or attached through any buse platform frontend.

#[cfg(feature = "crypto")]
mod aead;
mod cache;
mod common;
#[cfg(feature = "crypto")]
mod enc;
mod escrow;
mod multipath;
mod raid0;
mod raid1;
mod raid4;
mod raid5;
mod raidz;
#[cfg(feature = "crypto")]
mod sector;
#[cfg(feature = "crypto")]
mod split;
#[cfg(feature = "crypto")]
mod vault;

#[cfg(feature = "crypto")]
pub use aead::Aead;
pub use cache::{Cache, DEFAULT_CACHE_SIZE};
pub use common::{DEFAULT_CHUNK, DEFAULT_RAIDZ_SECTOR, MIN_CHUNK};
#[cfg(feature = "crypto")]
pub use enc::Enc;
pub use escrow::Escrow;
pub use multipath::Multipath;
pub use raid0::Raid0;
pub use raid1::Raid1;
pub use raid4::Raid4;
pub use raid5::Raid5;
pub use raidz::RaidZ;
#[cfg(feature = "crypto")]
pub use split::Split;
#[cfg(feature = "crypto")]
pub use vault::{validate_vault_header, Vault};
