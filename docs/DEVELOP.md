# Developing buse

Contributor and maintainer guide: local workflow, architecture, supported
capabilities and limits, testing, fuzzing, CI/CD, release process, and credits.
For user-facing usage see the [README](../README.md), [user guide](USER_GUIDE.md)
and [library API](LIBRARY.md).

## Quick commands

```sh
make build          # release binary with crypto + iscsi + tls features
make test           # default feature tests
make test-all       # tests with all features (crypto + iscsi + tls)
make check          # fmt-check + clippy + test + test-all + docs-check
make docs           # regenerate docs/CLI.md from the standard-feature binary
make docs-check     # verify docs/CLI.md is current
make fuzz-smoke     # deterministic malformed-input smoke test
make fuzz-build     # check standalone cargo-fuzz targets
cargo run --example embed -- mem:64K          # library embedding example
cargo run --example nbd_serve -- mem:64K      # in-process NBD server example
cargo run --example byte_sequence             # infinite read-only byte generator driver
cargo run --example chaos -- mem:1M           # chaos fault-injection wrapper driver
cargo run --example data_loss -- mem:64K      # silent data-loss simulation driver
cargo run --example s3_block                  # S3-style HTTP client/server block driver demo
cargo run --features crypto --example secure_vm  # byte-split VM disk audit and NBD serve demo
cargo doc --no-deps --all-features --open     # library API docs
```

The default test command also runs the `no_run` doctest in `src/lib.rs` and
`tests/library.rs`; examples (including their unit tests) are built and tested
by `cargo test --all-targets` / `cargo test --examples`, and checked by clippy
(`--all-targets`).

Raw cargo equivalents:

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --release --locked
cargo test --release --locked --features crypto
cargo test --release --locked --features iscsi
cargo test --release --locked --features tls
```

## Architecture

Everything is a `BlockDevice`; layers compose in any order:

```mermaid
flowchart BT
    A["byte sources<br/>file: / mem: / nbd: / nbds:"] --> B["image formats<br/>vhd / vhdx / qcow2 / vmdk"]
    B --> C["transforms<br/>RAID / escrow / multipath / cache / enc / aead / split"]
    C --> D["volumes / partitions<br/>gpt / mbr / apm / disklabel / disklabel64 / vtoc / slice / lvm / md / unlock"]
    D --> E["filesystem / application"]
```

Do not leak format/partition/encryption logic into another layer. New
capabilities should be one of:

1. a byte source (`BackendSpec::File` / `Memory`),
2. an image format backend (`src/formats/`, implements `BlockDevice`),
3. a transform driver (`src/drivers/`, implements `BlockDevice`),
4. a volume parser/slicer (`src/volumes/`, produces `BlockDevice` slices),
5. a registry entry in `src/ciphers.rs` for a new cipher.

### Repository layout

```mermaid
flowchart TB
    subgraph ENTRY["entry points and frontends"]
        MAIN["src/main.rs<br/>CLI"]
        LINUX["src/platform/linux.rs<br/>ublk frontend"]
        MACOS["src/platform/macos.rs<br/>DiskImages frontend"]
        BSD["src/platform/bsd.rs<br/>mdconfig/vnconfig/vndconfig frontends"]
        WINDOWS["src/platform/windows.rs<br/>Virtual Disk API frontend"]
        NBD["src/nbd.rs<br/>fixed-newstyle NBD server"]
        NBDCLIENT["src/nbd_client.rs<br/>synchronous NBD client"]
        ISCSI["src/iscsi.rs<br/>portable iSCSI target"]
    end
    subgraph CORE["core"]
        BLOCK["src/block.rs<br/>BlockDevice trait + bounds checks"]
        BACKENDS["src/backends.rs<br/>file/mem/NBD backends + nested spec parser"]
        KEYS["src/keys.rs<br/>KeySpec key sources"]
        CIPHERS["src/ciphers.rs<br/>cipher registry + builders"]
        TLS["src/nbd_tls.rs<br/>optional TLS cert/CA helpers"]
        VHD["src/vhd.rs<br/>fixed VHD footer helpers"]
        ERROR["src/error.rs<br/>error types"]
    end
    subgraph LAYERS["composable BlockDevice layers"]
        DRIVERS["src/drivers/<br/>common · enc · raid0/1/4/5/raidz · escrow"]
        VOLUMES["src/volumes/<br/>mod · gpt · mbr · apm · disklabel · disklabel64 · vtoc · lvm · slice · md · unlock · veracrypt · veracrypt_options"]
        FORMATS["src/formats/<br/>mod · deflate · vhd · vhdx · qcow2 · vmdk"]
    end
    MAIN --> BACKENDS
    MAIN --> NBD
    MAIN --> ISCSI
    MAIN --> VHD
    LINUX --> NBD
    LINUX --> BACKENDS
    MACOS --> BACKENDS
    BSD --> BACKENDS
    WINDOWS --> BACKENDS
    NBD --> TLS
    NBDCLIENT --> TLS
    BACKENDS --> BLOCK
    BACKENDS --> NBDCLIENT
    BACKENDS --> DRIVERS
    BACKENDS --> VOLUMES
    BACKENDS --> FORMATS
    BACKENDS --> KEYS
    NBDCLIENT --> BLOCK
    ISCSI --> BLOCK
    DRIVERS --> CIPHERS
    DRIVERS --> BLOCK
    VOLUMES --> BLOCK
    FORMATS --> BLOCK
```

| Path | Responsibility |
|---|---|
| `src/lib.rs` | library crate root and public re-exports |
| `src/block.rs` | `BlockDevice` trait (`read_at`/`write_at`/`flush`/`discard`/`resize`/`path`), bounds checks, sector size |
| `src/backends.rs` | `FileBackend`, `MemoryBackend`, `BackendSpec` parser/open and nested topology grammar |
| `src/keys.rs` | `KeySpec` schemes and lazy resolution (`hex:`, `base64:`, `env:`, `file:`, `utf8:`, `shares@`, auto), share-file format and threshold key splitting |
| `src/ciphers.rs` | cipher registry metadata + RustCrypto XTS/stream builders behind `crypto` |
| `src/error.rs` | `Error` / `Result` types |
| `src/vhd.rs` | fixed VHD footer writer/parser |
| `src/drivers/` | RAID-0/1/4/5/RAID-Z, escrow/mirror quorum writes, multipath, cache, shared sector wrapper, `enc`, `aead`, `split` and `vault` `BlockDevice` transforms |
| `src/aead.rs` | AEAD cipher registry (`aes-256-gcm`, `chacha20-poly1305`), record constants and `AeadCipher` builders behind `crypto` |
| `src/gf256.rs` | shared GF(2^8) arithmetic (RAID-6 parity and `split` Shamir interpolation) |
| `src/crc32c.rs` | shared CRC32C update/checksum (VHDX logs, md journals, LVM thin metadata, split share records) |
| `src/volumes/` | partition-table parsers (GPT, MBR, APM, BSD disklabel/disklabel64, Sun VTOC), `SliceDevice`, LVM2 logical volume assembly (`lvm.rs`), md RAID assembly (`md.rs`), and LUKS/BitLocker/FileVault/VeraCrypt unlock adapters (`unlock.rs`, `veracrypt.rs`, `veracrypt_options.rs`; crypto backends gated by `crypto`) |
| `src/formats/` | container backends (VHD, VHDX, qcow2, VMDK), raw-deflate/zlib inflate helper, and format auto-detection |
| `src/nbd.rs` | fixed-newstyle NBD server (TCP + Unix; optional STARTTLS) |
| `src/nbd_client.rs` | synchronous fixed-newstyle NBD client (`nbd://` and TLS `nbds://` backends) |
| `src/nbd_tls.rs` | optional rustls server/client certificates, keys, client CA verification and root handling (`tls` feature) |
| `src/iscsi.rs` | portable iSCSI target adapter (`iscsi` feature) exposing a `BlockDevice` as a SCSI disk |
| `src/platform/` | Linux ublk, macOS DiskImages, BSD `mdconfig`/`vnconfig`/`vndconfig`, illumos/Solaris `lofiadm`, Windows VirtualDisk + iSCSI frontends |
| `vendor/` | vendored crates published as buse-maintained forks: `iscsi-target` (`buse-iscsi-target`, Windows initiator fixes in `BUSE-PATCHES.md`) and `atlas-luks`/`atlas-bitlocker` (`buse-atlas-luks`/`buse-atlas-bitlocker`); `cargo package` strips their paths and resolves the published forks |
| `src/main.rs` | CLI command dispatch, shared option parser (`--flag value`/`--flag=value`, `--`), `--json`, `features` reporting, and built-in usage |
| `tests/` | driver/parser/format/CLI/platform tests, including `library.rs` (`buse::open`) and platform-specific ignored suites |
| `examples/` | runnable library and custom-driver examples: `embed.rs` (`buse::open`), `nbd_serve.rs` (`NbdServer`), `byte_sequence.rs` (infinite read-only generator), `chaos.rs` (fault injection), `data_loss.rs` (silent data loss), `s3_block.rs` (HTTP S3-style block client plus minimal server) and `secure_vm.rs` (`crypto`; byte-split 2-of-3 VM disk shares served over NBD) |
| `fuzz/` | standalone cargo-fuzz project (does not affect root dependency graph) |
| `docs/` | hand-written user guide, developer guide and library API guide (`LIBRARY.md`), generated CLI reference and generated dependency/license inventory (`DEPENDENCIES.md`) |
| `scripts/` | docs generators (`gen-docs.sh`, `gen-deps.py` for `docs/DEPENDENCIES.md`), Linux platform QEMU test runner (ublk + open-iscsi), FreeBSD/OpenIndiana/DragonFly QEMU canary harnesses, Windows legacy smoke script, and the illumos/Solaris cross linker wrapper (`cross-solaris-ld.sh`) |
| `CHANGELOG.md` | release history |
| `Makefile` | build/test/check/docs/fuzz convenience targets |
| `.github/workflows/ci.yml`, `release.yml`, `fuzz.yml` | CI matrix, release packaging, scheduled fuzzing |
| `Cross.toml` | cross-rs build tweaks for BSD/illumos/Solaris release targets (maintained `:main` images for current glibc/sysroots, explicit aarch64 FreeBSD and illumos/Solaris image mappings, NetBSD `libexecinfo` sysroot fix) |
| `appveyor.yml` | AppVeyor config for Windows Server 2012 R2 (NT 6.3) |
| `.cargo/rust9x.toml` | rust9x `build-std` configuration |

## Supported capabilities and limits

This table is the source of truth for feature claims; anything not listed here
is not implemented yet.

| Area | Implemented and tested | Not implemented / explicitly rejected |
|---|---|---|
| Core | `BlockDevice`, `FileBackend`, `MemoryBackend`, `SliceDevice`, NBD client backend (`nbd://host[:port]/export`), optional TLS/mTLS NBD server/client with `NBD_OPT_STARTTLS` (`nbds://host[:port]/export[?ca=PEM&name=NAME&cert=PEM&key=PEM]` and `buse nbd --tls-cert/--tls-key [--tls-client-ca]`, `tls` feature: rustls, PEM chains/keys, client-cert verification, root verification, required-TLS policy), multipath failover driver, bounded LRU read-through/write-through cache driver, nested backend-spec grammar and canonical Display, `create` for raw/fixed VHD, `make-vhd`, `init` driver initialization, Rust library embedding (`buse::open`, re-exported drivers, `BlockDevice`), shared CLI option parser, single-line `--json` output for `info`/`parts`/`ciphers`/`list`/`features`, `features [--json]` and `--version` feature reporting | Creating other container formats is out of scope (use `qemu-img` or rewrite an existing backend) |
| OS frontends | Linux `ublk` live block device via the `ublk` CLI + in-process NBD; macOS DiskImages on a raw/sparse file; native BSD vnode disks on raw/sparse files (FreeBSD `mdconfig`, DragonFly/OpenBSD `vnconfig`, NetBSD `vndconfig`; FreeBSD/NetBSD also read-only); illumos/Solaris lofi loopback devices via `lofiadm` (`-r -a` on illumos / `-r FILE` on Solaris for read-only); portable NBD (`buse nbd`) and iSCSI (`buse iscsi`, `iscsi` feature) targets for any backend; Windows Virtual Disk API on VHD/VHDX files and, with the optional `iscsi` feature, any backend via a local iSCSI target and the built-in Windows Initiator | — (frontends use native existing mechanisms; macOS, BSD and illumos/Solaris non-file topologies use `buse iscsi`/`buse nbd` with an available initiator; DragonFly/OpenBSD vnode tools have no read-only attach mode) |
| Transforms | RAID-0/1/4/5/RAID-Z, escrow voting, configurable write quorum on `raid1`/`escrow` (safest defaults: all members for `raid1`, majority for `escrow`) with `repair()`/`repair_from()` and failed-member diagnostics, multipath path failover, bounded LRU read cache, `enc` sector transform (optional `crypto` feature: XTS/stream ciphers + key specs; AEAD cipher names automatically use the authenticated layout), `aead` explicit alias (`aes-256-gcm`, `chacha20-poly1305`, random nonce + tag + AAD sector binding, `buse init`), `split` Shamir threshold sharing with per-share headers, per-chunk generation + double-buffered slots and `repair()`, `shares@` threshold key-sharing key spec + `buse shares split`, `vault` native authenticated volume (8 KiB header + up to 3 key slots + ML-DSA-65 signature region: Argon2id passphrase, ML-KEM-768 PQC, or hybrid X25519+ML-KEM-768 with HKDF-SHA256; `buse vault add-slot`/`remove-slot`/`sign`/`verify` management, AEAD data records), nested `enc`/`aead` cascades | — |
| Partition drivers | GPT (512/4096 sector auto-detect, CRC32, common type names/UTF-16 labels), MBR (primaries + extended/logical EBR chain), APM, BSD disklabel (classic 32-bit, LE/BE), DragonFly BSD disklabel64 (CRC32, 64-bit byte offsets), Sun VTOC (SPARC VTOC_8 and x86/illumos VTOC_16 layouts, XOR checksum, sanity/version, head×sector-track cylinder geometry, partition tags including system/VxVM/BIOS-boot/FreeBSD, and permission flags; `v_bootinfo` and timestamps are ignored as in illumos `read_vtoc`, and `extvtoc` is an in-memory view of the same label), Linux LVM2 linear, striped, mirrored, RAID1, RAID5/6 and thin/snapshot LVs across one or more PVs (dm-thin metadata B-trees, CRC32C and tag/data area layout; writable thin LVs with data-block allocation, mapping/device-details B-tree updates, data/metadata bitmap space maps, refcounts, balanced mapping-tree rebuilds, snapshot COW, and no mutation on read-only opens; validated with `thin_check` and real LVM activation), arbitrary `slice`, `buse parts` auto-probe | opening a thin-pool LV directly (control device with no data-address space; select a thin/snapshot LV) |
| md / encrypted volumes | **md** 0.90 and 1.x metadata for linear (including expanded multi-member concatenation), RAID-0/1/4/5/6/10 (near/far/offset/far-sets) with parity updates, degraded assembly for RAID-1/4/5/6/10 (including mid-reshape), and active reshape (old/new geometry, level/chunk/layout changes, per-member `new_offset`, backwards flag, old-capacity sizing); clustered metadata accepted single-host; RAID-4/5/6 write-intent journal replay (4 KiB ring log metadata and payload pages validated with seeded CRC32C; sequential DATA/PARITY/FLUSH payloads, data-only parity recomputation, read-only opens expose the replayed pages only through an in-memory overlay without writing members or metadata, writable opens apply pending pages and parity, flush, write an empty journal checkpoint, advance the journal tail and rewrite/checksum all v1 superblocks); **LUKS1/LUKS2** (AES-XTS/CBC plus XTS/CBC Serpent/Twofish/Camellia/ARIA/SM4/Kuznyechik/Cast6, PBKDF2/Argon2; dm-integrity segments with HMAC-SHA1/SHA256/SHA512, AES-CMAC, AEAD AES-GCM/AES-CCM or ChaCha20-Poly1305 tags, tag verification and re-encryption; online-re-encryption metadata with active-segment/keyslot filtering, backup segments, and active hotzone/multi-key segments (concatenated per-segment keys, ciphers, IV tweaks and sector sizes, with multi-passphrase `luks:"k1"+"k2":` unlock when active segment keyslots use different passwords)), **BitLocker** (password/recovery password, clear key, startup key via 32-byte key or `.bek`, AES-CBC/XTS and Elephant-diffuser CBC), **CoreStorage/FileVault 2** (legacy outer CoreStorage container, passphrase/recovery key, AES-XTS), **VeraCrypt** standard, hidden, system-encrypted and hidden-system volumes (boot-loader header at 0x7c00 or hidden-system header at 64 KiB with the system flag; primary/`backup=` headers; PBKDF2 SHA-512/SHA-256/SHA-256-boot/BLAKE2s/BLAKE2s-boot/Whirlpool/Streebog or Argon2id, PIM 0–65535, keyfiles, XTS ciphers/cascades, partial encryption (including hidden volumes), and system/hidden-system volumes writable, `protect=` hidden-volume write protection) with options `pim=`, `kdf=`, `hidden=`, `backup=`, `protect=`, `keyfile=` and safe-write fallback (`crypto` feature for encrypted formats) | linear arrays carrying an active reshape flag (kernel linear has no generic reshape; growing linear arrays adds a contiguous role and is supported); LUKS2 non-`none` `journal_encryption`/`journal_integrity` metadata (cryptsetup requires and emits only `none`; it rejects journal-encrypted LUKS2 segments); BitLocker TPM-only/TPM-hybrid protectors requiring TPM hardware |
| Image formats | **VHD** fixed, dynamic and differencing read/write (`W2ru`/`W2ku` parent locators, `MacX` file-URL locators, `Max ` Mac alias/bookmark blobs, parent-name fallback); **VHDX** dynamic and differencing read/write for BAT states 0/2/3/6 plus state-7 partial blocks via sector bitmaps, and validated VHDX log replay (writable opens apply log entries and clear the log GUID; read-only opens overlay the logged state in memory without modifying the image); **qcow2** v2/v3 standard and deflate-compressed clusters, 1–64-bit refcounts, COW, internal snapshot-preserving active-image writes, read-only snapshot selection (`qcow2@<name-or-id>`), external data files, legacy internal AES-128-CBC and embedded LUKS encryption (`qcow2@key:"<key-spec>":<image>`, `crypto` feature), and **read-only backing-file chains**; **VMDK** monolithic/hosted sparse v1, flat/split descriptors (FLAT/VMFS/ZERO/SPARSE extents), read-only SESPARSE extents (64-bit grain directory/tables, 4 KiB grains; no journal replay), stream-optimized compressed read-only, and differencing parent chains read/write | — |
| OCI / containers | — (OCI images are layered tar archives with manifests/whiteouts, not block devices; they belong in a filesystem/overlay layer above `BlockDevice`) | OCI/Docker image parser/overlay filesystem |
| Filesystems | — (buse is a block/volume layer; mount filesystems with the OS) | filesystem parsing (ext4/APFS/NTFS/etc.), APFS-native encryption/FileVault on APFS, filesystem-specific structures and mounting |
| Fuzzing | deterministic parser/spec robustness smoke test in normal `cargo test`; `cargo-fuzz` targets for `backend_spec`, `partition_tables`, `formats`; scheduled fuzz workflow | continuous OSS-Fuzz integration and backing-chain/differencing corpora |

### Platform details

| Platform | Mechanism | Notes |
|---|---|---|
| Linux | **ublk** (`ublk_drv`, mainline since 6.0) via `ublk add -t nbd` backed by buse's in-process NBD server | Tested in QEMU (Ubuntu 26.04 arm64, kernel 7.0, ublksrv 1.10) and on GitHub `ubuntu-24.04` / `ubuntu-26.04` CI (x64 + arm64): `/dev/ublkbN` I/O, ext4 mount, read-only, detach. Requires the external `ublk` CLI (`ublk_drv` plus the `ublk` tool). |
| macOS host | **DiskImages**: `diskutil image attach --mountPolicy noMount` on a raw/sparse image (fallback `hdiutil`) | Tested on `macos-15`/`macos-15-intel`, `macos-26`/`macos-26-intel`, and `xcode-27` CI images (`tests/platform_macos.rs`). Produces a local `/dev/diskN` device. `buse attach` takes a single raw/sparse file; other topologies use `buse iscsi` with an installed iSCSI initiator (e.g. a signed DriverKit dext) or `buse nbd` with an NBD client. Apple Virtualization.framework guests can consume NBD directly. macOS has no built-in host NBD/iSCSI client or modern `vnconfig`. |
| macOS VM guest | **Apple Virtualization.framework NBD storage**: `VZNetworkBlockDeviceStorageDeviceAttachment` (macOS 14+) connects a `VZVirtioBlockDeviceConfiguration` to `nbd://HOST:PORT/EXPORT` | Uses Apple's built-in NBD client inside a VM; no buse-side code or kernel extension, and the app needs the `com.apple.security.network.client` entitlement. The NBD export appears as a virtio-blk disk in the guest, not as a host `/dev/diskN`; works with Linux/macOS guests under Virtualization.framework. |
| FreeBSD / DragonFly / NetBSD / OpenBSD | **Native vnode disks**: `mdconfig -a -t vnode` (FreeBSD), `vnconfig` (DragonFly/OpenBSD), `vndconfig` (NetBSD) for a single raw/sparse image; **NBD/iSCSI targets** for composed topologies | FreeBSD/NetBSD support read-only attach; DragonFly/OpenBSD have no read-only vnode option (use `buse nbd --read-only`). Host `attach` prints `/dev/mdN`, `/dev/vnN`, `/dev/vndNd` or `/dev/vndNc`; requires root. Native `mdconfig` attach/detach/read-only round-trips plus default-feature CLI and library tests pass on FreeBSD 15.2 (arm64 QEMU guest); FreeBSD (x86_64/aarch64) and NetBSD (x86_64) are compile-checked in CI and released with `cross` (`Cross.toml`); OpenBSD x86_64 (Rust tier 3, no rustup std or cross-rs image) is built and tested natively in an OpenBSD 8.0 QEMU VM in CI and for releases via `vmactions/openbsd-vm`; `tests/platform_bsd.rs` holds root-only tests for all four BSDs. |
| illumos / Solaris | **Native lofi loopback devices**: `lofiadm -a` for a single raw/sparse image (`lofiadm -r -a` on illumos, `lofiadm -r FILE` on Solaris 11.4 for read-only), whole-disk `/dev/lofi/N`, `lofiadm -d` detach, `lofiadm` list; **NBD/iSCSI targets** for composed topologies | Requires root (`/dev/lofictl` write access); mappings are not persistent across reboots. `scripts/cross-solaris-ld.sh` drops unnecessary `-lssp`/`-lgcc_s` and links libgcc statically so release binaries only depend on base OS libraries. Validated in an OpenIndiana Hipster QEMU guest (attach/write/read/read-only/detach) and a Solaris 11.4 CBE VM; `x86_64-unknown-illumos` and `x86_64-pc-solaris` compile-check in CI, release packages are built with `cross` (`Cross.toml` pins `:main` images), and `tests/platform_solaris.rs` holds root-only tests. |
| Windows | **Virtual Disk API**: `virtdisk.dll` (`OpenVirtualDisk` / `AttachVirtualDisk`), loaded dynamically at runtime for VHD/VHDX. **iSCSI** (`iscsi` feature): detached `buse iscsi --quiet` helper + built-in `MSiSCSI` Initiator for any other backend | CLI/NBD/VHD creation work on Vista+; `attach`/`detach` need Windows 7+ (VHD) or 8+ (VHDX). iSCSI attach needs an Administrator prompt and the `MSiSCSI` service; state lives in `%ProgramData%\buse\iscsi`. The helper is the public `buse iscsi --quiet` command; `MSiSCSI` is the only service dependency. VHD platform tests pass on `windows-2022`, `windows-2025`, and `windows-11-arm`; iSCSI tests pass on `windows-2022`/`windows-2025` and skip when `MSiSCSI` is unavailable (the `windows-11-arm` image). |
| Any | **NBD** server (TCP + Unix socket) | Works for remote/VM/other clients, including QEMU guests (`-drive file=nbd://HOST:PORT/EXPORT`), Apple Virtualization.framework guests via `VZNetworkBlockDeviceStorageDeviceAttachment` (matching export name in the NBD URL), and BSD hosts with an NBD client installed. |

### Driver layouts and capacity

| Driver | Spec | Layout | Capacity |
|---|---|---|---|
| `raid0` | `raid0[@CHUNK]:m,m,...` | chunk `k` on member `k % N` at offset `(k / N) * CHUNK` | `N * usable` |
| `raid1` | `raid1[@quorum=N]:m,m,...` | every write goes to every member; reads fall back to the first healthy copy; writes/flushes/discards require `N` acknowledgements (default: all members; `repair_from(source)` copies a chosen healthy member to the rest) | `min(member size)` |
| `raid4` | `raid4[@CHUNK]:m,m,m,...` | data chunks on members `0..N-2`, dedicated XOR parity on the last member; partial writes use read-modify-write | `(N-1) * usable` |
| `raid5` | `raid5[@CHUNK]:m,m,m,...` | stripe `s` has parity on member `s % N`; data chunk `j` on `(p + 1 + j) % N`; RMW for partial stripes | `(N-1) * usable` |
| `raidz` | `raidz[@SECTOR]:m,m,...` | ZFS-like variable-width stripes: widths cycle `1..N-1`; stripe `s` uses slots `start..start+w` for data and `start+w` for XOR parity, where `start = q*C + k*(k+3)/2`, `q = s/(N-1)`, `k = s%(N-1)`, `S = N(N-1)/2`, `C = S + N - 1`; ring slot `t` maps to member `t % N` at offset `(t / N) * SECTOR` | dense logical stripes up to the largest `T` with total chunks `<= N * floor(member_size / SECTOR)` |
| `escrow` | `escrow[@quorum=N]:m,m,...,m` | writes every copy to all `k` members; reads collect successful copies and take a per-bit majority vote, breaking ties with the lowest-index readable member; writes/flushes/discards require `N` acknowledgements (default: strict majority `k/2+1`; `repair()` majority-rewrites all members) | `min(member size)` |
| `enc` | `enc@CIPHER:"KEY-SPEC":(m)` | raw sector encryption via the cipher registry (`buse ciphers`): XTS for 128-bit block ciphers and sector-nonce stream mode for `chacha20` / `xchacha20`; deterministic and unauthenticated, no on-disk header; AEAD cipher names route to the `aead` layout | `m` size (must be a multiple of 512) |
| `aead` / `enc` AEAD cipher | `aead@CIPHER:"KEY-SPEC":(m)` or `enc@CIPHER:"KEY-SPEC":(m)` | authenticated 512-byte logical sectors (`aes-256-gcm` or `chacha20-poly1305`): each record is `nonce[12] || ciphertext[512] || tag[16]` = 540 bytes with random nonce and sector-index AAD; all-zero records fail authentication (`buse init` or `Aead::initialize()` writes authenticated zeros); partial-sector RMW is under the shared sector lock; trailing partial records are ignored | `floor(physical_size / 540) * 512` |
| `vault` | `vault@CIPHER:<pass|mlkem768|x25519-mlkem768>:"KEY-SPEC":(m)` | 8 KiB authenticated header: magic/version/data-cipher id/slot count + up to three 1280-byte key slots + 4288-byte ML-DSA-65 signature region (`buse vault add-slot`/`remove-slot`/`sign`/`verify`/`backup-header`/`restore-header`; last slot removal refused; slot edits clear the signature; offline header backup/restore validates the 8 KiB header blob). `pass` slot uses Argon2id with random 16-byte salt; `mlkem768` encapsulates to a 64-byte seed; `x25519-mlkem768` uses a 96-byte seed (64 ML-KEM + 32 X25519) combining secrets via HKDF-SHA256. Slot AEAD wraps a random 32-byte data key with stable header bytes/type/params as AAD (slot count excluded); data area is the `aead` record stream. Fresh zero backing formats on writable open or `buse init`; wrong key/header tamper is rejected | `floor((physical_size - 8192) / 540) * 512` |
| `split` | `split@T:m,m,...,m` | per-byte Shamir secret sharing over GF(2^8) across 2–255 members with 64-byte CRC-protected headers (version/threshold/index/total/size). Each 512-byte chunk has two 524-byte slots per member (`generation || share[512] || CRC32C`), preserving the previous generation while writing a new one. Reads select the highest generation with ≥`T` valid shares, reject mixed generations, and read never-written chunks as zeros; `repair()` fills missing/stale slots from `T` shares. Writes use fresh polynomials and update every member; read-only if any member is read-only; compose with `enc`/`aead` for integrity | `floor((member_size - 64) / 1048) * 512` |

Notes:

- `CHUNK` defaults to `64K` (minimum 512) and must be a power of two; `SECTOR`
  defaults to `4K` and must be a power of two.
- `usable` is the largest multiple of the chunk/sector that fits in the
  smallest member.
- `raidz` capacity examples with 4 KiB sectors: 4 × 64 KiB members → 21 stripes
  (42 chunks, 168 KiB); 3 × 32 KiB → 9 stripes (13 chunks, 52 KiB); 5 × 64 KiB →
  23 stripes (56 chunks, 224 KiB).
- `escrow` corrects up to `(k-1)/2` corrupted members for odd `k` (for example
  two corrupt members with `k=5`). For even `k`, majority ties fall back to the
  lowest-index readable member.

### Encryption registry

Algorithm implementations come from the RustCrypto crates through the generic
`cipher` traits; `src/ciphers.rs` is a registry of names, key lengths, modes
and metadata, with one generic XTS wrapper for every 128-bit block cipher.
`src/aead.rs` is the corresponding authenticated-cipher registry. `buse
ciphers` prints both registries (canonical name, key bytes, mode, audit
status, hardware support, availability, aliases).

| Cipher family | Mode | Key bytes | Upstream status |
|---|---|---|---|
| `aes-128-xts`, `aes-256-xts` | XTS | 32, 64 | audited, constant-time, runtime AES-NI / VAES / ARMv8 AES |
| `chacha20`, `xchacha20` | sector-nonce stream | 32 | audited, constant-time, runtime SIMD (AVX2/AVX-512/SSE2/NEON) |
| `aes-256-gcm` | AEAD (12-byte nonce, 16-byte tag) | 32 | audited (NCC Group), runtime AES-NI / CLMUL |
| `chacha20-poly1305` | AEAD (12-byte nonce, 16-byte tag) | 32 | audited (NCC Group), runtime SIMD |
| `sm4-xts` | XTS | 32 | standard cipher, unaudited RustCrypto implementation |
| `camellia-{128,192,256}-xts` | XTS | 32, 48, 64 | standard cipher, unaudited |
| `aria-{128,192,256}-xts` | XTS | 32, 48, 64 | standard cipher, unaudited |
| `kuznyechik-xts` | XTS | 64 | standard cipher, unaudited (SIMD with target features) |
| `belt-xts`, `gift-128-xts` | XTS | 64, 32 | standard ciphers, unaudited |
| `serpent-{128,192,256}-xts` | XTS | 32, 48, 64 | AES finalist, unaudited |
| `twofish-{128,192,256}-xts` | XTS | 32, 48, 64 | AES finalist, unaudited |
| `cast6-{128,192,256}-xts` | XTS | 32, 48, 64 | older 128-bit block cipher, unaudited |
| `rc6-{128,192,256}-xts` | XTS | 32, 48, 64 | AES finalist, unaudited |

Only `aes`/`chacha20` (and the `aes-gcm`/`chacha20poly1305` AEAD crates) have
independent security audits and constant-time implementations upstream; the
other cipher crates are standard RustCrypto implementations with test vectors
but without an audit or constant-time guarantee. Prefer AES-XTS,
(X)ChaCha20, `aes-256-gcm` or `chacha20-poly1305` for new volumes; the other
families exist for interoperability and algorithm agility. XTS requires a
128-bit block cipher, so legacy 64-bit block ciphers (DES, Blowfish, CAST5,
IDEA, ...) are intentionally not exposed. Aliases such as `aes256-xts`,
`camellia256-xts`, `sm4-128-xts` and `kuznyechik-256-xts` are accepted and
canonicalized. `aead@` records are 540 bytes per 512-byte sector; both AEAD
ciphers use a random 12-byte nonce per write and the little-endian sector index
as AAD, so rewrites are non-deterministic and record movement/truncation is
detected.

XTS uses the 512-byte sector index as the IEEE 1619 tweak. Stream ciphers use
the sector index (little-endian, in the first 8 nonce bytes) as a unique
per-sector nonce, so sectors are independent and randomly addressable. Partial
sector writes do read-modify-write under an internal lock; arbitrary unaligned
offsets and lengths work through `BlockDevice`.

Canonical `Display` shows the key spec; when using inline hex/base64 that
string contains the key, so prefer `env:`/`file:` for real deployments.

## Adding a cipher

1. Add the optional RustCrypto crate/feature in `Cargo.toml` under `crypto`.
2. Add a `CipherInfo` row in `src/ciphers.rs` (or `AeadInfo` in `src/aead.rs`
   for an `aead@` cipher) with canonical name, aliases, key length, mode,
   audit status and hardware support.
3. Add the constructor arm in `ciphers::build` (or `aead::build`) using
   generic `make_xts::<T>` for 128-bit block ciphers, a custom `SectorCipher`
   for stream modes, or the AEAD crate wrapper.
4. Add the name to the registry test and update docs/`buse ciphers` snapshot
   via `make docs`.
5. Run `cargo test --features crypto --test crypto --test aead --test split --test keys --test fuzz_smoke`.

## Adding an image format

1. Implement `BlockDevice` in `src/formats/<name>.rs`; validate headers with
   checked arithmetic and bounded allocations before reading tables.
2. Export it from `src/formats/mod.rs`, add magic detection to `detect()` and
   a `DriverKind` arm in `src/backends.rs` (single-member grammar constructor +
   Display round-trip).
3. Ensure `read_only()` propagates from the backing device and `resize()` is
   used only when writing needs to grow a backing file.
4. Add a deterministic test (RAM-backed synthetic header or committed fixture)
   and, when possible, a qemu-generated read/write + `qemu-img check` test in
   `tests/formats.rs` (skip cleanly when `qemu-img` is absent).
5. Add malformed/truncated seeds to `tests/fuzz_smoke.rs` and a fuzz target
   call in `fuzz/fuzz_targets/formats.rs`.

## Adding a volume parser

1. Add parser metadata/slicing in `src/volumes/` with strict bounds checks and
   loop limits (see MBR EBR chain and GPT CRC handling).
2. Add the scheme to `PartitionScheme`, `probe()` auto-detection order and the
   grammar/`parts` command.
3. Overlay tests in `tests/volumes.rs`: valid parsing for all sector sizes,
   slice I/O against a backing memory device, malformed CRC/table errors, and
   grammar round-trip tests.
4. Add malformed input seeds to `tests/fuzz_smoke.rs` and call the parser from
   `fuzz/fuzz_targets/partition_tables.rs`.

## Fuzzing

The root crate has zero default dependencies; fuzz harnesses live in `fuzz/`:

```sh
cargo check --manifest-path fuzz/Cargo.toml --bins
cargo install cargo-fuzz
cargo +nightly fuzz run backend_spec
cargo +nightly fuzz run partition_tables
cargo +nightly fuzz run formats
```

`tests/fuzz_smoke.rs` is a deterministic, non-nightly robustness test that runs
on every CI invocation. `.github/workflows/fuzz.yml` runs short scheduled
libFuzzer passes. When a fuzzer finds a panic/OOM/overflow, add the minimized
input as a regression seed to `tests/fuzz_smoke.rs` before fixing.

## Documentation

- Hand-written: `README.md`, `docs/USER_GUIDE.md`, `docs/DEVELOP.md`,
  `docs/LIBRARY.md`, `CHANGELOG.md`.
- Generated: `docs/CLI.md` from `buse --help`, `buse features` and `buse
  ciphers` via `scripts/gen-docs.sh` (built with the standard
  `crypto,iscsi,tls` features). Do not hand-edit `docs/CLI.md`; run `make
  docs`. The header uses the first `buse --version` line.
- Generated: `docs/DEPENDENCIES.md` from `Cargo.toml`, `Cargo.lock` and cargo
  metadata via `scripts/gen-deps.py`. Every direct dependency needs a purpose
  in that script; adding or updating a crate requires running `make docs` so
  the inventory, resolved versions and licenses stay current. Do not hand-edit
  `docs/DEPENDENCIES.md`.
- `make docs` regenerates both generated documents; `make docs-check` (also in
  CI lint) fails if either is stale.
- Use Mermaid diagrams (not ASCII art) for architecture/layer diagrams.
- Keep the capability table above accurate whenever a limitation is removed or
  a new format/parser is added.
- Keep docs free of obsolete claims: before a release grep for old version
  numbers, stale feature requirements (e.g. "requires `x`" after a default
  change), outdated header/layout sizes, and "not implemented" text that no
  longer matches the capability table or `buse features`/`buse ciphers`.

## Tests

| Suite | Scope | How to run |
|---|---|---|
| `examples/` | custom example drivers (`byte_sequence`, `chaos`, `data_loss`, `s3_block`) and `secure_vm` (`crypto`; 2-of-3 split share confidentiality/recovery audit); CI also executes their demos on Ubuntu, macOS and Windows | `cargo test --examples`, `cargo test --features crypto --example secure_vm` |
| `tests/drivers.rs` | RAID/escrow topology, parity, degraded I/O, safest default quorums, explicit `@quorum=N`, failed-member diagnostics, `repair()`/`repair_from()`, nested grammar | `cargo test --test drivers` |
| `tests/aead.rs` (`crypto`) | `aead@`/`enc@` AEAD routing, registry, record layout, nonce/AAD tamper rejection, trailing bytes, initialization, `buse init` CLI, partial writes, read-only/spec errors, escrow majority + AEAD composition | `cargo test --features crypto --test aead` |
| `tests/split.rs` (`crypto`) | `split@` headers/order validation, any-`T`-of-`N` reconstruction, failed reads/writes, double-buffered generation survival, `repair()`, partial writes, validation/read-only, nested `enc@`/`aead@` composition and CLI init | `cargo test --features crypto --test split` |
| `tests/vault.rs` (`crypto`) | `vault@` passphrase Argon2id, ML-KEM-768 and hybrid X25519+ML-KEM-768 key slots, ML-DSA-65 header signature sign/verify (seed and encoded verifying key), multi-slot add/remove and CLI `vault add-slot`/`remove-slot`/`sign`/`verify`, offline header backup/restore and validation, last-slot protection, header/slot/data tamper rejection, wrong keys, read-only/unformatted handling, spec parsing, CLI `init`/`info` | `cargo test --features crypto --test vault` |
| `tests/shares.rs` (`crypto`) | `buse shares split` CLI, `shares@` key spec reconstruction from any threshold subset, extra-share consistency checks, CRC/magic/threshold/duplicate errors, composition with `enc@` | `cargo test --features crypto --test shares` |
| `tests/integration.rs` | NBD protocol, file/memory backends, VHD helpers, CLI create/make-vhd/info/version/help, shared option parser (unknown options, `--`, `--flag=value`), `--json` for `info`/`parts`/`ciphers`/`list`, `features` table and `--version` feature line; with `--features iscsi`: `buse iscsi` CLI read/write through the portable test client; with `--features tls`: STARTTLS client/server/CLI round-trip, plaintext policy, hostname verification, mutual-TLS client certificates, CA/name/cert/key spec canonicalization | `cargo test --test integration`, or `cargo test --features iscsi --test integration`, or `cargo test --features tls --test integration` |
| `tests/library.rs` | public library surface: `buse::open` read-only/writable memory devices, `BlockDevice` extension methods (`initialize`/vault defaults), composed spec open, read-only propagation, canonical `BackendSpec` round-trip | `cargo test --test library` |
| `tests/keys.rs` | key-spec schemes, enc grammar/Display/errors, cipher aliases | `cargo test --test keys` |
| `tests/crypto.rs` (`crypto`) | all registered sector/AEAD ciphers listed, sector ciphers round-trip, RMW, read-only, env keys, nested `enc` cascades, CLI info/ciphers | `cargo test --features crypto --test crypto` |
| `tests/volumes.rs` | GPT/MBR/APM/disklabel/disklabel64/VTOC parsing, LVM linear/striped/mirror LVs, malformed/unsupported metadata, slicing, grammar | `cargo test --test volumes` |
| `tests/partition_canaries.rs` + `tests/fixtures/partitions/` | committed golden disklabel/disklabel64/VTOC/LVM fixture bytes (linear/striped/mirror/RAID1/RAID5/RAID6/thin/snapshot), CLI `parts` canaries, corruption/truncation/random-input robustness, writable dm-thin allocation/COW and read-only raw-byte invariance | `cargo test --test partition_canaries` |
| `tests/md.rs` | md 0.90/1.x metadata, linear/RAID-0/1/4/5/6/10 (near/far/offset/far-sets) assembly, degraded reconstruction and writes, parity updates, native RAID-10, active-reshape and write-intent-journal fixtures, journal read-only overlay and writable replay/checkpointing, malformed metadata | `cargo test --test md` |
| `tests/volume_unlock.rs` (`crypto`) | LUKS1/LUKS2 (integrity HMAC/AEAD, re-encryption metadata including distinct multi-passphrase active segments, non-AES XTS), BitLocker (password/recovery, clear key, startup key, Elephant diffuser), FileVault and VeraCrypt fixtures (PIM, keyfiles, Argon2id, hidden volumes, hidden-system, backup headers, cascades, system-encrypted writable, hidden-volume protection): read/write unlock, wrong keys, options grammar, CLI info | `cargo test --features crypto --test volume_unlock` |
| `tests/formats.rs` | fixed VHD; qemu-generated qcow2/VMDK/VHD/VHDX, qcow2 refcount widths/compression/snapshots/snapshot selection/external data/backing COW, legacy AES and embedded LUKS encryption, VHD/VHDX/VMDK differencing and VHD `W2ru`/`W2ku`/`MacX`/`Max ` alias/bookmark locators, VHDX partial blocks and dirty-log replay, VMDK flat/split/VMFS/stream-optimized/SESPARSE, layering, `qemu-img check` | `cargo test --test formats` |
| `tests/fuzz_smoke.rs` | deterministic malformed-input parser/spec robustness, including mutated `aead`/`split`/quorum specs | `cargo test --test fuzz_smoke` |
| `tests/platform_macos.rs` | real `diskutil image attach`: write/read, detach, read-only, bad targets; with `--features iscsi`: `buse iscsi` + optional iSCSIKit read test (skipped unless the signed dext and `iscsikitd` are available) | `cargo test` on macOS (runs automatically, no root); `cargo test --features iscsi --test platform_macos` |
| `tests/platform_linux.rs` (`#[ignore]`) | real ublk I/O, RAID-5 + escrow + RAID-Z, read-only, detach, ext4 mkfs/mount; with `--features iscsi`: real open-iscsi (`iscsiadm` + `iscsi_tcp`) discovery/login, `/dev/sdX` write/read | `scripts/vm-test-linux-platform.sh`, or on Linux as root: `sudo env PATH="$PATH" cargo test --test platform_linux --features iscsi -- --ignored --test-threads=1` |
| `tests/platform_windows.rs` (`#[ignore]`) | real `virtdisk.dll` VHD attach/write/read/detach, read-only, `make-vhd`, bad backends; Vista unsupported error; with `--features iscsi`: `mem:` round-trip, read-only, and RAID1-over-two-VHDs persistence/mirroring | elevated PowerShell: `cargo test --test platform_windows --features iscsi -- --ignored --test-threads=1` |
| `tests/platform_bsd.rs` (`#[ignore]`) | native vnode-disk attach/write/read/detach round-trip via the CLI, read-only behavior per BSD, composed-spec/missing-image rejection, detach target validation | on FreeBSD/DragonFly/NetBSD/OpenBSD as root: `cargo test --test platform_bsd -- --ignored --test-threads=1` |
| `tests/platform_solaris.rs` (`#[ignore]`) | native lofi attach/write/read/detach round-trip via the CLI, read-only rejection, composed-spec/missing-image rejection, detach target validation | on illumos/Solaris as root: `cargo test --test platform_solaris -- --ignored --test-threads=1` |

Platform tests require their native environment (Linux `ublk`/`open-iscsi` +
root, Windows Administrator + `virtdisk.dll`/`MSiSCSI`, BSD root, or
illumos/Solaris root). CI runs the Linux, macOS and Windows suites on hosted
runners; BSD/illumos/Solaris frontends are compile-checked for FreeBSD,
NetBSD, illumos and Solaris, with root-only tests available on real hosts. The
NBD server/client path remains the portable fallback for every host.

For a FreeBSD guest (for example the QEMU canary VM), install Rust with `pkg
install -y rust`, copy the source, and run `cargo test --locked --test
platform_bsd -- --ignored --test-threads=1 --nocapture` as root. This was used
to validate native `mdconfig` attach/detach/read-only behavior plus the
default-feature CLI and library suites on FreeBSD 15.2 (arm64). The OpenIndiana
QEMU image (`scripts/vm-canary-openindiana.sh`) was likewise used to validate
the cross-built illumos `buse` binary with native `lofiadm` attach, `list`,
write/read, read-only rejection and detach; the Solaris 11.4 CBE image was used
for the Solaris counterpart.

### Linux platform tests in QEMU

`scripts/vm-test-linux-platform.sh` boots an Ubuntu 26.04 cloud image under QEMU
(HVF on macOS arm64, KVM on Linux), installs build tools, builds the `ublk`
tool from [ublksrv](https://github.com/ublk-org/ublksrv), and installs
`open-iscsi` on first run, then copies in statically linked (`musl`) `buse`
and `platform_linux` test binaries (with `--features iscsi`) and runs the ublk
and open-iscsi (`iscsiadm` + `iscsi_tcp`) tests against the guest kernel. The
cloud image (~900 MB), overlay disk, and SSH key are cached in
`target/vm/linux/`.

```sh
brew install qemu          # macOS host (Linux host: qemu-system-x86_64 + KVM)
./scripts/vm-test-linux-platform.sh
```

Useful knobs: `BUSE_VM_FRESH=1` discards the overlay and re-provisions ublksrv
and open-iscsi, `BUSE_VM_KEEP=1` leaves the VM running (prints the SSH
command), and `BUSE_VM_PORT` / `BUSE_VM_DIR` override the forwarded SSH port
and cache dir. On a real Linux machine the extra requirements are root,
`ublk_drv`, the `ublk` tool on `PATH`, `mkfs.ext4`, `mount`, and for the iSCSI
test `open-iscsi` (`iscsiadm`) plus the `iscsi_tcp` module.

### Windows platform tests

The Windows suite requires an **Administrator** shell and Windows 7 /
Server 2008 R2 or later with `virtdisk.dll` (VHDX tests need Windows 8 /
Server 2012+). The iSCSI tests are gated on `--features iscsi`, need the
`MSiSCSI` service, and skip themselves when the service is not installed (as
on the Windows 11 Arm64 runner image); they cover `mem:` read/write
round-trips, read-only attach, and a RAID1-over-two-VHDs test that formats
FAT32, edits a file, re-attaches, and verifies persistence and that both
members stay mirrored. On Vista the
attach tests skip themselves and the dedicated test checks that `buse attach` /
`detach` report a clean "requires Windows 7" error. CI runs the suite on
`windows-2022`, `windows-2025`, and `windows-11-arm`; locally run it from an
elevated prompt on real Windows:

```powershell
cargo test --test platform_windows --features iscsi -- --ignored --test-threads=1
```

### QEMU canary harnesses

`scripts/vm-canary-freebsd.sh` boots an official FreeBSD cloud image under
QEMU, creates a native BSD disklabel image inside the guest with `mdconfig` and
`gpart create -s BSD`, copies it out, and verifies it with `buse parts`.
`scripts/vm-canary-openindiana.sh` boots the OpenIndiana Hipster cloud image,
creates a native x86/illumos VTOC_16 image with `lofiadm -l -a` and `fmthard`,
and verifies it the same way. `scripts/vm-canary-dragonfly.sh` boots the
anyvm-org DragonFly BSD qcow2 image (sshd + root key auth enabled) and creates a
native disklabel64 image with `vnconfig` and `disklabel64`. Guest images are
cached under `target/vm/<guest>`; `BUSE_VM_KEEP=1` leaves a VM running for
debugging. The generated images are committed as `freebsd-disklabel.img`,
`openindiana-vtoc.img` and `dragonfly-disklabel64.img` and covered by
`tests/partition_canaries.rs`. Native md RAID-10, active-reshape and write-intent-journal
fixtures generated by `mdadm` in a Linux guest live under `tests/fixtures/md/`
and are covered by `tests/md.rs`.

`BUSE_BIN` can point the tests at a prebuilt `buse.exe`. For legacy Windows
where a modern Rust test harness cannot run, `scripts/windows-legacy-smoke.ps1`
takes a `buse.exe` path and exercises `--version`, `info`, VHD creation,
attach/write/read/detach, `list`, and read-only attach using only PowerShell.

## CI / CD

- [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs `rustfmt`,
  `clippy -D warnings`, `make docs-check`, and the test suites across all
  standard GitHub-hosted runner images:
  * Linux: `ubuntu-22.04` (kernel 5.15), `ubuntu-24.04` (6.8), `ubuntu-26.04`
    (7.0), each on x64 and arm64, plus `ubuntu-slim`.
  * macOS: `macos-15` and `macos-26` (arm64 and Intel) plus `xcode-27`
    (macOS 27 arm64); the DiskImages platform tests run on every macOS image.
    The optional iSCSIKit iSCSI test runs when a signed dext + daemon is
    installed and otherwise skips; hosted runners use the portable client test.
  * Windows: `windows-2022`, `windows-2025`, and `windows-11-arm`, with the
    elevated platform tests; VHD tests use the Virtual Disk API and iSCSI
    tests (`--features iscsi`) use the built-in `MSiSCSI` Initiator (skipping
    when `MSiSCSI` is unavailable).
  * Linux `ublk`: real `ublk_drv` tests on `ubuntu-24.04` and `ubuntu-26.04`
    (x64 and arm64), building `ublksrv` and running `tests/platform_linux.rs`
    as root. Ubuntu 22.04 (kernel 5.15, pre-ublk) runs the generic suite.
  * Linux iSCSI: real `open-iscsi` tests on `ubuntu-24.04` and `ubuntu-26.04`
    (x64 and arm64) using `iscsiadm` + `iscsi_tcp` against `buse iscsi` and
    `/dev/sdX` I/O.
  * Legacy Windows: a `windows-legacy` matrix builds the rust9x Vista+ x64 and
    x86 binaries on `windows-2022` and `windows-2025`, runs the platform tests
    against them, and runs `scripts/windows-legacy-smoke.ps1`.
  * Cross-target compile: `cargo check` for `x86_64-unknown-freebsd`,
    `aarch64-unknown-freebsd`, `x86_64-unknown-netbsd`,
    `x86_64-unknown-illumos`, and `x86_64-pc-solaris`, both default core and
    `crypto,iscsi` features (covering `src/platform/bsd.rs` on FreeBSD and
    NetBSD).
  * OpenBSD: `x86_64-unknown-openbsd` is a Rust tier-3 target (no rustup `std`
    and no cross-rs image), so an `openbsd` job boots an OpenBSD 8.0 x86_64 VM
    under QEMU on `ubuntu-26.04` with `vmactions/openbsd-vm@v1`, installs the
    OpenBSD `rust` package, and runs `cargo test --release --locked --features
    crypto,iscsi,tls` natively. The action caches the VM image and prepared
    package.
  * Features: `tests/keys.rs` runs everywhere; a `crypto` job runs
    `cargo test --release --locked --features crypto,iscsi` on Ubuntu, macOS,
    and Windows. The lint job runs clippy with all features plus separate test
    runs for default features, `crypto`, `iscsi`, and `tls`. The portable Rust
    iSCSI client integration test (`cli_iscsi_serves_backend_read_write`) runs
    in these feature test jobs everywhere, including macOS (which has no
    built-in host iSCSI initiator); native initiator tests run on Linux
    (`open-iscsi`) and Windows (`MSiSCSI`).
- [`.github/workflows/release.yml`](../.github/workflows/release.yml) builds
  release packages with `--features crypto,iscsi,tls` for Linux
  (amd64/arm64, plus experimental 386/armv7), macOS (Intel/Apple Silicon),
  Windows (amd64, plus experimental 386/arm64 and the rust9x-built Vista+
  x64/x86 packages), FreeBSD (amd64/arm64), NetBSD (amd64), OpenBSD (amd64),
  illumos (amd64) and Solaris 11.4 (amd64), writes `checksums.txt`, and
  publishes them to a GitHub Release when a `v*.*.*` tag is pushed.
  FreeBSD/NetBSD/illumos/Solaris packages are built on `ubuntu-latest` with
  `cross` using `Cross.toml`, which pins all targets to the maintained `:main`
  images (avoiding cross 0.2.5's 2023 Ubuntu 20.04/glibc defaults), maps the
  aarch64 FreeBSD and illumos/Solaris images, and supplies NetBSD
  `libexecinfo`. `scripts/cross-solaris-ld.sh` links libgcc statically and
  drops explicit `-lssp`/`-lgcc_s` arguments for illumos/Solaris so the
  resulting binaries only require base OS libraries. The OpenBSD package is
  built and tested natively in an OpenBSD 8.0 x86_64 QEMU VM via
  `vmactions/openbsd-vm@v1` (Rust tier 3 has no cross-compatible prebuilt
  standard library). Release assets are `buse-freebsd-amd64.tar.gz`,
  `buse-freebsd-arm64.tar.gz`, `buse-netbsd-amd64.tar.gz`,
  `buse-openbsd-amd64.tar.gz`, `buse-illumos-amd64.tar.gz` and
  `buse-solaris-amd64.tar.gz`.
- [`appveyor.yml`](../appveyor.yml) targets **Windows Server 2012 R2 (NT 6.3)**,
  the oldest free hosted Windows image available, via AppVeyor's open-source
  plan (`image: Visual Studio 2015`). It downloads the latest
  `buse-windows-vista-x64.zip` / `x86.zip` release assets and runs
  `scripts/windows-legacy-smoke.ps1` on both. AppVeyor requires a one-time
  project setup at <https://ci.appveyor.com> (sign in with GitHub and add
  `guilt/buse`); no hosted CI service offers free Windows Vista/7/8/XP client
  runners. AppVeyor's BYOC agent supports self-hosted Windows 7 SP1 x64 and
  Windows 8.1 x64 hosts if you want to test those directly.

### Windows version targets

Rust 1.78+ targets Windows 10+ by default. The `windows-vista-x64` and
`windows-vista-x86` release packages are built with the
[rust9x](https://github.com/rust9x/docs) toolchain (fork at
[guilt/rust9x](https://github.com/guilt/rust9x)) using its
`x86_64-rust9x-windows-msvc` / `i686-rust9x-windows-msvc` targets and the
[r9xrsrt](https://github.com/rust9x/r9xrsrt) runtime, with `-Zbuild-std`
configured in [`.cargo/rust9x.toml`](../.cargo/rust9x.toml). The x86_64 support
in r9xrsrt (`__chkstk` stack probe and `IMAGE_TLS_DIRECTORY64`) lives in
[guilt/r9xrsrt `x86_64-support`](https://github.com/guilt/r9xrsrt/tree/x86_64-support)
and is proposed upstream as
[rust9x/r9xrsrt#1](https://github.com/rust9x/r9xrsrt/pull/1).

`virtdisk.dll` is loaded with `LoadLibraryW`/`GetProcAddress` at runtime rather
than imported at load time, so the executable starts on Windows Vista (which
has no `virtdisk.dll`) and reports a clean "requires Windows 7+" error on
`attach`.

| Windows version | CLI / VHD creation / NBD | `attach` / `detach` | `list` |
|---|---|---|---|
| Vista / Server 2008 | works | not available (no `virtdisk.dll`; clean unsupported error) | `wmic` fallback |
| 7 / Server 2008 R2 | works | VHD only (VHDX is rejected by the OS); legacy builds only (standard packages target Windows 10+) | `wmic` fallback |
| 8 / Server 2012+ | works | VHD and VHDX; legacy builds only (standard packages target Windows 10+) | PowerShell `Get-Disk` |
| 10 / 11 / Server 2016+ | works | VHD/VHDX via Virtual Disk API; any backend via iSCSI (`iscsi` feature + `MSiSCSI`, included in standard packages) | PowerShell `Get-Disk` |

Cross-target `cargo check` works for `x86_64-unknown-linux-gnu`,
`x86_64-pc-windows-gnu`, and `i686-pc-windows-gnu`. With `mingw-w64` installed,
the x86_64 Windows binary and tests also link
(`cargo build --release --target x86_64-pc-windows-gnu`).

## Release checklist

1. Bump the version in `Cargo.toml`, refresh `Cargo.lock` (`cargo update -p
   buse` / first non-`--locked` build), and move `CHANGELOG.md` `[Unreleased]`
   entries into `## [X.Y.Z] - YYYY-MM-DD` with updated compare links.
2. Audit `README.md`, `docs/USER_GUIDE.md`, `docs/DEVELOP.md`,
   `docs/LIBRARY.md`, `docs/CLI.md` and the capability table for obsolete
   version numbers, feature claims, layout sizes, and "not implemented" text.
3. Run `make check` (fmt-check, clippy `-D warnings`, default + all-feature
   tests, docs-check), `cargo test --release --locked --all-features
   --all-targets`, `cargo test --doc --locked --all-features`, and where
   available `cargo test --test formats` with `qemu-img` installed. Build
   examples with `cargo build --examples --all-features`.
4. Regenerate docs: `make docs` (uses the standard `crypto,iscsi,tls` build);
   commit `docs/CLI.md`.
5. Exercise `buse --version`, `buse features --json`, and a CLI smoke test
   (`info --json mem:4K`, `nbd`, and platform attach where available) from the
   release build.
6. For crates.io, publish any changed vendored fork crates
   (`vendor/atlas-luks`, `vendor/atlas-bitlocker`, `vendor/iscsi-target`)
   first, then `cargo publish --locked -p buse-rs`; verify a packaged
   all-features build (`cargo package` + `cargo check --all-features` from the
   extracted crate).
7. Commit with a clean message, tag `vX.Y.Z`, and push `main` + tag.
8. Watch CI and the Release workflow; fix failures with follow-up commits
   squash/amend if needed, then ensure the tag points at the green commit.
9. Verify the GitHub Release assets (including the FreeBSD, NetBSD, OpenBSD, illumos and Solaris tarballs) and `checksums.txt`, and the crates.io page/version.

Note: rust9x Windows packages intentionally omit the `crypto` and `iscsi`
features; keep the default core build free of external crate dependencies.

## Credits

buse's core is written from scratch in Rust with **zero crate dependencies**;
the optional `crypto` feature builds on RustCrypto/xts-mode and Atlas crates,
`iscsi` builds on the vendored `iscsi-target` fork, and `tls` builds on
rustls. The complete generated inventory of direct and transitive crates with
exact versions and licenses is in [DEPENDENCIES.md](DEPENDENCIES.md); run
`make docs` after dependency changes (`make docs-check` in CI enforces it).
The whole project stands on the shoulders of these projects and
specifications:

* **[ublk](https://github.com/ublk-org/ublksrv)** (`ublksrv` / `ublk` tool and
  the Linux kernel `ublk_drv` by Ming Lei and contributors) — the userspace
  block driver and `ublk add -t nbd` target that buse drives on Linux. buse
  shells out to the `ublk` binary and serves it over its own NBD server.
* **Linux kernel `ublk_drv`** — mainlined since Linux 6.0; `/dev/ublkbN`
  devices in the Linux tests come from the real kernel driver.
* **NBD protocol** — originally by Pavel Machek, with the protocol maintained
  by the [NBD project](https://github.com/NetworkBlockDevice/nbd) (Wouter
  Verhelst and contributors). buse's NBD server is an independent
  implementation of the fixed-newstyle/simple-reply wire protocol.
* **Apple DiskImages** — `diskutil image attach` and `hdiutil` provide the
  macOS `/dev/diskN` frontend.
* **BSD vnode disk drivers** — FreeBSD `mdconfig(8)`/`md(4)`, DragonFly and
  OpenBSD `vnconfig(8)`/`vn(4)`, and NetBSD `vndconfig(8)`/`vnd(4)` provide the
  BSD `/dev/mdN`, `/dev/vnN` and `/dev/vnd*` frontends.
* **Apple Virtualization.framework** —
  [`VZNetworkBlockDeviceStorageDeviceAttachment`](https://developer.apple.com/documentation/virtualization/vznetworkblockdevicestoragedeviceattachment)
  (macOS 14+) provides a guest-facing NBD client for `VZVirtioBlockDeviceConfiguration`,
  allowing `buse nbd` exports to back disks inside Apple Virtualization VMs.
* **Microsoft Virtual Disk API** (`virtdisk.dll`), the **Windows iSCSI
  Initiator** (`MSiSCSI`), and the **VHD/VHDX image format specification** —
  used for Windows attach/detach; VHD/VHDX are trademarks of Microsoft.
* **[iscsi-target](https://github.com/lawless-m/iscsi-crate)** by Matt Lawless
  (MIT OR Apache-2.0) — pure-Rust iSCSI target library vendored under
  `vendor/iscsi-target/` (published as `buse-iscsi-target`) with
  Windows-initiator compatibility fixes for the optional `iscsi` feature. Its
  helper crates (`byteorder`, `crc32c`, `hex`, `md5`, `rand`, `thiserror`,
  `log`) are enumerated with licenses in [DEPENDENCIES.md](DEPENDENCIES.md).
* **rust9x** ([docs](https://github.com/rust9x/docs),
  [guilt/rust9x](https://github.com/guilt/rust9x)) and the **r9xrsrt**
  runtime — the legacy Windows Rust target and runtime used to build the
  experimental Windows Vista+ packages, since modern stable Rust targets
  Windows 10+. The x86_64 pieces of r9xrsrt (`__chkstk` and
  `IMAGE_TLS_DIRECTORY64`) were added in
  [guilt/r9xrsrt](https://github.com/guilt/r9xrsrt/tree/x86_64-support) and
  proposed upstream as [rust9x/r9xrsrt#1](https://github.com/rust9x/r9xrsrt/pull/1).
* **QEMU** (Fabrice Bellard and contributors) — used by
  `scripts/vm-test-linux-platform.sh` to boot the Linux test VM and by the
  optional qcow2/VMDK/VHD/VHDX compatibility checks in `tests/formats.rs`;
  **Ubuntu cloud images** (Canonical) provide the guest root filesystem.
* **mingw-w64** — used for cross-linking the Windows GNU targets during local
  development.
* **Rust** (The Rust Project Developers) and the tools around it — `rustc`,
  `cargo`, `rustfmt`, and `clippy`.
* **RustCrypto** (`cipher`, `aes`, `aes-gcm`, `chacha20`, `chacha20poly1305`,
  `camellia`, `aria`, `sm4`, `kuznyechik`, `serpent`, `twofish`, `cast6`,
  `rc6`, `gift-cipher`, `belt-block`, `sha2`, `pbkdf2`, `argon2`, `blake2`,
  `whirlpool`, `streebog`, `zeroize`) and **`xts-mode`** by Aphek/pheki — the
  optional `crypto` feature's cipher implementations, authenticated encryption
  (AEAD), PBKDF2/Argon2id key derivation and BLAKE2/Whirlpool/Streebog hashes
  for VeraCrypt, generic XTS sector transform and key wiping.
  `getrandom` supplies per-write AEAD nonces and `split`/`shares@` polynomial
  coefficients; `ml-kem` (RustCrypto KEMs, FIPS 203), `x25519-dalek`, and
  `hkdf` supply the ML-KEM-768 and hybrid X25519+ML-KEM-768 key slots;
  `ml-dsa` (FIPS 204) supplies the ML-DSA-65 `vault@` header signature slot.
  Supporting RustCrypto/base crates such as `hmac`, `sha1`, `base64` and
  `serde_json` are brought in by the Atlas crates and listed in
  [DEPENDENCIES.md](DEPENDENCIES.md).
* **rustls** ([rustls/rustls](https://github.com/rustls/rustls), with the
  `ring` provider, `rustls-native-certs`, and `rustls-pemfile`) — the
  optional `tls` feature's TLS 1.2/1.3 transport, PEM certificate/key parsing,
  and system trust-root loading for `NBD_OPT_STARTTLS` and `nbds://`.
* **Atlas** (`atlas-corestorage`, `atlas-fs-core`, and the `buse-atlas-luks`
  and `buse-atlas-bitlocker` forks of `atlas-luks` / `atlas-bitlocker`,
  MIT OR Apache-2.0) — pure-Rust LUKS1/LUKS2, BitLocker and Apple
  CoreStorage/FileVault 2 readers/writers used by the optional `crypto`
  feature's encrypted-volume unlock drivers. `atlas-luks` and `atlas-bitlocker`
  are vendored under `vendor/` and published as `buse-atlas-luks` /
  `buse-atlas-bitlocker`; the forks add the BitLocker Elephant diffuser
  (CBC + diffuser sector cipher), clear/startup-key unlocking, LUKS2
  dm-integrity HMAC/AES-GCM/AES-CMAC/AES-CCM/ChaCha20-Poly1305 authenticated
  encryption, and non-AES XTS ciphers.
* **VeraCrypt volume format** — the standard/hidden/system headers, XTS data
  area, PBKDF2/Argon2id key derivation (including the boot SHA-256 iteration
  formula), keyfile pool, cipher cascades and hidden-volume protection
  implemented in `src/volumes/veracrypt.rs` follow the public VeraCrypt volume
  format specification.
* **GitHub Actions** and the action authors used in CI: `actions/checkout`,
  `actions/upload-artifact`, `actions/download-artifact`,
  `dtolnay/rust-toolchain`, `Swatinem/rust-cache`,
  `softprops/action-gh-release`, `ilammy/msvc-dev-cmd`, and
  `taiki-e/install-action` (for `cross-rs/cross`); **AppVeyor** for the
  Windows Server 2012 R2 legacy smoke-test configuration.
