# buse

[![CI](https://github.com/guilt/buse/actions/workflows/ci.yml/badge.svg)](https://github.com/guilt/buse/actions/workflows/ci.yml)
[![Release](https://github.com/guilt/buse/actions/workflows/release.yml/badge.svg)](https://github.com/guilt/buse/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

**buse** is a cross-platform userspace block device framework — think "FUSE for
block devices". It exposes a portable `BlockDevice` backend as a real OS block
volume on Linux, macOS, and Windows, with an in-process NBD server for
everything else.

Docs: [User guide](docs/USER_GUIDE.md) ·
[Generated CLI reference](docs/CLI.md) ·
[Developing](develop.md) ·
[Changelog](CHANGELOG.md)

```mermaid
flowchart TB
    APP["filesystem / application"]
    subgraph BUSE["buse core (Rust; optional RustCrypto deps with crypto feature)"]
        direction TB
        VP["volume parsers<br/>gpt · mbr · apm · slice<br/>(future: LUKS · VeraCrypt · BitLocker · FileVault)"]
        TR["transforms<br/>enc · raid0/1/4/5/raidz · escrow"]
        FMT["image formats<br/>vhd · vhdx · qcow2 · vmdk"]
        SRC["byte sources<br/>file: · mem:"]
        NBD["NBD server<br/>TCP · Unix socket"]
        VP --> TR --> FMT --> SRC
        SRC -.-> NBD
    end
    APP --> VP
    NBD --> LINUX["Linux: ublk<br/>ublk add -t nbd<br/>/dev/ublkbN"]
    BUSE --> MAC["macOS: DiskImages<br/>diskutil image attach<br/>/dev/diskN"]
    BUSE --> WIN["Windows: Virtual Disk API<br/>virtdisk.dll VHD/VHDX<br/>PhysicalDriveN"]
```

## What works

| Platform | Mechanism | Status |
|---|---|---|
| Linux | **ublk** (`ublk_drv`, mainline since 6.0) via `ublk add -t nbd` backed by buse's in-process NBD server | implemented, tested in QEMU (Ubuntu 26.04 arm64, kernel 7.0, ublksrv 1.10) and on GitHub `ubuntu-24.04` / `ubuntu-26.04` CI (x64 + arm64): `/dev/ublkbN` I/O, ext4 mount, read-only, detach (4/4) |
| macOS | **DiskImages**: `diskutil image attach --mountPolicy noMount` on a raw/sparse image (fallback `hdiutil`) | implemented, tested on `macos-15`/`macos-15-intel`, `macos-26`/`macos-26-intel` and `xcode-27` CI images (`tests/platform_macos.rs`, 4/4) |
| Windows | **Virtual Disk API**: `virtdisk.dll` (`OpenVirtualDisk` / `AttachVirtualDisk`), loaded dynamically at runtime for VHD/VHDX | implemented for Vista+: CLI/NBD/VHD creation work on Vista+; `attach`/`detach` need Windows 7+ (VHD) or 8+ (VHDX); platform tests pass on GitHub `windows-2022`, `windows-2025` and `windows-11-arm` CI (real VHD attach/detach, 5/5) |
| Any | **NBD** server (TCP + Unix socket) for remote/VM/other clients | implemented, tested |
| Images & slices | **Container formats**: VHD, VHDX, qcow2, VMDK; **partition parsers**: GPT, MBR, APM, arbitrary `slice` | subset implemented and tested — see [Reality check: what exists today](#reality-check-what-exists-today) for exact boundaries |

### Reality check: what exists today

This table is the source of truth for feature claims; anything not listed here
is not implemented yet.

| Area | Implemented and tested | Not implemented / explicitly rejected |
|---|---|---|
| Core | `BlockDevice`, `FileBackend`, `MemoryBackend`, `SliceDevice`, nested backend-spec grammar and canonical Display, `create` for raw/fixed VHD, `make-vhd` | generic image creation for qcow2/VMDK/VHDX/dynamic VHD; TLS NBD; NBD client backend; multipath; caching; Windows service |
| OS frontends | Linux `ublk` live block device; macOS DiskImages on a raw/sparse file; Windows Virtual Disk API on VHD/VHDX files | live non-file backends on macOS/Windows; direct `libublksrv` integration; filesystems/mounting helpers |
| Transforms | RAID-0/1/4/5/RAID-Z, escrow voting, `enc` raw sector transform (optional `crypto` feature: XTS/stream ciphers + key specs) | authenticated/kdf volume formats, PQC key slots, threshold shares, cascades, BitLocker/VeraCrypt/LUKS/FileVault volume parsers |
| Partition drivers | GPT (512/4096 sector auto-detect, CRC32, common type names/UTF-16 labels), MBR (primaries + extended/logical EBR chain), APM, arbitrary `slice`, `buse parts` auto-probe | BSD disklabel, Sun VTOC, LVM/RAID metadata, filesystem parsing (ext4/APFS/NTFS/etc.) |
| Image formats | **VHD** fixed + dynamic read/write; **VHDX** basic dynamic read/write for BAT states 0/2/3/6; **qcow2** v2/v3 uncompressed read/write with refcounts/COW and **read-only backing-file chains**; **VMDK** monolithic/hosted sparse v1 read/write | VHD differencing; VHDX differencing, state-7 partial blocks/sector bitmaps, log replay; qcow2 internal snapshots, compressed clusters, external data files, internal encryption, refcount orders other than 8/16/32-bit; VMDK stream-optimized/split/flat/differencing |
| OCI / containers | — (OCI images are layered tar archives with manifests/whiteouts, not block devices; they belong in a filesystem/overlay layer above `BlockDevice`) | OCI/Docker image parser/overlay filesystem |
| Fuzzing | deterministic parser/spec robustness smoke test in normal `cargo test`; `cargo-fuzz` targets for `backend_spec`, `partition_tables`, `formats`; scheduled fuzz workflow | continuous OSS-Fuzz integration and backing-chain/differencing corpora |

The macOS route produces a *local* `/dev/diskN` block device (not a network
volume), so it avoids the TCC `SystemPolicyNetworkVolumes` gate that blocks
NFS-loopback FUSE mounts from SSH sessions.

## Install

Prebuilt packages are published on the
[Releases](https://github.com/guilt/buse/releases) page (built by
[`.github/workflows/release.yml`](.github/workflows/release.yml)):

| Asset | Target | Notes |
|---|---|---|
| `buse-linux-amd64.tar.gz` | `x86_64-unknown-linux-musl` | static musl binary |
| `buse-linux-arm64.tar.gz` | `aarch64-unknown-linux-musl` | static musl binary |
| `buse-darwin-amd64.tar.gz` | `x86_64-apple-darwin` | Intel macOS |
| `buse-darwin-arm64.tar.gz` | `aarch64-apple-darwin` | Apple Silicon macOS |
| `buse-windows-amd64.zip` | `x86_64-pc-windows-msvc` | Windows 10+ |
| `buse-windows-vista-x64.zip` | `x86_64-rust9x-windows-msvc` | experimental: Vista+ x64 via rust9x (r9xrsrt) |
| `buse-windows-vista-x86.zip` | `i686-rust9x-windows-msvc` | experimental: Vista+ x86 via rust9x (r9xrsrt) |
| `buse-linux-386.tar.gz`, `buse-linux-armv7.tar.gz`, `buse-windows-386.zip`, `buse-windows-arm64.zip` | experimental targets | best-effort, marked experimental in CI |
| `checksums.txt` | — | SHA-256 of every asset |

Each archive contains the `buse` binary (or `buse.exe`), `README.md`, and
`LICENSE.md`. On Unix:

```sh
tar -xzf buse-darwin-arm64.tar.gz
./buse --help
```

## Build

```sh
cargo build --release
./target/release/buse --help
```

Convenience targets: `make build` (with `crypto`), `make check`
(fmt/clippy/tests/docs), `make docs` (regenerate `docs/CLI.md`), and
`make fuzz-smoke`. See [`develop.md`](develop.md) for the full workflow.

The core has no external Rust crate dependencies — only the Rust toolchain (std).
The optional **`crypto`** feature adds the `enc` driver and cipher registry
using RustCrypto crates ([`cipher`](https://crates.io/crates/cipher),
[`aes`](https://crates.io/crates/aes), [`chacha20`](https://crates.io/crates/chacha20),
`sm4`, `camellia`, `aria`, `kuznyechik`, `serpent`, `twofish`, `cast6`, `rc6`,
`gift-cipher`, `belt-block`), [`xts-mode`](https://crates.io/crates/xts-mode),
and [`zeroize`](https://crates.io/crates/zeroize):

```sh
cargo build --release --features crypto
cargo test  --release --features crypto
```

Release packages for Linux, macOS, and Windows are built with `--features crypto`;
the experimental rust9x Vista+ packages currently ship the zero-dependency core
only.

Cross-target
`cargo check` works for `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-gnu`, and
`i686-pc-windows-gnu`. With `mingw-w64` installed, the x86_64 Windows binary and
tests also link (`cargo build --release --target x86_64-pc-windows-gnu`).
`virtdisk.dll` is loaded with `LoadLibraryW`/`GetProcAddress` at runtime rather
than imported at load time, so the executable starts on Windows Vista (which has
no `virtdisk.dll`) and reports a clean "requires Windows 7+" error on `attach`.

**Windows version targets**: Rust 1.78+ targets Windows 10+ by default. The
`windows-vista-x64` and `windows-vista-x86` release packages are built with the
[rust9x](https://github.com/rust9x/docs) toolchain (fork at
[guilt/rust9x](https://github.com/guilt/rust9x)) using its
`x86_64-rust9x-windows-msvc` / `i686-rust9x-windows-msvc` targets and the
[r9xrsrt](https://github.com/rust9x/r9xrsrt) runtime, with `-Zbuild-std`
configured in [`.cargo/rust9x.toml`](.cargo/rust9x.toml). The x86_64 support
in r9xrsrt (`__chkstk` stack probe and `IMAGE_TLS_DIRECTORY64`) lives in
[guilt/r9xrsrt `x86_64-support`](https://github.com/guilt/r9xrsrt/tree/x86_64-support)
and is proposed upstream as
[rust9x/r9xrsrt#1](https://github.com/rust9x/r9xrsrt/pull/1).

## Usage

```sh
# Create a 64 MiB raw sparse image (or --vhd for a fixed VHD)
buse create disk.raw --size 64M

# Inspect a backend
buse info disk.raw

# Attach it as an OS block volume
buse attach disk.raw          # prints /dev/diskN, /dev/ublkbN, or \\.\PhysicalDriveN
buse list
buse detach <device>

# Serve any backend over NBD
buse nbd disk.raw --listen 127.0.0.1:10809 --export buse
```

Backends:

* `file:<path>` — raw image file (a bare path works too)
* `mem:<size>` — in-memory RAM disk, e.g. `mem:64M`
* driver specs composed from other backends (see [Sample drivers](#sample-drivers))

Sizes accept `K/M/G/T` (binary, 1024^n), optional `B`/`iB`, or plain bytes.

### Linux (ublk)

Requirements: `ublk_drv` loaded (`sudo modprobe ublk_drv`) and the `ublk`
management tool from [ublksrv](https://github.com/ublk-org/ublksrv) installed
(Ubuntu 26.04 has no `ublk` package; build it with `autoreconf -i &&
./configure && make && sudo make install`).

```sh
sudo buse attach disk.raw        # starts local NBD server + `ublk add -t nbd`
# /dev/ublkb0
# Ctrl-C detaches (or from another shell: sudo buse detach 0)
sudo mkfs.ext4 /dev/ublkb0
```

`buse attach` runs in the foreground serving I/O; the NBD socket is a Unix
domain socket in `$TMPDIR` (default `/tmp`). Any backend works live, including
`mem:64M`. `buse detach <id>` from another shell deletes the device and the
foreground `attach` process notices and exits; Ctrl-C / SIGTERM detaches too.

### macOS

```sh
buse create disk.raw --size 64M
buse attach disk.raw             # -> /dev/disk4
sudo diskutil eraseDisk APFS BuseDisk /dev/disk4   # optional: format & mount
buse detach /dev/disk4
```

Uses `diskutil image attach --mountPolicy noMount [--readOnly] <image>` (macOS 26+)
with a `hdiutil attach` fallback for older systems. This is file-backed: the OS
reads the raw image directly, so `mem:` and live remote backends are not
supported on macOS (use NBD for remote access).

### Windows

Run from an **Administrator** shell.

```powershell
buse create disk.vhd --size 64M --vhd     # fixed VHD
# or wrap an existing raw image:
buse make-vhd disk.raw disk.vhd           # same path = append footer in place
buse attach disk.vhd                      # -> \\.\PhysicalDriveN
buse detach disk.vhd
```

Existing `.vhdx` images are also accepted by `attach`/`detach`.

Windows compatibility (Vista+):

| Windows version | CLI / VHD creation / NBD | `attach` / `detach` | `list` |
|---|---|---|---|
| Vista / Server 2008 | works | not available (no `virtdisk.dll`; clean unsupported error) | `wmic` fallback |
| 7 / Server 2008 R2 | works | VHD only (VHDX is rejected by the OS) | `wmic` fallback |
| 8 / Server 2012+ | works | VHD and VHDX | PowerShell `Get-Disk` |

Builds from current stable Rust target Windows 10+; for Vista/7/8 use the
rust9x toolchain (see [Build](#build)).

## Sample drivers

`buse::drivers` contains software RAID-style `BlockDevice` implementations
that compose other `BlockDevice`s. Members are `file:`, `mem:`, or bare file
paths; a driver can also be a member of another driver by wrapping it in
parentheses, so arbitrary deep topologies compose without special cases.

| Driver | Spec | Layout | Capacity |
|---|---|---|---|
| `raid0` | `raid0[@CHUNK]:m,m,...` | chunk `k` on member `k % N` at offset `(k / N) * CHUNK` | `N * usable` |
| `raid1` | `raid1:m,m,...` | every write goes to every member; reads fall back to the first healthy copy | `min(member size)` |
| `raid4` | `raid4[@CHUNK]:m,m,m,...` | data chunks on members `0..N-2`, dedicated XOR parity on the last member; partial writes use read-modify-write | `(N-1) * usable` |
| `raid5` | `raid5[@CHUNK]:m,m,m,...` | stripe `s` has parity on member `s % N`; data chunk `j` on `(p + 1 + j) % N`; RMW for partial stripes | `(N-1) * usable` |
| `raidz` | `raidz[@SECTOR]:m,m,...` | ZFS-like variable-width stripes: widths cycle `1..N-1`; stripe `s` uses slots `start..start+w` for data and `start+w` for XOR parity, where `start = q*C + k*(k+3)/2`, `q = s/(N-1)`, `k = s%(N-1)`, `S = N(N-1)/2`, `C = S + N - 1`; ring slot `t` maps to member `t % N` at offset `(t / N) * SECTOR` | dense logical stripes up to the largest `T` with total chunks `<= N * floor(member_size / SECTOR)` |
| `escrow` | `escrow:m,m,...,m` | writes every copy to all `k` members; reads collect successful copies and take a per-bit majority vote, breaking ties with the lowest-index readable member | `min(member size)` |
| `enc` | `enc@CIPHER:"KEY-SPEC":(m)` | raw sector encryption via the cipher registry (`buse ciphers`): XTS for 128-bit block ciphers (`aes-128-xts`, `aes-256-xts`, `sm4-xts`, `camellia-*-xts`, `aria-*-xts`, `kuznyechik-xts`, `serpent-*-xts`, `twofish-*-xts`, `cast6-*-xts`, `rc6-*-xts`, `belt-xts`, `gift-128-xts`) and sector-nonce stream mode for `chacha20` / `xchacha20`; deterministic and unauthenticated, no on-disk header | `m` size (must be a multiple of 512) |
| `gpt` | `gpt@N:(disk)` | slice partition `N` (1-based) from a GPT disk; verifies header/entry CRCs | partition size |
| `mbr` | `mbr@N:(disk)` | slice MBR partition `N` (primaries 1-4, extended/logical 5+) | partition size |
| `apm` | `apm@N:(disk)` | slice Apple Partition Map entry `N` (1-based) | partition size |
| `slice` | `slice@OFFSET+LEN:(m)` | arbitrary byte-range slice with bounds checks | `LEN` |
| `vhd` / `vhdx` | `vhd:image`, `vhdx:image` | fixed/dynamic VHD and basic dynamic VHDX image backend | virtual disk size |
| `qcow2` / `vmdk` | `qcow2:image`, `vmdk:image` | qcow2 (v2/v3 uncompressed) and VMware sparse VMDK backend | virtual disk size |

Notes:

* `CHUNK` defaults to `64K` (minimum 512) and must be a power of two; `SECTOR`
  defaults to `4K` and must be a power of two.
* `usable` is the largest multiple of the chunk/sector that fits in the
  smallest member.
* `raid0`, `raid4`, `raid5`, and `raidz` become read-only if **any** member is
  read-only. `raid1` and `escrow` allow degraded operation and become read-only
  only if **all** members are read-only.
* `raidz` capacity examples with 4 KiB sectors: 4 × 64 KiB members → 21 stripes
  (42 chunks, 168 KiB); 3 × 32 KiB → 9 stripes (13 chunks, 52 KiB); 5 × 64 KiB →
  23 stripes (56 chunks, 224 KiB).
* `escrow` corrects up to `(k-1)/2` corrupted members for odd `k` (for example
  two corrupt members with `k=5`). For even `k`, majority ties fall back to the
  lowest-index readable member.

Examples:

```sh
# Inspect (opens read-only, so drivers report read_only: true)
buse info 'raid5@4K:mem:64K,mem:64K,mem:64K'

# Serve a RAM-only RAID-5 array over NBD
buse nbd 'raid5@4K:mem:64K,mem:64K,mem:64K' --listen 127.0.0.1:10809 --export array

# File-backed RAID-Z, or an escrow trio
buse attach 'raidz@4K:file:a.img,file:b.img,file:c.img'
buse attach 'escrow:file:a.img,file:b.img,file:c.img'
```

### Nested topologies

Wrap a composed driver in parentheses when it is a member of another driver.
Flat legacy specs keep working unchanged.

```sh
# RAID-0 across two RAID-1 pairs (4 disks total, 2x capacity, each stripe mirrored)
buse info 'raid0:(raid1:mem:64K,mem:64K),(raid1:mem:64K,mem:64K)'

# RAID-5 over three mirrors: any one whole mirror (or one disk per mirror) can fail
buse nbd 'raid5@4K:(raid1:mem:1M,mem:1M),(raid1:mem:1M,mem:1M),(raid1:mem:1M,mem:1M)' \
  --listen 127.0.0.1:10809 --export nested

# Three levels: RAID-0 of [RAID-5 over mirrors] and [RAID-0 of files]
buse info 'raid0@4K:(raid5@4K:(raid1:mem:16K,mem:16K),(raid1:mem:16K,mem:16K),(raid1:mem:16K,mem:16K)),(raid0@4K:mem:32K,mem:32K)'
```

Grammar and rules:

* A driver spec is `kind[@param]:member,member,...`. Partition/slice/image
  drivers take a selector (`gpt@1`, `mbr@5`, `slice@4K+8K`) or no selector
  (`qcow2:image`) and exactly one member.
* A member is either a leaf (`file:`, `mem:`, or a bare path) or a parenthesized
  spec: `(kind[@param]:...)`. Unparenthesized nested drivers are rejected with
  a hint to add parentheses.
* Quoted paths (`"..."` or `'...'`, with `\\` and `\"` escapes) allow commas,
  parentheses, and spaces in file names; e.g. `raid1:"/tmp/disk, 1.img","/tmp/disk 2.img"`.
* Nesting is limited to 32 levels (`MAX_TOPOLOGY_DEPTH`); `BackendSpec`
  implements `Display` and round-trips through the parser in canonical form.
* Every layer implements `BlockDevice`, so future layers (bit-split/erasure,
  remote members, key-share drivers) slot into the same grammar and the same
  `buse info` / `nbd` / `attach` commands.

### Encryption and key specs

`enc@<cipher>:"<key-spec>":(<member>)` wraps any member with raw sector
encryption. It needs the `crypto` feature (`--features crypto`); without it the
grammar still parses, `buse ciphers` lists the registry, and opening the device
returns a clear "compiled without the crypto feature" error.

Algorithm implementations come from the RustCrypto crates through the generic
`cipher` traits; `src/ciphers.rs` is a registry of names, key lengths, modes
and metadata, with one generic XTS wrapper for every 128-bit block cipher.
`buse ciphers` prints the registry (canonical name, key bytes, mode, audit
status, hardware support, availability, aliases).

| Cipher family | Mode | Key bytes | Upstream status |
|---|---|---|---|
| `aes-128-xts`, `aes-256-xts` | XTS | 32, 64 | audited, constant-time, runtime AES-NI / VAES / ARMv8 AES |
| `chacha20`, `xchacha20` | sector-nonce stream | 32 | audited, constant-time, runtime SIMD (AVX2/AVX-512/SSE2/NEON) |
| `sm4-xts` | XTS | 32 | standard cipher, unaudited RustCrypto implementation |
| `camellia-{128,192,256}-xts` | XTS | 32, 48, 64 | standard cipher, unaudited |
| `aria-{128,192,256}-xts` | XTS | 32, 48, 64 | standard cipher, unaudited |
| `kuznyechik-xts` | XTS | 64 | standard cipher, unaudited (SIMD with target features) |
| `belt-xts`, `gift-128-xts` | XTS | 64, 32 | standard ciphers, unaudited |
| `serpent-{128,192,256}-xts` | XTS | 32, 48, 64 | AES finalist, unaudited |
| `twofish-{128,192,256}-xts` | XTS | 32, 48, 64 | AES finalist, unaudited |
| `cast6-{128,192,256}-xts` | XTS | 32, 48, 64 | older 128-bit block cipher, unaudited |
| `rc6-{128,192,256}-xts` | XTS | 32, 48, 64 | AES finalist, unaudited |

Only `aes` and `chacha20` have independent security audits and constant-time
implementations upstream; the other cipher crates are standard RustCrypto
implementations with test vectors but without an audit or constant-time
guarantee. Prefer AES-XTS or (X)ChaCha20 for new volumes; the other families
exist for interoperability and algorithm agility. XTS requires a 128-bit block
cipher, so legacy 64-bit block ciphers (DES, Blowfish, CAST5, IDEA, ...) are
intentionally not exposed. Aliases such as `aes256-xts`, `camellia256-xts`,
`sm4-128-xts` and `kuznyechik-256-xts` are accepted and canonicalized.

Key specifications are URI-like `scheme:payload` strings, or plain hex/base64:

| Key spec | Meaning |
|---|---|
| `hex:<hex>` | hex bytes (optional `0x` prefix) |
| `base64:<b64>` / `b64:<b64>` | standard or URL-safe base64, padding optional |
| `env:<VAR>` | read `VAR` from the environment; its value is parsed as a key spec (or auto-detected hex/base64, or raw UTF-8 fallback) |
| `file:<path>` | raw key bytes from a file (trailing CR/LF stripped) |
| `utf8:<text>` / `text:<text>` | raw UTF-8 bytes (e.g. a passphrase; quote it if it contains `:` or `,`) |
| bare hex/base64 | auto-detected when no `scheme:` prefix is present |

```sh
# List the cipher registry and key sizes
buse ciphers

# Preferred: key passed through the environment (not visible in `ps`/shell history)
export BUSE_KEY="hex:$(openssl rand -hex 64)"     # 64 bytes for aes-256-xts
buse info 'enc@aes-256-xts:env:BUSE_KEY:(file:disk.img)'

# Other standard ciphers use the same grammar (check `buse ciphers` for key bytes)
export SM4_KEY="hex:$(openssl rand -hex 32)"       # 32 bytes for sm4-xts
export CAMELLIA_KEY="hex:$(openssl rand -hex 64)"  # 64 bytes for camellia-256-xts
export CHACHA_KEY="hex:$(openssl rand -hex 32)"    # 32 bytes for chacha20
buse info 'enc@sm4-xts:env:SM4_KEY:(mem:64K)'
buse info 'enc@camellia-256-xts:env:CAMELLIA_KEY:(mem:64K)'
buse info 'enc@chacha20:env:CHACHA_KEY:(mem:64K)'

# Inline base64 / plain hex also work (visible in process list — for testing only)
buse info "enc@aes-128-xts:base64:$(openssl rand -base64 32):(mem:64K)"
buse info "enc@aes-256-xts:$(openssl rand -hex 64):(mem:64K)"

# Encrypted mirror pairs under RAID-0 (each disk is encrypted, each pair mirrored)
export KEY_A="hex:$(openssl rand -hex 64)"
export KEY_B="hex:$(openssl rand -hex 64)"
buse info 'raid0@4K:(enc@aes-256-xts:env:KEY_A:(raid1:mem:32K,mem:32K)),(enc@aes-256-xts:env:KEY_B:(raid1:mem:32K,mem:32K))'

# Standalone encrypted file image served over NBD (uses the disk's key)
buse nbd 'enc@aes-256-xts:env:BUSE_KEY:(file:disk.img)' --listen 127.0.0.1:10809 --export enc
```

Details and caveats:

* Required key lengths depend on the cipher (see `buse ciphers`); keys are
  resolved when the device is opened and checked for length there. For XTS
  ciphers the key is split in half into the data cipher key and tweak cipher
  key.
* XTS uses the 512-byte sector index as the IEEE 1619 tweak. Stream ciphers use
  the sector index (little-endian, in the first 8 nonce bytes) as a unique
  per-sector nonce, so sectors are independent and randomly addressable.
* The backing device size must be a non-zero multiple of 512 bytes. Partial
  sector writes do read-modify-write under an internal lock; arbitrary unaligned
  offsets and lengths work through `BlockDevice`.
* This is the **raw** composable transform: no on-disk header (a cipher choice
  must be stored/remembered by the user or a higher-level volume format), no
  passphrase KDF, no authentication (XTS and stream sector encryption are
  deterministic and malleable), and no PQC yet. An authenticated native volume
  format with Argon2id, PQC key slots (ML-KEM), and threshold key shares builds
  on top of this layer.
* Canonical `Display` shows the key spec; when using inline hex/base64 that
  string contains the key, so prefer `env:`/`file:` for real deployments.

### Disk images, partition tables and layering

The stack is layered so each level is just another `BlockDevice` (arrows show
the data-access direction, bottom-up):

```mermaid
flowchart BT
    SRC["byte sources<br/>file: · mem:"]
    FMT["image formats<br/>vhd · vhdx · qcow2 · vmdk"]
    TR["transforms<br/>enc · raid0/1/4/5/raidz · escrow"]
    VP["volume parsers<br/>gpt · mbr · apm · slice<br/>future: LUKS · VeraCrypt · BitLocker · FileVault"]
    APP["filesystem / application"]
    SRC --> FMT --> TR --> VP --> APP
```

This means you can slice inside an image, encrypt a partition, or run RAID
over partitions from different image formats:

```sh
# List partitions in a raw image, qcow2 or VHDX
buse parts 'file:disk.img'
buse parts 'qcow2:vm.qcow2'
buse parts 'vhdx:hyperv.vhdx'

# Inspect and expose a single partition or arbitrary slice
buse info 'gpt@1:(qcow2:vm.qcow2)'
buse info 'slice@1M+16M:(vmdk:appl.vmdk)'
buse nbd 'gpt@2:(qcow2:vm.qcow2)' --listen 127.0.0.1:10809 --export data

# Decrypt a whole-disk encrypted image first, then parse its GPT
buse info 'gpt@1:(enc@aes-256-xts:env:BUSE_KEY:(file:disk.img))'

# Or wrap a single partition in encryption (using the same BUSE_KEY as above)
buse info 'enc@aes-256-xts:env:BUSE_KEY:(gpt@1:(qcow2:vm.qcow2))'
```

Supported container formats:

* **VHD** (`vhd:`): fixed and dynamic disks, read/write. Dynamic disks allocate
  whole 2 MiB blocks on first write. Differencing disks are rejected.
* **VHDX** (`vhdx:`): basic dynamic disks, read/write for payload states
  0/2/3/6. Partial sector-bitmap blocks (state 7), differencing disks and log
  replay are rejected with a clear error.
* **qcow2** (`qcow2:`): v2/v3 uncompressed clusters, read/write with refcount
  accounting and copy-on-write for shared clusters. Backing-file chains are
  supported read-only: relative backing paths are resolved from the image file's
  directory (maximum chain depth 8), inherited data is read through, and writes
  copy-on-write into the overlay. Backing files need a file path (not a `mem:`
  or opaque nested backend). Internal snapshots, compressed clusters, external
  data files and internal encryption are rejected (use an `enc@...` wrapper for
  encryption). Refcount orders 3/4 (8/16/32-bit entries) are supported.
* **VMDK** (`vmdk:`): monolithic/hosted sparse v1 extents (the default
  `qemu-img create -f vmdk` layout), read/write. Stream-optimized, split and
  differencing extents are rejected.

Partition tables:

* **GPT**: primary header at LBA 1 (auto-detects 512 or 4096-byte logical
  sectors), verifies header and entry-array CRC32, maps common Linux/Windows/
  Apple/BSD/Solaris types and UTF-16 partition names.
* **MBR**: protective-MBR detection (defers to GPT), four primaries plus
  extended EBR chains as logical partitions 5+, bootable flag and common type
  names.
* **APM**: Apple driver descriptor plus partition map entries (HFS/APFS/UFS/
  boot types).

**OCI images are not block devices.** OCI/Docker images are layered tar
archives with manifest/config JSON and whiteouts; they do not define a virtual
disk. They belong above the block layer as a filesystem/overlay parser (compose
layers → rootfs/tar view, optionally backed by a filesystem image), not as an
`enc`/partition/image-format `BlockDevice`. Container *disk images* (qcow2,
VMDK, VHD/VHDX) are supported here.

On Linux (`ublk`) any driver spec can be attached directly. On macOS and
Windows, `attach` requires a single file image, so serve driver or `mem:`
backends over NBD instead (`buse nbd <spec>`).

## Tests

| Suite | What it covers | How to run |
|---|---|---|
| `tests/drivers.rs` (21) | driver layouts, parity, capacity, degraded I/O, escrow voting, CLI specs, nested topology parsing/Display and composed RAID-0-over-RAID-1 / RAID-5-over-mirrors — all RAM-backed | `cargo test --test drivers` |
| `tests/integration.rs` (9) | NBD protocol round trips, backends, VHD footer, size parsing, nested topology CLI `info`, `--version`/`--help`/`create`/`make-vhd`/`info` CLI flows | `cargo test --test integration` |
| `tests/keys.rs` (4) | key specs (`hex:`, `base64:`, auto-detect, `env:`, `file:`, `utf8:`), `enc` grammar parse/Display/errors, nested encrypted-pair spec, cipher registry aliases/canonicalization | `cargo test --test keys` |
| `tests/crypto.rs` (5, `crypto` feature) | every registered cipher round trip with ciphertext-on-backing check, wrong-key rejection, unaligned RMW, read-only, env key, standalone CLI `info`/`ciphers`, encrypted mirrored pairs under RAID-0 | `cargo test --features crypto --test crypto` |
| `tests/volumes.rs` (6) | GPT (512/4096 sectors, CRC checks), MBR primaries + extended/logical EBRs, APM, `SliceDevice` bounds/read-only, volume driver grammar/Display/errors, real-file partition slicing and `buse parts` | `cargo test --test volumes` |
| `tests/formats.rs` (2) | fixed VHD backend/grammar/auto-detect; qemu-generated qcow2, VMDK, dynamic/fixed VHD and VHDX read/write, qcow2 backing-file overlay inheritance + COW, external `qemu-img check`, GPT-inside-qcow2 layering and `buse parts` through a format wrapper (qemu cases skip if `qemu-img` is absent) | `cargo test --test formats` |
| `tests/fuzz_smoke.rs` (1) | deterministic malformed/truncated input smoke pass over partition parsers, VHD/VHDX/qcow2/VMDK backends, backend-spec grammar and key-spec parsing | `cargo test --test fuzz_smoke` |
| `tests/platform_macos.rs` (4) | real `diskutil image attach`: `/dev/rdiskN` write/read lands in the image, detach, read-only attach rejects writes, bad targets | `cargo test` on macOS (runs automatically, no root) |
| `tests/platform_linux.rs` (4, `#[ignore]`) | real ublk: `/dev/ublkbN` I/O and capacity, RAID-5 + escrow + RAID-Z, read-only, `detach` by node/id, ext4 `mkfs`/`mount`/remount | `scripts/vm-test-linux.sh`, or on a Linux host as root: `sudo env PATH="$PATH" cargo test --test platform_linux -- --ignored --test-threads=1` |
| `tests/platform_windows.rs` (5, `#[ignore]`) | real `virtdisk.dll` on Windows 7+: VHD attach/write/read/detach, backing-file check, read-only attach, `make-vhd`, bad backends; on Vista: clean "unsupported" error and skipped attach tests | elevated PowerShell: `cargo test --test platform_windows -- --ignored --test-threads=1` |

### Fuzzing

The normal test suite includes deterministic malformed-input checks in
`tests/fuzz_smoke.rs` so parser hardening runs on every CI invocation. Full
libFuzzer targets live in the standalone [`fuzz/`](fuzz/) Cargo project:

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run backend_spec
cargo +nightly fuzz run partition_tables
cargo +nightly fuzz run formats
```

A scheduled GitHub workflow (`.github/workflows/fuzz.yml`) runs short fuzz
passes for each target. The fuzzers assert that malformed/truncated inputs are
rejected cleanly (no panics, overflows, or unbounded allocations); they are not
yet connected to OSS-Fuzz.

### Linux platform tests in QEMU

`scripts/vm-test-linux.sh` boots an Ubuntu 26.04 cloud image under QEMU
(HVF on macOS arm64, KVM on Linux), installs build tools and builds the `ublk`
tool from [ublksrv](https://github.com/ublk-org/ublksrv) on first run, then
copies in statically linked (`musl`) `buse` and `platform_linux` test binaries
and runs them against the guest kernel's `ublk_drv`. The cloud image (~900 MB),
overlay disk, and SSH key are cached in `target/vm/linux/`.

```sh
brew install qemu          # macOS host (Linux host: qemu-system-x86_64 + KVM)
./scripts/vm-test-linux.sh
```

Useful knobs: `BUSE_VM_FRESH=1` discards the overlay and re-provisions ublksrv,
`BUSE_VM_KEEP=1` leaves the VM running (prints the SSH command), and
`BUSE_VM_PORT` / `BUSE_VM_DIR` override the forwarded SSH port and cache dir.
Inside the guest the suite runs in ~1.5 s; the tests call `modprobe ublk_drv`
themselves. On a real Linux machine the only extra requirements are root,
`ublk_drv`, the `ublk` tool on `PATH`, `mkfs.ext4`, and `mount`.

### Windows platform tests

The Windows suite requires an **Administrator** shell and Windows 7 /
Server 2008 R2 or later with `virtdisk.dll` (VHDX tests need Windows 8 /
Server 2012+). On Vista the attach tests skip themselves and the dedicated
test checks that `buse attach` / `detach` report a clean "requires Windows 7"
error. CI runs the suite on `windows-2022`, `windows-2025`, and
`windows-11-arm`; locally run it from an elevated prompt on real Windows:

```powershell
cargo test --test platform_windows -- --ignored --test-threads=1
```

`BUSE_BIN` can point the tests at a prebuilt `buse.exe`. For legacy Windows
where a modern Rust test harness cannot run, `scripts/windows-legacy-smoke.ps1`
takes a `buse.exe` path and exercises `--version`, `info`, VHD creation,
attach/write/read/detach, `list`, and read-only attach using only PowerShell.

### CI / CD

* [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `rustfmt`,
  `clippy -D warnings`, `make docs-check`, and the test suites across **all standard
  GitHub-hosted runner images** (free for public repositories):
  * Linux: `ubuntu-22.04` (kernel 5.15), `ubuntu-24.04` (6.8), `ubuntu-26.04`
    (7.0), each on x64 and arm64, plus `ubuntu-slim`.
  * macOS: `macos-15` and `macos-26` (arm64 and Intel) plus `xcode-27`
    (macOS 27 arm64); the DiskImages platform tests run on every macOS image.
  * Windows: `windows-2022` (Server 2022), `windows-2025` (Server 2025), and
    `windows-11-arm` (Windows 11 Arm64), with the elevated `virtdisk` platform
    tests on all three.
  * Linux `ublk`: real `ublk_drv` tests on `ubuntu-24.04` and `ubuntu-26.04`
    (x64 and arm64), building `ublksrv` and running `tests/platform_linux.rs`
    as root. Ubuntu 22.04 (kernel 5.15, pre-ublk) runs the generic suite.
  * Legacy Windows: a `windows-legacy` matrix builds the rust9x Vista+ x64 and
    x86 binaries on `windows-2022` and `windows-2025`, runs the platform tests
    against them, and runs `scripts/windows-legacy-smoke.ps1`.
  * Crypto: `tests/keys.rs` runs everywhere; a `crypto` job runs
    `cargo test --release --locked --features crypto` on Ubuntu, macOS, and
    Windows, and the lint job runs clippy/tests with all features.
* [`.github/workflows/release.yml`](.github/workflows/release.yml) builds
  release packages (with `--features crypto` for the standard Linux/macOS/Windows
  targets) for Linux (amd64/arm64, plus experimental 386/armv7), macOS
  (Intel/Apple Silicon), Windows (amd64, plus experimental 386/arm64 and the
  rust9x-built Vista+ x64/x86 packages), writes `checksums.txt`, and publishes
  them to a GitHub Release when a `v*.*.*` tag is pushed.
* [`appveyor.yml`](appveyor.yml) targets **Windows Server 2012 R2 (NT 6.3)**,
  the oldest free hosted Windows image available, via AppVeyor's open-source
  plan (`image: Visual Studio 2015`). It downloads the latest
  `buse-windows-vista-x64.zip` / `x86.zip` release assets and runs
  `scripts/windows-legacy-smoke.ps1` on both. AppVeyor requires a one-time
  project setup at <https://ci.appveyor.com> (sign in with GitHub and add
  `guilt/buse`); no hosted CI service offers free Windows Vista/7/8/XP client
  runners. AppVeyor's BYOC agent supports self-hosted Windows 7 SP1 x64 and
  Windows 8.1 x64 hosts if you want to test those directly.

## Credits

buse's core is written from scratch in Rust with **zero crate dependencies**;
the optional `crypto` feature builds on the RustCrypto/xts-mode crates below,
and the whole project stands on the shoulders of these projects and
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
* **Microsoft Virtual Disk API** (`virtdisk.dll`) and the **VHD/VHDX image
  format specification** — used for Windows attach/detach; VHD/VHDX are
  trademarks of Microsoft.
* **rust9x** ([docs](https://github.com/rust9x/docs),
  [guilt/rust9x](https://github.com/guilt/rust9x)) and the **r9xrsrt**
  runtime — the legacy Windows Rust target and runtime used to build the
  experimental Windows Vista+ packages, since modern stable Rust targets
  Windows 10+. The x86_64 pieces of r9xrsrt (`__chkstk` and
  `IMAGE_TLS_DIRECTORY64`) were added in
  [guilt/r9xrsrt](https://github.com/guilt/r9xrsrt/tree/x86_64-support) and
  proposed upstream as [rust9x/r9xrsrt#1](https://github.com/rust9x/r9xrsrt/pull/1).
* **QEMU** (Fabrice Bellard and contributors) — used by
  `scripts/vm-test-linux.sh` to boot the Linux test VM and by the optional
  qcow2/VMDK/VHD/VHDX compatibility checks in `tests/formats.rs`; **Ubuntu cloud images**
  (Canonical) provide the guest root filesystem.
* **mingw-w64** — used for cross-linking the Windows GNU targets during local
  development.
* **Rust** (The Rust Project Developers) and the tools around it — `rustc`,
  `cargo`, `rustfmt`, and `clippy`.
* **RustCrypto** (`cipher`, `aes`, `chacha20`, `camellia`, `aria`, `sm4`,
  `kuznyechik`, `serpent`, `twofish`, `cast6`, `rc6`, `gift-cipher`,
  `belt-block`, `zeroize`) and **`xts-mode`** by Aphek/pheki — the optional
  `crypto` feature's cipher implementations, generic XTS sector transform and
  key wiping.
* **GitHub Actions** and the action authors used in CI: `actions/checkout`,
  `actions/upload-artifact`, `actions/download-artifact`,
  `dtolnay/rust-toolchain`, `Swatinem/rust-cache`,
  `softprops/action-gh-release`, `ilammy/msvc-dev-cmd`, and
  `taiki-e/install-action` (for `cross-rs/cross`); **AppVeyor** for the
  Windows Server 2012 R2 legacy smoke-test configuration.

## Limitations / roadmap

* **macOS / Windows are file-backed**: DiskImages and VHD attach operate on an
  image file. Live, callback-served volumes on those platforms would need an
  FSKit filesystem (macOS) or a signed kernel driver / iSCSI target (Windows).
* **Linux is live**: ublk + NBD streams I/O to the Rust backend.
* Not yet implemented: direct `libublksrv` integration (no external `ublk`
  binary), CLI creation of dynamic VHD/VHDX/qcow2/VMDK images (existing
  containers are read/written through their format drivers; CLI creation is
  raw or fixed VHD only), NBD client backend (`buse attach nbd://...`),
  TLS/structured replies, multipath, caching, Windows service.
* Encryption is currently the raw `enc` layer over 128-bit block ciphers (XTS
  and sector-nonce (X)ChaCha20): no authenticated header/KDF, no PQC key slots,
  no threshold key shares, and no VeraCrypt/provider volume formats yet. Only
  AES and (X)ChaCha20 are independently audited/constant-time upstream; the
  extra RustCrypto cipher families are unaudited compatibility/agility options.
  The legacy rust9x Windows packages omit the `crypto` feature.
* Disk image formats are raw container backends with deliberate limits (see
  [Reality check](#reality-check-what-exists-today)): qcow2 supports read-only
  backing-file chains but rejects internal snapshots, compressed clusters,
  external data files and internal encryption; VHD rejects differencing; VHDX
  rejects state-7 partial blocks/sector bitmaps, differencing and log replay;
  VMDK supports sparse v1 extents only (not stream-optimized, split, flat or
  differencing). `buse` does not yet parse LUKS/VeraCrypt/BitLocker/FileVault
  volume headers or filesystems; those become volume-parser drivers above the
  current `BlockDevice` layer. OCI/Docker images are layered tar archives, not
  block devices, and belong in a filesystem/overlay layer above this one.
* Parser fuzzing currently consists of deterministic smoke tests in CI plus
  short scheduled libFuzzer passes; there is no continuous OSS-Fuzz deployment
  or backing-chain/differencing fuzz corpus yet.
* Linux backend is exercised in QEMU (Ubuntu 26.04 arm64, kernel 7.0) via
  `scripts/vm-test-linux.sh` and on GitHub's `ubuntu-24.04` / `ubuntu-26.04`
  runners (x64 and arm64, real `ublk_drv`), not yet on bare-metal Linux.
* Windows support is scoped to **Vista+**: CLI/NBD/VHD creation work on Vista+,
  `attach`/`detach` require Windows 7+ (VHD) or Windows 8+ (VHDX). The Windows
  platform tests run on GitHub's Windows runners; the experimental
  `windows-vista-x64` and `windows-vista-x86` packages are built with rust9x.

## Layout

```mermaid
flowchart TB
    subgraph ENTRY["entry points and frontends"]
        MAIN["src/main.rs<br/>CLI"]
        LINUX["src/platform/linux.rs<br/>ublk frontend"]
        MACOS["src/platform/macos.rs<br/>DiskImages frontend"]
        WINDOWS["src/platform/windows.rs<br/>Virtual Disk API frontend"]
        NBD["src/nbd.rs<br/>fixed-newstyle NBD server"]
    end
    subgraph CORE["core"]
        BLOCK["src/block.rs<br/>BlockDevice trait + bounds checks"]
        BACKENDS["src/backends.rs<br/>file/mem backends + nested spec parser"]
        KEYS["src/keys.rs<br/>KeySpec key sources"]
        CIPHERS["src/ciphers.rs<br/>cipher registry + builders"]
        VHD["src/vhd.rs<br/>fixed VHD footer helpers"]
        ERROR["src/error.rs<br/>error types"]
    end
    subgraph LAYERS["composable BlockDevice layers"]
        DRIVERS["src/drivers/<br/>common · enc · raid0/1/4/5/raidz · escrow"]
        VOLUMES["src/volumes/<br/>mod · gpt · mbr · apm · slice"]
        FORMATS["src/formats/<br/>mod · vhd · vhdx · qcow2 · vmdk"]
    end
    MAIN --> BACKENDS
    MAIN --> NBD
    MAIN --> VHD
    LINUX --> NBD
    LINUX --> BACKENDS
    MACOS --> BACKENDS
    WINDOWS --> BACKENDS
    BACKENDS --> BLOCK
    BACKENDS --> DRIVERS
    BACKENDS --> VOLUMES
    BACKENDS --> FORMATS
    BACKENDS --> KEYS
    DRIVERS --> CIPHERS
    DRIVERS --> BLOCK
    VOLUMES --> BLOCK
    FORMATS --> BLOCK
```

| Path | Purpose |
|---|---|
| `src/lib.rs` | library crate root and public re-exports |
| `src/block.rs` | `BlockDevice` trait, sector size and bounds checking |
| `src/backends.rs` | `FileBackend`, `MemoryBackend`, `BackendSpec` and nested spec parser |
| `src/keys.rs` | `KeySpec`: `hex:`/`base64:`/`env:`/`file:`/`utf8:` key sources |
| `src/ciphers.rs` | cipher registry and XTS/stream builders (`crypto` feature) |
| `src/error.rs` | `Error` / `Result` types |
| `src/vhd.rs` | fixed VHD footer writer / parser |
| `src/volumes/` | GPT, MBR, APM parsers and `SliceDevice` |
| `src/formats/` | VHD, VHDX, qcow2 (with backing chains) and VMDK image backends |
| `fuzz/` | standalone `cargo-fuzz` targets (`backend_spec`, `partition_tables`, `formats`) and instructions |
| `docs/` | hand-written `USER_GUIDE.md` and generated `CLI.md` (`make docs`) |
| `CHANGELOG.md` | release history |
| `develop.md` | contributor/architecture/testing/fuzzing/release guide |
| `Makefile` | build/test/check/docs/fuzz convenience targets |
| `src/drivers/` | RAID-0/1/4/5/RAID-Z, escrow and `enc` drivers |
| `src/nbd.rs` | fixed-newstyle NBD server (TCP + Unix socket) |
| `src/platform/` | Linux `ublk`, macOS DiskImages and Windows Virtual Disk API frontends |
| `src/main.rs` | CLI |
| `tests/` | integration and real platform test suites |
| `scripts/vm-test-linux.sh` | boots Ubuntu 26.04 under QEMU and runs the Linux suite |
| `scripts/gen-docs.sh` | generates `docs/CLI.md` from `buse --help` and `buse ciphers` |
| `scripts/windows-legacy-smoke.ps1` | PowerShell smoke test for legacy Windows builds |
| `.github/workflows/ci.yml`, `.github/workflows/release.yml` | CI matrix and release packaging |
| `appveyor.yml` | AppVeyor config for Windows Server 2012 R2 (NT 6.3) |
| `.cargo/rust9x.toml` | rust9x `build-std` configuration |

## License

buse is released under the [MIT License](LICENSE.md).

Copyright (c) 2026 Karthik Kumar Viswanathan.
