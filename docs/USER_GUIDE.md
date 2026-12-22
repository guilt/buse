# buse User Guide

Complete task-oriented guide for using the `buse` CLI and backend-spec grammar.
For architecture, development and release workflows see
[`develop.md`](../develop.md). For the generated command reference see
[`CLI.md`](CLI.md).

## 1. Install / build

Use a release archive from the [Releases](https://github.com/guilt/buse/releases)
page, or build locally:

```sh
make build                 # cargo build --release --features crypto
./target/release/buse --version
```

Without the optional `crypto` feature the binary is dependency-free:

```sh
cargo build --release --locked
```

The `enc@...` grammar parses in either build, but opening an encrypted device
without the feature returns a clear error.

## 2. Core concepts

`buse` exposes a `BlockDevice` as a file, an in-memory disk, an NBD export, or
an OS block device. Backends compose in layers:

```mermaid
flowchart BT
    SRC["byte source<br/>file: / mem:"] --> FMT["image format<br/>vhd / vhdx / qcow2 / vmdk"]
    FMT --> TR["transform<br/>enc / RAID / escrow"]
    TR --> VP["volume parser<br/>gpt / mbr / apm / slice"]
    VP --> APP["filesystem / application"]
```

You can omit layers: `file:disk.img` is already a `BlockDevice`; add only the
layers you need.

## 3. Quick start

```sh
# Create a sparse 64 MiB raw image
buse create disk.raw --size 64M

# Inspect it
buse info disk.raw

# Serve it over NBD (TCP 127.0.0.1:10809 by default)
buse nbd disk.raw --export data

# Linux only: attach it as /dev/ublkbN (foreground; Ctrl-C detaches)
sudo buse attach disk.raw

# macOS (prints /dev/diskN), Windows Administrator prompt:
buse attach disk.raw
buse detach /dev/disk4
```

### Windows VHD creation

```powershell
buse create disk.vhd --size 64M --vhd
# or wrap an existing raw image:
buse make-vhd disk.raw disk.vhd
buse attach disk.vhd
buse detach disk.vhd
```

## 4. Command summary

| Command | Purpose |
|---|---|
| `buse create <path> --size <size> [--vhd]` | Create a raw sparse image or fixed VHD |
| `buse make-vhd <raw> [out.vhd]` | Wrap raw data in a fixed VHD; same path appends in place |
| `buse info <backend>` | Show size, block size and read-only state |
| `buse nbd <backend> [--listen ADDR] [--unix PATH] [--export NAME] [--read-only]` | Serve any backend over NBD |
| `buse attach <backend> [--read-only] [--export NAME]` | Attach via Linux ublk, macOS DiskImages or Windows VirtualDisk |
| `buse detach <target>` | Detach by ublk id/device, `/dev/diskN`, or VHD/VHDX path |
| `buse list` | List attached volumes using OS tooling |
| `buse ciphers` | List cipher registry, key lengths, modes, audit/hardware metadata |
| `buse parts <backend>` | Probe GPT/MBR/APM and list partitions |
| `buse --version` / `buse --help` | Version and built-in usage |

Sizes accept `K/M/G/T` (binary, 1024^n), optional `B`/`iB`, or plain bytes, e.g.
`64M`, `1G`, `512K`, `4096`, `10MiB`.

## 5. Backend grammar

```text
spec   := "(" spec ")" | file leaf | mem leaf | driver | bare path
driver := kind ["@" selector] ":" member ("," member)*
member := "(" spec ")" | leaf
leaf   := "file:" path | "mem:" size | quoted-path | path
```

Rules:

- A driver with multiple members (RAID/escrow) lists them separated by commas.
- A driver used as a member of another driver must be parenthesized:
  `raid0:(raid1:mem:64K,mem:64K),(raid1:mem:64K,mem:64K)`.
- Single-member drivers (`enc`, `gpt`, `mbr`, `apm`, `slice`, image formats)
  accept exactly one member.
- Quote paths containing commas, parentheses, spaces, or quotes with `"..."` or
  `'...'`; escapes `\\` and `\"` are supported.
- Nesting is limited to 32 levels.
- Canonical `Display` output round-trips through the parser; aliases are
  canonicalized.

### Backends and drivers

| Spec | Meaning |
|---|---|
| `file:<path>` / bare path | Raw image file |
| `mem:<size>` | In-memory RAM disk |
| `raid0[@CHUNK]:m,m,...` | Striping (default 64K, minimum 512, power of two) |
| `raid1:m,m,...` | N-way mirror, degraded reads allowed |
| `raid4[@CHUNK]:m,m,m,...` | Dedicated XOR parity member |
| `raid5[@CHUNK]:m,m,m,...` | Rotating distributed parity |
| `raidz[@SECTOR]:m,m,...` | ZFS-style variable-width parity |
| `escrow:m,m,...,m` | k-way bit escrow with per-bit majority vote |
| `enc@CIPHER:"KEY-SPEC":(m)` | Raw sector encryption (`crypto` feature) |
| `gpt@N:(disk)` | GPT partition N (1-based) |
| `mbr@N:(disk)` | MBR partition N (primaries 1-4, logicals 5+) |
| `apm@N:(disk)` | Apple Partition Map entry N |
| `slice@OFFSET+LEN:(disk)` | Arbitrary byte-range slice |
| `vhd:<image>` / `vhdx:<image>` | VHD / VHDX container |
| `qcow2:<image>` / `vmdk:<image>` | qcow2 / VMware sparse container |

## 6. Disk images and partitioning

```sh
# Probe partitions in a raw, qcow2 or VHDX backend
buse parts file:disk.img
buse parts qcow2:vm.qcow2
buse parts vhdx:hyperv.vhdx

# Slice partition 1 from a qcow2 disk and inspect it
buse info 'gpt@1:(qcow2:vm.qcow2)'

# Arbitrary slice: 16 MiB starting at 1 MiB
buse info 'slice@1M+16M:(vmdk:appl.vmdk)'

# Serve partition 2 over NBD
buse nbd 'gpt@2:(qcow2:vm.qcow2)' --listen 127.0.0.1:10809 --export data
```

### Container format support

| Format | Supported | Rejected / not implemented |
|---|---|---|
| VHD (`vhd:`) | Fixed and dynamic read/write; dynamic allocates 2 MiB blocks | Differencing disks |
| VHDX (`vhdx:`) | Basic dynamic read/write for BAT states 0/2/3/6 | State-7 partial blocks/sector bitmaps, differencing, log replay |
| qcow2 (`qcow2:`) | v2/v3 uncompressed read/write, refcounts, COW, read-only backing-file chains (relative paths, depth 8) | Internal snapshots, compressed clusters, external data files, internal encryption; backing chain requires file-backed image |
| VMDK (`vmdk:`) | Monolithic/hosted sparse v1 read/write | Stream-optimized, split, flat, differencing |

CLI image **creation** supports raw sparse files and fixed VHD only. Existing
qcow2/VMDK/VHDX/dynamic VHD images can be opened and written through their
format drivers.

### Partition table support

- **GPT**: primary header at LBA 1, 512/4096-byte logical-sector detection,
  header + entry-array CRC32 verification, common type names and UTF-16 labels.
- **MBR**: protective-MBR detection (defers to GPT), four primaries and extended
  EBR chains as logical partitions 5+, boot flag and common types.
- **APM**: Apple driver descriptor and partition map entries.

Not implemented: BSD disklabel, Sun VTOC, LVM/RAID metadata, filesystem parsing.

## 7. Encryption and key specs

The `crypto` feature adds `enc@CIPHER:KEY-SPEC:(member)` over 512-byte sectors.
XTS ciphers use the sector index as the IEEE 1619 tweak; stream ciphers use it
as a per-sector nonce. All ciphers are deterministic and unauthenticated — this
is a raw transform, not an authenticated volume format.

```sh
buse ciphers

# Preferred: keys from environment variables
export BUSE_KEY="hex:$(openssl rand -hex 64)"       # aes-256-xts
buse info 'enc@aes-256-xts:env:BUSE_KEY:(file:disk.img)'

# Other ciphers: key lengths are in `buse ciphers`
export SM4_KEY="hex:$(openssl rand -hex 32)"
buse info 'enc@sm4-xts:env:SM4_KEY:(mem:64K)'
export CHACHA_KEY="hex:$(openssl rand -hex 32)"
buse info 'enc@chacha20:env:CHACHA_KEY:(mem:64K)'

# Layering: decrypt a whole disk then parse GPT, or encrypt a partition
buse info 'gpt@1:(enc@aes-256-xts:env:BUSE_KEY:(file:disk.img))'
buse info 'enc@aes-256-xts:env:BUSE_KEY:(gpt@1:(qcow2:vm.qcow2))'

# Standalone encrypted image over NBD
buse nbd 'enc@aes-256-xts:env:BUSE_KEY:(file:disk.img)' --export enc
```

### Key specifications

| Spec | Meaning |
|---|---|
| `hex:<hex>` | Hex bytes, optional `0x` prefix |
| `base64:<b64>` / `b64:<b64>` | Standard or URL-safe base64, padding optional |
| `env:<VAR>` | Read variable; value may be a key spec, auto-detected hex/base64, or raw UTF-8 |
| `file:<path>` | Raw key bytes from file (trailing CR/LF stripped) |
| `utf8:<text>` / `text:<text>` | Raw UTF-8 bytes (quote if containing `:` or `,`) |
| bare hex/base64 | Auto-detected when no `scheme:` prefix is present |

Security notes:

- Prefer `env:`/`file:` over inline keys: canonical `Display` includes inline
  keys and command lines are visible in process lists/history.
- Only `aes` and `chacha20` are independently audited/constant-time upstream.
  Other RustCrypto cipher families are compatibility/agility options, marked
  `unaudited` in `buse ciphers`.
- Keys are resolved and length-checked when the device is opened; the resolved
  key buffer is zeroized after device construction.
- No on-disk header, passphrase KDF, authentication or PQC yet.

## 8. OS integration and NBD

### Linux (ublk)

Requires `ublk_drv` (`sudo modprobe ublk_drv`) and the `ublk` tool from
[ublksrv](https://github.com/ublk-org/ublksrv) on `PATH`.

```sh
sudo buse attach disk.raw
sudo mkfs.ext4 /dev/ublkb0
sudo mount /dev/ublkb0 /mnt
# Ctrl-C detaches, or: sudo buse detach 0
```

Any driver/topology works live, including `mem:`.

### macOS

DiskImages attaches a raw/sparse image file and prints a `/dev/diskN` node.
File-backed only; `mem:` and live remote backends must use NBD.

### Windows

Run from an Administrator prompt. VHD works on Windows 7+; VHDX needs Windows
8+. The CLI starts on Vista+ via rust9x release packages, with clean errors for
unsupported operations.

### NBD

`buse nbd <backend>` serves fixed-newstyle NBD over TCP or Unix socket:

```sh
buse nbd 'raid5@4K:mem:64K,mem:64K,mem:64K' --listen 127.0.0.1:10809 --export array
buse nbd disk.raw --unix /tmp/buse.sock --export raw
```

## 9. Limitations / troubleshooting

- `buse info` opens backends read-only, so `read_only: true` is expected.
- `no supported partition table found`: disk has no GPT/MBR/APM signature, or
  the GPT CRC is invalid.
- `compiled without the 'crypto' feature`: rebuild with `--features crypto`.
- `VHDX ... not supported` / qcow2/VMDK feature errors: see the support table
  above; convert with `qemu-img` where appropriate.
- Attach on macOS/Windows requires a single file image; nested driver specs
  must be served via NBD.
- OCI/Docker images are layered tar archives, not block devices; they are not
  supported as a block backend.

## 10. More documentation

- [`CLI.md`](CLI.md) — generated CLI help + cipher registry output
- [`../README.md`](../README.md) — project overview and full compatibility matrix
- [`../develop.md`](../develop.md) — architecture, testing, fuzzing and release process
- [`../CHANGELOG.md`](../CHANGELOG.md) — release history
