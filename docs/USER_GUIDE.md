# buse User Guide

Task-oriented guide to using `buse`: create backends, inspect and slice them,
serve them over NBD, attach them as OS block devices, compose RAID or
encrypted layers, and find quick fixes when something does not work.

- [CLI reference](CLI.md) — generated `--help`, `features` and cipher registry output
- [Library API](LIBRARY.md) — embedding buse in Rust (`buse::open`, drivers, NBD server/client)
- [Developing](DEVELOP.md) — architecture, tests, CI, release process
- [Project overview](../README.md)

## Contents

1. [Quick start](#1-quick-start)
2. [How buse works](#2-how-buse-works)
3. [Commands and options](#3-commands-and-options)
4. [Backend spec reference](#4-backend-spec-reference)
5. [Disk images and partitions](#5-disk-images-and-partitions)
6. [Encryption and key specs](#6-encryption-and-key-specs)
7. [Platform setup](#7-platform-setup)
8. [Troubleshooting](#8-troubleshooting)

## 1. Quick start

### Install

Download a package from [Releases](https://github.com/guilt/buse/releases), or
build locally. Prebuilt packages cover Linux (amd64/arm64), macOS
(Intel/Apple Silicon), Windows 10+ (amd64), FreeBSD (amd64/arm64), NetBSD
(amd64), OpenBSD (amd64), illumos (amd64) and Solaris 11.4 (amd64); DragonFly
BSD builds from source:

```sh
make build                 # release binary with crypto + iscsi + tls features
./target/release/buse --version
```

To build the zero-dependency core (no `crypto` or `iscsi` features):

```sh
cargo build --release --locked
```

### Create, inspect, and use an image

```sh
# Create a 64 MiB sparse raw image
buse create disk.raw --size 64M

# Inspect it
buse info disk.raw

# Serve it over NBD (default 127.0.0.1:10809, export name "buse")
buse nbd disk.raw --export data
```

Attach it directly as an OS block volume:

```sh
# Linux: prints /dev/ublkbN, stays in foreground; Ctrl-C detaches
sudo buse attach disk.raw

# macOS: prints /dev/diskN
buse attach disk.raw

# Windows: run from an Administrator prompt
buse create disk.raw --size 64M
buse attach disk.raw
buse detach disk.raw

# FreeBSD / DragonFly / NetBSD / OpenBSD (root): prints /dev/mdN, /dev/vnN,
# /dev/vndNd or /dev/vndNc
sudo buse attach disk.raw
sudo buse detach md0

# illumos / Solaris (root): prints /dev/lofi/N
sudo buse attach disk.raw
sudo buse detach /dev/lofi/N
```

A RAM disk works without creating any files:

```sh
buse info mem:64M
buse nbd mem:64M --listen 127.0.0.1:10809 --export ram
```

Machine-readable output and feature checks:

```sh
buse info --json mem:64M
buse features --json
```

## 2. How buse works

A backend spec describes a `BlockDevice`. Layers are optional and compose in
any order; a plain file is already a valid backend.

```mermaid
flowchart BT
    SRC["byte sources<br/>file: · mem: · nbd: · nbds:"] --> FMT["image formats<br/>VHD · VHDX · qcow2 · VMDK"]
    FMT --> XFORM["transforms<br/>RAID · escrow · multipath · cache · enc · aead · split"]
    XFORM --> PARTS["volumes / partitions<br/>GPT · MBR · APM · disklabel · disklabel64 · VTOC · LVM · md · unlock · slice"]
    PARTS --> USE["filesystem / application"]
```

The same backend can be used in different ways:

```mermaid
flowchart LR
    DEV["backend spec"] --> INFO["buse info / parts"]
    DEV --> NBD["buse nbd<br/>TCP or Unix socket"]
    DEV --> LINUX["Linux attach<br/>ublk → /dev/ublkbN"]
    DEV --> MAC["macOS attach<br/>DiskImages → /dev/diskN"]
    DEV --> WIN["Windows attach<br/>Virtual Disk API / iSCSI → PhysicalDriveN"]
```

Common composition examples:

```sh
# Raw file
buse info disk.img

# Partition 1 inside a qcow2 image
buse info 'gpt@1:(qcow2:vm.qcow2)'

# RAID-0 across two mirrors (four RAM disks total)
buse info 'raid0:(raid1:mem:64K,mem:64K),(raid1:mem:64K,mem:64K)'

# Encrypted file-backed disk
buse info 'enc@aes-256-xts:env:BUSE_KEY:(file:disk.img)'
```

## 3. Commands and options

Run `buse --help` or see [CLI.md](CLI.md) for the generated reference.

### `create`

```text
buse create <path> --size <size> [--vhd]
```

Creates a sparse raw image (default) or a fixed VHD (`--vhd`).

| Option | Meaning |
|---|---|
| `--size SIZE` | Required. `64M`, `1G`, `512K`, `4096`, `10MiB`, etc. `K/M/G/T` are binary (1024^n). |
| `--vhd` | Write a fixed VHD instead of a raw sparse file. |

### `make-vhd`

```text
buse make-vhd <raw> [out.vhd]
```

Wraps a raw image in a fixed VHD for Windows attach. If `out.vhd` is omitted,
the output is `<raw>.vhd`. Using the same path for both arguments appends the
VHD footer in place.

### `info`

```text
buse info <backend> [--json]
```

Prints backend size, block size, and read-only state. It opens the backend
read-only, so `read_only: true` is expected. With `--json`, emits a single-line
JSON object (see [JSON output](#json-output)).

### `nbd`

```text
buse nbd <backend> [--listen ADDR] [--unix PATH] [--export NAME] [--read-only]
          [--tls-cert PEM --tls-key PEM [--tls-client-ca PEM]]
```

Serves any backend over NBD.

| Option | Default | Meaning |
|---|---|---|
| `--listen ADDR` | `127.0.0.1:10809` | TCP listen address. |
| `--unix PATH` | — | Listen on a Unix domain socket instead of TCP (Unix only). |
| `--export NAME` | `buse` | NBD export name. |
| `--read-only`, `--readonly` | off | Reject writes and advertise the export read-only. |
| `--tls-cert PEM`, `--tls-key PEM` | — | Require NBD TLS (`NBD_OPT_STARTTLS`) with the given PEM certificate chain and private key; requires the `tls` feature. Plaintext export negotiation is rejected with `NBD_REP_ERR_TLS_REQD`/connection close. |
| `--tls-client-ca PEM` | — | Require mutual TLS: verify client certificates against the PEM CA bundle (requires `--tls-cert`/`--tls-key`). |

### `iscsi`

```text
buse iscsi <backend> [--listen ADDR] [--target IQN] [--log-file PATH] [--read-only] [--quiet]
```

Serves any backend as an iSCSI target (`iscsi` feature). One LUN (LUN 0) is
exposed with 512-byte blocks. The target is meant for loopback or trusted
networks: there is no CHAP or ACL configuration.

| Option | Default | Meaning |
|---|---|---|
| `--listen ADDR` (alias `--bind`) | `127.0.0.1:3260` | TCP listen address. |
| `--target IQN` | `iqn.2026-12.buse:disk` | iSCSI target IQN. |
| `--log-file PATH` | — | Append debug logs to a file (`BUSE_ISCSI_LOG=1` enables debug logging, to stderr when `--log-file` is omitted). |
| `--read-only`, `--readonly` | off | Reject writes and expose a read-only LUN. |
| `--quiet`, `-q` | off | Suppress the startup line (used by Windows `attach`). |

```sh
buse iscsi 'raid1:(file:a.img),(file:b.img)' \
  --listen 127.0.0.1:3260 --target iqn.2026-12.buse:disk
```

Windows `buse attach` launches `buse iscsi --quiet` as its detached helper.

### `attach`

```text
buse attach <backend> [--read-only] [--export NAME]
```

Attaches a backend as an OS block device:

- **Linux:** starts a local NBD server and attaches a `ublk` device
  (`/dev/ublkbN`). Runs in the foreground; Ctrl-C detaches.
- **macOS:** attaches a raw/sparse image file with DiskImages and prints
  `/dev/diskN`.
- **FreeBSD / DragonFly / NetBSD / OpenBSD:** attaches a raw/sparse image file
  as a native vnode disk through `mdconfig` (FreeBSD), `vnconfig` (DragonFly
  and OpenBSD) or `vndconfig` (NetBSD), and prints `/dev/mdN`, `/dev/vnN`,
  `/dev/vndNd` or `/dev/vndNc`. Requires root. FreeBSD and NetBSD support
  `--read-only`; see [BSDs](#bsds).
- **illumos / Solaris:** attaches a raw/sparse image file as a lofi loopback
  device through `lofiadm` and prints `/dev/lofi/N`. `--read-only` runs
  `lofiadm -r -a` on illumos or `lofiadm -r FILE` (removable lofi) on Solaris
  11.4; requires root. See [illumos and Solaris](#illumos-and-solaris).
- **Windows:** attaches a `.vhd`/`.vhdx` file with the Virtual Disk API, or
  any other backend (RAID, md, encrypted volumes, raw images, `mem:`,
  composed drivers) through the built-in iSCSI Initiator (`iscsi` feature);
  prints `\\.\PhysicalDriveN`. Requires Administrator, plus `MSiSCSI` for
  the iSCSI path.

macOS, BSD, illumos and Solaris `attach` accept a single file-backed
raw/sparse image only; serve composed backends with `buse nbd` (or `buse iscsi`
where an initiator is available).

| Option | Default | Meaning |
|---|---|---|
| `--export NAME` | `buse` | NBD export name used by the Linux `ublk` frontend. |
| `--read-only`, `--readonly` | off | Attach read-only. |

### `detach`

```text
buse detach <target>
```

Detaches an attached volume. Targets depend on the platform:

| Platform | Target |
|---|---|
| Linux | `ublk` device id or `/dev/ublkbN` |
| macOS | `/dev/diskN` |
| FreeBSD | `mdN`, `/dev/mdN` or a unit number |
| DragonFly | `vnN` or `/dev/vnN` |
| NetBSD | `vndN` or `/dev/vndNd` (raw whole-disk partition) |
| OpenBSD | `vndN` or `/dev/vndNc` |
| illumos / Solaris | `/dev/lofi/N`, `lofiN`, `lofi/N` or a unit number |
| Windows | `.vhd`/`.vhdx` path, backend spec (e.g. `mem:64M` or a RAID spec), iSCSI target IQN, or `\\.\PhysicalDriveN` |


### `list`

```text
buse list [--json]
```

Lists attached volumes using OS tooling (`lsblk`/`ublk`, `diskutil`,
`mdconfig -l -v`, `vnconfig -l`, `vndconfig -l`, `lofiadm`, or PowerShell
`Get-Disk`/`wmic`). `buse ls` is an alias. With `--json`, the raw tool output is
wrapped as `{"output":"..."}` with JSON string escaping.

### `parts`

```text
buse parts <backend> [--json]
```

Probes GPT, MBR, APM, BSD disklabel/disklabel64, or Sun VTOC and prints the
scheme, sector size, optional disk id, and each partition's index, type, name,
start offset, size, boot flag, and scheme-specific raw flags (when nonzero).
With `--json`, emits one JSON object with the same fields.

### `init`

```text
buse init <backend>
```

Initializes driver-owned metadata or authenticated records on a writable
backend. For AEAD backends (`enc@` with `aes-256-gcm`/`chacha20-poly1305`, or
`aead@`) it writes authenticated zero plaintext for every logical sector, making
a freshly created raw file immediately readable even for partial-sector
writes. For `split@` it writes share headers (fresh writable `split@` opens do
this automatically; `buse init` is useful for explicit setup and scripts).

### `shares` threshold key sharing

```text
buse shares split <key-spec> --threshold <t> <out1> <out2> ...
```

Splits the resolved key bytes into share files using Shamir secret sharing
over GF(2^8). Each share file has a CRC32C-protected header
(magic/version/threshold/index/total/secret length) plus the share payload.
Reconstruct the key anywhere a key spec is accepted with:

```text
shares@<t>:<share1>,<share2>,...
```

At least `t` share paths are required; duplicate paths or mismatched share
files are rejected. When more than `t` valid shares are supplied, extra shares
are checked against the reconstructed polynomial and inconsistent/corrupt
extras fail with an error. Reordering/share-file indices are tracked in the
files, so any `t` shares work. The share files themselves are not encrypted or
authenticated individually; store them in distinct trust domains, and remember
that a corrupt share among the chosen `t` produces a wrong reconstructed key
(detected by the downstream AEAD/passphrase check).

```sh
buse shares split 'hex:<64-hex-key>' --threshold 2 s1.key s2.key s3.key
buse info 'enc@aes-256-gcm:"shares@2:s1.key,s3.key":(file:disk.img)'
```

### `vault` and native key slots

The `crypto` feature adds a self-contained native authenticated volume:

```text
vault@<cipher>:<pass|mlkem768|x25519-mlkem768>:"<key-spec>":(member)
```

- `cipher` is the AEAD data cipher: `aes-256-gcm` or `chacha20-poly1305`.
- `pass` derives a key-encryption key with Argon2id (per-slot random salt) from
  a UTF-8 passphrase key spec and wraps a random 32-byte data key in the slot.
- `mlkem768` takes a 64-byte ML-KEM-768 decapsulation-key seed (e.g. `file:` or
  `hex:` with 128 hex digits), encapsulates a fresh shared secret in the slot,
  and wraps the data key with it. This is the post-quantum key slot.
- `x25519-mlkem768` is the hybrid post-quantum slot. Its key spec resolves to
  96 bytes: a 64-byte ML-KEM-768 seed followed by a 32-byte X25519 static
  secret. The slot stores an ML-KEM ciphertext and an ephemeral X25519 public
  key; HKDF-SHA256 combines both shared secrets for the wrapping key.
- The first 8 KiB of the backing device hold the magic/version/cipher/slot
  header, up to three 1280-byte key slots, and a 4288-byte ML-DSA-65 signature
  region; the header and slot parameters are authenticated by the wrapped-key
  AEAD (AAD). The rest of the backing device is the ordinary 540-byte-per-sector
  AEAD record stream, exposing `floor((physical_size - 8192) / 540) * 512`
  logical bytes.
- A fresh all-zero backing store is formatted with a single slot by a writable
  open or `buse init`; read-only opens require an existing header. After
  formatting, run `buse init` once to write authenticated zero data records.
- Wrong passphrases/keys, header tampering and slot tampering fail with
  `vault: wrong passphrase/key or corrupted header`; data tampering fails AEAD
  authentication.

```sh
# Passphrase slot (Argon2id)
buse init 'vault@aes-256-gcm:pass:"utf8:my passphrase":(file:vault.img)'
buse info 'vault@aes-256-gcm:pass:"utf8:my passphrase":(file:vault.img)'

# Post-quantum ML-KEM-768 slot (64-byte seed file or hex spec)
buse init 'vault@chacha20-poly1305:mlkem768:file:mlkem.seed:(file:pq-vault.img)'

# Hybrid X25519+ML-KEM-768 slot (96-byte seed: 64 ML-KEM + 32 X25519)
buse init 'vault@aes-256-gcm:x25519-mlkem768:file:hybrid.seed:(file:hybrid.img)'

# Key-slot management (opened with the vault's current key spec)
buse vault add-slot 'vault@aes-256-gcm:pass:"utf8:my passphrase":(file:vault.img)' \
  mlkem768 file:mlkem.seed
buse vault remove-slot 'vault@aes-256-gcm:pass:"utf8:my passphrase":(file:vault.img)'

# ML-DSA-65 post-quantum signature over the header/key-slot area
buse vault sign 'vault@aes-256-gcm:pass:"utf8:my passphrase":(file:vault.img)' file:ml-dsa.seed
buse vault verify 'vault@aes-256-gcm:pass:"utf8:my passphrase":(file:vault.img)' file:ml-dsa.seed
```

`vault add-slot` writes the same data key into a free slot (up to three);
`vault remove-slot` clears the slot matched by the backend's key spec and
refuses to remove the last remaining slot. Rotate by adding the new slot,
verifying it opens, then removing the old slot with the old spec. Adding or
removing slots clears any existing header signature. The mutable slot count is
excluded from slot AAD; other prefix bytes and all slot parameters are
authenticated.

`vault sign` attaches an ML-DSA-65 signature (32-byte signing seed) over the
prefix and key-slot area in the header's signature region; `vault verify`
accepts either the 32-byte seed (deriving its public key) or a 1952-byte
encoded ML-DSA-65 verifying key. Any change to the signed prefix/slot area
invalidates the signature. `vault backup-header <vault-backend> <out-file>`
exports the raw 8 KiB header for offline storage; `vault restore-header
<backing-backend> <header-file>` validates and writes it back to the raw
backing device (e.g. `file:vault.img`) without touching data records. Use
`buse init` on a backing file sized manually (`8 KiB + records * 540` bytes),
or let trailing bytes be ignored as with `aead@`.

### `features`

```text
buse features [--json]
```

Reports whether the optional compile-time features are enabled:

| Feature | Adds |
|---|---|
| `crypto` | `enc@`/`aead@`/`split@`/`vault@` drivers, key specs, volume unlockers |
| `iscsi` | `buse iscsi` target and Windows iSCSI attach support |
| `tls` | NBD STARTTLS/mTLS server and `nbds://` client support |

`--version` prints the version on the first line and `features: ...` on the
second (`features: none` for the bare core). Standard release packages include
all three features; `buse features --json` emits
`{"crypto":true,"iscsi":true,"tls":true}`-style booleans. See
[Dependencies and licenses](DEPENDENCIES.md) for the optional Rust crates and
their licenses.

### `ciphers`

```text
buse ciphers [--json]
```

Lists registered sector (`enc@`) and authenticated (`aead@`) ciphers with key
length in bytes, mode, audit status, hardware support, availability in the
current build, and aliases. Selecting an unaudited sector cipher prints a
runtime warning on stderr; prefer `aes-256-gcm`, `chacha20-poly1305`,
`aes-256-xts` or `chacha20`. `--json` emits
`{"available":true,"ciphers":[...]}` where each row has `name`, `key_len`,
`mode`, `audit`, `hardware`, `available`, and `aliases` fields.

### JSON output

`info`, `parts`, `ciphers`, `list` and `features` accept `--json` (before or
after positional arguments) and print one compact JSON document line:

| Command | Shape |
|---|---|
| `info` | `{"backend":"mem:4K","size":4096,"human_size":"4.00 KiB","block_size":512,"read_only":true}` |
| `parts` | `{"backend":"file:disk.img","scheme":"gpt","sector_size":512,"disk_id":"...","partitions":[{"index":1,"type_id":"...","type_name":"...","name":"...","start":...,"size":...,"bootable":false,"flags":0}]}` (`disk_id`, `type_name`, `name` are `null` when absent) |
| `ciphers` | `{"available":true,"ciphers":[{"name":"aes-256-xts","key_len":64,"mode":"xts","audit":"audited","hardware":"runtime","available":true,"aliases":["aes256-xts"]}]}` |
| `list` | `{"output":"..."}` — raw OS tool output as a JSON string |
| `features` | `{"crypto":true,"iscsi":false,"tls":false}` |

Errors are still printed to stderr with a non-zero exit status; stdout contains
only the JSON document on success. Options accept both `--flag value` and
`--flag=value`, and `--` ends option parsing.

### `--version` / `--help`

```sh
buse --version
buse --help
```

`--version` prints `buse <version>` followed by a `features: ...` line;
`--help` prints the built-in usage summary.

## 4. Backend spec reference

### Grammar

```text
spec   := "(" spec ")" | file leaf | mem leaf | driver | bare path
driver := kind ["@" selector] ":" member ("," member)*
member := "(" spec ")" | leaf
leaf   := "file:" path | "mem:" size | nbd URL | nbds URL | quoted-path | path
```

Rules:

- Multi-member drivers (RAID, escrow, `multipath`, `md`, `lvm`, `split`) take
  comma-separated members.
- A driver used as a member of another driver must be parenthesized:
  `raid0:(raid1:mem:64K,mem:64K),(raid1:mem:64K,mem:64K)`.
- Single-member drivers (`enc`, `aead`, `cache`, `luks`/`bitlocker`/`filevault`/
  `veracrypt`, partition schemes, `slice`, image formats) take exactly one
  member.
- Quote paths containing commas, parentheses, spaces, or quotes with `"..."` or
  `'...'`; `\\` and `\"` escapes are supported.
- Nesting is limited to 32 levels.
- Canonical output round-trips through the parser; aliases are canonicalized.

### Backends and drivers

| Spec | Meaning | Notes |
|---|---|---|
| `file:<path>` / bare path | Raw image file | — |
| `mem:<size>` | In-memory RAM disk | e.g. `mem:64M` |
| `nbd://host[:port]/export` | Synchronous NBD client (default port 10809) | e.g. `nbd://127.0.0.1:10809/buse` |
| `nbds://host[:port]/export[?ca=PEM&name=NAME&cert=PEM&key=PEM]` | TLS NBD client (`tls` feature) | Sends `NBD_OPT_STARTTLS`, verifies the server certificate/hostname against system roots or the percent-encoded `ca` PEM bundle; `name` overrides the verified hostname; `cert`/`key` present a mutual-TLS client certificate/key |
| `raid1[@quorum=N]:m,m,...` | N-way mirror | Degraded reads allowed; writes/flushes/discards require `N` acknowledgements (default: all members) |
| `raid0[@CHUNK]:m,m,...` | Striping | Default chunk `64K`, minimum 512, power of two |
| `raid4[@CHUNK]:m,m,m,...` | Dedicated XOR parity | Read-modify-write for partial writes |
| `raid5[@CHUNK]:m,m,m,...` | Rotating distributed parity | Read-modify-write for partial stripes |
| `raidz[@SECTOR]:m,m,...` | ZFS-style variable-width parity | Default sector `4K` |
| `escrow[@quorum=N]:m,m,...,m` | k-way bit escrow | Per-bit majority vote, corrects up to `(k-1)/2` bad members for odd `k`; writes/flushes/discards require `N` acknowledgements (default: strict majority) |
| `multipath:m,m,...` | Paths to the same block device | Reads/writes fail over to the next path on error; all paths must have the same size; read-only only if all paths are read-only |
| `cache[@SIZE]:m` | Bounded in-memory read cache over one member | Default `16M`; 512-byte LRU sectors; write-through with invalidation; read-only if member is read-only |
| `enc@CIPHER:"KEY-SPEC":(m)` | Sector encryption | Requires `crypto` feature; raw XTS/stream ciphers are deterministic and unauthenticated; `aes-256-gcm`/`chacha20-poly1305` automatically use the AEAD record layout (see [Encryption](#6-encryption-and-key-specs)) |
| `aead@CIPHER:"KEY-SPEC":(m)` | Explicit authenticated per-sector encryption | Requires `crypto` feature; alias of `enc@` with `aes-256-gcm` or `chacha20-poly1305`; 540-byte record per 512-byte logical sector; run `buse init` once on blank backing (see [Encryption](#6-encryption-and-key-specs)) |
| `split@T:m,m,...` | Threshold secret sharing | Requires `crypto` feature; 2–255 members, headers carry share index/threshold; per-512-byte chunk generation + two slots; any `T` readable shares reconstruct; writes update every member; unmatched generations detected on read and `repair()` fills missing/stale slots; `T` must be 1..=members |
| `vault@CIPHER:<pass\|mlkem768\|x25519-mlkem768>:"KEY-SPEC":(image)` | Native authenticated volume | `crypto` feature; 8 KiB header + up to 3 key slots (`pass` = Argon2id, `mlkem768` = 64-byte PQC decapsulation seed, `x25519-mlkem768` = 96-byte hybrid seed), ML-DSA-65 signature region, `aes-256-gcm` or `chacha20-poly1305` data records; `buse vault add-slot/remove-slot/sign/verify/backup-header/restore-header` manage slots/signature/header recovery; run `buse init` on a new backing |
| `gpt@N:(disk)` | GPT partition `N` | 1-based; verifies header and entry-array CRCs |
| `mbr@N:(disk)` | MBR partition `N` | Primaries 1–4, extended/logical 5+ |
| `apm@N:(disk)` | Apple Partition Map entry `N` | 1-based |
| `disklabel@N:(disk)` | BSD disklabel partition `N` | 1-based slot (`a`=1, `b`=2, ...); LE/BE classic labels |
| `disklabel64@N:(disk)` | DragonFly BSD disklabel64 partition `N` | 1-based slot (`a`=1, ...); CRC32-verified 64-bit byte offsets |
| `vtoc@N:(disk)` | Sun VTOC partition `N` | 1-based slot (`s0`=1, ...); SPARC VTOC_8 and x86/illumos VTOC_16 layouts; magic, checksum and sanity checked |
| `lvm@VG/LV:(pv1),(pv2),...` | Linux LVM2 linear, striped, mirrored, RAID1, RAID5/6 or thin/snapshot logical volume | PV label/PV header/MDA parsing; linear/striped segments, mirror/RAID1 images, RAID5/6 with parity and dm-thin mappings across one or more PVs; thin/snapshot LVs allocate data blocks and COW shared blocks on write (read-only opens never mutate) |
| `slice@OFFSET+LEN:(disk)` | Arbitrary byte-range slice | Bounds checked |
| `md:m,m,...` | Linux md RAID array | Superblock 0.90/1.0/1.1/1.2; linear, RAID-0/1/4/5/6/10 (near/far/offset/far-sets); degraded assembly for RAID-1/4/5/6/10; active reshape old/new geometry, level/chunk/layout changes; write-intent journal replay |
| `luks:"KEY-SPEC"[+"KEY-SPEC"]:(image)` | LUKS1/LUKS2 encrypted volume | `crypto` feature; passphrase(s) in key spec (multiple quoted specs joined by `+` for active re-encryption segments with different keyslots); AES-XTS/CBC and XTS Serpent/Twofish/Camellia/ARIA/SM4/Kuznyechik/Cast6, dm-integrity HMAC/AEAD/CMAC/ChaCha20-Poly1305, re-encryption metadata |
| `bitlocker:"KEY-SPEC":(image)` | BitLocker encrypted volume | `crypto` feature; password, 48-digit recovery password, clear key, or startup key (32-byte external key / `.bek` file); AES-CBC/XTS and Elephant diffuser |
| `filevault:"KEY-SPEC":(image)` | Apple CoreStorage/FileVault 2 volume | `crypto` feature; passphrase or recovery key; `corestorage` alias |
| `veracrypt[@options]:"KEY-SPEC":(image)` | Standard, hidden, system-encrypted or hidden-system VeraCrypt volume | `crypto` feature; options `pim=`, `kdf=pbkdf2\|blake2s\|whirlpool\|streebog\|argon2\|auto`, `hidden=auto\|normal\|hidden`, `backup=primary\|backup\|auto`, `protect=`, `keyfile=` (repeatable); SHA-512/SHA-256/BLAKE2s/Whirlpool/Streebog KDFs (boot schedules on system and hidden-system volumes), Argon2id, keyfiles, single XTS ciphers and cascades; system, hidden-system and partially encrypted volumes are writable; `truecrypt` alias |
| `vhd:<image>` / `vhdx:<image>` | VHD / VHDX container | See format table below |
| `qcow2[@snapshot]:<image>` / `vmdk:<image>` | qcow2 / VMware sparse container | See format table below; `@snapshot` selects an internal snapshot by name or id (read-only) |
| `qcow2@key:"<key-spec>":<image>` | Legacy QEMU AES- or LUKS-encrypted qcow2 (`crypto` feature) | Encryption method is detected from the qcow2 header; for AES the key bytes are the 16-byte AES-128-CBC key, for LUKS the key spec is the LUKS passphrase (UTF-8); see the format table |

Notes:

- `CHUNK` and `SECTOR` must be powers of two.
- `usable` is the largest multiple of the chunk/sector that fits in the
  smallest member.
- `raid0`, `raid4`, `raid5`, `raidz` and `split` become read-only if any
  member is read-only. `raid1`, `escrow` and `multipath` allow degraded
  operation and become read-only only if all members are read-only. `cache`
  and `aead`/`enc` delegate read-only to their member.
- Default write quorums are safest: `raid1` requires all members, `escrow`
  requires a strict majority (`k/2 + 1`). Use `@quorum=1` (or another value)
  explicitly for degraded writes. Failed partial writes report the failed
  member indices; library callers can reconcile with `Escrow::repair()` and
  `Raid1::repair_from(source)`.
- For even `k`, `escrow` majority ties fall back to the lowest-index readable
  member; prefer odd `k` when treating escrow as fault-tolerant.
- AEAD records are `nonce[12] || ciphertext[512] || tag[16]` (540 bytes); any
  trailing bytes beyond full records are ignored when sizing the logical
  device. All-zero records are uninitialized and fail authentication. Run
  `buse init <backend>` (or `Aead::initialize`) before reading/partial writes.

Examples:

```sh
# Inspect a RAM-only RAID-5 array
buse info 'raid5@4K:mem:64K,mem:64K,mem:64K'

# Serve it over NBD
buse nbd 'raid5@4K:mem:64K,mem:64K,mem:64K' --listen 127.0.0.1:10809 --export array

# File-backed RAID-Z or an escrow trio
buse attach 'raidz@4K:file:a.img,file:b.img,file:c.img'
buse attach 'escrow:file:a.img,file:b.img,file:c.img'

# Require at least two acknowledgements for mirror/escrow writes
buse info 'raid1@quorum=2:mem:64K,mem:64K,mem:64K'
buse info 'escrow@quorum=2:mem:64K,mem:64K,mem:64K'
```

### Threshold sharing (`split`)

`split@T:m,m,...` applies Shamir secret sharing per byte over GF(2^8) across
2–255 member devices (requires the `crypto` feature). Each member begins with
a 64-byte CRC-protected header recording version, threshold, share index
(`1..=N`), total member count and logical data size, so member reordering or a
wrong threshold is rejected at open. Fresh writable members are auto-initialized
(or use `buse init`); read-only opens require initialized headers.

Each 512-byte logical chunk has two 524-byte share slots per member
(`generation || share[512] || CRC32C`), so a failed write preserves the
previous generation in the spare slot. Reads select the highest generation
with at least `T` valid shares, ignore torn/corrupt records, reject mixed
generations that never reach `T`, and read never-written chunks as zeros.
`Split::repair()` recomputes missing/stale slots of the selected generation
from any `T` valid shares. Writes use fresh random polynomials and update every
member; the device is read-only if any member is read-only. Storage per member
is a 64-byte header + two 524-byte slots per 512-byte logical chunk, so logical
size is `floor((member_size - 64) / 1048) * 512`. `split` itself has no
integrity/authentication tags; compose with `enc@`/`aead@` when share storage
is untrusted:

```sh
# Raw share devices
buse info 'split@2:file:share1.img,file:share2.img,file:share3.img'

# Encrypted AEAD over threshold sharing (inner split feeds outer AEAD)
export AEAD_KEY="hex:$(openssl rand -hex 32)"
buse nbd 'aead@aes-256-gcm:env:AEAD_KEY:(split@2:file:share1.img,file:share2.img,file:share3.img)' --export shares
```

### Nested topologies

Wrap a composed driver in parentheses when it is a member of another driver.
Flat specs keep working unchanged.

```sh
# RAID-0 across two RAID-1 pairs
buse info 'raid0:(raid1:mem:64K,mem:64K),(raid1:mem:64K,mem:64K)'

# RAID-5 over three mirrors
buse nbd 'raid5@4K:(raid1:mem:1M,mem:1M),(raid1:mem:1M,mem:1M),(raid1:mem:1M,mem:1M)' \
  --listen 127.0.0.1:10809 --export nested

# Three levels: RAID-0 of [RAID-5 over mirrors] and [RAID-0 of files]
buse info 'raid0@4K:(raid5@4K:(raid1:mem:16K,mem:16K),(raid1:mem:16K,mem:16K),(raid1:mem:16K,mem:16K)),(raid0@4K:mem:32K,mem:32K)'
```

## 5. Disk images and partitions

```sh
# Probe partitions in a raw image, qcow2, or VHDX
buse parts file:disk.img
buse parts qcow2:vm.qcow2
buse parts vhdx:hyperv.vhdx

# Inspect partition 1 of a qcow2 disk
buse info 'gpt@1:(qcow2:vm.qcow2)'

# Arbitrary slice: 16 MiB starting at 1 MiB
buse info 'slice@1M+16M:(vmdk:appl.vmdk)'

# Serve partition 2 over NBD
buse nbd 'gpt@2:(qcow2:vm.qcow2)' --listen 127.0.0.1:10809 --export data
```

### Container formats

| Format | Supported | Rejected / not implemented |
|---|---|---|
| VHD (`vhd:`) | Fixed, dynamic and differencing read/write (`W2ru`/`W2ku` parent locators, `MacX` file-URL locators, `Max ` Mac alias/bookmark blobs, parent-name fallback); dynamic allocates 2 MiB blocks | — |
| VHDX (`vhdx:`) | Dynamic and differencing read/write for BAT states 0/2/3/6, state-7 partial blocks via chunk sector bitmaps, and validated log replay (writable opens apply log entries and clear the log GUID; read-only opens present the replayed view in memory without modifying the image) | — |
| qcow2 (`qcow2:`) | v2/v3 standard and deflate-compressed clusters read/write, 1–64-bit refcounts, COW, internal-snapshot-preserving writes, read-only internal snapshot selection (`qcow2@<name-or-id>:<image>`), external data files, read-only backing-file chains (relative paths, depth 8), legacy internal AES-128-CBC encryption and embedded LUKS encryption (`qcow2@key:"<key-spec>":<image>`, `crypto` feature) | Encrypted images with external data files; backing chain and external data files require file-backed images |
| VMDK (`vmdk:`) | Monolithic/hosted sparse v1, descriptors with FLAT/VMFS/ZERO/SPARSE extents (monolithicFlat, twoGbMaxExtentFlat, twoGbMaxExtentSparse), read-only SESPARSE extents (64-bit grain directory/tables, 4 KiB grains, no journal replay), stream-optimized compressed (read-only), and differencing parent chains read/write | — (SESPARSE extents are read-only) |

CLI image creation supports raw sparse files and fixed VHD. Existing
qcow2/VMDK/VHDX/dynamic VHD images can be opened and written through their
format drivers (creating other container formats is out of scope; use
`qemu-img` if you need to generate one).

### Partition tables

- **GPT:** primary header at LBA 1, 512/4096-byte logical-sector detection,
  header and entry-array CRC32 verification, common type names and UTF-16
  labels.
- **MBR:** protective-MBR detection (defers to GPT), four primaries and
  extended EBR chains as logical partitions 5+, boot flag and common types.
- **APM:** Apple driver descriptor and partition map entries.
- **BSD disklabel:** classic 32-bit labels in either byte order at common
  label offsets; 1-based slots map to letters `a`..`p`.
- **DragonFly BSD disklabel64:** 64-bit byte-offset labels with CRC32
  validation, sector-size-agnostic `d_magic` at offset 512, and 1-based slots
  `a`..`p`.
- **Sun VTOC:** Sun disk label with embedded VTOC, XOR checksum and
  sanity/version checks, in both the SPARC VTOC_8 layout (sector 0, 8 slices,
  cylinder offsets using the `dkl_nhead`/`dkl_nsect` geometry, 16-bit
  big-endian tags and permission flags) and the x86/illumos VTOC_16 layout
  (sector 1, little-endian, 16 slices, sector offsets, 32-bit sector size and
  tags/flags). Tag names cover the illumos `V_*` set including system,
  VxVM public/private, BIOS boot and FreeBSD tags; partition permission flags
  (`V_UNMNT` 0x01, `V_RONLY` 0x10) are exposed as raw partition flags and
  shown by `buse parts` when nonzero. `v_bootinfo` and timestamps are ignored
  (as in illumos `read_vtoc`); illumos `extvtoc` is a 64-bit in-memory API
  view of the same on-disk label, not a separate disk format.
- **LVM2:** physical volume label, PV header, metadata area (MDA), linear,
  striped, mirrored, RAID1/5/6 and thin/snapshot logical volumes
  (`stripe_count >= 1`, `stripe_size` chunk rotation across PVs, mirror images
  across PVs, or dm-thin metadata B-trees with shared snapshot blocks).
  Thin/snapshot LVs are writable: writes allocate free pool data blocks on
  first use, COW-copy blocks shared with snapshots, update the mapping/
  device-details B-trees and space maps, and persist to the PV metadata.
  Read-only opens never modify PV bytes. Select a thin/snapshot LV rather than
  the thin-pool LV itself (the pool is a control device with no data-address
  space). LVM RAID5/6 use the default layouts (left-symmetric /
  rotating-zero-restart).

### Linux md RAID arrays

`md:m,m,...` reads Linux md metadata (0.90 and 1.x) and assembles an array
from its member devices. It supports linear, RAID-0, RAID-1, RAID-4, RAID-5,
RAID-6 and RAID-10 (near, far, offset and far-sets layouts), with in-place parity
updates for writes. Linear arrays grown by adding a contiguous member
(`mdadm --grow --add`, incrementing `raid_disks`) concatenate all roles in
order. An active reshape flag on a linear array is rejected because the kernel
linear personality has no generic reshape.
RAID-1, RAID-4, RAID-5, RAID-6 and RAID-10 arrays can be assembled from a
subset of their members when the remaining members can reconstruct the data:
RAID-1/10 tolerate missing copies, RAID-4/5 tolerate one missing member, and
RAID-6 tolerates up to two. Linear and RAID-0 arrays require every member.
Clustered-array metadata is accepted for single-host access. Arrays with a
RAID-4/5/6 write-intent journal replay the pending 4 KiB journal pages after
validating the ring log metadata and payload checksums (seeded CRC32C). Data,
parity and flush payloads are processed in order, including parity recomputation
for data-only stripes. A read-only open exposes the replayed pages through an
in-memory overlay without modifying any member or journal metadata; a writable
open applies the pending pages and parity to the data members, writes a new
empty journal checkpoint, and updates the journal tail and superblock
checksums. Arrays with an active reshape (`reshape_position`,
disk-count/layout/chunk changes and per-member `new_offset`) map sectors before
the reshape position with the new geometry and sectors after it with the old
geometry (or the reverse for a backwards reshape), with the kernel's old
capacity during the reshape. Spare/faulty members and unknown layouts are
rejected with a clear error; combining an active reshape with a write-intent
journal is rejected.

```sh
# Inspect and serve a three-disk RAID-5 array
buse info 'md:file:disk1.img,file:disk2.img,file:disk3.img'
buse nbd 'md:file:disk1.img,file:disk2.img,file:disk3.img' --export md0

# Probe partitions inside the assembled array
buse parts 'md:file:disk1.img,file:disk2.img,file:disk3.img'
```

Out of scope: filesystem parsing (ext4/APFS/NTFS/etc.), mounting, and
filesystem-level encryption (including APFS-native encryption and FileVault on
APFS). buse operates on block devices and volume/partition metadata; mount
filesystems with the operating system.

## 6. Encryption and key specs

The `crypto` feature adds sector encryption over 512-byte logical sectors:

- `enc@CIPHER:"KEY-SPEC":(member)` is the preferred entry point. Raw XTS/stream
  ciphers (`aes-256-xts`, `chacha20`, etc.) use the sector index as the IEEE
  1619 tweak or per-sector nonce and are deterministic/unauthenticated, with
  no on-disk header, passphrase KDF, or PQC key slots. Choosing an AEAD cipher
  (`aes-256-gcm` or `chacha20-poly1305`) automatically switches to the
  authenticated layout below; `aead@CIPHER:...` is an equivalent explicit alias.
- AEAD ciphers use 32-byte keys. Each logical sector is stored as a 540-byte
  record: 12-byte random nonce, 512-byte ciphertext, 16-byte tag. The sector
  index is authenticated as AAD, so records cannot be moved/reused at another
  offset. Backing sizes below 540 bytes are rejected; the device exposes
  `(backing_size / 540) * 512` logical bytes (a trailing partial record is
  ignored). All-zero records are uninitialized and fail authentication; run
  `buse init <backend>` once (or call `Aead::initialize`) to write authenticated
  zeros before reading/partial writes. Every write uses a fresh random nonce.

```sh
buse ciphers

# Preferred: keys from environment variables
export BUSE_KEY="hex:$(openssl rand -hex 64)"       # aes-256-xts
buse info 'enc@aes-256-xts:env:BUSE_KEY:(file:disk.img)'

# Other ciphers: key lengths are listed in `buse ciphers`
export SM4_KEY="hex:$(openssl rand -hex 32)"
buse info 'enc@sm4-xts:env:SM4_KEY:(mem:64K)'
export CHACHA_KEY="hex:$(openssl rand -hex 32)"
buse info 'enc@chacha20:env:CHACHA_KEY:(mem:64K)'

# Authenticated per-sector encryption (or chacha20-poly1305); aead@ is equivalent
export AEAD_KEY="hex:$(openssl rand -hex 32)"
buse init 'enc@aes-256-gcm:env:AEAD_KEY:(file:disk.img)'
buse info 'enc@aes-256-gcm:env:AEAD_KEY:(file:disk.img)'

# Layering: decrypt a whole disk then parse GPT, or encrypt a partition
buse info 'gpt@1:(enc@aes-256-xts:env:BUSE_KEY:(file:disk.img))'
buse info 'enc@aes-256-xts:env:BUSE_KEY:(gpt@1:(qcow2:vm.qcow2))'

# Cascades: nest enc layers (each layer can use its own cipher/key)
buse info 'enc@aes-256-xts:env:BUSE_KEY:(enc@chacha20:env:CHACHA_KEY:(file:disk.img))'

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
| `shares@<t>:<path>,<path>,...` | Threshold reconstruction from `buse shares split` files (quote the spec in driver specs) |
| bare hex/base64 | Auto-detected when no `scheme:` prefix is present |

Notes:

- Prefer `env:` or `file:` for real keys; inline keys appear in process lists
  and shell history.
- AES-XTS and (X)ChaCha20 are the recommended ciphers. Other registered
  families are available for interoperability and are marked `unaudited` in
  `buse ciphers`.
- Required key lengths depend on the cipher; keys are resolved and
  length-checked when the device is opened. For XTS ciphers, the key is split
  in half into the data and tweak keys. `aead@` ciphers require a 32-byte key.
- The backing device size must be a non-zero multiple of 512 bytes for raw
  `enc@` ciphers and at least one 540-byte record for AEAD ciphers. Partial
  sector writes use read-modify-write under an internal lock. AEAD reads verify
  the tag before returning data; tampering with the nonce, ciphertext or tag
  fails with `aead: authentication failed`.

### Unlocking encrypted volumes

The `crypto` feature also opens existing encrypted volumes and exposes their
decrypted payload as a normal `BlockDevice` (so `info`, `parts`, `nbd` and
`attach` work on it):

```sh
# LUKS1 / LUKS2 (XTS/CBC, optional dm-integrity tags)
buse info 'luks:env:LUKS_KEY:(file:disk.img)'
buse parts 'luks:env:LUKS_KEY:(file:disk.img)'   # parse a GPT inside LUKS
buse nbd 'luks:env:LUKS_KEY:(file:disk.img)' --export unlocked

# BitLocker: password/recovery, clear key, startup key or Elephant diffuser
buse info 'bitlocker:"utf8:my password":(file:windows.img)'
buse info 'bitlocker:"utf8:123456-123456-...":(file:windows.img)'
buse info 'bitlocker:hex:<64-hex-char-startup-key>:(file:windows.img)'
buse info 'bitlocker:file:startup.bek:(file:windows.img)'

# Apple CoreStorage / FileVault 2: passphrase or recovery key
buse info 'filevault:"utf8:my password":(file:mac.img)'
buse info 'filevault:env:FV_KEY:(file:mac.img)'

# VeraCrypt standard or hidden volume (hidden header is tried when needed)
buse info 'veracrypt:"utf8:my password":(file:volume.hc)'
buse parts 'veracrypt:env:VC_KEY:(file:volume.hc)'

# Nonzero PIM, keyfiles, Argon2id and an explicit hidden-volume header
buse info 'veracrypt@pim=123:"utf8:my password":(file:volume.hc)'
buse info 'veracrypt@keyfile=/path/key.bin:"utf8:my password":(file:volume.hc)'
buse info 'veracrypt@kdf=argon2;pim=12:"utf8:my password":(file:volume.hc)'
buse info 'veracrypt@hidden=hidden:"utf8:hidden password":(file:volume.hc)'
buse info 'veracrypt@backup=backup:"utf8:my password":(file:volume.hc)'
buse info 'veracrypt@hidden=normal;protect="utf8:hidden password":"utf8:outer password":(file:volume.hc)'
# System-encrypted volume image (boot header at 0x7c00; writable)
buse info 'veracrypt@pim=1:"utf8:system password":(file:system-disk.img)'
# Hidden system volume (hidden header at 64 KiB with the system flag)
buse info 'veracrypt@hidden=hidden;pim=1:"utf8:system password":(file:system-disk.img)'
```

VeraCrypt options use `;` between fields, e.g.
`veracrypt@pim=123;kdf=auto;hidden=auto;keyfile=/a;keyfile="/b c":...`.
Quote keyfile paths containing spaces, `:`, `;` or quotes (Windows paths such
as `keyfile="C:\\keys\\key.bin"`). `kdf=` defaults to `pbkdf2` (SHA-512 /
SHA-256); use `kdf=blake2s`, `kdf=whirlpool` or `kdf=streebog` for those
PBKDF2 PRFs, `kdf=argon2` for Argon2id volumes, or `kdf=auto` to try the
supported PBKDF2 PRFs and Argon2id.

Notes:

- Passphrases/secrets are resolved through the same key-spec syntax and must
  be UTF-8. Use `env:` or `file:` to avoid putting them on the command line.
- `buse info` opens read-only. `nbd`/`attach` open writable by default; writes
  re-encrypt through the volume layer. Some formats are read-only by design
  (for example qcow2 snapshot selection and SESPARSE VMDK extents).
- LUKS2 authenticated segments (`dm-integrity`) verify per-sector HMAC,
  AES-CMAC, AES-GCM, AES-CCM or ChaCha20-Poly1305 tags on read and regenerate
  tags on write; corrupt tags fail with an authentication error. LUKS2 cipher
  agility includes XTS and CBC modes for Serpent, Twofish, Camellia, ARIA,
  SM4, Kuznyechik and Cast6. LUKS2 metadata from an online re-encryption
  (`online-reencrypt*` requirements) accepts backup segments; active
  in-progress hotzone/multi-key segments are concatenated with each segment's
  own key, cipher, IV tweak and sector size. Supply several quoted passphrases
  joined by `+` when active segments use different keyslots/passphrases:
  `buse info 'luks:"utf8:old"+"utf8:new":(file:disk.img)'`. A single passphrase
  that cannot cover every active segment reports which segment needs another
  keyslot; LUKS-only multi-key syntax is rejected for other volume types.
  Non-`none` LUKS2 `journal_encryption`/`journal_integrity` metadata is
  rejected: cryptsetup validates and emits only `none` for LUKS2 (dm-integrity
  journal encryption is a separate integritysetup test option, not bound by
  LUKS2 metadata).
- `corestorage` is accepted as an alias for `filevault`; `truecrypt` is an
  alias for `veracrypt`.
- FileVault 2 is supported through its CoreStorage outer container (the HFS+
  era format). Modern APFS-native FileVault encryption is stored inside APFS
  volume metadata rather than an outer CoreStorage container and is out of
  scope (see the filesystem scope note above).
- VeraCrypt support covers standard, hidden, system-encrypted and
  hidden-system volumes: primary and `backup=` headers, SHA-512/SHA-256/
  BLAKE2s/Whirlpool/Streebog KDFs (including system boot schedules) or
  Argon2id, PIM 0–65535, keyfiles, 256-bit XTS ciphers/cascades, and partially
  encrypted volumes (encrypted prefix transformed; plaintext tail read/written
  raw). System-encrypted images are detected by the boot-area header at
  0x7c00; hidden-system volumes use the 64 KiB hidden header with the system
  flag. System, hidden-system and partial volumes are writable outside their
  encrypted header areas. Hidden-volume write protection via
  `protect="<hidden key-spec>"` on an outer standard volume rejects writes
  overlapping the hidden volume while allowing other outer writes. System
  volumes have no separate outer-volume protection target.
- APFS-native encryption is an APFS filesystem feature, not a block/volume
  container format, and is out of scope (see the filesystem scope note above).

## 7. Platform setup

### Linux (ublk)

Requirements: `ublk_drv` loaded and the `ublk` management tool from
[ublksrv](https://github.com/ublk-org/ublksrv) on `PATH`.

buse drives the real `/dev/ublkbN` device through the `ublk` CLI and serves
its backend over the in-process NBD server.

```sh
sudo modprobe ublk_drv
sudo buse attach disk.raw
# In another shell:
sudo mkfs.ext4 /dev/ublkb0
sudo mount /dev/ublkb0 /mnt
sudo buse detach 0
```

`buse attach` runs in the foreground serving I/O over a local Unix-socket NBD
server. Any backend works live, including `mem:` and RAID drivers. Ctrl-C or
`SIGTERM` detaches; `buse detach <id|device>` from another shell also works.

### macOS

```sh
buse create disk.raw --size 64M
buse attach disk.raw             # -> /dev/disk4
sudo diskutil eraseDisk APFS BuseDisk /dev/disk4   # optional: format and mount
buse detach /dev/disk4
```

Uses `diskutil image attach --mountPolicy noMount [--readOnly] <image>` on
macOS 26+ with an `hdiutil attach` fallback on older systems. Host `attach`
operates only on a single raw/sparse image file; it cannot directly consume
`mem:`, RAID/md, encrypted volumes, qcow2/VMDK/VHD/VHDX, or other composed
topologies. For those topologies, serve them with `buse iscsi` and connect
through an installed iSCSI initiator (for example a signed DriverKit
dext), or serve with `buse nbd` and connect with any NBD client. macOS has no
built-in host NBD/iSCSI block client (and no modern `vnconfig`); materializing
or converting to a raw file first also works.

For **guest VMs**, Apple Virtualization.framework supplies an NBD client for
its virtual block devices: `VZNetworkBlockDeviceStorageDeviceAttachment`
(macOS 14+, `com.apple.security.network.client` entitlement) connects a
`VZVirtioBlockDeviceConfiguration` to an NBD URL such as
`nbd://127.0.0.1:10809/array`. The URL's final path component is the export
name, so use `buse nbd --export array` (or `--export '*'`). The disk appears
inside the guest VM, not as a host `/dev/diskN`, but it gives the VM live
access to any buse topology without a kernel extension or third-party NBD
client.

### BSDs

FreeBSD, DragonFly BSD, NetBSD and OpenBSD have a native vnode-disk driver, so
a raw/sparse image file can be attached directly without any extra package.
Release packages include FreeBSD (amd64/arm64), NetBSD (amd64) and OpenBSD
(amd64) builds with the standard `crypto`, `iscsi` and `tls` features;
DragonFly BSD builds buse from source (`cargo build --release --locked` or
`--features crypto,iscsi,tls`). `attach`/`detach`/`list` need root
(`sudo`/`doas`).

| OS | `buse attach` runs | Device | Read-only | `buse detach` target |
|---|---|---|---|---|
| FreeBSD | `mdconfig -a -t vnode -f IMAGE [-o readonly]` | `/dev/mdN` | yes | `mdN`, `/dev/mdN`, or unit number |
| DragonFly BSD | `vnconfig -c vn IMAGE` | `/dev/vnN` | no | `vnN` or `/dev/vnN` |
| NetBSD | `vndconfig -c [-r] vndN IMAGE` | `/dev/vndNd` | yes | `vndN` or `/dev/vndNd` |
| OpenBSD | `vnconfig IMAGE` | `/dev/vndNc` | no | `vndN` or `/dev/vndNc` |

```sh
# FreeBSD (root): attach, format/mount, then detach
sudo buse attach disk.raw          # -> /dev/md0
sudo newfs /dev/md0
sudo mount /dev/md0 /mnt
sudo buse detach md0

# FreeBSD read-only attach
sudo buse attach --read-only disk.raw
sudo mdconfig -l -v

# NetBSD / OpenBSD / DragonFly (root)
sudo buse attach disk.raw          # -> /dev/vnd0d, /dev/vnd0c, or /dev/vn0
sudo buse detach vnd0              # or vnd0 / vn0
```

Host `attach` takes a single raw/sparse image file; it cannot consume `mem:`,
RAID/md, encrypted volumes, VHD/VHDX/qcow2/VMDK or other composed topologies.
For those, serve the backend with `buse nbd`:

```sh
# Server (any OS, including BSD): serve any composed backend over NBD
buse nbd 'raid1:file:a.img,file:b.img' --listen 127.0.0.1:10809 --export array
```

Then connect with an NBD client:
- **Host:** install an NBD client from your ports/pkgsrc tree (for example
  FreeBSD's `filesystems/nbd-client-kmod` GEOM client), or use `buse iscsi`
  with an installed iSCSI initiator (FreeBSD's base `iscsictl` can log in to
  `buse iscsi` targets).
- **VM guest:** QEMU's built-in NBD client works on every host:
  `-drive file=nbd://127.0.0.1:10809/array,format=raw,if=virtio`
  (the URL path is the export name), as does Apple Virtualization.framework's
  `VZNetworkBlockDeviceStorageDeviceAttachment` on macOS 14+.
- **Read-only:** `buse nbd <backend> --read-only` works on every BSD even
  where the native vnode tool has no read-only option.

### illumos and Solaris

illumos and Solaris expose an image file as a block device through the `lofi`
loopback driver and `lofiadm(8)`, so a single raw/sparse image can be attached
without extra packages. Release packages include illumos and Solaris 11.4
builds with the standard `crypto`, `iscsi` and `tls` features.
`attach`/`detach` are root-only (write access to `/dev/lofictl`); `list` uses
`lofiadm` without arguments.

```sh
# Attach (prints /dev/lofi/N), format/mount, then detach
sudo buse attach disk.raw          # lofiadm -a disk.raw -> /dev/lofi/1
sudo mkfs -F pcfs /dev/rlofi/1      # or newfs /dev/rlofi/1 for UFS
sudo mount /dev/lofi/1 /mnt
sudo buse detach /dev/lofi/1       # or: sudo buse detach lofi1

# Read-only attach and listing
#   illumos:      lofiadm -r -a disk.raw
#   Solaris 11.4: lofiadm -r disk.raw (removable read-only lofi)
sudo buse attach --read-only disk.raw
sudo buse list                     # lofiadm
```

`buse attach` uses unlabeled lofi devices, exposing the whole image as
`/dev/lofi/N` (character device `/dev/rlofi/N`). It does not use `lofiadm -l`,
which creates separate `/dev/{dsk,rdsk}` partition links. Mappings are not
persistent across reboots, and `buse parts` can probe a VTOC image directly
with `buse parts file:vtoc.img`.

Host `attach` accepts a single raw/sparse image file only; serve composed
topologies with `buse nbd` and connect through an NBD client or VM guest, or
use `buse iscsi` with an initiator. The lofi frontend has been validated on
OpenIndiana Hipster (illumos, native `lofiadm` attach/read-only/detach) and
Solaris 11.4 CBE.

### Windows

Run from an Administrator prompt. Standard release packages include the
`iscsi`, `crypto` and `tls` features.

```powershell
buse create disk.raw --size 64M
buse attach disk.raw                      # -> \\.\PhysicalDriveN
buse detach disk.raw
```

How `attach` maps a backend:

| Backend spec | Mechanism |
|---|---|
| A single `.vhd` or `.vhdx` file path | Native Virtual Disk API (`virtdisk.dll`); VHD needs Windows 7+, VHDX needs Windows 8+ |
| Any other spec (raw, `mem:`, RAID, md, encrypted, composed, ...) | Local iSCSI target + built-in Windows iSCSI Initiator (`iscsi` feature; needs the `MSiSCSI` service) |

The same composed specs work too:

```powershell
buse attach mem:64M
buse attach 'raid1:(vhd:disk-a.vhd),(vhd:disk-b.vhd)'   # RAID1 over two VHDs
buse attach --read-only 'md:file:d1.img,file:d2.img,file:d3.img'
buse detach mem:64M                                     # by backend spec
buse detach \\.\PhysicalDrive4                        # by physical drive
buse detach iqn.2026-12.buse:...                  # by target IQN
```

For non-VHD specs, `attach` starts a detached `buse iscsi --quiet` helper on
a random loopback port, connects the iSCSI session, waits for the disk, and
records it under `%ProgramData%\buse\iscsi`. `detach` disconnects, removes
the portal, stops the helper, and deletes the state file. No kernel driver is
needed. Set `BUSE_ISCSI_LOG=1` to write debug logs there.

No buse Windows service is required for this workflow: the detached helper is
started on demand, and the only service dependency is Microsoft's built-in
`MSiSCSI` iSCSI Initiator service. Add a service or Task Scheduler entry only
if an iSCSI target/session must persist across reboots or run without an
interactive attachment request.

### NBD

`buse nbd <backend>` serves fixed-newstyle NBD over TCP or a Unix socket:

```sh
buse nbd 'raid5@4K:mem:64K,mem:64K,mem:64K' --listen 127.0.0.1:10809 --export array
buse nbd disk.raw --unix /tmp/buse.sock --export raw
```

Consumers include Linux `ublk`/`nbd-client`, third-party NBD clients, QEMU's
built-in NBD client (`-drive file=nbd://127.0.0.1:10809/array,format=raw`), and
Apple Virtualization.framework guest storage via
`VZNetworkBlockDeviceStorageDeviceAttachment` (`nbd://127.0.0.1:10809/array`
with matching export name, macOS 14+). Apple's attachment is a guest-VM block
device only; it does not create a host `/dev/diskN`. On BSD hosts see
[BSDs](#bsds) for native file-image attach and NBD client options.

With the `tls` feature (included in standard release packages), serve NBD over
TLS using `buse nbd <backend> --tls-cert server.pem --tls-key server.key`
(clients must negotiate `NBD_OPT_STARTTLS` before choosing an export). Add
`--tls-client-ca ca.pem` to require mutual TLS with a verified client
certificate. The client side is available as the `nbds://` backend:

```sh
# TLS server (requires the tls feature; plaintext clients are rejected)
buse nbd mem:64M --listen 127.0.0.1:10809 --export data \
  --tls-cert server.pem --tls-key server.key

# TLS client backend; ca= is optional when using system roots
buse info 'nbds://127.0.0.1:10809/data?ca=ca.pem&name=localhost'
buse nbd 'nbds://127.0.0.1:10809/data?ca=ca.pem' --export mirror

# Mutual TLS: server verifies this client cert/key (cert= and key= together)
buse info 'nbds://127.0.0.1:10809/data?ca=ca.pem&cert=client.pem&key=client.key'
```

The `ca`, `cert` and `key` query values are percent-encoded PEM paths; `name`
overrides the hostname used for certificate verification (default: URL host).
TLS support is compiled only with `--features tls` (standard packages include
it); the default core remains dependency-free.

### iSCSI

With the `iscsi` feature, `buse iscsi <backend>` serves any backend as an
iSCSI target over TCP (`--listen`, default `127.0.0.1:3260`; `--target`,
default `iqn.2026-12.buse:disk`; `--log-file`; `--read-only`):

```sh
buse iscsi 'raid1:(file:a.img),(file:b.img)' \
  --listen 127.0.0.1:3260 --target iqn.2026-12.buse:disk
```

It exposes a single 512-byte-block LUN (LUN 0) with no CHAP/ACL configuration,
intended for loopback or trusted networks. Windows `buse attach` uses the same
command (with `--quiet`) as its detached helper; FreeBSD's base `iscsictl`
initiator can also log in to it (`iscsictl -A -p 127.0.0.1:3260 -t
iqn.2026-12.buse:disk`).

## 8. Troubleshooting

| Symptom | Fix |
|---|---|
| `buse info` reports `read_only: true` | Expected: `info` opens backends read-only. |
| `no supported partition table found` | Disk has no GPT/MBR/APM/disklabel/disklabel64/VTOC signature, or the table/CRC/checksum is invalid. |
| `lvm: ...` selector or PV error | Pass every PV of the VG as a member (`lvm@VG/LV:(pv1),(pv2)`), and use a linear, striped, mirror, RAID1, RAID5/6, thin or snapshot LV (writes allocate/COW through dm-thin metadata; select a thin/snapshot LV, not the thin pool). |
| `compiled without the 'crypto' feature` | Rebuild with `cargo build --release --features crypto`, or use a standard release package. |
| Unsupported VHD/VHDX/qcow2/VMDK feature error | Check the [format table](#container-formats); convert with `qemu-img` if needed. |
| `aead: authentication failed` | Wrong key, uninitialized all-zero record (run `buse init` or write every sector), or a tampered/moved record. The backing must be at least 540 bytes; trailing partial records are ignored. |
| `split: need at least ... readable shares` | Open `split@T` with the original number of `split` members in the same order (headers record share indices); at least `T` must be readable. Use `Split::repair()` to fill missing/stale slots when a generation still has `T` shares. |
| `md: missing member role(s)` | Provide every active member for linear/RAID-0, or enough members for RAID-1/4/5/6/10 (RAID-4/5 allow one missing, RAID-6 two). |
| Wrong password or key error on an encrypted volume | Check the passphrase/recovery password and the key-spec quoting; LUKS/BitLocker/FileVault/VeraCrypt secrets are UTF-8. For VeraCrypt, check the `pim=`, `kdf=`, `hidden=`, `backup=`, `protect=` and `keyfile=` options and remember that PBKDF2 is the default KDF; system/hidden-system images use the boot or hidden-system header with boot SHA-256/BLAKE2s schedules, SHA-512, Whirlpool or Streebog. qcow2 snapshots are addressed with `qcow2@<name-or-id>:` and are read-only. For BitLocker, pass a UTF-8 password/recovery password, a raw 32-byte startup key (hex), or a `.bek` file. |
| `attach` rejects a driver spec or `mem:` backend on macOS | Host attach supports only raw/sparse image files via DiskImages. Serve the topology with `buse iscsi` and connect with an installed iSCSI initiator, or with `buse nbd` and an NBD client / Apple Virtualization.framework guest (`VZNetworkBlockDeviceStorageDeviceAttachment`, macOS 14+). |
| Windows `attach` of a non-VHD backend fails | Use a build with `--features iscsi` (standard packages include it), run from an Administrator prompt, and ensure the `MSiSCSI` service is installed and startable. Set `BUSE_ISCSI_LOG=1` for logs under `%ProgramData%\buse\iscsi`. |
| Linux `attach` cannot find `ublk` | Install the `ublk` tool from [ublksrv](https://github.com/ublk-org/ublksrv) and load `ublk_drv`. |
| BSD `attach` rejects a driver or `mem:` backend | Host attach supports a single raw/sparse image file through `mdconfig`/`vnconfig`/`vndconfig`; serve the topology with `buse nbd <backend>` (and connect with a host NBD client or QEMU) or `buse iscsi`. |
| BSD `attach`/`detach` fails with permission or missing tool | Run with root (`sudo`/`doas`); use a FreeBSD (amd64/arm64), NetBSD (amd64) or OpenBSD (amd64) release package, or build from source on DragonFly BSD. |
| `attach --read-only` fails on DragonFly or OpenBSD | Those vnode tools have no read-only mode; serve the image with `buse nbd <backend> --read-only` instead. |
| illumos/Solaris `attach`/`detach` fails with permission or `lofiadm` missing | Run with root (write access to `/dev/lofictl`); use an illumos/Solaris release package or build from source, and use `buse nbd` for composed/non-file topologies. |
| illumos/Solaris `attach` rejects a driver or `mem:` backend | Host attach supports a single raw/sparse image file through `lofiadm`; serve the topology with `buse nbd <backend>` (or `buse iscsi`). |
| Need to know which optional features this binary has | Run `buse features` (or `buse features --json`); `buse --version` also prints a `features:` line. |
| Windows `attach` says it requires Windows 7+ | Use a VHD on Windows 7/8, or the rust9x package for Vista+ CLI/VHD creation. |

## More documentation

- [CLI reference](CLI.md) — generated `buse --help`, `buse features`, and `buse ciphers` output
- [Library API](LIBRARY.md) — embedding buse in Rust and serving devices programmatically
- [Dependencies and licenses](DEPENDENCIES.md) — generated crate inventory with versions, purposes and licenses
- [Project overview](../README.md) — overview, quick start, install, and command summary
- [Developing](DEVELOP.md) — architecture, detailed limits, tests, fuzzing, CI, and release process
- [Changelog](../CHANGELOG.md) — release history
