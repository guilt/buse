# buse

[![CI](https://github.com/guilt/buse/actions/workflows/ci.yml/badge.svg)](https://github.com/guilt/buse/actions/workflows/ci.yml)
[![Release](https://github.com/guilt/buse/actions/workflows/release.yml/badge.svg)](https://github.com/guilt/buse/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

**buse** is a cross-platform userspace block device framework — think "FUSE for
block devices". It turns files, memory, disk images, RAID sets, and encrypted
volumes into real OS block devices on Linux, macOS, Windows, BSDs, and
illumos/Solaris, or serves any of them over NBD.

[User guide](docs/USER_GUIDE.md) ·
[CLI reference](docs/CLI.md) ·
[Library API](docs/LIBRARY.md) ·
[Developing](docs/DEVELOP.md) ·
[Changelog](CHANGELOG.md)

## Quick start

```sh
# Create a 64 MiB sparse raw image and inspect it
buse create disk.raw --size 64M
buse info disk.raw

# Serve it over NBD (default: 127.0.0.1:10809)
buse nbd disk.raw --export data
```

Attach it as an OS block device:

```sh
# Linux (requires ublk_drv and the ublk tool)
sudo buse attach disk.raw        # prints /dev/ublkbN; Ctrl-C detaches
sudo mkfs.ext4 /dev/ublkb0
sudo mount /dev/ublkb0 /mnt
sudo buse detach 0
```

```sh
# macOS (prints /dev/diskN)
buse attach disk.raw
buse detach /dev/disk4
```

```powershell
# Windows (Administrator prompt; prints \\.\PhysicalDriveN)
buse create disk.raw --size 64M
buse attach disk.raw
buse detach disk.raw
```

Standard packages include the `crypto`, `iscsi` and `tls` features, so any backend works (TLS NBD included); `.vhd`/`.vhdx` files use the native Virtual Disk API instead.

No image file is required for inspection or NBD — try a RAM disk:

```sh
buse info mem:64M
```

Scripts can read single-line JSON and check which optional features were
compiled in:

```sh
buse info --json mem:64M
buse parts --json disk.raw
buse ciphers --json
buse list --json
buse features --json
```

## How it works

Every layer is a `BlockDevice`, so layers compose and you only add the ones you
need. `file:disk.img` is already a usable backend.

```mermaid
flowchart LR
    SRC["byte sources<br/>file: · mem: · nbd: · nbds:"] --> FMT["image formats<br/>VHD · VHDX · qcow2 · VMDK"]
    FMT --> XFORM["transforms<br/>RAID · escrow · multipath · cache · enc · aead · split"]
    XFORM --> PARTS["volumes / partitions<br/>GPT · MBR · APM · disklabel · disklabel64 · VTOC · LVM · md · unlock · slice"]
    PARTS --> USE["info / parts / nbd / iscsi / attach"]
```

```mermaid
flowchart TB
    DEV["any backend spec"] --> NBD["buse nbd<br/>TCP or Unix socket"]
    DEV --> LINUX["buse attach on Linux<br/>ublk → /dev/ublkbN"]
    DEV --> MAC["buse attach on macOS<br/>DiskImages → /dev/diskN"]
    DEV --> WIN["buse attach on Windows<br/>Virtual Disk API / iSCSI → PhysicalDriveN"]
```

## Platform support

| Platform | Attach mechanism | Good to know |
|---|---|---|
| Linux | `ublk` via `buse`'s in-process NBD server | Any backend works live, including `mem:` and RAID. Runs in the foreground; Ctrl-C or `buse detach` detaches. |
| macOS | DiskImages (`diskutil image attach`, `hdiutil` fallback); `buse iscsi`/`buse nbd` targets for other topologies | Host `attach` supports a single raw/sparse image file and prints a `/dev/diskN` device. For other topologies use `buse iscsi` with an installed iSCSI initiator or `buse nbd` with an NBD client; VMs can use Apple Virtualization.framework's `VZNetworkBlockDeviceStorageDeviceAttachment` (macOS 14+). |
| Windows | Virtual Disk API (`virtdisk.dll`) for VHD/VHDX; local iSCSI target + built-in Initiator for any other backend | Run from an Administrator prompt. VHD needs Windows 7+; VHDX needs Windows 8+. Any backend works with the `iscsi` feature (included in standard release packages) and the `MSiSCSI` service. |
| FreeBSD / DragonFly / NetBSD / OpenBSD | Native vnode disks via `mdconfig` (FreeBSD), `vnconfig` (DragonFly, OpenBSD) or `vndconfig` (NetBSD) | Host `attach` takes a single raw/sparse image file and prints the `/dev/mdN`, `/dev/vnN`, `/dev/vndNd` or `/dev/vndNc` device. FreeBSD (`mdconfig -o readonly`) and NetBSD (`vndconfig -r`) support `--read-only`; DragonFly and OpenBSD point at `buse nbd --read-only`. Composed topologies use `buse nbd` (or `buse iscsi` with a host initiator). Release packages include FreeBSD amd64/arm64, NetBSD amd64 and OpenBSD amd64; DragonFly builds from source. |
| illumos / Solaris | Native lofi loopback devices via `lofiadm` | Host `attach` takes a single raw/sparse image file and prints `/dev/lofi/N`; `--read-only` uses `lofiadm -r -a` on illumos or `lofiadm -r FILE` on Solaris 11.4, and `detach` accepts `/dev/lofi/N`, `lofiN`, `lofi/N` or a unit number. Requires root; lofi mappings are not persistent across reboots. Composed topologies use `buse nbd` or `buse iscsi`. Release packages include illumos amd64 and Solaris 11.4 amd64. |
| Any | NBD server | Serve any backend over TCP or a Unix socket for VMs (including Apple Virtualization.framework guests via `VZNetworkBlockDeviceStorageDeviceAttachment`) and other NBD clients. |

## Commands and options

| Command | What it does |
|---|---|
| `buse create <path> --size <size> [--vhd]` | Create a raw sparse image (default) or a fixed VHD. |
| `buse make-vhd <raw> [out.vhd]` | Wrap a raw image in a fixed VHD for Windows attach. |
| `buse info <backend> [--json]` | Show size, block size, and read-only state. |
| `buse nbd <backend> [options]` | Serve a backend over NBD (TLS/STARTTLS with the `tls` feature, included in standard packages). |
| `buse iscsi <backend> [options]` | Serve a backend over iSCSI (`iscsi` feature). |
| `buse attach <backend> [options]` | Attach a backend as an OS block volume. |
| `buse detach <target>` | Detach a volume. |
| `buse list [--json]` | List attached volumes using OS tooling (`ls` alias); `--json` wraps the raw tool output as `{"output": "..."}`. |
| `buse parts <backend> [--json]` | Probe GPT/MBR/APM/BSD disklabel/disklabel64/Sun VTOC and list partitions (including raw flags). |
| `buse init <backend>` | Initialize driver-owned metadata/authenticated records (e.g. AEAD zero sectors or split share headers). |
| `buse vault add-slot <backend> <kind> <key-spec>` / `vault remove-slot <backend>` | Add/remove `vault@` key slots (`pass`, `mlkem768`, `x25519-mlkem768`; never removes the last slot). |
| `buse vault sign <backend> <seed-spec>` / `vault verify <backend> <key-spec>` | Attach/verify an ML-DSA-65 signature over the `vault@` header and key-slot area. |
| `buse vault backup-header <vault-backend> <out-file>` / `vault restore-header <backing-backend> <header-file>` | Export/restore the 8 KiB vault header offline for recovery without touching data records. |
| `buse shares split <key-spec> --threshold <t> <out1> <out2> ...` | Split a key into threshold share files; reconstruct with key spec `shares@<t>:<share1>,<share2>,...`. |
| `buse ciphers [--json]` | List encryption ciphers, key sizes, modes, audit/hardware status, availability, and aliases. |
| `buse features [--json]` | Report compiled optional features (`crypto`, `iscsi`, `tls`). |
| `buse --version` / `buse --help` | Version, compiled features (`--version`), and built-in usage. |

Common options:

| Option | Commands | Meaning |
|---|---|---|
| `--size SIZE` | `create` | Image size, e.g. `64M`, `1G`, `4096`, `10MiB`. `K/M/G/T` are binary multiples (1024^n). |
| `--vhd` | `create` | Create a fixed VHD instead of a raw sparse file. |
| `--listen ADDR` | `nbd`, `iscsi` | TCP listen address (NBD default `127.0.0.1:10809`; iSCSI default `127.0.0.1:3260`). `iscsi` also accepts `--bind`. |
| `--unix PATH` | `nbd` | Listen on a Unix domain socket instead of TCP (Unix only). |
| `--export NAME` | `nbd`, `attach` | NBD export name (default `buse`). |
| `--target IQN` | `iscsi` | iSCSI target IQN (default `iqn.2026-12.buse:disk`). |
| `--log-file PATH` | `iscsi` | Append debug logs to a file (`BUSE_ISCSI_LOG=1` enables logging to stderr when omitted). |
| `--quiet`, `-q` | `iscsi` | Suppress the startup line. |
| `--read-only`, `--readonly` | `nbd`, `iscsi`, `attach` | Open the backend and export/attach it read-only. |
| `--tls-cert PEM`, `--tls-key PEM` | `nbd` | Require NBD TLS (`NBD_OPT_STARTTLS`) using the PEM certificate chain and key; requires the `tls` feature. |
| `--tls-client-ca PEM` | `nbd` | Require mutual TLS: verify client certificates against the PEM CA bundle (with `--tls-cert`/`--tls-key`). |
| `--json` | `info`, `parts`, `ciphers`, `list`, `features` | Emit one line of JSON instead of the text table/fields. |
| `--` | all | End option parsing; remaining arguments are positional. |

Run `buse --help` or see the generated [CLI reference](docs/CLI.md) for every
command and option.

## Backends and drivers

| Spec | Purpose |
|---|---|
| `file:<path>` or a bare path | Raw image file |
| `mem:<size>` | In-memory RAM disk, e.g. `mem:64M` |
| `nbd://host[:port]/export` | NBD client backend (default port 10809) |
| `nbds://host[:port]/export[?ca=PEM&name=NAME&cert=PEM&key=PEM]` | TLS NBD client backend (`tls` feature; verified against system roots or `ca`; `cert`/`key` present a mutual-TLS client identity) |
| `vhd:<image>` / `vhdx:<image>` | VHD / VHDX disk image |
| `qcow2[@snapshot]:<image>` / `vmdk:<image>` | qcow2 (optionally a read-only internal snapshot) / VMware sparse image |
| `qcow2@key:"<key-spec>":<image>` | AES- or LUKS-encrypted qcow2 (`crypto` feature) |
| `gpt@N:(disk)` / `mbr@N:(disk)` / `apm@N:(disk)` | Partition `N` from a partition table |
| `disklabel@N:(disk)` / `disklabel64@N:(disk)` / `vtoc@N:(disk)` | BSD disklabel / DragonFly disklabel64 / Sun VTOC partition `N` |
| `lvm@VG/LV:(pv1),(pv2)` | Linux LVM2 linear, striped, mirrored, RAID1, RAID5/6 or thin/snapshot logical volume across physical volumes (thin/snapshot LVs allocate/COW on write) |
| `slice@OFFSET+LEN:(disk)` | Arbitrary byte-range slice |
| `raid0`, `raid1[@quorum=N]`, `raid4`, `raid5`, `raidz`, `escrow[@quorum=N]` | Software RAID, mirroring, and escrow transforms (default write quorum: `raid1` = all members, `escrow` = strict majority; explicit `@quorum=N` overrides) |
| `multipath:<path>,<path>,...` | Failover across multiple paths to the same block device |
| `cache[@SIZE]:<member>` | Bounded LRU read cache (write-through; default `16M`) |
| `md:<m>,<m>,...` | Assemble a Linux md RAID array from its member devices (linear, RAID-0/1/4/5/6/10 near/far/offset/far-sets; active reshape; write-intent journal replay; degraded assembly where reconstructable) |
| `enc@CIPHER:"KEY-SPEC":(member)` | Sector encryption (`crypto` feature); raw XTS/stream ciphers are deterministic and unauthenticated, while `aes-256-gcm` / `chacha20-poly1305` automatically use the authenticated record layout |
| `aead@CIPHER:"KEY-SPEC":(member)` | Explicit alias for authenticated per-sector encryption (`aes-256-gcm` or `chacha20-poly1305`; 540-byte record per 512-byte logical sector) |
| `split@T:<m>,<m>,...` | Threshold secret sharing (`crypto` feature; Shamir over GF(2^8), per-chunk generation + double-buffered slots, share headers, and `repair()`; any `T` readable members reconstruct) |
| `vault@CIPHER:<pass\|mlkem768\|x25519-mlkem768>:"<key-spec>":(image)` | Native authenticated volume (`crypto` feature; 8 KiB header + up to 3 key slots + ML-DSA-65 signature slot, Argon2id passphrase, ML-KEM-768 PQC or hybrid X25519+ML-KEM-768 slot, AEAD data records) |
| `luks:"KEY-SPEC"[+"KEY-SPEC"]:(image)` | Unlock a LUKS1/LUKS2 volume (`crypto` feature; XTS/CBC ciphers, dm-integrity HMAC/AEAD/CMAC/ChaCha20-Poly1305, re-encryption metadata; multiple quoted passphrases cover active re-encryption segments with different keyslots) |
| `bitlocker:"KEY-SPEC":(image)` | Unlock a BitLocker volume: password/recovery, clear key, startup key (`.bek`/32-byte), AES-CBC/XTS and Elephant diffuser (`crypto` feature) |
| `filevault:"KEY-SPEC":(image)` | Unlock a CoreStorage/FileVault 2 volume (`crypto` feature) |
| `veracrypt[@options]:"KEY-SPEC":(image)` | Unlock a VeraCrypt standard/hidden/system-encrypted/hidden-system volume (`crypto` feature; options `pim=`, `kdf=`, `hidden=`, `backup=`, `protect=`, `keyfile=`; system/hidden-system writable) |

Wrap a nested driver in parentheses:

```sh
buse info 'raid0:(raid1:mem:64K,mem:64K),(raid1:mem:64K,mem:64K)'
```

Sizes accept `K/M/G/T` (binary, 1024^n), optional `B`/`iB`, or plain bytes.
Quote paths containing commas, parentheses, or spaces.

## Disk images and partitions

```sh
# List partitions inside a raw image, qcow2, or VHDX
buse parts file:disk.img
buse parts qcow2:vm.qcow2
buse parts vhdx:hyperv.vhdx

# Inspect partition 1 of a qcow2 disk
buse info 'gpt@1:(qcow2:vm.qcow2)'

# Serve partition 2 over NBD
buse nbd 'gpt@2:(qcow2:vm.qcow2)' --export data
```

| Format | Support |
|---|---|
| VHD | Fixed, dynamic and differencing read/write (`W2ru`/`W2ku`/`MacX` parent locators, `Max ` Mac alias/bookmark blobs); dynamic allocates 2 MiB blocks |
| VHDX | Dynamic and differencing read/write, state-7 partial blocks, and validated log replay (writable opens apply logs and clear the log GUID; read-only opens overlay the replayed state in memory) |
| qcow2 | v2/v3 standard and deflate-compressed clusters, 1–64-bit refcounts, COW, internal snapshots and read-only snapshot selection (`qcow2@<name-or-id>:`), external data files, read-only backing-file chains, legacy internal AES encryption and embedded LUKS encryption (`qcow2@key:"<key-spec>":`) |
| VMDK | Monolithic/hosted sparse v1, flat/split/VMFS descriptors, stream-optimized and SESPARSE extents (read-only), and differencing read/write |
| Partition tables / volumes | GPT, MBR (including extended/logical partitions), APM, BSD disklabel/disklabel64, Sun VTOC (SPARC VTOC_8 and x86/illumos VTOC_16), Linux LVM2 linear/striped/mirrored/RAID1/RAID5/RAID6/thin/snapshot LVs (thin/snapshot writable with allocation and COW), md RAID, and arbitrary `slice` |

## Encryption

The optional `crypto` feature (included in standard release packages) adds
sector encryption, authenticated encryption and threshold sharing:

```sh
buse ciphers

# Prefer env:/file: key specs so keys do not appear in shell history or ps
export BUSE_KEY="hex:$(openssl rand -hex 64)"
buse info 'enc@aes-256-xts:env:BUSE_KEY:(file:disk.img)'

# Authenticated per-sector encryption is just enc@ with an AEAD cipher
export AEAD_KEY="hex:$(openssl rand -hex 32)"
buse init 'enc@aes-256-gcm:env:AEAD_KEY:(file:disk.img)'   # initialize blank backing
buse info 'enc@aes-256-gcm:env:AEAD_KEY:(file:disk.img)'   # aead@aes-256-gcm also works

# Threshold shares: any 2 of 3 members reconstruct; `buse init` writes share headers
buse init 'split@2:file:share1.img,file:share2.img,file:share3.img'
buse info 'split@2:file:share1.img,file:share2.img,file:share3.img'

# Native vault: self-contained header + Argon2id passphrase slot
buse init 'vault@aes-256-gcm:pass:"utf8:my passphrase":(file:vault.img)'
buse info 'vault@aes-256-gcm:pass:"utf8:my passphrase":(file:vault.img)'

# Mixed/hybrid slots: 64-byte ML-KEM seed or 96-byte X25519+ML-KEM seed
buse init 'vault@chacha20-poly1305:x25519-mlkem768:file:hybrid.seed:(file:pq.img)'
buse vault add-slot 'vault@aes-256-gcm:pass:"utf8:old":(file:vault.img)' mlkem768 file:mlkem.seed
buse vault remove-slot 'vault@aes-256-gcm:pass:"utf8:old":(file:vault.img)'

# ML-DSA-65 header signature and threshold key shares
buse vault sign 'vault@aes-256-gcm:pass:"utf8:pw":(file:vault.img)' file:ml-dsa.seed
buse vault verify 'vault@aes-256-gcm:pass:"utf8:pw":(file:vault.img)' file:ml-dsa.seed
buse vault backup-header 'vault@aes-256-gcm:pass:"utf8:pw":(file:vault.img)' vault.hdr
buse vault restore-header file:vault.img vault.hdr
buse shares split 'hex:<key>' --threshold 2 share1.key share2.key share3.key
buse info 'enc@aes-256-gcm:"shares@2:share1.key,share2.key":(file:disk.img)'
```

Key specs: `hex:`, `base64:` / `b64:`, `env:`, `file:`, `utf8:` / `text:`,
`shares@<t>:<path>,<path>,...` (threshold share reconstruction), or plain
hex/base64. AES-XTS and (X)ChaCha20 are the recommended raw ciphers;
`aes-256-gcm` and `chacha20-poly1305` add integrity and bind each sector to
its offset, whether written as `enc@aes-256-gcm` (preferred) or
`aead@aes-256-gcm`. Run `buse init <backend>` once on a blank AEAD backing
store (or call `Aead::initialize`) to write authenticated zero sectors. See the
[user guide](docs/USER_GUIDE.md#6-encryption-and-key-specs) for record/layout
details.

The `crypto` feature also unlocks existing encrypted volumes, including
partitions inside them:

```sh
# LUKS1/LUKS2
export LUKS_KEY="my passphrase"
buse info 'luks:env:LUKS_KEY:(file:disk.img)'
buse parts 'luks:env:LUKS_KEY:(file:disk.img)'

# LUKS2 active re-encryption using different passphrases per active segment
buse info 'luks:"utf8:old"+"utf8:new":(file:disk.img)'

# BitLocker (password/recovery, clear key, startup key or Elephant diffuser)
buse info 'bitlocker:"utf8:123456-...":(file:windows.img)'
buse info 'bitlocker:hex:<64-hex-char-startup-key>:(file:windows.img)'

# Apple CoreStorage / FileVault 2
buse info 'filevault:"utf8:my password":(file:mac.img)'

# VeraCrypt standard/hidden/system/hidden-system volume (PBKDF2 or Argon2id, PIM, keyfiles, cascades)
buse info 'veracrypt:env:VC_KEY:(file:volume.hc)'
buse info 'veracrypt@pim=123;kdf=argon2:"utf8:my password":(file:volume.hc)'
buse info 'veracrypt@backup=backup:"utf8:my password":(file:volume.hc)'
buse info 'veracrypt@hidden=normal;protect="utf8:hidden password":"utf8:outer password":(file:volume.hc)'
buse info 'veracrypt@hidden=hidden;pim=1:"utf8:system password":(file:system-disk.img)'
```

Linux md arrays can be assembled directly from their members:

```sh
buse info 'md:file:disk1.img,file:disk2.img,file:disk3.img'
```

## Rust library

`buse` is also a library. Open the same backend specs from Rust with
`buse::open`, compose drivers over `Arc<dyn BlockDevice>`, or serve a device
in-process with `NbdServer`:

```rust
use buse::BlockDevice;

let dev = buse::open("raid1:file:a.img,file:b.img", true)?; // read-only
println!("{} bytes, block size {}", dev.size(), dev.block_size());
```

The default crate is dependency-free; enable `crypto`, `iscsi` and/or `tls`
for the optional layers. See [Embedding buse in Rust](docs/LIBRARY.md),
`examples/embed.rs`, `examples/nbd_serve.rs` and the custom driver examples
(`examples/byte_sequence.rs`, `examples/chaos.rs`, `examples/data_loss.rs`,
`examples/s3_block.rs`, `examples/secure_vm.rs`) for the full guide.

## Install

The library and CLI are published on crates.io as
[`buse-rs`](https://crates.io/crates/buse-rs) (the Rust library target and
installed binary are both named `buse`):

```sh
cargo add buse-rs --features crypto,iscsi,tls
cargo install buse-rs --features crypto,iscsi,tls
```

Prebuilt packages are on the
[Releases](https://github.com/guilt/buse/releases) page:

| Platform | Assets |
|---|---|
| Linux x64 / arm64 | `buse-linux-amd64.tar.gz`, `buse-linux-arm64.tar.gz` (static musl) |
| macOS Intel / Apple Silicon | `buse-darwin-amd64.tar.gz`, `buse-darwin-arm64.tar.gz` |
| Windows 10+ x64 | `buse-windows-amd64.zip` |
| FreeBSD amd64 / arm64 | `buse-freebsd-amd64.tar.gz`, `buse-freebsd-arm64.tar.gz` |
| NetBSD amd64 | `buse-netbsd-amd64.tar.gz` |
| OpenBSD amd64 | `buse-openbsd-amd64.tar.gz` |
| illumos amd64 | `buse-illumos-amd64.tar.gz` |
| Solaris 11.4 amd64 | `buse-solaris-amd64.tar.gz` |
| Other / legacy | Experimental 386/armv7/Windows Arm64 builds, Windows Vista+ packages, and source builds for DragonFly BSD |
| Checksums | `checksums.txt` |

Each archive contains the `buse` binary (or `buse.exe`), `README.md`, and
`LICENSE.md`. On Unix:

```sh
tar -xzf buse-darwin-arm64.tar.gz
./buse --help
```

Build from source:

```sh
cargo build --release                          # core (no external dependencies)
cargo build --release --features crypto        # adds encryption
cargo build --release --features crypto,iscsi,tls  # standard build (TLS NBD + Windows iSCSI attach)
cargo build --release --features crypto,iscsi      # without TLS NBD
./target/release/buse --help
```

Release packages are provided for Linux, macOS, Windows, FreeBSD (amd64/arm64),
NetBSD (amd64), OpenBSD (amd64), illumos and Solaris 11.4 (amd64). The OpenBSD
package is built natively in an OpenBSD 8.0 QEMU VM; DragonFly BSD builds from
source with the same Cargo commands (standard features fit too:
`cargo build --release --locked --features crypto,iscsi,tls`).

Convenience targets: `make build`, `make test`, `make check`, `make docs`, and
`make fuzz-smoke`. See [docs/DEVELOP.md](docs/DEVELOP.md) for the full workflow.

## Documentation

| Document | Contents |
|---|---|
| [User guide](docs/USER_GUIDE.md) | Quick start, command/option reference, backend grammar, recipes, platform setup, troubleshooting |
| [CLI reference](docs/CLI.md) | Generated `buse --help`, `buse features` and `buse ciphers` output |
| [Library API](docs/LIBRARY.md) | Embedding buse in Rust: `buse::open`, `BlockDevice`, composing layers, NBD server/client, feature flags |
| [Developing](docs/DEVELOP.md) | Architecture, repository layout, supported capabilities and limits, tests, fuzzing, CI, release process, credits |
| [Changelog](CHANGELOG.md) | Release history |

## License

buse is released under the [MIT License](LICENSE.md).

buse's core has zero Rust crate dependencies. Optional features use third-party
crates documented in [Dependencies and licenses](docs/DEPENDENCIES.md), and
buse builds on the platform facilities and open-source projects credited in the
[Credits](docs/DEVELOP.md#credits) section; those components remain under their
own licenses.

Copyright (c) 2026 Karthik Kumar Viswanathan.
