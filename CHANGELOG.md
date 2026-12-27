# Changelog

All notable changes to `buse` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and releases use
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.15.1] - 2026-12-27

### Added
- OpenBSD amd64 build and test support: CI runs the full release-feature test
  suite natively in an OpenBSD 8.0 x86_64 QEMU VM (`vmactions/openbsd-vm`),
  and releases now publish `buse-openbsd-amd64.tar.gz`. OpenBSD is a Rust
  tier-3 target with no rustup prebuilt `std` or cross-rs image, so the build
  runs natively inside the VM.

### Fixed
- `fuzz/` harness now depends on the `buse-rs` package path (the library target
  is still imported as `buse`), fixing the scheduled Fuzz workflow after the
  crate rename. CI lint now runs `make fuzz-build` to catch harness breakage.
- Flaky CLI iSCSI/TLS integration tests: loopback test servers now reserve
  ports below the OS ephemeral range under a shared lock, so parallel NBD test
  connections cannot steal the port before the child binds it (which caused
  `EADDRINUSE` in the server and `ConnectionReset` in the test client).

## [0.15.0] - 2026-12-24

### Added
- `examples/secure_vm.rs` (`crypto` feature): byte-split 2-of-3 `split@` VM
  disk example with share confidentiality audit (no plaintext marker, high
  entropy), two-share recovery verification with a simulated offline payload,
  `create`/`import`/`serve` commands and an NBD export for running a QEMU VM
  on the reconstructed disk.
- Generated `docs/DEPENDENCIES.md` inventory of optional direct dependencies
  per feature, vendored fork crates and their dependencies, and every resolved
  transitive crate with exact versions and licenses. `make docs` regenerates
  it and `make docs-check` (CI) enforces it stays current.
- License and credits documentation: `LICENSE.md`, README and developer guide
  now explain that the core has zero Rust crate dependencies, optional
  features use third-party crates, and link the generated dependency/license
  inventory and the Credits section in `docs/DEVELOP.md`.
- CI runs the example-driver unit tests and demos (including `secure_vm`
  with `crypto`) on Ubuntu, macOS and Windows; release validation runs them
  too.

## [0.14.0] - 2026-12-24

### Added
- Custom driver examples under `examples/`:
  - `byte_sequence.rs`: `ByteSequenceDevice`, an infinite-sized (`u64::MAX`),
    read-only deterministic byte-sequence block device.
  - `chaos.rs`: `ChaosDevice`, a seeded chaos-engineering wrapper with
    configurable read/write/flush/discard errors, single-bit read corruption,
    artificial latency and operation metrics.
  - `data_loss.rs`: `DataLossDevice`, a silent data-loss simulator with
    acknowledged dropped writes, torn writes, zeroed reads and loss metrics.
  - `s3_block.rs`: `S3BlockDevice`, a minimal S3-style fixed-block HTTP client
    driver, plus an in-memory path-style `S3Server` for demos and tests.
  - Documentation updates in the library guide, developer guide and README.

## [0.13.1] - 2026-12-24

### Added
- `buse vault add-slot`, `remove-slot`, `sign`, `verify`, `backup-header` and
  `restore-header` accept `--json` and emit one compact success line (plain
  text output is unchanged without the flag).

### Changed
- `buse vault` and `buse shares` now use the shared option parser, with
  consistent `--` handling, unknown-option errors, missing-value errors and
  updated validation wording.

## [0.13.0] - 2026-12-24

### Added
- crates.io publication as `buse-rs`: the library target and CLI binary remain
  `buse` (`cargo add buse-rs`; `use buse::...`; `cargo install buse-rs
  --features crypto,iscsi,tls`). The crate package excludes the large test
  fixtures and VM harnesses (97 files, ~343 KiB compressed) and its optional
  `crypto`/`iscsi` features resolve buse-maintained fork crates published on
  crates.io: `buse-atlas-luks`, `buse-atlas-bitlocker` and
  `buse-iscsi-target`. The vendored copies remain the source of truth and
  local path dependencies; packaged `--all-features` builds were verified from
  the extracted crate.

## [0.12.0] - 2026-12-24

### Added
- Native illumos/Solaris block frontend: `buse attach <file>` uses
  `lofiadm -a` on a single raw/sparse image and prints `/dev/lofi/N`
  (`lofiadm -r -a` on illumos / `lofiadm -r FILE` removable lofi on Solaris
  11.4 for `--read-only`); `buse detach` accepts `/dev/lofi/N`, `lofiN`,
  `lofi/N` or a unit number; `buse list` runs `lofiadm`. Root-only
  `tests/platform_solaris.rs` covers attach/write/read/detach, read-only
  rejection, composed-spec/missing-image rejection and detach target
  validation. Non-file topologies use `buse nbd`/`buse iscsi` as on BSD.
- illumos/Solaris release packages: the release workflow now publishes
  `buse-illumos-amd64.tar.gz` (`x86_64-unknown-illumos`) and
  `buse-solaris-amd64.tar.gz` (`x86_64-pc-solaris`) built with the standard
  `crypto,iscsi,tls` features via `cross`. Added `Cross.toml` image pins for
  both targets and `scripts/cross-solaris-ld.sh`, which links libgcc statically
  and drops unnecessary `-lssp`/`-lgcc_s` arguments so binaries only depend on
  base illumos/Solaris libraries. Validated the cross-built illumos binary in
  an OpenIndiana Hipster QEMU guest (attach/list/write/read/read-only/detach)
  and the Solaris 11.4 binary in a Solaris 11.4 CBE VM.
- Documentation updates for illumos/Solaris: README platform/install tables,
  user-guide attach/detach/list/platform/ troubleshooting sections,
  developer capability/platform/release docs, library attach notes, and
  regenerated CLI reference including `lofiadm` targets.

## [0.11.0] - 2026-12-24

### Added
- CLI ergonomics and machine-readable output: all commands share one option
  parser (`--flag value`, `--flag=value`, `--` end-of-options, consistent
  unknown-option/missing-value errors). `buse info`, `parts`, `ciphers`, `list`
  and `features` accept `--json` and emit one compact JSON document line
  (`list --json` wraps raw OS tool output as `{"output": "..."}`). Added
  `buse features [--json]` and a `features: ...` line in `buse --version`.
  Built-in help now includes BSD attach/detach targets and corrected vault
  layout text.
- Native BSD block frontend: FreeBSD uses `mdconfig -a -t vnode` and
  `/dev/mdN`, DragonFly and OpenBSD use `vnconfig` (`/dev/vnN`, `/dev/vndNc`),
  and NetBSD uses `vndconfig -c [-r]` (`/dev/vndNd`). `buse attach` takes a
  single raw/sparse image file (read-only on FreeBSD and NetBSD; DragonFly and
  OpenBSD reject `--read-only` and point at `buse nbd --read-only`), with
  matching `detach` target parsing and `list` via the native tooling. Added
  root-only `tests/platform_bsd.rs`; FreeBSD/NetBSD targets compile-check and
  the FreeBSD 15.2 arm64 attach/detach/read-only tests plus default-feature
  CLI/library suites pass in a QEMU guest.
- BSD release packages: the release workflow now publishes
  `buse-freebsd-amd64.tar.gz`, `buse-freebsd-arm64.tar.gz` and
  `buse-netbsd-amd64.tar.gz` built with the standard `crypto,iscsi,tls`
  features via `cross`. Added `Cross.toml` to pin all BSD targets to the
  maintained `:main` images (avoiding cross 0.2.5's 2023 Ubuntu 20.04/glibc
  defaults), map the published `aarch64-unknown-freebsd` image (not yet in
  cross 0.2.5's built-in target map), and supply NetBSD `libexecinfo` from the
  NetBSD 10.0 base set; `overwrite_files: true` lets the release workflow
  refresh an existing release's assets.
- Rust library embedding: `buse::open(spec, read_only)` parses any backend spec
  and returns `Arc<dyn BlockDevice>`; added `docs/LIBRARY.md`,
  `examples/embed.rs`, `examples/nbd_serve.rs`, rustdoc examples and
  `tests/library.rs` covering read-only propagation, composed specs and the
  default `BlockDevice` extension hooks.
- Documentation audit and generation: `docs/CLI.md` now includes `buse
  features` and is generated from the standard `crypto,iscsi,tls` build;
  documented JSON shapes, feature reporting, library embedding, native BSD
  attach and BSD NBD workflows; added `docs/LIBRARY.md` to README, user guide
  and developer docs; corrected the vault header description in built-in help
  and removed duplicate/stale developer-layout rows.

- Offline `vault@` header backup/restore: `buse vault backup-header
  <vault-backend> <out-file>` exports the raw 8 KiB header and `buse vault
  restore-header <backing-backend> <header-file>` validates magic/version/
  cipher/slot count before writing it back to a raw backing device without
  touching data records. Covered by recovery and invalid-header tests.
- Threshold key sharing: new `shares@<t>:<path>,<path>,...` key-spec scheme
  reconstructs a key from CRC32C-protected share files (magic/version/
  threshold/index/total/secret length + Shamir payload), verifying extra
  shares against the reconstructed polynomial. Added
  `buse shares split <key-spec> --threshold <t> <out1>...` (software RNG under
  the `crypto` feature) and composition with any keyed driver spec.
- Vault ML-DSA-65 signature slot: vault header grew to 8 KiB and now includes
  a 4288-byte signature region over the prefix/key-slot area. Added
  `buse vault sign <backend> <seed-spec>` and `vault verify <backend>
  <seed-or-verifying-key-spec>`; slot edits clear the signature.
- Vault hybrid PQC key slots and slot management: `vault@` now accepts
  `x25519-mlkem768` (96-byte seed: 64-byte ML-KEM-768 seed + 32-byte X25519
  secret), combining both KEM secrets via HKDF-SHA256 and storing the
  ML-KEM ciphertext + ephemeral X25519 public key in a slot. Added
  `buse vault add-slot <backend> <kind> <key-spec>` and `buse vault
  remove-slot <backend>` (never removes the last slot) with the mutable slot
  count excluded from slot AAD so existing slots remain valid across
  add/remove. Tests cover hybrid wrong-key/tamper rejection and CLI/API slot
  lifecycle.
- Native authenticated volume format `vault@<cipher>:<pass|mlkem768>:"KEY-SPEC":(member)`:
  8 KiB authenticated header (magic/version/cipher/slot count) + up to three
  1280-byte key slots + ML-DSA-65 signature region, wrapping a random 32-byte data key over the AEAD sector
  record stream. Passphrase slots derive an Argon2id KEK from a random salt;
  ML-KEM-768 slots use a 64-byte decapsulation-key seed and encapsulate a fresh
  shared secret (RustCrypto `ml-kem`). Wrong keys/header tampering are rejected
  via slot AAD; fresh backing formats on writable open/`buse init`, with
  tamper, read-only, CLI `init`/`info`, and PQC key-slot tests.
- Safest default write quorums for replication: `escrow` defaults to a strict
  majority (`k/2+1`) and `raid1` defaults to all members, preventing silent
  divergence unless `@quorum=N` is explicitly set for degraded writes.
  Insufficient-quorum errors now report failed member indices, and
  `Escrow::repair()` / `Raid1::repair_from(source)` reconcile divergent copies.
- Dead-simple AEAD usage: `enc@` accepts `aes-256-gcm` and
  `chacha20-poly1305` and routes to the authenticated `SectorDevice` layout
  automatically (`aead@` remains an explicit alias). AEAD backing sizes use
  `floor(size/540)*512` logical bytes with trailing partial records ignored;
  new `buse init <backend>` initializes authenticated zero sectors (and split
  headers), and unaudited sector ciphers emit a runtime warning.
- Hardened `split@` share format: 64-byte CRC-protected headers record
  version/threshold/share index/total/data size, and each 512-byte chunk uses
  two 524-byte generation + CRC32C slots so failed writes preserve the previous
  generation. Reads select the highest generation with at least `T` valid
  shares, unwritten chunks read as zeros, and `Split::repair()` restores
  missing/stale slots from `T` shares. Shared CRC32C helpers replace duplicated
  implementations in VHDX/md/LVM.
- Mutual TLS for NBD: server `--tls-client-ca PEM` / `NbdServer::with_mtls`
  requires verified client certificates; `NbdClient::connect_mtls` and
  `nbds://...?cert=PEM&key=PEM` present a client identity. Standard release
  packages and `make build` now include the `tls` feature; client certificate
  fixtures and CLI/library tests added.
- Configurable write/flush/discard quorum for `raid1` and `escrow`:
  `raid1@quorum=N:...` and `escrow@quorum=N:...` require at least `N` member
  acknowledgements (default remains 1 for compatibility), with clear
  insufficient-quorum errors. Covered by parser, constructor and degraded-write
  tests; shared `quorum_op` helper replaces duplicated best-effort loops.
- Authenticated per-sector encryption driver `aead@<cipher>:<key-spec>:(member)`
  (`crypto` feature) for `aes-256-gcm` and `chacha20-poly1305`: each 512-byte
  logical sector is stored as a 540-byte record (`nonce[12] || ciphertext ||
  tag[16]`) with a fresh random nonce per write and sector index authenticated
  as AAD. Uninitialized zero records fail authentication; `Aead::initialize`
  writes authenticated zero sectors. Shared sector RMW/loop handling is
  factored into a `SectorDevice`/`SectorCodec` wrapper used by both `enc` and
  `aead`; tamper, movement, partial-write, read-only, escrow composition and
  round-trip tests added.
- Threshold secret-sharing driver `split@<threshold>:<member>,...`
  (`crypto` feature): per-byte Shamir sharing over GF(2^8) across 2–255 ordered
  members; any `threshold` readable shares reconstruct, writes use fresh random
  polynomials and update every member, and the device is read-only if any
  member is read-only. Shared GF(2^8) arithmetic is factored into `gf256`
  (also used by md/LVM RAID-6 parity) with tests for interpolation, subset
  recovery, partial writes and `enc@` composition.
- LVM2 thin/snapshot LV writes: unmapped chunk writes allocate free pool data
  blocks (data space-map bitmap/refcount updates, mapping B-tree insertion and
  balanced rebuilds, device mapped-block details, metadata space-map
  bitmap/index updates), and snapshot writes COW shared blocks before updating
  the mapping. Read-only opens only parse metadata and never modify PV bytes.
  Covered by native `lvm-thin-a/b.pv` allocation, COW, persistence and
  read-only invariance tests; validated with `thin_check` and real LVM
  activation.
- md linear-array expansion topology: contiguous added member roles
  (`raid_disks` bumped by `mdadm --grow --add`, no reshape flag) concatenate
  with unequal member sizes; covered by a generated regression test. Linear
  arrays carrying an active reshape flag remain rejected (kernel linear has no
  generic reshape).
- LUKS2 active re-encryption with different keyslot passwords: multi-passphrase
  unlock (`luks:"utf8:old"+"utf8:new":(image)`, `open_luks_multi`,
  `unlock_source_multi`/`unlock_target_multi`) accumulates keyslot keys across
  passwords until every active segment is covered; single passphrases report
  which segment needs another keyslot. Native-backed
  `luks2-reencrypt-multikey-pw.img` fixture included.
- Sun VTOC completeness: fix SPARC VTOC_8 sectors-per-cylinder to multiply
  `dkl_nhead` (offset 436) by `dkl_nsect` (offset 438) instead of reading
  `dkl_obs3`; parse and expose permission flags (`V_UNMNT`, `V_RONLY`) and
  all illumos `V_*` extended tag names (system, VxVM public/private, BIOS
  boot, FreeBSD tags, unknown); report raw partition flags in `buse parts`.
  Corrected the SPARC canary fixture geometry/checksum and added flag/tag and
  geometry negative tests.
- Optional NBD TLS (`tls` feature): fixed-newstyle NBD servers can require
  `NBD_OPT_STARTTLS` and present a PEM certificate chain/key (`buse nbd
  --tls-cert --tls-key`, `NbdServer::with_tls`), rejecting plaintext export
  negotiation. The synchronous client and `nbds://host[:port]/export` backend
  (`ca=PEM`, `name=SERVER_NAME`) negotiate STARTTLS and verify the server
  certificate/hostname via rustls against system roots or a supplied CA. Test
  certificates/fixtures and CLI/client/server tests included; the default
  core remains dependency-free.
- md RAID-4/5/6 write-intent journal replay: validates ring-log metadata and
  DATA/PARITY/FLUSH payload pages with seeded CRC32C, applies payloads in
  order, recomputes parity for data-only stripes, exposes pending pages through
  an in-memory overlay on read-only opens without modifying any member or
  metadata, and on writable opens applies pending pages/parity, flushes, writes
  a new empty journal checkpoint, advances the journal tail and rewrites v1
  superblock checksums. Native `md/journal-{0,1,2,j}.img` fixtures included,
  plus flush/parity payload coverage.
- VeraCrypt hidden system volumes: recognizes hidden headers at 64 KiB that
  carry the system flag (as written for hidden OS volumes), verifies the hidden
  and volume sizes, tries both standard and boot KDF schedules for the
  SHA-256/BLAKE2s PRFs before the header flags are known, supports primary and
  `backup=` hidden headers, and allows writes to the encrypted data area.
  Native `veracrypt-hidden-system.img` fixture included.
- VMDK read-only SESPARSE extents: 64-bit grain directories and grain
  tables, 4 KiB grains, zero/unmapped/allocated grain states, parent fallback
  for unallocated grains, strict header/geometry validation and no metadata or
  journal writes (the containing disk opens read-only). Native fixture
  included.
- VHDX active log replay: validates `loge` entries (CRC32C, data sectors,
  zero ranges, log GUID), applies fixed data/zero descriptors, extends the
  file when needed, and clears the log GUID in both headers on writable
  opens. Read-only opens never modify the image and expose the same replayed
  view via an in-memory overlay. Native dirty-log fixture included.
- qcow2 embedded LUKS encryption (`crypt_method = 2`): `qcow2@key:"<key-spec>":<image>`
  unlocks the embedded LUKS header (via `atlas-luks`) and decrypts/encrypts
  qcow2 data clusters using LUKS sector transforms with physical-offset IVs;
  partial/unaligned writes, newly allocated clusters, encrypted zero-cluster
  initialization and copy-on-write re-encryption are supported. Native
  QEMU-generated `qcow2-luks.qcow2` fixture included.
- Core multipath and caching drivers: `multipath:<path>,<path>,...` fails
  reads/writes over to the next path on error (sticky active path, matching
  sizes), and `cache[@SIZE]:<member>` adds a bounded 512-byte-sector LRU read
  cache with write-through invalidation (default `16M`).
- LUKS2 active online-re-encryption: initialized and in-progress metadata with
  `in-reencryption` hotzone/multi-key segments is opened by concatenating the
  active segments in id order with each segment's own keyslot key, cipher,
  IV tweak and sector size. Segment-spanning reads/writes work, and a
  passphrase must unlock keyslots for all active segments. Native
  `luks2-reencrypt-active.img` and `luks2-reencrypt-multikey.img` fixtures
  included.
- VeraCrypt partially encrypted hidden volumes: the encrypted prefix is
  transformed and the raw plaintext tail is read/written; native
  `veracrypt-hidden-partial.img` fixture included.
- qcow2 legacy internal AES encryption (`crypt_method = 1`):
  `qcow2@key:"<key-spec>":<image>` (with the `crypto` feature) uses
  QEMU's AES-128-CBC per 512-byte sector with plain64 virtual-sector IVs,
  including encrypted zero-cluster initialization, partial-sector writes,
  unallocated writes, and read/write interoperability; native QEMU-generated
  `qcow2-aes.qcow2` fixture included.
- VHD `Max ` parent locators containing classic Mac OS alias blobs (v2/v3)
  and modern `book`/`alis` bookmark blobs; their POSIX volume and target
  paths resolve differencing parents.
- NBD client backend: `nbd://host[:port]/export` (default port 10809) opens
  a remote fixed-newstyle NBD export as a synchronous `BlockDevice`, with
  read/write/flush/trim, bounds checks, and read-only propagation; usable
  anywhere a backend spec is accepted.
- VeraCrypt extended KDFs (`kdf=blake2s|whirlpool|streebog|auto`, with
  BLAKE2s boot-schedule iterations on system volumes) and writable system and
  partially encrypted volumes (writes transform the encrypted area and leave
  the plaintext tail raw); native system fixtures for each KDF and a partial
  system fixture.
- VeraCrypt system-encrypted volumes: detects the boot-area header at 0x7c00,
  supports PBKDF2 SHA-512/SHA-256-boot/BLAKE2s-boot/Whirlpool/Streebog and the
  existing XTS ciphers/cascades, and permits writes to system/partial data
  areas that do not overlap the header.
- VeraCrypt hidden-volume write protection via `protect="<hidden key-spec>"`:
  rejects writes overlapping the hidden volume's data range while allowing
  other outer-volume writes.
- LUKS2 non-AES CBC cipher agility (Serpent, Twofish, Camellia, ARIA, SM4,
  Kuznyechik and Cast6 with plain/ESSIV IVs) including native
  `luks2-serpent-cbc.img`.
- Linux md active reshape: arrays with `reshaping` metadata and `new_offset`
  map sectors with the new geometry/offsets before `reshape_position` and the
  old geometry/offsets after it (and the reverse for backwards reshapes),
  keeping the old capacity until completion, including level changes and
  degraded reads mid-reshape. Native RAID5 3->4 reshaping fixtures included.
- qcow2 read-only internal snapshot selection via `qcow2@<name-or-id>:<image>`
  (header snapshot table lookup, active-vs-snapshot L1 tables, committed
  fixture).
- VHD `MacX` parent locator support (UTF-8 RFC 2396 `file:` URLs with
  percent-decoding) and VMDK `VMFS` extent descriptors (same flat semantics as
  `FLAT` extents).
- LVM2 thin pools and snapshots: dm-thin metadata B-trees (CRC32C-verified)
  map virtual blocks to pool data chunks, including sparse holes and shared
  copy-on-write snapshot blocks; native `lvm2` thin/snapshot PV fixtures cover
  metadata parsing and mappings (writes/allocation are covered in the latest
  thin entry above).
- LUKS2 authenticated encryption (dm-integrity): `hmac(sha1|sha256|sha512)`
  detached tags, `cmac(aes)` detached AES-CMAC tags (RFC 4493), `aead`
  AES-GCM and AES-CCM (RFC 4309, random 8-byte IV), and `poly1305` with
  `chacha20-plain64`/`chacha20-random` (RFC 7539), including tag verification
  on reads, tag regeneration on writes, and the dm-integrity
  superblock/journal/tag/data area layout. Native `hmac-sha256`,
  `aes-gcm-random`, `cmac(aes)`, `aes-ccm-random` and ChaCha20-Poly1305
  fixtures included.
- LUKS2 online re-encryption metadata: accepts `online-reencrypt*`
  requirements, ignores backup segments, selects only keyslots bound to the
  active segment, and continues to open volumes after completed re-encryption.
- LUKS2 XTS cipher agility for Serpent, Twofish, Camellia, ARIA, SM4,
  Kuznyechik and Cast6 (plus existing AES-XTS/AES-CBC and GCM).
- Native fixtures for all of the above (LUKS2 integrity/re-encryption/serpent/
  Serpent-CBC, LVM thin/snapshot PVs, md active reshape, VeraCrypt system,
  partial and extended-KDF volumes).

- Public `buse iscsi <backend> [--listen ADDR] [--target IQN] [--log-file PATH]
  [--read-only] [--quiet]` command (requires the `iscsi` feature), exposing any
  backend as an iSCSI target like `buse nbd`. Windows `attach` now uses this
  command (with `--quiet`) as its detached helper; the old hidden
  `__iscsi-serve` command was removed. Default/target IQNs use the `buse`
  namespace (`iqn.2026-12.buse:...`).

### Documentation
- Added an optional macOS iSCSI platform test (`macos_iscsi_iscsikit_roundtrip`)
  that drives `buse iscsi` through iSCSIKit when the signed dext and
  `iscsikitd` are available and skips cleanly otherwise.
- Cleaned up test harness naming and CI mechanisms: renamed the Linux VM
  harness to `scripts/vm-test-linux-platform.sh` (ublk + open-iscsi), Windows
  attach tests now exercise the public `buse iscsi` helper through `MSiSCSI`,
  and added Linux `open-iscsi` platform coverage alongside the portable iSCSI
  client integration test.
- Documented Apple Virtualization.framework guest NBD storage
  (`VZNetworkBlockDeviceStorageDeviceAttachment`, macOS 14+), which consumes
  `buse nbd` exports as virtio-blk disks inside VMs, and clarified that it is
  guest-only while macOS host attach remains DiskImages on a raw/sparse file.
- Clarified frontend scope: `buse attach` stays file-based on macOS while
  arbitrary topologies use `buse iscsi`/`buse nbd` with an available
  initiator; Linux live attach uses the `ublk` CLI plus buse's NBD server;
  Windows uses the public `buse iscsi --quiet` helper plus built-in
  `MSiSCSI`. `libublksrv` direct linkage is not a feature gap—it would only
  replace the external `ublk` tool and NBD hop. Creating container formats
  beyond raw/fixed VHD is explicitly out of scope (use `qemu-img` or rewrite
  an existing backend).

### Changed
- `buse --version` now prints the version line followed by `features: ...`
  (`none` for the bare core); generated docs keep the version line only.
- `make docs` / `scripts/gen-docs.sh` build with `--features crypto,iscsi,tls`
  so the CLI reference reflects standard packages.
- Standard release builds (including the FreeBSD and NetBSD packages) and
  `make build` use `--features crypto,iscsi,tls`.

## [0.10.0] - 2026-12-23

### Added
- Linux LVM2 RAID5 and RAID6 logical volumes (`type = "raid5"`/`"raid6"`):
  maps `rimage_*` members with LVM's default left-symmetric/rotating-zero-
  restart layouts, degraded-style parity reconstruction on reads and parity
  updates on writes; native `lvm2` fixtures included.
- BitLocker clear-key volumes (unlock without a password), startup-key
  volumes (32-byte external key or `.bek` file bytes), and the Elephant
  diffuser encryption methods (`0x8000`/`0x8001`, 512-byte and 4096-byte
  sectors), with native synthetic fixtures.
- VeraCrypt backup-header selection (`backup=primary|backup|auto`,
  alias `headers=`), including hidden backup headers at the end of containers.
- md clustered-array metadata is accepted for single-host access; arrays with
  write-intent journal metadata are assembled from their data members (the
  journal member is skipped; journal replay is not implemented).
- VeraCrypt unlocker options (`veracrypt[@options]:"<key-spec>":(<image>)`):
  any PIM (`pim=`), Argon2id (`kdf=argon2` or `kdf=auto`), keyfiles
  (`keyfile=`, repeatable; files or directories), hidden-volume selection
  (`hidden=auto|normal|hidden`), and all VeraCrypt XTS cipher cascades.
- Native cryptsetup-validated VeraCrypt fixtures for PIM, keyfiles, hidden
  volumes and cascades, plus an Argon2id fixture.

## [0.9.0] - 2026-12-23

### Added
- Linux LVM2 RAID1 logical volumes (`type = "raid1"`): maps `rimage_*`
  data images with read failover and writes to every image; native LVM RAID1
  PV fixtures included.
- qcow2 images using any `refcount_order` from 1 to 63 (1-bit through
  64-bit big-endian refcount entries).
- VMDK text descriptors with `FLAT`, `ZERO` and `SPARSE` extents, covering
  monolithicFlat, twoGbMaxExtentFlat and twoGbMaxExtentSparse images, plus
  VMDK descriptor auto-detection.
- VHD differencing disks: `W2ru`/`W2ku` parent locator and parent-name
  resolution, parent fallback for unallocated blocks/sectors, and writes that
  allocate blocks seeded from the parent.
- VHDX partial blocks (BAT state 7) read through their chunk sector bitmap
  (LSB-first) and materialized on write; VHDX differencing disks resolved via
  the parent locator metadata item with parent inheritance and writes.
- qcow2 deflate-compressed cluster reads and copy-on-write replacement,
  internal-snapshot-preserving active-image writes, and external data files.
- VMDK stream-optimized deflate-compressed images (read-only, marker and
  footer-based grain directories) and differencing disks with
  `parentFileNameHint` inheritance.
- md RAID-10 far-sets layouts (superblock far-sets modes 1 and 2): members are
  grouped into far sets with the kernel's set-rotation mapping.

## [0.8.0] - 2026-12-23

### Added
- Linux md RAID-10 arrays (near, far and offset layouts) and degraded
  assembly for RAID-1, RAID-4, RAID-5, RAID-6 and RAID-10: missing members
  are reconstructed from mirrors/parity on reads, and degraded writes update
  the surviving copies and parity. Linear and RAID-0 still require every
  member; reshape/journal/cluster metadata and RAID-10 far-sets mode 1 remain
  rejected.
- Linux LVM2 mirrored logical volumes (`type = "mirror"`): maps mirror
  images (`_mimage_*` linear/striped sub-LVs) with read failover across images
  and writes to every image; native mirror PV fixtures included. Thin,
  snapshot and RAID LVs remain rejected.
- Native md RAID-10 canary fixtures generated with `mdadm` in a Linux guest
  (`tests/fixtures/md/r10-*.img`), covering near, far and offset layouts with
  full and degraded assembly.
- VeraCrypt standard-volume unlocker (`veracrypt:"KEY-SPEC":(image)`, alias
  `truecrypt`): PBKDF2-HMAC-SHA512/SHA256 (PIM 0) and single 256-bit XTS
  ciphers (AES, Serpent, Twofish, Camellia, Kuznyechik), with read/write
  support and a native cryptsetup-validated fixture. Hidden/system volumes,
  keyfiles, nonzero PIM, Argon2id and cascades are rejected clearly.

### Changed
- Scope clarification: filesystem parsing, mounting, and filesystem-level
  encryption (including APFS-native encryption and FileVault on APFS) are
  explicitly out of scope; buse remains a block/volume layer and relies on the
  OS to mount filesystems.

## [0.7.0] - 2026-12-23

### Added
- Linux LVM2 striped logical volumes (`type = "striped"`, `stripe_count >= 1`):
  per-stripe chunk rotation using `stripe_size`, including striped segments
  spanning multiple physical volumes. Mirrored/thin/snapshot/RAID LVs remain
  rejected with clear errors.
- Native LVM2 striped PV canary fixtures generated with real LVM2 tools
  (`tests/fixtures/partitions/lvm-striped-*.pv`) and covered by
  `tests/partition_canaries.rs`.

### Fixed
- LVM2 metadata area headers now accept the real LVM2 magic
  (` LVM2 x[5A%r0N*>`); synthetic fixtures were corrected to match.

## [0.6.0] - 2026-12-22

### Added
- BSD disklabel (`disklabel@N:(disk)`), DragonFly BSD disklabel64
  (`disklabel64@N:(disk)`, CRC32-verified 64-bit byte offsets) and Sun VTOC
  (`vtoc@N:(disk)`) partition-table parsers with `buse parts` auto-detection
  and slicing. Sun VTOC supports both the SPARC VTOC_8 layout (sector 0,
  8 slices, cylinder offsets) and the x86/illumos VTOC_16 layout (sector 1,
  little-endian, 16 slices, sector offsets).
- Golden partition-table canary fixtures and `tests/partition_canaries.rs`,
  including native images generated by FreeBSD's `gpart`, OpenIndiana's
  `fmthard`, and DragonFly BSD's `disklabel64` inside QEMU
  (`scripts/vm-canary-freebsd.sh`, `scripts/vm-canary-openindiana.sh`,
  `scripts/vm-canary-dragonfly.sh`).
- Linux LVM2 linear logical volume driver (`lvm@VG/LV:(pv1),(pv2),...`):
  parses PV labels, PV headers and MDA metadata, maps linear segments across
  one or more physical volumes, and rejects striped/mirrored/thin/snapshot LVs
  with clear errors.
- Nested `enc` cascade regression test and documentation; removed the stale
  "cascades not implemented" limitation.

## [0.5.0] - 2026-12-22

### Added
- Windows iSCSI attach frontend behind the optional `iscsi` feature: any
  `BlockDevice` spec (RAID, md, encrypted volumes, composed drivers, raw
  images, `mem:`) can be attached as a real `\\.\PhysicalDriveN` using a
  detached local `buse __iscsi-serve` helper and Windows' built-in iSCSI
  Initiator, while VHD/VHDX files keep using the Virtual Disk API. `detach`
  accepts the backend spec, iSCSI target IQN, or physical drive path. Vendored
  `iscsi-target` 1.0.0 with Windows initiator compatibility fixes. The
  standard release packages include the `iscsi` feature; attach requires an
  Administrator prompt and the `MSiSCSI` iSCSI Initiator service, and reports
  a clear error when that service is unavailable.

### Fixed
- Windows iSCSI attach explicitly sets the disk's read-only state for both
  read-write and read-only attachments, clearing a stale per-disk read-only
  flag left by an earlier read-only attach on the same disk number.

## [0.4.0] - 2026-12-22

### Added
- Linux md RAID volume driver (`md:m,m,...`): parses 0.90 and 1.x
  superblocks, assembles linear/RAID-0/1/4/5/6 arrays from a full member set,
  and updates parity in place for writes.
- Encrypted volume drivers behind the optional `crypto` feature:
  `luks:"KEY-SPEC":(image)` for LUKS1/LUKS2, `bitlocker:"KEY-SPEC":(image)`
  for BitLocker password/recovery-password volumes, and
  `filevault:"KEY-SPEC":(image)` (alias `corestorage`) for Apple
  CoreStorage/FileVault 2. Unlocked volumes expose a normal `BlockDevice` and
  work with `info`, `parts`, `nbd`, and `attach`; writes re-encrypt through the
  volume layer with read-only fallback when the format refuses writes.
- Tests for md assembly/parity and encrypted-volume unlock using committed
  fixtures (`tests/md.rs`, `tests/volume_unlock.rs`, `tests/fixtures/`), plus
  parser fuzz-smoke seeds for the new volume formats.

### Changed
- Reorganized documentation around quick start, task recipes, and clear
  command/option tables: simplified `README.md`, streamlined
  `docs/USER_GUIDE.md` with updated architecture and frontend diagrams, and
  moved detailed capability limits, driver internals, CI notes, and credits
  into `docs/DEVELOP.md`.

## [0.3.0] - 2026-12-22

### Added
- qcow2 backing-file chains: relative backing paths are resolved from the
  image directory, inherited data is readable through up to 8 levels, and
  writes are copy-on-write into the overlay without modifying the backing file.
- Parser fuzzing baseline: standalone `fuzz/` cargo-fuzz project with
  `backend_spec`, `partition_tables` and `formats` targets, deterministic
  malformed-input smoke test in `tests/fuzz_smoke.rs`, and scheduled `Fuzz`
  GitHub workflow.
- Generated CLI reference at `docs/CLI.md` via `scripts/gen-docs.sh` and
  `make docs`; `make docs-check` verifies committed output.
- User guide (`docs/USER_GUIDE.md`), contributor guide (`docs/DEVELOP.md`),
  `Makefile` targets for build/test/lint/docs/fuzzing, and `CHANGELOG.md`.
- Integration test covering `--version`, `--help`, `create`, `make-vhd` and
  `info` CLI flows.

### Changed
- Hardened VMDK/VHDX header parsing and allocation bounds against malformed or
  hostile images (descriptor/region/BAT size limits, checked arithmetic).
- Added `BlockDevice::path()` so container formats can resolve relative parent
  paths from file-backed leaves.
- Documentation now includes a “Reality check: what exists today” table that is
  the source of truth for implemented versus rejected/planned capabilities.

### Fixed
- qcow2 COW writes on a backing overlay now seed the new cluster from the
  virtual cluster's backing data rather than from a physical cluster offset.

## [0.2.1] - 2026-12-22

### Changed
- Documentation cleanup, Mermaid architecture/layer diagrams, and corrected CI
  runner/test documentation.

## [0.2.0] - 2026-12-22

### Added
- Cipher registry and generic RustCrypto-backed sector encryption: AES-XTS
  (128/256), (X)ChaCha20, SM4, Camellia, ARIA, Kuznyechik, BelT, GIFT-128,
  Serpent, Twofish, CAST6 and RC6 with key-spec URI schemes and aliases.
- Volume parsing/slicing drivers: GPT, MBR + extended EBR logical partitions,
  Apple Partition Map, arbitrary `slice`, and `buse parts`.
- Container image backends: fixed/dynamic VHD, basic dynamic VHDX, uncompressed
  qcow2 v2/v3 with refcounts/COW, and VMware sparse VMDK.
- `BlockDevice::resize()` for growable stores and format block allocation.
- `tests/volumes.rs`, `tests/formats.rs`, expanded cipher/CLI tests.

## [0.1.2] - 2026-12-22

### Added
- Optional `crypto` feature with AES-XTS `enc` driver (aes-256-xts /
  aes-128-xts), partial-sector RMW, read-only propagation and key
  specifications (`hex:`, `base64:`, `env:`, `file:`, `utf8:`, auto-detect).

## [0.1.1] - 2026-12-21

### Added
- Cross-platform userspace block device framework: `BlockDevice`, file/memory
  backends, NBD server, Linux ublk frontend, macOS DiskImages frontend, Windows
  Virtual Disk API frontend, RAID/escrow drivers and nested backend specs.

## [0.1.0] - 2026-12-21

### Added
- Initial project scaffolding, fixed-VHD helpers and release/CI packaging
  matrix including legacy rust9x Windows targets.

[Unreleased]: https://github.com/guilt/buse/compare/v0.15.1...HEAD
[0.15.1]: https://github.com/guilt/buse/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/guilt/buse/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/guilt/buse/compare/v0.13.1...v0.14.0
[0.13.1]: https://github.com/guilt/buse/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/guilt/buse/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/guilt/buse/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/guilt/buse/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/guilt/buse/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/guilt/buse/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/guilt/buse/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/guilt/buse/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/guilt/buse/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/guilt/buse/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/guilt/buse/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/guilt/buse/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/guilt/buse/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/guilt/buse/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/guilt/buse/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/guilt/buse/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/guilt/buse/releases/tag/v0.1.0
