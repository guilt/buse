# Changelog

All notable changes to `buse` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and releases use
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- Reorganized documentation around quick start, task recipes, and clear
  command/option tables: simplified `README.md`, streamlined
  `docs/USER_GUIDE.md` with updated architecture and frontend diagrams, and
  moved detailed capability limits, driver internals, CI notes, and credits
  into `develop.md`.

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
- User guide (`docs/USER_GUIDE.md`), contributor guide (`develop.md`),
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

[Unreleased]: https://github.com/guilt/buse/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/guilt/buse/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/guilt/buse/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/guilt/buse/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/guilt/buse/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/guilt/buse/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/guilt/buse/releases/tag/v0.1.0
