# Developing buse

This guide covers building, testing, fuzzing, documentation generation,
architecture invariants and the release workflow.

## Quick commands

```sh
make build          # release binary with crypto feature
make test           # default feature tests
make test-all       # tests with all features (crypto)
make check          # fmt-check + clippy + test + test-all + docs-check
make docs           # regenerate docs/CLI.md from the binary
make docs-check     # verify docs/CLI.md is current
make fuzz-smoke     # deterministic malformed-input smoke test
make fuzz-build     # check standalone cargo-fuzz targets
```

Raw cargo equivalents:

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --release --locked
cargo test --release --locked --features crypto
```

## Repository layout

| Path | Responsibility |
|---|---|
| `src/block.rs` | `BlockDevice` trait (`read_at`/`write_at`/`flush`/`discard`/`resize`/`path`), bounds checks, sector size |
| `src/backends.rs` | `FileBackend`, `MemoryBackend`, `BackendSpec` parser and nested topology grammar |
| `src/keys.rs` | `KeySpec` schemes and lazy resolution (`hex:`, `base64:`, `env:`, `file:`, `utf8:`, auto) |
| `src/ciphers.rs` | cipher registry metadata + RustCrypto XTS/stream builders behind `crypto` |
| `src/drivers/` | RAID-0/1/4/5/RAID-Z, escrow and `enc` `BlockDevice` transforms |
| `src/volumes/` | partition-table parsers (GPT, MBR, APM) and `SliceDevice` |
| `src/formats/` | container backends (VHD, VHDX, qcow2, VMDK) and format auto-detection |
| `src/nbd.rs` | fixed-newstyle NBD server (TCP + Unix) |
| `src/platform/` | Linux ublk, macOS DiskImages, Windows VirtualDisk frontends |
| `src/main.rs` | CLI command dispatch and built-in usage |
| `tests/` | unit-style driver/parser tests and CLI integration tests |
| `fuzz/` | standalone cargo-fuzz project (does not affect root dependency graph) |
| `docs/` | committed user guide and generated CLI reference |
| `scripts/` | docs generator, Linux QEMU test runner, Windows legacy smoke script |

### Layering invariant

Everything is a `BlockDevice`; layers compose in any order:

```mermaid
flowchart BT
    A["byte sources<br/>file: / mem:"] --> B["image formats<br/>vhd / vhdx / qcow2 / vmdk"]
    B --> C["transforms<br/>enc / RAID / escrow"]
    C --> D["volume parsers<br/>gpt / mbr / apm / slice"]
    D --> E["filesystem / application"]
```

Do not leak format/partition/encryption logic into another layer. New
capabilities should be one of:

1. a byte source (`BackendSpec::File` / `Memory`),
2. an image format backend (`src/formats/`, implements `BlockDevice`),
3. a transform driver (`src/drivers/`, implements `BlockDevice`),
4. a volume parser/slicer (`src/volumes/`, produces `BlockDevice` slices),
5. a registry entry in `src/ciphers.rs` for a new cipher.

## Adding a cipher

1. Add the optional RustCrypto crate/feature in `Cargo.toml` under `crypto`.
2. Add a `CipherInfo` row in `src/ciphers.rs` with canonical name, aliases,
   key length, mode, audit status and hardware support.
3. Add the constructor arm in `ciphers::build` using generic `make_xts::<T>`
   for 128-bit block ciphers or a custom `SectorCipher` for stream modes.
4. Add the name to the registry test and update docs/`buse ciphers` snapshot
   via `make docs`.
5. Run `cargo test --features crypto --test crypto --test keys --test fuzz_smoke`.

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

- Hand-written: `README.md`, `docs/USER_GUIDE.md`, `develop.md`, `CHANGELOG.md`.
- Generated: `docs/CLI.md` from `buse --help` and `buse ciphers` via
  `scripts/gen-docs.sh`. Do not hand-edit `docs/CLI.md`; run `make docs`.
- `make docs-check` (also in CI lint) fails if generated docs are stale.
- Use Mermaid diagrams (not ASCII art) for architecture/layer diagrams.
- Keep the README “Reality check: what exists today” table accurate whenever
  a limitation is removed or a new format/parser is added.

## Tests

| Suite | Scope |
|---|---|
| `tests/drivers.rs` | RAID/escrow topology, parity, degraded I/O, nested grammar |
| `tests/integration.rs` | NBD protocol, file/memory backends, VHD helpers, CLI create/make-vhd/info/version/help |
| `tests/keys.rs` | key-spec schemes, enc grammar/Display/errors, cipher aliases |
| `tests/crypto.rs` (`crypto`) | all registered ciphers round-trip, RMW, read-only, env keys, CLI info/ciphers |
| `tests/volumes.rs` | GPT/MBR/APM parsing, slicing, `buse parts` |
| `tests/formats.rs` | fixed VHD; qemu-generated qcow2/VMDK/VHD/VHDX, qcow2 backing COW, layering, `qemu-img check` |
| `tests/fuzz_smoke.rs` | deterministic malformed-input parser/spec robustness |
| `tests/platform_*.rs` | real OS attach/detach/I/O (macOS runs automatically; Linux/Windows elevated/ignored) |

Platform tests require their native environment (Linux `ublk` + root, Windows
Administrator + `virtdisk.dll`). CI runs them on the corresponding runners.

## CI

- `.github/workflows/ci.yml`: lint (fmt, clippy, docs-check, default+crypto
  tests), standard runner matrix (Linux/macOS/Windows), crypto feature jobs,
  real ublk jobs on Ubuntu 24.04/26.04 x64+arm64, Windows virtdisk tests, and
  rust9x legacy Vista+ builds/tests.
- `.github/workflows/fuzz.yml`: scheduled/manual short libFuzzer passes.
- `.github/workflows/release.yml`: triggered by `v*.*.*` tags; runs tests,
  builds release archives (crypto feature on standard targets, zero-dep core
  for rust9x), writes `checksums.txt`, publishes GitHub Release.

## Release checklist

1. Update `Cargo.toml` / `Cargo.lock` version and `CHANGELOG.md`.
2. Run `make check`, `cargo test --all-features` and, where available,
   `cargo test --test formats` with `qemu-img` installed.
3. Regenerate docs: `make docs`.
4. Commit with a clean message, tag `vX.Y.Z`, and push `main` + tag.
5. Watch CI and the Release workflow; fix failures with follow-up commits
   squash/amend if needed, then ensure the tag points at the green commit.
6. Verify the GitHub Release assets and `checksums.txt`.

Note: rust9x Windows packages intentionally omit the `crypto` feature; keep
the default core build free of external crate dependencies.
