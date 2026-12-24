# Embedding buse in Rust

`buse` is both a CLI and a library. The same composable `BlockDevice` layers
that back `buse info`, `buse parts`, `buse nbd` and `buse attach` are available
to Rust programs without shelling out.

- [User guide](USER_GUIDE.md) — CLI workflows, backend grammar, platform setup
- [Developing](DEVELOP.md) — architecture, supported limits, tests, release process
- [Project overview](../README.md)

## Add the dependency

The default crate is dependency-free and contains the portable core: backends,
partition parsers, image formats, drivers, NBD server/client, and platform
attach helpers. Optional capabilities are feature-gated:

```toml
[dependencies]
# Core only (no external crates). The crates.io package is buse-rs; its
# library target is named buse, so Rust code still uses `use buse::...`.
buse-rs = "0.15"

# Or enable the standard feature set:
# buse-rs = { version = "0.15", features = ["crypto", "iscsi", "tls"] }
```

Install the CLI with `cargo install buse-rs --features crypto,iscsi,tls`; the
installed executable is `buse`.

| Feature | Adds |
|---|---|
| `crypto` | `enc@`/`aead@`/`split@`/`vault@` drivers, key specs, volume unlockers, RustCrypto cipher crates |
| `iscsi` | portable iSCSI target (`buse::iscsi`) and Windows attach support |
| `tls` | NBD STARTTLS/mTLS server and `nbds://` client support via rustls |

Features are additive; `crypto` does not require `iscsi` or `tls`. See
[Dependencies and licenses](DEPENDENCIES.md) for every direct and transitive
crate, resolved version, purpose and license per feature.

## Open a backend spec

Use `buse::open` to parse the same spec grammar as the CLI and get an
`Arc<dyn BlockDevice>`:

```rust
use buse::BlockDevice;

fn main() -> buse::Result<()> {
    // Inspect a RAM disk read-only.
    let dev = buse::open("mem:64K", true)?;
    assert_eq!(dev.size(), 64 * 1024);
    assert!(dev.read_only());

    let mut sector = [0u8; 512];
    dev.read_at(0, &mut sector)?;

    // Writable access must be explicit.
    let rw = buse::open("raid1:mem:64K,mem:64K", false)?;
    rw.write_at(0, b"hello")?;
    rw.flush()?;
    Ok(())
}
```

`read_only = true` propagates through every layer: file backends open
read/write handles only when writable, container formats overlay dirty logs or
replayed metadata in memory instead of writing, and writes return
`Error::ReadOnly`. Prefer `true` for inspection; pass `false` only when the
caller intends to modify the backing store.

The underlying API is equally small:

```rust
let spec = buse::BackendSpec::parse("gpt@1:(qcow2:vm.qcow2)")?;
let partition = spec.open(true)?;
println!("partition 1: {} bytes", partition.size());
```

`BackendSpec::parse` and `Display` round-trip canonical specs; nested
topologies use parentheses (`raid0:(raid1:...),(raid1:...)`).

## The `BlockDevice` trait

All layers implement `buse::BlockDevice` (`Send + Sync`, so `Arc<dyn
BlockDevice>` can be shared across threads, e.g. by the NBD server):

| Method | Meaning |
|---|---|
| `size() -> u64` | Logical size in bytes |
| `block_size() -> u32` | Preferred logical block size (default 512) |
| `read_only() -> bool` | Whether writes are rejected |
| `read_at(offset, buf)` / `write_at(offset, buf)` | Read/write exactly `buf.len()` bytes; arbitrary offsets and lengths are bounds-checked |
| `flush()` | Flush buffered writes to stable storage |
| `discard(offset, len)` | Advisory trim (default no-op) |
| `resize(new_size)` | Growable stores only (raw files, memory) |
| `path() -> Option<&Path>` | Underlying raw image path, for formats that resolve relative backing files |
| `initialize()` | Initialize driver-owned metadata/authenticated records (`buse init`) |
| `add_key_slot` / `remove_key_slot` / `sign_header` / `verify_signature` / `vault_header` | Native `vault@` management hooks (default `Error::Unsupported`) |

Errors use `buse::Error`:

| Variant | Typical cause |
|---|---|
| `Error::Io(io::Error)` | OS/file/socket failure |
| `Error::InvalidArgument(String)` | Bad spec, out-of-range I/O, malformed metadata, authentication failure |
| `Error::Unsupported(String)` | Build lacks a feature (e.g. `crypto`/`tls`/`iscsi`), or platform cannot attach that backend |
| `Error::ReadOnly` | Write/discard/resize on a read-only device |
| `Error::Protocol(String)` | NBD wire-level failure |

```rust
match buse::open("file:disk.img", true)?.write_at(0, b"x") {
    Err(buse::Error::ReadOnly) => println!("as expected, read-only"),
    other => other?,
}
```

## Compose layers programmatically

Driver types are public (`Raid0`, `Raid1`, `Raid4`, `Raid5`, `RaidZ`, `Escrow`,
`Multipath`, `Cache`; with `crypto`: `Enc`, `Aead`, `Split`, `Vault`). They
take `Arc<dyn BlockDevice>` members, so you can mix CLI-style specs and
constructed devices:

```rust
use buse::backends::MemoryBackend;
use buse::{BlockDevice, Escrow, Raid1};
use std::sync::Arc;

fn main() -> buse::Result<()> {
    let a: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(64 * 1024, false)?);
    let b: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(64 * 1024, false)?);
    let mirror = Raid1::with_quorum(vec![a, b], 2)?; // explicit write quorum
    mirror.write_at(0, b"data")?;
    mirror.flush()?;

    // Escrow defaults to a strict majority; repair reconciles divergent copies.
    let escrow = Escrow::new(vec![
        Arc::new(MemoryBackend::new(4096, false)?) as Arc<dyn BlockDevice>,
        Arc::new(MemoryBackend::new(4096, false)?) as Arc<dyn BlockDevice>,
        Arc::new(MemoryBackend::new(4096, false)?) as Arc<dyn BlockDevice>,
    ])?;
    escrow.write_at(0, b"vote")?;
    escrow.repair()?;
    Ok(())
}
```

Notes on safety and repair:

- `raid1` defaults to all-member write quorum and `escrow` to strict majority;
  use `with_quorum` only when degraded writes are intentional. Failed partial
  writes report the failed member indices; `Raid1::repair_from(source)` copies
  a healthy member to the others and `Escrow::repair()` majority-rewrites all.
- `Split::repair()` (crypto) restores missing/stale share slots from any
  threshold of valid shares; its per-chunk generation slots preserve the
  previous generation during a failed write.
- `Aead::initialize()` (crypto) writes authenticated zero records for a blank
  AEAD backing store; `buse::open("aead@...", false)` + `initialize()` is what
  `buse init` runs.
- For `vault@`, `add_key_slot(kind, key)` / `remove_key_slot()` /
  `sign_header(key)` / `verify_signature(key)` / `vault_header()` mirror the
  `buse vault` subcommands. Slot and signature edits go through the opened
  vault's device handle.

Inspect the registries to discover supported ciphers at runtime:

```rust
for info in buse::ciphers::CIPHERS {
    println!("{} ({} bytes, {}, audit: {})", info.name, info.key_len, info.mode.as_str(), info.audit.as_str());
}
for info in buse::aead::AEAD_CIPHERS {
    println!("{} ({} bytes, AEAD)", info.name, info.key_len);
}
```

`CIPHERS` and `AEAD_CIPHERS` are always present; whether an implementation is
compiled in is `cfg!(feature = "crypto")` (the CLI reports the same in `buse
ciphers` and `buse features`).

## Serve over NBD

The NBD server is part of the core. `NbdListener` accepts TCP or Unix sockets
(Unix only) and `NbdServer::serve` runs until the listener fails or the process
exits, spawning a thread per client:

```rust
use std::sync::Arc;
use buse::{BlockDevice, NbdListener, NbdServer};

fn main() -> buse::Result<()> {
    let dev: Arc<dyn BlockDevice> = buse::open("mem:64M", false)?;
    let server = NbdServer::new(dev, "data", false);
    let listener = NbdListener::tcp("127.0.0.1:10809")?;
    println!("serving on {}", listener.local_addr()?);
    server.serve(listener)
}
```

With `--features tls`, require STARTTLS (and optionally client certificates):

```rust
#[cfg(feature = "tls")]
fn run() -> buse::Result<()> {
    let server = NbdServer::new(buse::open("file:disk.img", false)?, "data", false)
        .with_tls("server.pem", "server.key")?;
    // .with_mtls("server.pem", "server.key", "client-ca.pem")? for mutual TLS
    let listener = NbdListener::tcp("127.0.0.1:10809")?;
    server.serve(listener)
}
```

The client side is `NbdClient::connect(host, port, export, read_only)` or
`NbdClient::connect_tls` / `connect_mtls` under `tls`; or simply use the
`nbds://host[:port]/export?ca=PEM&name=NAME&cert=PEM&key=PEM` spec with
`buse::open`.

## Attach to the OS

`buse::platform::attach(&spec, read_only, export)` and `detach(target)` map to
`buse attach`/`buse detach`. macOS, BSD, illumos and Solaris attach helpers take
a file-backed `BackendSpec`; Linux starts an in-process NBD server for `ublk`;
Windows uses the Virtual Disk API or the `iscsi` feature. For library callers
that want a portable interface independent of host privileges, prefer
`NbdServer::serve` or reading/writing the `BlockDevice` directly.

## Examples and tests

Runnable examples live in `examples/`:

```sh
cargo run --example embed -- mem:64K
cargo run --example embed -- 'raid5@4K:mem:64K,mem:64K,mem:64K'
cargo run --example nbd_serve -- 'raid1:mem:64K,mem:64K' 127.0.0.1:10809 data
cargo run --features crypto --example embed -- 'vault@aes-256-gcm:pass:"utf8:pw":(file:vault.img)'
```

Custom driver examples implement [`BlockDevice`](#the-blockdevice-trait)
directly and show how to compose or serve them:

```sh
cargo run --example byte_sequence
cargo run --example chaos -- mem:1M --seed 7 --read-fail 25 --corrupt 15
cargo run --example data_loss -- mem:64K --drop-write 25 --torn-write 25 --zero-read 20
cargo run --example s3_block
cargo run --example s3_block -- server 127.0.0.1:9000
cargo run --example s3_block -- client http://127.0.0.1:9000 buse 64K
cargo run --features crypto --example secure_vm
```

| Example | Demonstrates |
|---|---|
| `examples/byte_sequence.rs` | Read-only `ByteSequenceDevice` of size `u64::MAX` whose bytes are a pure function of the absolute offset |
| `examples/chaos.rs` | `ChaosDevice` wrapper with seeded read/write/flush/discard errors, read corruption, artificial latency and metrics |
| `examples/data_loss.rs` | `DataLossDevice` wrapper with dropped writes, torn writes and zeroed reads plus loss metrics |
| `examples/s3_block.rs` | `S3BlockDevice` HTTP client driver over fixed-size path-style objects, plus a minimal in-memory `S3Server` for demos/tests |
| `examples/secure_vm.rs` (`crypto`) | Creates byte-split 2-of-3 `split@` VM disks, audits each share for absence of plaintext, verifies two-share recovery, imports raw/cloud images and serves the reconstructed disk over NBD for QEMU/VMs |

The public surface is exercised by `tests/library.rs` (default features) and
by the driver/format suites listed in [DEVELOP.md](DEVELOP.md#tests). The
example drivers also carry unit tests; run them with
`cargo test --all-features --examples`. See `cargo doc --no-deps --all-features
--open` for API rustdoc.
