# buse fuzz targets

Fuzz harnesses live in a standalone Cargo project so they add no dependencies
to the main build. They use [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz)
and `libfuzzer-sys`.

Targets:

- `backend_spec` — nested backend spec grammar and key-spec parser
- `partition_tables` — GPT, MBR, APM parsers and auto-probe
- `formats` — VHD, VHDX, qcow2 and VMDK image backends

Run from the repository root:

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run backend_spec
cargo +nightly fuzz run partition_tables
cargo +nightly fuzz run formats
```

Deterministic smoke coverage for the same parsers runs in the normal test suite
(`tests/fuzz_smoke.rs`) and on every CI run. The scheduled `Fuzz` workflow runs
short libFuzzer passes for each target.
