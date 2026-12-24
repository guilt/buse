//! Embed buse in a Rust program and inspect any backend spec.
//!
//! Run with:
//!
//! ```sh
//! cargo run --example embed -- mem:64K
//! cargo run --example embed -- 'raid5@4K:mem:64K,mem:64K,mem:64K'
//! cargo run --example embed -- file:disk.img
//! ```
//!
//! The example always opens read-only; swap `true` for `false` in your own
//! code (and call `write_at`/`flush`) when you intend to modify the device.

use std::process::ExitCode;

fn main() -> ExitCode {
    let spec = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "mem:64K".to_string());
    match run(&spec) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("buse: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(spec: &str) -> buse::Result<()> {
    let dev = buse::open(spec, true)?;
    println!(
        "backend: {spec}\nsize: {} bytes\nblock_size: {}\nread_only: {}",
        dev.size(),
        dev.block_size(),
        dev.read_only()
    );
    let len = dev.size().min(64) as usize;
    if len > 0 {
        let mut buf = vec![0u8; len];
        dev.read_at(0, &mut buf)?;
        print!("first {len} bytes:");
        for byte in buf {
            print!(" {byte:02x}");
        }
        println!();
    }
    Ok(())
}
