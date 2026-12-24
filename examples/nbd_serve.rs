//! Serve any backend spec over NBD from a Rust program.
//!
//! Run with:
//!
//! ```sh
//! cargo run --example nbd_serve -- 'raid5@4K:mem:64K,mem:64K,mem:64K' \
//!     127.0.0.1:10809 array
//! cargo run --example nbd_serve -- file:disk.img 127.0.0.1:10809 data --read-only
//! ```
//!
//! Arguments: `[spec] [listen-addr] [export] [--read-only]` and default to
//! `mem:64M`, `127.0.0.1:10809`, and `buse`.

use buse::{NbdListener, NbdServer};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let spec = args.next().unwrap_or_else(|| "mem:64M".to_string());
    let addr = args.next().unwrap_or_else(|| "127.0.0.1:10809".to_string());
    let export = args.next().unwrap_or_else(|| "buse".to_string());
    let read_only = args.next().as_deref() == Some("--read-only");
    match run(&spec, &addr, &export, read_only) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("buse: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(spec: &str, addr: &str, export: &str, read_only: bool) -> buse::Result<()> {
    let dev = buse::open(spec, read_only)?;
    let server = NbdServer::new(dev, export.to_string(), read_only);
    let listener = NbdListener::tcp(addr)?;
    println!(
        "serving {spec} as NBD export '{export}' on {}",
        listener.local_addr()?
    );
    server.serve(listener)
}
