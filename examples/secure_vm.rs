//! Byte-split "secure VM" disk example.
//!
//! This example stores a VM disk image as per-512-byte-chunk, per-byte Shamir
//! shares (`split@2` over three backing files). Any single share file is
//! indistinguishable from random bytes and contains no plaintext, while any
//! two shares reconstruct the disk. The reconstructed device is served over
//! NBD so QEMU (or any NBD-capable VMM) can run a VM on it without ever
//! writing plaintext data to any individual datacenter disk/RAID array.
//!
//! The example requires the `crypto` feature for its Shamir sharing and OS
//! randomness:
//!
//! ```sh
//! cargo run --locked --features crypto --example secure_vm
//! cargo run --locked --features crypto --example secure_vm -- \
//!     create 64M share1.img share2.img share3.img
//! cargo run --locked --features crypto --example secure_vm -- \
//!     serve 127.0.0.1:10809 secure-vm share1.img share2.img share3.img
//! ```
//!
//! Then point QEMU at the running NBD export:
//!
//! ```sh
//! qemu-system-x86_64 \
//!   -drive file=nbd://127.0.0.1:10809/secure-vm,format=raw,if=virtio \
//!   -cdrom installer.iso -boot d
//! ```
//!
//! `import <raw-image> <share1> <share2> <share3>` initializes shares from an
//! existing raw/cloud disk image. The share files can live on separate hosts
//! or storage arrays; treating any one of them as a raw disk reveals no valid
//! filesystem or VM data. No plaintext is logged by the example.

use std::process::ExitCode;

#[cfg(feature = "crypto")]
mod app {
    use buse::backends::{parse_size, FileBackend};
    use buse::drivers::Split;
    use buse::{BlockDevice, Error, NbdListener, NbdServer, Result};
    use std::fs::File;
    use std::io::{self, Read};
    use std::process::ExitCode;
    use std::sync::Arc;

    const SHARES: usize = 3;
    const THRESHOLD: usize = 2;
    const HEADER_BYTES: u64 = 64;
    const SECTOR: u64 = 512;
    // Two 524-byte generation slots per logical 512-byte chunk (see `split@`).
    const RECORD_SLOTS_BYTES: u64 = 2 * (8 + 512 + 4);

    const HELP: &str = "\
usage: secure_vm <COMMAND> [ARGS]

Commands:
  demo                                  create temp shares, audit them and verify 2-of-3 recovery
  create <logical-size> <s1> <s2> <s3>  create a blank byte-split VM disk
  import <raw-image> <s1> <s2> <s3>     split an existing raw/cloud image into shares
  serve <listen-addr> <export> <s1> <s2> <s3> [--read-only]
                                        serve the reconstructed disk over NBD for a VM
  -h, --help                            show this help

The three share files must be kept separately; any two reconstruct the disk.";

    fn share_size_for(logical_size: u64) -> Result<u64> {
        if logical_size == 0 {
            return Err(Error::invalid(
                "secure_vm: data size must be greater than zero",
            ));
        }
        let chunks = logical_size.div_ceil(SECTOR);
        chunks
            .checked_mul(RECORD_SLOTS_BYTES)
            .and_then(|bytes| bytes.checked_add(HEADER_BYTES))
            .ok_or_else(|| Error::invalid("secure_vm: requested size is too large"))
    }

    fn check_share_paths(paths: &[String]) -> Result<()> {
        if paths.len() != SHARES {
            return Err(Error::invalid(format!(
                "secure_vm: exactly {SHARES} share files are required"
            )));
        }
        Ok(())
    }

    fn create_shares(paths: &[String], data_size: u64) -> Result<(Split, u64)> {
        check_share_paths(paths)?;
        let member_size = share_size_for(data_size)?;
        let mut members: Vec<Arc<dyn BlockDevice>> = Vec::with_capacity(SHARES);
        for path in paths {
            let file = FileBackend::create(path, member_size, false)?;
            members.push(Arc::new(file));
        }
        let device = Split::new(members, THRESHOLD)?;
        Ok((device, member_size))
    }

    fn open_shares(paths: &[String], read_only: bool) -> Result<Split> {
        check_share_paths(paths)?;
        let mut members: Vec<Arc<dyn BlockDevice>> = Vec::with_capacity(SHARES);
        for path in paths {
            let file = FileBackend::open(path, read_only)?;
            members.push(Arc::new(file));
        }
        Split::new(members, THRESHOLD)
    }

    /// Wrapper used by the demo to prove two healthy shares suffice when a third
    /// share's payload is unreachable (its header remains readable so `Split::new`
    /// accepts the member list).
    struct PayloadOffline {
        inner: Arc<dyn BlockDevice>,
    }

    impl BlockDevice for PayloadOffline {
        fn size(&self) -> u64 {
            self.inner.size()
        }

        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }

        fn read_only(&self) -> bool {
            self.inner.read_only()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
            if offset < HEADER_BYTES {
                self.inner.read_at(offset, buf)
            } else {
                Err(Error::Io(io::Error::other(
                    "simulated offline share payload",
                )))
            }
        }

        fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
            if offset < HEADER_BYTES {
                self.inner.write_at(offset, buf)
            } else {
                Err(Error::Io(io::Error::other(
                    "simulated offline share payload",
                )))
            }
        }

        fn flush(&self) -> Result<()> {
            self.inner.flush()
        }
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty()
            && haystack.len() >= needle.len()
            && haystack
                .windows(needle.len())
                .any(|window| window == needle)
    }

    fn shannon_entropy(bytes: &[u8]) -> f64 {
        if bytes.is_empty() {
            return 0.0;
        }
        let mut counts = [0u64; 256];
        for &byte in bytes {
            counts[byte as usize] += 1;
        }
        let len = bytes.len() as f64;
        counts
            .iter()
            .filter(|&&count| count > 0)
            .map(|&count| {
                let p = count as f64 / len;
                -p * p.log2()
            })
            .sum()
    }

    fn pattern(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            out.push((x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8);
        }
        out
    }

    const MARKER: &[u8] = b"BUSE-SECURE-VM-PLAINTEXT-MARKER";
    const MARKER_OFFSET: usize = 4096 + 123;

    fn demo() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("buse-secure-vm-demo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let paths: Vec<String> = (1..=SHARES)
            .map(|index| dir.join(format!("share{index}.img")).display().to_string())
            .collect();

        let data_size = 64 * 1024;
        let (device, member_size) = create_shares(&paths, data_size)?;
        let logical_size = device.size();
        let mut data = pattern(logical_size as usize, 0x5EC0_DE01);
        data[..MARKER.len()].copy_from_slice(MARKER);
        data[MARKER_OFFSET..MARKER_OFFSET + MARKER.len()].copy_from_slice(MARKER);
        // Write twice so both double-buffer slots contain fresh random shares;
        // a live VM naturally rewrites chunks as its filesystem evolves.
        device.write_at(0, &data)?;
        device.write_at(0, &data)?;
        device.flush()?;
        drop(device);

        println!(
        "created {SHARES} split files ({} bytes each) for a {logical_size}-byte VM disk (threshold {THRESHOLD})",
        member_size
    );
        let mut first_share: Option<Vec<u8>> = None;
        for (index, path) in paths.iter().enumerate() {
            let raw = std::fs::read(path)?;
            if contains_subslice(&raw, MARKER) {
                return Err(Error::invalid(format!(
                    "secure_vm: share {index} leaked plaintext marker"
                )));
            }
            let entropy = shannon_entropy(&raw);
            if entropy < 7.0 {
                return Err(Error::invalid(format!(
                    "secure_vm: share {index} entropy {entropy:.2} is unexpectedly low"
                )));
            }
            if let Some(first) = &first_share {
                if first == &raw {
                    return Err(Error::invalid(
                        "secure_vm: split shares must not be identical",
                    ));
                }
            } else {
                first_share = Some(raw.clone());
            }
            println!(
                "share {}: {} bytes, plaintext marker absent, Shannon entropy {:.2} bits/byte",
                index + 1,
                raw.len(),
                entropy
            );
        }

        // Reopen all three shares read-only, make the third payload unreachable,
        // and verify that the two remaining shares still reconstruct the image.
        let mut members: Vec<Arc<dyn BlockDevice>> = Vec::with_capacity(SHARES);
        for path in &paths {
            members.push(Arc::new(FileBackend::open(path, true)?) as Arc<dyn BlockDevice>);
        }
        let third = members.pop().expect("three shares");
        members.push(Arc::new(PayloadOffline { inner: third }));
        let recovered_dev = Split::new(members, THRESHOLD)?;
        let mut recovered = vec![0u8; logical_size as usize];
        recovered_dev.read_at(0, &mut recovered)?;
        if recovered != data {
            return Err(Error::invalid("secure_vm: 2-of-3 reconstruction mismatch"));
        }
        println!(
        "verified {logical_size} bytes reconstruct with any 2 of {SHARES} shares (third payload offline)"
    );
        println!("example serve command for a real VM:");
        println!(
        "  cargo run --locked --features crypto --example secure_vm -- serve 127.0.0.1:10809 secure-vm <share1> <share2> <share3>"
    );
        println!(
        "  qemu-system-x86_64 -drive file=nbd://127.0.0.1:10809/secure-vm,format=raw,if=virtio ..."
    );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    fn create(args: &[String]) -> Result<()> {
        if args.len() != 5 {
            return Err(Error::invalid(
                "usage: secure_vm create <logical-size> <share1> <share2> <share3>",
            ));
        }
        let data_size = parse_size(&args[1])?;
        let paths = &args[2..5];
        let (device, member_size) = create_shares(paths, data_size)?;
        println!(
        "created {SHARES} shares for a {}-byte split VM disk (threshold {THRESHOLD}, {} bytes each)",
        device.size(),
        member_size
    );
        Ok(())
    }

    fn import(args: &[String]) -> Result<()> {
        if args.len() != 5 {
            return Err(Error::invalid(
                "usage: secure_vm import <raw-image> <share1> <share2> <share3>",
            ));
        }
        let raw_path = &args[1];
        let paths = &args[2..5];
        let data_size = std::fs::metadata(raw_path)?.len();
        let (device, member_size) = create_shares(paths, data_size)?;
        let mut source = File::open(raw_path)?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut offset = 0u64;
        loop {
            let n = source.read(&mut buf)?;
            if n == 0 {
                break;
            }
            device.write_at(offset, &buf[..n])?;
            offset += n as u64;
        }
        device.flush()?;
        println!(
        "imported {offset} bytes from {raw_path} into {SHARES} shares ({} byte disk, threshold {THRESHOLD}, {} bytes each)",
        device.size(),
        member_size
    );
        Ok(())
    }

    fn serve(args: &[String]) -> Result<()> {
        let mut read_only = false;
        let mut positional = Vec::new();
        for arg in args {
            if arg == "--read-only" {
                read_only = true;
            } else {
                positional.push(arg.as_str());
            }
        }
        if positional.len() != 5 {
            return Err(Error::invalid(
            "usage: secure_vm serve <listen-addr> <export> <share1> <share2> <share3> [--read-only]",
        ));
        }
        let listen = positional[0];
        let export = positional[1];
        let paths: Vec<String> = positional[2..5].iter().map(|s| (*s).to_string()).collect();
        let device = open_shares(&paths, read_only)?;
        let listener = NbdListener::tcp(listen)?;
        let addr = listener.local_addr()?;
        let device: Arc<dyn BlockDevice> = Arc::new(device);
        println!(
        "secure_vm: serving {} byte split disk (threshold {THRESHOLD}, read_only={read_only}) as NBD export '{export}' on {addr}",
        device.size()
    );
        println!(
            "QEMU: qemu-system-x86_64 -drive file=nbd://{addr}/{export},format=raw,if=virtio ..."
        );
        NbdServer::new(device, export.to_string(), read_only).serve(listener)
    }

    fn run(args: &[String]) -> Result<()> {
        match args.first().map(String::as_str) {
            None | Some("demo") => demo(),
            Some("create") => create(args),
            Some("import") => import(args),
            Some("serve") => serve(&args[1..]),
            Some("-h" | "--help") => {
                println!("{HELP}");
                Ok(())
            }
            Some(other) => Err(Error::invalid(format!(
                "secure_vm: unknown command '{other}' (try --help)"
            ))),
        }
    }

    pub(super) fn main() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        match run(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("secure_vm: {error}");
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn shares_are_independent_and_two_of_three_recover() {
            let dir =
                std::env::temp_dir().join(format!("buse-secure-vm-test-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let paths: Vec<String> = (1..=SHARES)
                .map(|index| dir.join(format!("share{index}.img")).display().to_string())
                .collect();
            let data_size = 16 * 1024;
            let (device, member_size) = create_shares(&paths, data_size).unwrap();
            assert_eq!(member_size, share_size_for(data_size).unwrap());
            assert_eq!(device.size(), data_size);
            assert_eq!(device.size(), Split::logical_size(member_size).unwrap());

            let mut data = pattern(device.size() as usize, 0x1234_5678);
            data[..MARKER.len()].copy_from_slice(MARKER);
            data[MARKER_OFFSET..MARKER_OFFSET + MARKER.len()].copy_from_slice(MARKER);
            // Fill both double-buffer slots per chunk so the whole share payload
            // is share material rather than untouched zero slots.
            device.write_at(0, &data).unwrap();
            device.write_at(0, &data).unwrap();
            device.flush().unwrap();
            drop(device);

            let mut raw_shares = Vec::new();
            for path in &paths {
                let raw = std::fs::read(path).unwrap();
                assert_eq!(raw.len() as u64, member_size);
                assert!(!contains_subslice(&raw, MARKER));
                assert!(shannon_entropy(&raw) > 7.0);
                raw_shares.push(raw);
            }
            assert_ne!(raw_shares[0], raw_shares[1]);
            assert_ne!(raw_shares[0], raw_shares[2]);
            assert_ne!(raw_shares[1], raw_shares[2]);

            let mut members: Vec<Arc<dyn BlockDevice>> = paths
                .iter()
                .map(|path| {
                    Arc::new(FileBackend::open(path, true).unwrap()) as Arc<dyn BlockDevice>
                })
                .collect();
            let offline = members.pop().unwrap();
            members.push(Arc::new(PayloadOffline { inner: offline }));
            let recovered_dev = Split::new(members, THRESHOLD).unwrap();
            let mut recovered = vec![0u8; data.len()];
            recovered_dev.read_at(0, &mut recovered).unwrap();
            assert_eq!(recovered, data);

            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn split_size_math_rejects_empty_or_overflow() {
            assert!(share_size_for(0).is_err());
            assert_eq!(
                share_size_for(512).unwrap(),
                HEADER_BYTES + RECORD_SLOTS_BYTES
            );
            assert_eq!(
                Split::logical_size(share_size_for(513).unwrap()).unwrap(),
                1024
            );
            assert!(share_size_for(u64::MAX).is_err());
        }
    }
}

#[cfg(feature = "crypto")]
fn main() -> ExitCode {
    app::main()
}

#[cfg(not(feature = "crypto"))]
fn main() -> ExitCode {
    eprintln!("secure_vm example requires the 'crypto' feature (rebuild with --features crypto)");
    ExitCode::FAILURE
}
