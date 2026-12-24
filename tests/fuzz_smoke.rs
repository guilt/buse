//! Deterministic parser robustness/fuzz smoke tests. These run in the normal
//! test suite without a nightly toolchain or `cargo-fuzz`; the libFuzzer
//! targets live under `fuzz/`.

use buse::backends::{BackendSpec, MemoryBackend};
use buse::formats::{Qcow2Backend, VhdBackend, VhdxBackend, VmdkBackend};
use buse::keys::KeySpec;
use buse::volumes;
use buse::{BlockDevice, Result};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() as usize) % n
    }
}

fn probe_format(result: Result<Box<dyn BlockDevice>>) {
    if let Ok(dev) = result {
        let size = dev.size();
        let n = size.min(64) as usize;
        let mut buf = [0u8; 64];
        let _ = dev.read_at(0, &mut buf[..n]);
        let _ = dev.flush();
    }
}

fn exercise_bytes(data: &[u8]) {
    // Partition parsers and formatters must reject malformed input without
    // panicking, overflowing, or allocating unbounded memory.
    let result = catch_unwind(AssertUnwindSafe(|| {
        let dev = MemoryBackend::from_bytes(data.to_vec(), true);
        let _ = volumes::parse_gpt(&dev);
        let _ = volumes::parse_mbr(&dev);
        let _ = volumes::parse_apm(&dev);
        if let Ok(table) = volumes::probe(&dev) {
            let _ = table.partitions.len();
        }
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(data.to_vec(), true));
        let _ = volumes::MdDevice::assemble(vec![dev.clone()]);
        probe_format(VhdBackend::open(dev.clone()).map(|d| Box::new(d) as Box<dyn BlockDevice>));
        probe_format(VhdxBackend::open(dev.clone()).map(|d| Box::new(d) as Box<dyn BlockDevice>));
        probe_format(Qcow2Backend::open(dev.clone()).map(|d| Box::new(d) as Box<dyn BlockDevice>));
        probe_format(VmdkBackend::open(dev.clone()).map(|d| Box::new(d) as Box<dyn BlockDevice>));
    }));
    assert!(result.is_ok(), "parser panicked on {} bytes", data.len());
}

fn exercise_spec(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _ = KeySpec::parse(&text);
        if let Ok(spec) = BackendSpec::parse(&text) {
            let _ = spec.to_string();
        }
    }));
    assert!(result.is_ok(), "spec parser panicked on {text:?}");
}

#[test]
fn fuzz_smoke_parsers_and_specs() {
    let mut rng = Rng::new(0x5EED_1234_ABCD_EF01);
    // Random inputs of varied lengths.
    for len in [0usize, 1, 2, 4, 8, 16, 64, 128, 512, 1024, 4096, 8192] {
        for _ in 0..16 {
            let data = rng.bytes(len);
            exercise_bytes(&data);
            exercise_spec(&data);
        }
    }

    // Structured seeds: known format/table signatures in otherwise random data
    // steer parsers deeper into their header/table handling.
    let seeds: [(&[u8], usize, usize); 17] = [
        (b"EFI PART", 512, 8192),
        (b"EFI PART", 4096, 12288),
        (b"QFI\xfb", 0, 2048),
        (b"KDMV", 0, 2048),
        (b"vhdxfile", 0, 8192),
        (b"conectix", 0, 2048),
        (b"conectix", 1536, 2048),
        (b"cxsparse", 512, 4096),
        (b"ER", 0, 2048),
        (b"PM", 512, 2048),
        (b"metadata", 0, 4096),
        (b"regi", 0, 4096),
        (b"head", 0, 4096),
        (b"LUKS\xba\xbe", 0, 4096),
        (b"-FVE-FS-", 3, 8192),
        (b"CS", 88, 4096),
        (&0xa92b_4efcu32.to_le_bytes(), 4096, 8192),
    ];
    for (magic, offset, total) in seeds {
        for _ in 0..32 {
            let mut data = rng.bytes(total);
            if offset + magic.len() <= total {
                data[offset..offset + magic.len()].copy_from_slice(magic);
            }
            exercise_bytes(&data);
            exercise_spec(&data);
        }
    }

    // MBR signature and random entries.
    for _ in 0..64 {
        let mut data = rng.bytes(512);
        data[510] = 0x55;
        data[511] = 0xAA;
        exercise_bytes(&data);
    }

    // Grammar-mutated valid specs.
    let base_specs = [
        "raid0@4K:(raid1:mem:64K,mem:64K),(mem:64K)",
        "enc@aes-256-xts:env:KEY:(file:disk.img)",
        "md:mem:64K,mem:64K",
        "escrow@quorum=2:mem:4K,mem:4K,mem:4K",
        "raid1@quorum=2:mem:4K,mem:4K",
        "aead@aes-256-gcm:\"hex:0011\":(mem:1080)",
        "split@2:mem:8K,mem:8K,mem:8K",
        "vault@aes-256-gcm:pass:\"utf8:pw\":(mem:16384)",
        "luks:env:KEY:(file:disk.img)",
        "bitlocker:\"utf8:password\":(file:disk.img)",
        "filevault:env:KEY:(file:disk.img)",
        "gpt@1:(qcow2:disk.qcow2)",
        "slice@4K+8K:(mem:64K)",
    ];
    for base in base_specs {
        let bytes = base.as_bytes();
        for _ in 0..64 {
            let mut mutated = bytes.to_vec();
            let edits = 1 + rng.below(4);
            for _ in 0..edits {
                let idx = rng.below(mutated.len());
                let choices = [
                    b'(',
                    b')',
                    b',',
                    b':',
                    b'@',
                    b'+',
                    b'"',
                    b'\\',
                    b'a',
                    b'0',
                    b' ',
                    rng.next() as u8,
                ];
                mutated[idx] = choices[rng.below(choices.len())];
            }
            exercise_spec(&mutated);
        }
    }
}
