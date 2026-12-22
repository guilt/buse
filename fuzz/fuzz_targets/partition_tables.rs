#![no_main]

use buse::backends::MemoryBackend;
use buse::volumes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let dev = MemoryBackend::from_bytes(data.to_vec(), true);
    let _ = volumes::parse_gpt(&dev);
    let _ = volumes::parse_mbr(&dev);
    let _ = volumes::parse_apm(&dev);
    if let Ok(table) = volumes::probe(&dev) {
        let _ = table.partitions.len();
    }
});
