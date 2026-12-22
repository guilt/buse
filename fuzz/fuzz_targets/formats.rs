#![no_main]

use buse::backends::MemoryBackend;
use buse::formats::{Qcow2Backend, VhdBackend, VhdxBackend, VmdkBackend};
use buse::BlockDevice;
use libfuzzer_sys::fuzz_target;
use std::sync::Arc;

fn probe(result: buse::Result<Box<dyn BlockDevice>>) {
    if let Ok(dev) = result {
        let size = dev.size();
        let mut buf = [0u8; 64];
        let n = (size.min(buf.len() as u64)) as usize;
        let _ = dev.read_at(0, &mut buf[..n]);
        let _ = dev.flush();
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 1024 * 1024 {
        return;
    }
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::from_bytes(data.to_vec(), true));
    probe(VhdBackend::open(dev.clone()).map(|d| Box::new(d) as Box<dyn BlockDevice>));
    probe(VhdxBackend::open(dev.clone()).map(|d| Box::new(d) as Box<dyn BlockDevice>));
    probe(Qcow2Backend::open(dev.clone()).map(|d| Box::new(d) as Box<dyn BlockDevice>));
    probe(VmdkBackend::open(dev.clone()).map(|d| Box::new(d) as Box<dyn BlockDevice>));
});
