#![no_main]

use buse::backends::BackendSpec;
use buse::keys::KeySpec;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = KeySpec::parse(&text);
    if let Ok(spec) = BackendSpec::parse(&text) {
        let _ = spec.to_string();
    }
});
