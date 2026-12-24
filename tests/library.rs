//! Public library surface: `buse::open` and read-only/write behavior on
//! composed backends. Runs with the default feature set.

use buse::BlockDevice;
use std::sync::Arc;

#[test]
fn open_read_only_and_writable_memory() {
    let ro = buse::open("mem:4K", true).unwrap();
    assert_eq!(ro.size(), 4096);
    assert_eq!(ro.block_size(), 512);
    assert!(ro.read_only());
    let mut buf = [0u8; 512];
    ro.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [0u8; 512]);
    assert!(matches!(
        ro.write_at(0, &[1u8; 512]),
        Err(buse::Error::ReadOnly)
    ));
    assert!(matches!(ro.discard(0, 512), Err(buse::Error::ReadOnly)));
    assert!(matches!(ro.resize(8192), Err(buse::Error::ReadOnly)));

    let rw = buse::open("mem:4K", false).unwrap();
    assert!(!rw.read_only());
    rw.write_at(512, &[0xAB; 512]).unwrap();
    let mut got = [0u8; 512];
    rw.read_at(512, &mut got).unwrap();
    assert_eq!(got, [0xAB; 512]);
    rw.flush().unwrap();
    // Default BlockDevice extension hooks: initialize is a no-op for regular
    // devices, while vault management is unsupported unless implemented.
    rw.initialize().unwrap();
    assert!(matches!(
        ro.initialize(),
        Err(buse::Error::ReadOnly) | Ok(())
    ));
    assert!(matches!(
        ro.add_key_slot("pass", b"not-a-vault"),
        Err(buse::Error::Unsupported(_))
    ));
    assert!(matches!(
        ro.remove_key_slot(),
        Err(buse::Error::Unsupported(_))
    ));
    assert!(matches!(
        ro.sign_header(b"seed"),
        Err(buse::Error::Unsupported(_))
    ));
    assert!(matches!(
        ro.verify_signature(b"seed"),
        Err(buse::Error::Unsupported(_))
    ));
    assert!(matches!(
        ro.vault_header(),
        Err(buse::Error::Unsupported(_))
    ));
}

#[test]
fn open_composed_specs_and_reports_read_only() {
    let dev = buse::open("raid1:mem:4K,mem:4K", false).unwrap();
    assert_eq!(dev.size(), 4096);
    assert!(!dev.read_only());
    dev.write_at(0, &[0x5A; 512]).unwrap();
    let mut got = [0u8; 512];
    dev.read_at(0, &mut got).unwrap();
    assert_eq!(got, [0x5A; 512]);

    let ro: Arc<dyn BlockDevice> = buse::open("raid1:mem:4K,mem:4K", true).unwrap();
    assert!(ro.read_only());
    assert!(ro.write_at(0, &[0u8; 512]).is_err());

    let parsed = buse::BackendSpec::parse("raid0:mem:4K,mem:4K").unwrap();
    assert_eq!(parsed.to_string(), "raid0:mem:4K,mem:4K");
}
