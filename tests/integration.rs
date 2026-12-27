use buse::backends::{parse_size, BackendSpec, FileBackend, MemoryBackend};
use buse::block::BlockDevice;
use buse::nbd::{NbdListener, NbdServer};
use buse::nbd_client::NbdClient;
use buse::vhd;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("buse-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// Serialize loopback test-server port selection across the tests in this
// binary. Tests that launch a child must release the chosen port before the
// child binds it; without this lock parallel CLI tests can pick the same port.
static PORT_BIND_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn bind_ephemeral_listener() -> NbdListener {
    let _guard = PORT_BIND_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    NbdListener::tcp("127.0.0.1:0").unwrap()
}

#[cfg(any(feature = "iscsi", feature = "tls"))]
fn reserve_loopback_addr() -> (String, std::sync::MutexGuard<'static, ()>) {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU16, Ordering};

    // Pick from below the usual ephemeral port range (32768+ on Linux,
    // 49152+ on macOS/Windows). Otherwise a parallel test's outgoing client
    // connection can be assigned the port between dropping the probe listener
    // and the child binding it, making the child exit with EADDRINUSE.
    static NEXT: AtomicU16 = AtomicU16::new(0);

    let guard = PORT_BIND_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut start = (std::process::id() as u16)
        .wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed).wrapping_mul(37))
        % 9000;
    for _ in 0..9000 {
        let port = 20000 + (start % 9000) as u16;
        start = (start + 1) % 9000;
        let addr = format!("127.0.0.1:{port}");
        if let Ok(listener) = TcpListener::bind(&addr) {
            drop(listener);
            return (addr, guard);
        }
    }
    panic!("no free loopback port in 20000..29000");
}

struct TestClient {
    stream: TcpStream,
}

impl TestClient {
    fn connect(addr: &str, export: &str, use_go: bool) -> Self {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        let mut hs = [0u8; 18];
        s.read_exact(&mut hs).unwrap();
        assert_eq!(&hs[0..8], b"NBDMAGIC");
        assert_eq!(&hs[8..16], b"IHAVEOPT");
        let flags = u16::from_be_bytes(hs[16..18].try_into().unwrap());
        assert_eq!(flags & 3, 3);

        // Client flags: FIXED_NEWSTYLE | NO_ZEROES.
        s.write_all(&3u32.to_be_bytes()).unwrap();

        if use_go {
            let name = export.as_bytes();
            let mut payload = Vec::new();
            payload.extend_from_slice(&(name.len() as u32).to_be_bytes());
            payload.extend_from_slice(name);
            payload.extend_from_slice(&1u16.to_be_bytes()); // nr_info
            payload.extend_from_slice(&0u16.to_be_bytes()); // NBD_INFO_EXPORT
            s.write_all(&0x4948_4156_454f_5054u64.to_be_bytes())
                .unwrap();
            s.write_all(&7u32.to_be_bytes()).unwrap(); // NBD_OPT_GO
            s.write_all(&(payload.len() as u32).to_be_bytes()).unwrap();
            s.write_all(&payload).unwrap();

            loop {
                let mut hdr = [0u8; 20];
                s.read_exact(&mut hdr).unwrap();
                assert_eq!(
                    u64::from_be_bytes(hdr[0..8].try_into().unwrap()),
                    0x0003_e889_0455_65a9
                );
                assert_eq!(u32::from_be_bytes(hdr[8..12].try_into().unwrap()), 7);
                let rep = u32::from_be_bytes(hdr[12..16].try_into().unwrap());
                let len = u32::from_be_bytes(hdr[16..20].try_into().unwrap()) as usize;
                let mut data = vec![0u8; len];
                s.read_exact(&mut data).unwrap();
                if rep == 3 {
                    // NBD_REP_INFO: 16-bit info type + type-specific payload.
                    let info_type = u16::from_be_bytes(data[0..2].try_into().unwrap());
                    if info_type == 0 {
                        // NBD_INFO_EXPORT: size (64) + transmission flags (16).
                        assert_eq!(data.len(), 12);
                        let size = u64::from_be_bytes(data[2..10].try_into().unwrap());
                        assert!(size > 0);
                        let tflags = u16::from_be_bytes(data[10..12].try_into().unwrap());
                        assert_ne!(tflags & 1, 0, "HAS_FLAGS must be set");
                    } else if info_type == 3 {
                        // NBD_INFO_BLOCK_SIZE: min, preferred, max.
                        assert_eq!(data.len(), 14);
                    }
                } else if rep == 1 {
                    break; // NBD_REP_ACK
                } else {
                    panic!("unexpected option reply {rep:#x}");
                }
            }
        } else {
            // NBD_OPT_EXPORT_NAME: no structured replies, no zero padding
            // because we negotiated NO_ZEROES.
            s.write_all(&0x4948_4156_454f_5054u64.to_be_bytes())
                .unwrap();
            s.write_all(&1u32.to_be_bytes()).unwrap();
            s.write_all(&(export.len() as u32).to_be_bytes()).unwrap();
            s.write_all(export.as_bytes()).unwrap();
            let mut reply = [0u8; 10];
            s.read_exact(&mut reply).unwrap();
            let size = u64::from_be_bytes(reply[0..8].try_into().unwrap());
            assert!(size > 0);
            let tflags = u16::from_be_bytes(reply[8..10].try_into().unwrap());
            assert_ne!(tflags & 1, 0);
        }

        Self { stream: s }
    }

    fn send_request(&mut self, flags: u16, cmd: u16, handle: u64, offset: u64, len: u32) {
        let mut hdr = [0u8; 28];
        hdr[0..4].copy_from_slice(&0x2560_9513u32.to_be_bytes());
        hdr[4..6].copy_from_slice(&flags.to_be_bytes());
        hdr[6..8].copy_from_slice(&cmd.to_be_bytes());
        hdr[8..16].copy_from_slice(&handle.to_be_bytes());
        hdr[16..24].copy_from_slice(&offset.to_be_bytes());
        hdr[24..28].copy_from_slice(&len.to_be_bytes());
        self.stream.write_all(&hdr).unwrap();
    }

    fn read_reply(&mut self) -> (u32, u64) {
        let mut rep = [0u8; 16];
        self.stream.read_exact(&mut rep).unwrap();
        assert_eq!(
            u32::from_be_bytes(rep[0..4].try_into().unwrap()),
            0x6744_6698
        );
        let err = u32::from_be_bytes(rep[4..8].try_into().unwrap());
        let handle = u64::from_be_bytes(rep[8..16].try_into().unwrap());
        (err, handle)
    }

    fn write_at(&mut self, handle: u64, offset: u64, data: &[u8]) -> u32 {
        self.send_request(0, 1, handle, offset, data.len() as u32);
        self.stream.write_all(data).unwrap();
        let (err, h) = self.read_reply();
        assert_eq!(h, handle);
        err
    }

    fn read_at(&mut self, handle: u64, offset: u64, len: u32) -> (u32, Vec<u8>) {
        self.send_request(0, 0, handle, offset, len);
        let (err, h) = self.read_reply();
        assert_eq!(h, handle);
        if err == 0 {
            let mut buf = vec![0u8; len as usize];
            self.stream.read_exact(&mut buf).unwrap();
            (0, buf)
        } else {
            (err, Vec::new())
        }
    }

    fn flush(&mut self, handle: u64) -> u32 {
        self.send_request(0, 3, handle, 0, 0);
        let (err, h) = self.read_reply();
        assert_eq!(h, handle);
        err
    }
}

fn spawn_server(device: Arc<dyn BlockDevice>, read_only: bool) -> String {
    let listener = bind_ephemeral_listener();
    let addr = listener.local_addr().unwrap();
    let server = NbdServer::new(device, "buse", read_only);
    thread::spawn(move || {
        let _ = server.serve(listener);
    });
    addr
}

#[test]
fn nbd_roundtrip_with_go() {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(1024 * 1024, false).unwrap());
    let addr = spawn_server(dev, false);

    let mut c = TestClient::connect(&addr, "buse", true);
    assert_eq!(c.write_at(1, 4096, b"hello nbd"), 0);
    let (err, data) = c.read_at(2, 4096, 9);
    assert_eq!(err, 0);
    assert_eq!(&data, b"hello nbd");
    assert_eq!(c.flush(3), 0);

    // Out-of-bounds read must fail with EINVAL, not crash the connection.
    let (err, _) = c.read_at(4, 1024 * 1024, 8);
    assert_eq!(err, 22);
    // Connection still works.
    let (err, data) = c.read_at(5, 4096, 9);
    assert_eq!(err, 0);
    assert_eq!(&data, b"hello nbd");
}

#[test]
fn nbd_roundtrip_with_export_name() {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(64 * 1024, false).unwrap());
    let addr = spawn_server(dev, false);

    let mut c = TestClient::connect(&addr, "buse", false);
    assert_eq!(c.write_at(10, 512, b"legacy handshake"), 0);
    let (err, data) = c.read_at(11, 512, 16);
    assert_eq!(err, 0);
    assert_eq!(&data, b"legacy handshake");
}

#[test]
fn nbd_read_only_rejects_writes() {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(64 * 1024, false).unwrap());
    let addr = spawn_server(dev, true);

    let mut c = TestClient::connect(&addr, "buse", true);
    assert_eq!(c.write_at(20, 0, b"nope"), 30); // EROFS
    let (err, data) = c.read_at(21, 0, 4);
    assert_eq!(err, 0);
    assert_eq!(&data, &[0, 0, 0, 0]);
}

#[test]
fn file_backend_read_write_and_bounds() {
    let dir = temp_dir("file");
    let path = dir.join("disk.raw");
    let dev = FileBackend::create(&path, 1024 * 1024, false).unwrap();
    assert_eq!(dev.size(), 1024 * 1024);

    dev.write_at(100, b"buse").unwrap();
    let mut buf = [0u8; 4];
    dev.read_at(100, &mut buf).unwrap();
    assert_eq!(&buf, b"buse");
    dev.flush().unwrap();

    let mut big = [0u8; 8];
    assert!(dev.read_at(1024 * 1024 - 4, &mut big).is_err());

    let ro = FileBackend::open(&path, true).unwrap();
    assert!(ro.write_at(0, b"x").is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn memory_backend_discard_zeroes() {
    let dev = MemoryBackend::new(4096, false).unwrap();
    dev.write_at(0, &[0xAA; 512]).unwrap();
    dev.discard(0, 512).unwrap();
    let mut buf = [0xAA; 512];
    dev.read_at(0, &mut buf).unwrap();
    assert!(buf.iter().all(|b| *b == 0));
}

#[test]
fn backend_spec_and_sizes() {
    assert_eq!(parse_size("512").unwrap(), 512);
    assert_eq!(parse_size("4K").unwrap(), 4096);
    assert_eq!(parse_size("2M").unwrap(), 2 * 1024 * 1024);
    assert_eq!(parse_size("1G").unwrap(), 1024 * 1024 * 1024);
    assert_eq!(parse_size("3MiB").unwrap(), 3 * 1024 * 1024);
    assert!(parse_size("nope").is_err());

    match BackendSpec::parse("mem:64K").unwrap() {
        BackendSpec::Memory(sz) => assert_eq!(sz, 64 * 1024),
        _ => panic!("expected memory backend"),
    }
    match BackendSpec::parse("file:/tmp/x.raw").unwrap() {
        BackendSpec::File(p) => assert_eq!(p, PathBuf::from("/tmp/x.raw")),
        _ => panic!("expected file backend"),
    }
    match BackendSpec::parse("/tmp/plain.raw").unwrap() {
        BackendSpec::File(p) => assert_eq!(p, PathBuf::from("/tmp/plain.raw")),
        _ => panic!("expected file backend"),
    }
    let nbd = BackendSpec::parse("nbd://127.0.0.1:10810/buse").unwrap();
    assert_eq!(nbd.to_string(), "nbd://127.0.0.1:10810/buse");
    match &nbd {
        BackendSpec::Nbd { host, port, export } => {
            assert_eq!(host, "127.0.0.1");
            assert_eq!(*port, 10810);
            assert_eq!(export, "buse");
        }
        _ => panic!("expected NBD backend"),
    }
    assert_eq!(
        BackendSpec::parse("nbd://host/export").unwrap().to_string(),
        "nbd://host:10809/export"
    );
    assert_eq!(
        BackendSpec::parse("nbd://[::1]:10810/disk")
            .unwrap()
            .to_string(),
        "nbd://[::1]:10810/disk"
    );
    let nbds = BackendSpec::parse("nbds://host/export?ca=%2Fetc%2Fca.pem&name=localhost").unwrap();
    assert_eq!(
        nbds.to_string(),
        "nbds://host:10809/export?ca=/etc/ca.pem&name=localhost"
    );
    match &nbds {
        BackendSpec::Nbds {
            host,
            port,
            export,
            ca,
            server_name,
            client_cert,
            client_key,
        } => {
            assert_eq!(host, "host");
            assert_eq!(*port, 10809);
            assert_eq!(export, "export");
            assert_eq!(ca.as_deref(), Some(std::path::Path::new("/etc/ca.pem")));
            assert_eq!(server_name.as_deref(), Some("localhost"));
            assert!(client_cert.is_none() && client_key.is_none());
        }
        other => panic!("expected TLS NBD backend, got {other:?}"),
    }
    assert_eq!(BackendSpec::parse(&nbds.to_string()).unwrap(), nbds);
    let mtls = BackendSpec::parse(
        "nbds://host/export?ca=/ca.pem&name=localhost&cert=/client.pem&key=/client.key",
    )
    .unwrap();
    assert!(matches!(
        &mtls,
        BackendSpec::Nbds {
            client_cert: Some(_),
            client_key: Some(_),
            ..
        }
    ));
    assert_eq!(
        mtls.to_string(),
        "nbds://host:10809/export?ca=/ca.pem&name=localhost&cert=/client.pem&key=/client.key"
    );
    assert_eq!(BackendSpec::parse(&mtls.to_string()).unwrap(), mtls);
    for bad in [
        "nbd://host",
        "nbd://host/",
        "nbd:///export",
        "nbd://host:0/export",
        "nbd://host:notaport/export",
        "nbd://[::1/export",
        "nbd://host/export?ca=/tmp/ca.pem",
        "nbds://host/export?ca=",
        "nbds://host/export?name=",
        "nbds://host/export?bogus=1",
        "nbds://host/export?ca=%ZZ",
        "nbds://host/export?ca=/a&ca=/b",
        "nbds://host/export?cert=/c.pem",
        "nbds://host/export?key=/k.pem",
        "nbds://host/export?cert=&key=/k.pem",
    ] {
        assert!(BackendSpec::parse(bad).is_err(), "{bad} should fail");
    }
}

#[test]
fn nbd_client_backend_roundtrip() {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(64 * 1024, false).unwrap());
    let addr = spawn_server(dev, false);
    let host_port = addr.rsplit_once(':').unwrap();
    let client =
        NbdClient::connect(host_port.0, host_port.1.parse().unwrap(), "buse", false).unwrap();
    assert_eq!(client.size(), 64 * 1024);
    assert!(!client.read_only());
    client.write_at(4096, b"nbd client").unwrap();
    let mut buf = [0u8; 10];
    client.read_at(4096, &mut buf).unwrap();
    assert_eq!(&buf, b"nbd client");
    client.flush().unwrap();
    client.discard(4096, 512).unwrap();
    let mut zeroed = [0xFFu8; 10];
    client.read_at(4096, &mut zeroed).unwrap();
    assert_eq!(&zeroed, &[0u8; 10]);
    assert!(client.read_at(64 * 1024 - 4, &mut [0u8; 8]).is_err());

    // BackendSpec routes through the same client, and Display round-trips.
    let spec = BackendSpec::parse(&format!("nbd://{addr}/buse")).unwrap();
    let opened = spec.open(false).unwrap();
    assert_eq!(opened.size(), 64 * 1024);
    opened.write_at(0, b"via spec").unwrap();
    let mut buf = [0u8; 8];
    opened.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"via spec");

    let ro = NbdClient::connect(host_port.0, host_port.1.parse().unwrap(), "buse", true).unwrap();
    assert!(ro.read_only());
    assert!(ro.write_at(0, b"x").is_err());

    let ro_seed: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(8 * 1024, false).unwrap());
    let addr = spawn_server(ro_seed, true);
    let host_port = addr.rsplit_once(':').unwrap();
    let ro = NbdClient::connect(host_port.0, host_port.1.parse().unwrap(), "buse", false).unwrap();
    assert!(ro.read_only());
    assert!(ro.write_at(0, b"x").is_err());
}

#[test]
fn nested_topology_cli_info() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args([
            "info",
            "raid0:(raid1:mem:64K,mem:64K),(raid1:mem:64K,mem:64K)",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("size: 131072 bytes"), "{stdout}");
    assert!(stdout.contains("read_only: true"), "{stdout}");

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args([
            "info",
            "raid0@4K:(raid5@4K:(raid1:mem:16K,mem:16K),(raid1:mem:16K,mem:16K),(raid1:mem:16K,mem:16K)),(raid0@4K:mem:32K,mem:32K)",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("size: 65536 bytes"), "{stdout}");
}

#[test]
fn cli_help_version_create_make_vhd_and_info() {
    let bin = env!("CARGO_BIN_EXE_buse");
    let out = std::process::Command::new(bin)
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    let version = String::from_utf8_lossy(&out.stdout);
    assert!(
        version.contains(&format!("buse {}", env!("CARGO_PKG_VERSION"))),
        "{version}"
    );

    let out = std::process::Command::new(bin)
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    for needle in [
        "create", "info", "nbd", "iscsi", "attach", "ciphers", "parts", "gpt@N", "features",
        "--json", "FreeBSD", "illumos", "vault@", "8 KiB",
    ] {
        assert!(help.contains(needle), "help missing {needle}: {help}");
    }

    let dir = temp_dir("cli");
    let raw = dir.join("disk.raw");
    let out = std::process::Command::new(bin)
        .args(["create", raw.to_str().unwrap(), "--size", "4K"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::metadata(&raw).unwrap().len(), 4096);

    let vhd = dir.join("disk.vhd");
    let out = std::process::Command::new(bin)
        .args(["create", vhd.to_str().unwrap(), "--size", "4K", "--vhd"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::metadata(&vhd).unwrap().len(), 4096 + 512);

    let wrapped = dir.join("wrapped.vhd");
    let out = std::process::Command::new(bin)
        .args(["make-vhd", raw.to_str().unwrap(), wrapped.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::metadata(&wrapped).unwrap().len(), 4096 + 512);

    let out = std::process::Command::new(bin)
        .args(["info", &format!("vhd:{}", wrapped.display())])
        .output()
        .unwrap();
    assert!(out.status.success());
    let info = String::from_utf8_lossy(&out.stdout);
    assert!(info.contains("size: 4096 bytes"), "{info}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(any(feature = "iscsi", feature = "tls"))]
struct ChildGuard(std::process::Child);

#[cfg(any(feature = "iscsi", feature = "tls"))]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(feature = "iscsi")]
#[test]
fn cli_iscsi_serves_backend_read_write() {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::Instant;

    let (addr, port_guard) = reserve_loopback_addr();
    let target = "iqn.2026-12.buse:disk";
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args(["iscsi", "mem:1M", "--listen", &addr])
        .env("BUSE_ISCSI_LOG", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut guard = ChildGuard(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(&addr).is_ok() {
            break;
        }
        if let Some(status) = guard.0.try_wait().unwrap() {
            let mut stderr = String::new();
            if let Some(mut pipe) = guard.0.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("buse iscsi exited early ({status}): {stderr}");
        }
        assert!(
            Instant::now() < deadline,
            "buse iscsi did not listen on {addr}"
        );
        thread::sleep(Duration::from_millis(20));
    }
    // The child owns the port now; other tests may allocate ephemeral ports.
    drop(port_guard);

    let mut client = match iscsi_target::IscsiClient::connect(&addr) {
        Ok(client) => client,
        Err(e) => {
            let status = guard.0.try_wait().ok().flatten();
            let _ = guard.0.kill();
            let _ = guard.0.wait();
            let mut stderr = String::new();
            if let Some(mut pipe) = guard.0.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("iscsi connect failed ({e}); child status={status:?}; stderr:\n{stderr}");
        }
    };
    if let Err(e) = client.login("iqn.2026-12.buse:cli-test", target) {
        let status = guard.0.try_wait().ok().flatten();
        let _ = guard.0.kill();
        let _ = guard.0.wait();
        let mut stderr = String::new();
        if let Some(mut pipe) = guard.0.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        panic!("iscsi login failed ({e}); child status={status:?}; stderr:\n{stderr}");
    }
    let data: Vec<u8> = (0..1024).map(|i| (i * 37 + 0x5a) as u8).collect();
    let response = client.send_write(2, &data).unwrap();
    assert_eq!(response.version_or_reserved & 0xff, 0, "WRITE(10) failed");
    let (response, read) = client.send_read(2, 2).unwrap();
    assert_eq!(response.version_or_reserved & 0xff, 0, "READ(10) failed");
    assert_eq!(read, data);
}

#[test]
fn fixed_vhd_footer_and_roundtrip() {
    let dir = temp_dir("vhd");

    // Empty fixed VHD, size rounded up to a sector.
    let empty = dir.join("empty.vhd");
    let disk_size = vhd::create_empty_fixed_vhd(&empty, 1000).unwrap();
    assert_eq!(disk_size, 1024);
    let data = std::fs::read(&empty).unwrap();
    assert_eq!(data.len(), 1024 + 512);
    let footer: [u8; 512] = data[data.len() - 512..].try_into().unwrap();
    assert_eq!(vhd::parse_fixed_vhd_footer(&footer).unwrap(), 1024);
    let mut zeroed = footer;
    zeroed[64..68].fill(0);
    let sum: u32 = zeroed.iter().map(|b| *b as u32).sum();
    let stored = u32::from_be_bytes(footer[64..68].try_into().unwrap());
    assert_eq!(!sum, stored);

    // Wrap a raw image (non-sector-multiple size -> padded).
    let raw = dir.join("raw.img");
    std::fs::write(&raw, vec![0x5A; 1000]).unwrap();
    let out = dir.join("wrapped.vhd");
    let disk_size = vhd::create_fixed_vhd_from_raw(&raw, &out).unwrap();
    assert_eq!(disk_size, 1024);
    let data = std::fs::read(&out).unwrap();
    assert_eq!(data.len(), 1024 + 512);
    assert_eq!(&data[0..1000], &vec![0x5A; 1000][..]);
    assert_eq!(&data[1000..1024], &vec![0u8; 24][..]);
    let footer: [u8; 512] = data[data.len() - 512..].try_into().unwrap();
    assert_eq!(vhd::parse_fixed_vhd_footer(&footer).unwrap(), 1024);

    // In-place wrapping appends the footer to the same file.
    let inplace = dir.join("inplace.vhd");
    std::fs::write(&inplace, vec![0x33; 2048]).unwrap();
    let disk_size = vhd::create_fixed_vhd_from_raw(&inplace, &inplace).unwrap();
    assert_eq!(disk_size, 2048);
    let data = std::fs::read(&inplace).unwrap();
    assert_eq!(data.len(), 2048 + 512);
    let footer: [u8; 512] = data[data.len() - 512..].try_into().unwrap();
    assert_eq!(vhd::parse_fixed_vhd_footer(&footer).unwrap(), 2048);

    let _ = std::fs::remove_dir_all(&dir);
}

struct Flaky {
    inner: Arc<dyn BlockDevice>,
    fail_reads: std::sync::atomic::AtomicBool,
    fail_writes: std::sync::atomic::AtomicBool,
}

impl BlockDevice for Flaky {
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> buse::Result<()> {
        if self.fail_reads.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(buse::Error::invalid("injected read failure"));
        }
        self.inner.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> buse::Result<()> {
        if self.fail_writes.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(buse::Error::invalid("injected write failure"));
        }
        self.inner.write_at(offset, buf)
    }
    fn flush(&self) -> buse::Result<()> {
        self.inner.flush()
    }
}

#[test]
fn multipath_backend_failover_and_spec() {
    let spec = BackendSpec::parse("multipath:mem:64K,mem:64K").unwrap();
    assert_eq!(BackendSpec::parse(&spec.to_string()).unwrap(), spec);
    match &spec {
        BackendSpec::Driver(d) => assert_eq!(d.kind, buse::backends::DriverKind::Multipath),
        _ => panic!("expected multipath driver"),
    }
    assert!(BackendSpec::parse("multipath@4K:mem:64K,mem:64K").is_err());
    assert!(BackendSpec::parse("multipath:mem:64K,mem:32K")
        .unwrap()
        .open(true)
        .is_err());

    let first_backing: Arc<dyn BlockDevice> =
        Arc::new(MemoryBackend::new(64 * 1024, false).unwrap());
    let second_backing: Arc<dyn BlockDevice> =
        Arc::new(MemoryBackend::new(64 * 1024, false).unwrap());
    let flaky = Arc::new(Flaky {
        inner: first_backing.clone(),
        fail_reads: std::sync::atomic::AtomicBool::new(true),
        fail_writes: std::sync::atomic::AtomicBool::new(true),
    });
    let dev = buse::Multipath::new(vec![flaky.clone(), second_backing.clone()]).unwrap();
    assert_eq!(dev.paths(), 2);
    assert!(!dev.read_only());
    dev.write_at(0, b"multipath").unwrap();
    let mut buf = [0u8; 9];
    second_backing.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"multipath");
    dev.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"multipath");
    dev.discard(0, 512).unwrap();
    dev.flush().unwrap();

    // With the first path still failing, a fresh multipath device reads
    // through the second path and moves its active path there.
    let second = MemoryBackend::new(64 * 1024, false).unwrap();
    second.write_at(0, b"shared!").unwrap();
    first_backing.write_at(0, b"stale!!").unwrap();
    let dev = buse::Multipath::new(vec![flaky, Arc::new(second)]).unwrap();
    let mut buf = [0u8; 7];
    dev.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"shared!");
}

#[test]
fn cache_backend_read_write_and_spec() {
    let spec = BackendSpec::parse("cache@1K:mem:64K").unwrap();
    assert_eq!(BackendSpec::parse(&spec.to_string()).unwrap(), spec);
    match &spec {
        BackendSpec::Driver(d) => {
            assert_eq!(d.kind, buse::backends::DriverKind::Cache);
            assert_eq!(d.param, Some(1024));
        }
        _ => panic!("expected cache driver"),
    }
    assert!(BackendSpec::parse("cache@0:mem:64K")
        .unwrap()
        .open(false)
        .is_err());
    let dev = spec.open(false).unwrap();
    assert_eq!(dev.size(), 64 * 1024);
    let pattern: Vec<u8> = (0..4096).map(|i| (i * 37 + 11) as u8).collect();
    dev.write_at(700, &pattern).unwrap();
    let mut got = vec![0u8; pattern.len()];
    dev.read_at(700, &mut got).unwrap();
    assert_eq!(got, pattern);
    // Evict early sectors by reading more than the 1 KiB capacity.
    let mut scratch = [0u8; 1024];
    for offset in (0..64 * 1024).step_by(1024) {
        dev.read_at(offset, &mut scratch).unwrap();
    }
    dev.read_at(700, &mut got).unwrap();
    assert_eq!(got, pattern);
    dev.discard(700, 512).unwrap();
    let mut zeroed = vec![0xFFu8; 512];
    dev.read_at(700, &mut zeroed).unwrap();
    assert!(zeroed.iter().all(|&b| b == 0));
    dev.flush().unwrap();

    let ro = BackendSpec::parse("cache:mem:4K")
        .unwrap()
        .open(true)
        .unwrap();
    assert!(ro.read_only());
    assert!(ro.write_at(0, b"x").is_err());
    assert!(BackendSpec::parse("cache@1K:").is_err());
}

#[cfg(feature = "tls")]
fn tls_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tls")
        .join(name)
}

#[cfg(feature = "tls")]
fn spawn_tls_server(device: Arc<dyn BlockDevice>, read_only: bool) -> String {
    let listener = bind_ephemeral_listener();
    let addr = listener.local_addr().unwrap();
    let server = NbdServer::new(device, "buse", read_only)
        .with_tls(tls_fixture("server.pem"), tls_fixture("server.key"))
        .unwrap();
    thread::spawn(move || {
        let _ = server.serve(listener);
    });
    addr
}

#[cfg(feature = "tls")]
#[test]
fn nbd_tls_starttls_roundtrip_and_policy() {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(64 * 1024, false).unwrap());
    let addr = spawn_tls_server(dev, false);
    let (host, port) = addr.rsplit_once(':').unwrap();
    let ca = tls_fixture("ca.pem");

    let client = NbdClient::connect_tls(
        host,
        port.parse().unwrap(),
        "buse",
        false,
        Some(&ca),
        Some("localhost"),
    )
    .unwrap();
    assert_eq!(client.size(), 64 * 1024);
    assert!(!client.read_only());
    client.write_at(4096, b"nbd tls").unwrap();
    let mut buf = [0u8; 7];
    client.read_at(4096, &mut buf).unwrap();
    assert_eq!(&buf, b"nbd tls");
    client.flush().unwrap();
    client.discard(4096, 512).unwrap();
    let mut zeroed = [0xFFu8; 4];
    client.read_at(4096, &mut zeroed).unwrap();
    assert_eq!(&zeroed, &[0u8; 4]);

    // BackendSpec routes `nbds://` through the TLS client and canonicalizes
    // its CA/name query options.
    let spec_text = format!("nbds://{addr}/buse?ca={}&name=localhost", ca.display());
    let spec = BackendSpec::parse(&spec_text).unwrap();
    assert_eq!(BackendSpec::parse(&spec.to_string()).unwrap(), spec);
    let opened = spec.open(false).unwrap();
    opened.write_at(0, b"via spec").unwrap();
    let mut buf = [0u8; 8];
    opened.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"via spec");

    let ro = NbdClient::connect_tls(
        host,
        port.parse().unwrap(),
        "buse",
        true,
        Some(&ca),
        Some("localhost"),
    )
    .unwrap();
    assert!(ro.read_only());
    assert!(ro.write_at(0, b"x").is_err());

    // TLS-required server rejects plaintext export negotiation.
    assert!(NbdClient::connect(host, port.parse().unwrap(), "buse", false).is_err());
    // Certificate hostname verification fails for an unexpected name.
    assert!(NbdClient::connect_tls(
        host,
        port.parse().unwrap(),
        "buse",
        false,
        Some(&ca),
        Some("wrong.invalid")
    )
    .is_err());

    // TLS client reports an unsupported STARTTLS reply from a plaintext server.
    let plain: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(4096, false).unwrap());
    let plain_addr = spawn_server(plain, false);
    let (plain_host, plain_port) = plain_addr.rsplit_once(':').unwrap();
    assert!(NbdClient::connect_tls(
        plain_host,
        plain_port.parse().unwrap(),
        "buse",
        false,
        Some(&ca),
        Some("localhost")
    )
    .is_err());
}

#[cfg(feature = "tls")]
#[test]
fn nbd_tls_mutual_auth() {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBackend::new(64 * 1024, false).unwrap());
    let listener = bind_ephemeral_listener();
    let addr = listener.local_addr().unwrap();
    let server = NbdServer::new(dev, "buse", false)
        .with_mtls(
            tls_fixture("server.pem"),
            tls_fixture("server.key"),
            tls_fixture("ca.pem"),
        )
        .unwrap();
    thread::spawn(move || {
        let _ = server.serve(listener);
    });
    let (host, port) = addr.rsplit_once(':').unwrap();
    let port: u16 = port.parse().unwrap();
    let ca = tls_fixture("ca.pem");
    let client_cert = tls_fixture("client.pem");
    let client_key = tls_fixture("client.key");

    // No client certificate is rejected by the client-cert verifier.
    assert!(
        NbdClient::connect_tls(host, port, "buse", false, Some(&ca), Some("localhost")).is_err()
    );

    // Supplying only one half of the client identity fails locally.
    assert!(NbdClient::connect_mtls(
        host,
        port,
        "buse",
        false,
        Some(&ca),
        Some("localhost"),
        Some(&client_cert),
        None
    )
    .is_err());

    // Verified client certificate/key round-trips.
    let client = NbdClient::connect_mtls(
        host,
        port,
        "buse",
        false,
        Some(&ca),
        Some("localhost"),
        Some(&client_cert),
        Some(&client_key),
    )
    .unwrap();
    client.write_at(0, b"mtls").unwrap();
    let mut buf = [0u8; 4];
    client.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"mtls");

    // `nbds://` with cert/key query options carries the client identity.
    let spec = format!(
        "nbds://{addr}/buse?ca={}&name=localhost&cert={}&key={}",
        ca.display(),
        client_cert.display(),
        client_key.display()
    );
    let parsed = BackendSpec::parse(&spec).unwrap();
    assert_eq!(parsed.to_string(), spec);
    let opened = parsed.open(false).unwrap();
    opened.write_at(0, b"spec").unwrap();
    opened.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"spec");
}

#[cfg(feature = "tls")]
#[test]
fn cli_nbd_tls_serves_backend() {
    use std::process::Stdio;
    use std::time::Instant;

    let (addr, port_guard) = reserve_loopback_addr();
    let cert = tls_fixture("server.pem");
    let key = tls_fixture("server.key");
    let ca = tls_fixture("ca.pem");
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_buse"))
        .args([
            "nbd",
            "mem:64K",
            "--listen",
            &addr,
            "--export",
            "buse",
            "--tls-cert",
            cert.to_str().unwrap(),
            "--tls-key",
            key.to_str().unwrap(),
            "--tls-client-ca",
            ca.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut guard = ChildGuard(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(&addr).is_ok() {
            break;
        }
        if let Some(status) = guard.0.try_wait().unwrap() {
            panic!("buse nbd tls exited early ({status})");
        }
        assert!(Instant::now() < deadline, "buse nbd tls did not listen");
        thread::sleep(Duration::from_millis(20));
    }
    // The child owns the port now; other tests may allocate ephemeral ports.
    drop(port_guard);
    let (host, port) = addr.rsplit_once(':').unwrap();
    let client_cert = tls_fixture("client.pem");
    let client_key = tls_fixture("client.key");
    let client = NbdClient::connect_mtls(
        host,
        port.parse().unwrap(),
        "buse",
        false,
        Some(&ca),
        Some("localhost"),
        Some(&client_cert),
        Some(&client_key),
    )
    .unwrap();
    client.write_at(0, b"cli tls").unwrap();
    let mut buf = [0u8; 7];
    client.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"cli tls");
}

#[test]
fn cli_features_version_and_shared_parser() {
    let bin = env!("CARGO_BIN_EXE_buse");
    let out = std::process::Command::new(bin)
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    let version = String::from_utf8_lossy(&out.stdout);
    assert!(
        version.contains(&format!("buse {}", env!("CARGO_PKG_VERSION"))),
        "{version}"
    );
    let mut enabled = Vec::new();
    if cfg!(feature = "crypto") {
        enabled.push("crypto");
    }
    if cfg!(feature = "iscsi") {
        enabled.push("iscsi");
    }
    if cfg!(feature = "tls") {
        enabled.push("tls");
    }
    let expected_features = if enabled.is_empty() {
        "none".to_string()
    } else {
        enabled.join(",")
    };
    assert!(
        version.contains(&format!("features: {expected_features}")),
        "{version}"
    );

    let out = std::process::Command::new(bin)
        .args(["features", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!(
            "{{\"crypto\":{},\"iscsi\":{},\"tls\":{}}}",
            cfg!(feature = "crypto"),
            cfg!(feature = "iscsi"),
            cfg!(feature = "tls")
        )
    );

    let out = std::process::Command::new(bin)
        .arg("features")
        .output()
        .unwrap();
    assert!(out.status.success());
    let table = String::from_utf8_lossy(&out.stdout);
    for name in ["crypto", "iscsi", "tls", "PURPOSE"] {
        assert!(table.contains(name), "{table}");
    }

    // Options can appear before or after the backend and `--` ends options.
    let out = std::process::Command::new(bin)
        .args(["info", "--json", "--", "mem:4K"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "{\"backend\":\"mem:4K\",\"size\":4096,\"human_size\":\"4.00 KiB\",\"block_size\":512,\"read_only\":true}"
    );

    let out = std::process::Command::new(bin)
        .args(["info", "--bogus", "mem:4K"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown option: --bogus"));

    let out = std::process::Command::new(bin)
        .args(["info", "mem:4K", "--json=1"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not take a value"));

    let out = std::process::Command::new(bin)
        .args(["info", "mem:4K", "mem:8K"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("info takes one backend"));

    let out = std::process::Command::new(bin)
        .args(["create", "unused.img"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("create requires --size"));
}

#[test]
fn cli_parts_and_ciphers_json() {
    let bin = env!("CARGO_BIN_EXE_buse");

    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/partitions/disklabel-le.img");
    let out = std::process::Command::new(bin)
        .args(["parts", "--json", &format!("file:{}", fixture.display())])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8_lossy(&out.stdout);
    for needle in [
        "\"scheme\":\"disklabel\"",
        "\"sector_size\":512",
        "\"disk_id\":\"canary-le\"",
        "\"partitions\":[",
        "\"index\":1",
        "\"type_name\":\"4.3BSD\"",
        "\"name\":\"a\"",
        "\"start\":4096",
        "\"size\":16384",
        "\"bootable\":false",
        "\"flags\":",
    ] {
        assert!(json.contains(needle), "missing {needle} in {json}");
    }

    let out = std::process::Command::new(bin)
        .args(["ciphers", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let json = String::from_utf8_lossy(&out.stdout);
    let available = cfg!(feature = "crypto");
    assert!(
        json.contains(&format!("\"available\":{available},\"ciphers\":[")),
        "{json}"
    );
    for needle in [
        "\"name\":\"aes-256-xts\"",
        "\"name\":\"aes-256-gcm\"",
        "\"mode\":\"aead\"",
        "\"aliases\":[\"aes256-xts\"]",
        "\"aliases\":[\"chacha20poly1305\"]",
    ] {
        assert!(json.contains(needle), "missing {needle} in {json}");
    }
}

#[test]
fn cli_list_json_when_available() {
    let bin = env!("CARGO_BIN_EXE_buse");
    let plain = std::process::Command::new(bin)
        .arg("list")
        .output()
        .unwrap();
    if !plain.status.success() {
        // Platforms without the OS listing tool (e.g. Linux without ublk).
        return;
    }
    let out = std::process::Command::new(bin)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8_lossy(&out.stdout);
    assert!(json.starts_with("{\"output\":\""), "{json}");
    assert!(json.trim_end().ends_with("\"}"), "{json}");
}

#[test]
fn cli_json_documents_and_shared_parser_errors() {
    let bin = env!("CARGO_BIN_EXE_buse");
    let run = |args: &[&str]| std::process::Command::new(bin).args(args).output().unwrap();
    let assert_json_success = |out: &std::process::Output| {
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = std::str::from_utf8(&out.stdout).expect("stdout is UTF-8");
        assert_valid_json(text.trim());
    };

    assert_json_success(&run(&["info", "--json", "mem:4K"]));
    assert_json_success(&run(&["features", "--json"]));
    assert_json_success(&run(&["ciphers", "--json"]));
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/partitions/disklabel-le.img");
    let parts_spec = format!("file:{}", fixture.display());
    assert_json_success(&run(&["parts", "--json", &parts_spec]));
    if run(&["list"]).status.success() {
        assert_json_success(&run(&["list", "--json"]));
    }

    let out = run(&["info", "--bogus", "mem:4K"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown option: --bogus"), "{stderr}");

    let out = run(&["create", "--size"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("missing value for --size"), "{stderr}");

    // `--` ends option parsing, even when the positional starts with a dash.
    assert_json_success(&run(&["info", "--json", "--", "mem:4K"]));
    let out = run(&["info", "--", "--json"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("unknown option"), "{stderr}");
}

fn assert_valid_json(text: &str) {
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    parser.parse_value();
    parser.skip_ws();
    assert_eq!(
        parser.pos,
        parser.bytes.len(),
        "trailing data after JSON value: {text}"
    );
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) {
        self.skip_ws();
        match self.peek().expect("unexpected end of JSON") {
            b'{' => {
                self.pos += 1;
                self.parse_object();
            }
            b'[' => {
                self.pos += 1;
                self.parse_array();
            }
            b'"' => {
                self.pos += 1;
                self.parse_string();
            }
            b't' => self.parse_literal("true"),
            b'f' => self.parse_literal("false"),
            b'n' => self.parse_literal("null"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => panic!("unexpected byte {other:?} at JSON offset {}", self.pos),
        }
    }

    fn parse_object(&mut self) {
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return;
        }
        loop {
            self.skip_ws();
            assert_eq!(self.peek(), Some(b'"'), "object key must be a string");
            self.pos += 1;
            self.parse_string();
            self.skip_ws();
            assert_eq!(self.bump(), Some(b':'), "missing ':' after object key");
            self.parse_value();
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => break,
                other => panic!("invalid object separator {other:?} at offset {}", self.pos),
            }
        }
    }

    fn parse_array(&mut self) {
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return;
        }
        loop {
            self.parse_value();
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => break,
                other => panic!("invalid array separator {other:?} at offset {}", self.pos),
            }
        }
    }

    fn parse_string(&mut self) {
        loop {
            match self.bump().expect("unterminated JSON string") {
                b'"' => break,
                b'\\' => match self.bump().expect("unterminated JSON escape") {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                    b'u' => {
                        for _ in 0..4 {
                            let digit = self.bump().expect("unterminated unicode escape");
                            assert!(
                                digit.is_ascii_hexdigit(),
                                "invalid unicode escape digit {:?}",
                                digit as char
                            );
                        }
                    }
                    other => panic!("invalid JSON escape {:?} at offset {}", other, self.pos),
                },
                byte if byte < 0x20 => {
                    panic!("unescaped control byte at JSON offset {}", self.pos - 1)
                }
                _ => {}
            }
        }
    }

    fn parse_number(&mut self) {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.bump() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            other => panic!("invalid JSON number {other:?} at offset {}", self.pos),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            assert!(
                matches!(self.peek(), Some(b'0'..=b'9')),
                "missing fraction digits"
            );
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            assert!(
                matches!(self.peek(), Some(b'0'..=b'9')),
                "missing exponent digits"
            );
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
    }

    fn parse_literal(&mut self, literal: &str) {
        for expected in literal.bytes() {
            assert_eq!(
                self.bump(),
                Some(expected),
                "invalid literal starting at JSON offset {}",
                self.pos
            );
        }
    }
}
