//! Linux block frontend: ublk.
//!
//! `ublk` is a generic userspace block driver (mainline since Linux 6.0).
//! buse serves its backend over a local Unix-socket NBD server and asks the
//! `ublk` tool (from ublksrv) to create an NBD-backed ublk device:
//!
//! ```mermaid
//! flowchart LR
//!     APP["application / filesystem"] --> DEV["/dev/ublkbN"]
//!     DEV --> UBLK["ublk_drv"]
//!     UBLK <-->|"NBD over Unix socket"| BUSE["buse NBD server"]
//!     BUSE --> BACKEND["buse BlockDevice stack"]
//!     TOOL["ublk add -t nbd"] -.->|creates| UBLK
//! ```
//!
//! This gives a real `/dev/ublkbN` whose I/O is served by buse in userspace.

use crate::backends::BackendSpec;
use crate::error::{Error, Result};
use crate::nbd::{NbdListener, NbdServer};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: i32) {
    STOP.store(true, Ordering::SeqCst);
}

extern "C" {
    fn signal(signum: i32, handler: usize) -> usize;
}

fn install_signal_handlers() {
    unsafe {
        signal(2, on_signal as *const () as usize); // SIGINT
        signal(15, on_signal as *const () as usize); // SIGTERM
    }
}

fn ublk_list_output() -> Result<String> {
    let out = Command::new("ublk").arg("list").output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::unsupported("ublk tool not found; install ublksrv and load ublk_drv")
        } else {
            Error::Io(e)
        }
    })?;
    if !out.status.success() {
        return Err(Error::invalid(format!(
            "ublk list failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn used_ids(list: &str) -> Vec<u32> {
    let mut ids = Vec::new();
    for line in list.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        for w in words.windows(3) {
            if w[0] == "dev" && w[1] == "id" {
                if let Ok(id) = w[2].trim_end_matches(':').parse::<u32>() {
                    ids.push(id);
                }
            }
        }
    }
    ids
}

fn pick_free_id() -> Result<u32> {
    let list = ublk_list_output()?;
    let used = used_ids(&list);
    for id in 0..1024u32 {
        if !used.contains(&id) {
            return Ok(id);
        }
    }
    Err(Error::invalid("no free ublk device id in range 0..1024"))
}

pub fn attach(spec: &BackendSpec, read_only: bool, export: &str) -> Result<()> {
    // Fail early if ublk isn't available.
    let id = pick_free_id()?;
    let device = spec.open(read_only)?;
    let sock_path = std::env::temp_dir().join(format!("buse-{}-{}.sock", std::process::id(), id));
    let listener = NbdListener::unix(&sock_path)?;
    let server = NbdServer::new(device, export.to_string(), read_only);
    thread::spawn(move || {
        if let Err(e) = server.serve(listener) {
            eprintln!("buse: NBD server stopped: {e}");
        }
    });

    let mut cmd = Command::new("ublk");
    cmd.arg("add")
        .arg("-t")
        .arg("nbd")
        .arg("-n")
        .arg(id.to_string())
        .arg("--unix")
        .arg(&sock_path)
        .arg("--export_name")
        .arg(export);
    if read_only {
        cmd.arg("--read_only");
    }
    let out = cmd.output()?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&sock_path);
        return Err(Error::invalid(format!(
            "ublk add failed: {} {}",
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    let dev = format!("/dev/ublkb{id}");
    println!("{dev}");
    eprintln!("buse: attached {dev} (ublk id {id}); press Ctrl-C to detach");

    STOP.store(false, Ordering::SeqCst);
    install_signal_handlers();
    while !STOP.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(200));
        // `buse detach` from another shell deletes the device behind our
        // back; notice that and exit instead of lingering forever.
        if !STOP.load(Ordering::SeqCst) && !std::path::Path::new(&dev).exists() {
            eprintln!("buse: {dev} was detached");
            let _ = std::fs::remove_file(&sock_path);
            return Ok(());
        }
    }

    let del = Command::new("ublk")
        .arg("del")
        .arg("-n")
        .arg(id.to_string())
        .output();
    match del {
        Ok(o) if o.status.success() => eprintln!("buse: detached {dev}"),
        Ok(o) => eprintln!(
            "buse: ublk del failed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => eprintln!("buse: failed to run ublk del: {e}"),
    }
    let _ = std::fs::remove_file(&sock_path);
    Ok(())
}

pub fn detach(target: &str) -> Result<()> {
    let id = parse_ublk_id(target)?;
    let out = Command::new("ublk")
        .arg("del")
        .arg("-n")
        .arg(id.to_string())
        .output()?;
    if out.status.success() {
        println!("detached ublk device {id}");
        Ok(())
    } else {
        Err(Error::invalid(format!(
            "ublk del -n {id} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

fn parse_ublk_id(target: &str) -> Result<u32> {
    if let Ok(id) = target.parse::<u32>() {
        return Ok(id);
    }
    if let Some(rest) = target.strip_prefix("/dev/ublkb") {
        if let Ok(id) = rest.parse::<u32>() {
            return Ok(id);
        }
    }
    if let Some(rest) = target.strip_prefix("ublkb") {
        if let Ok(id) = rest.parse::<u32>() {
            return Ok(id);
        }
    }
    Err(Error::invalid(
        "Linux detach expects a ublk id or /dev/ublkbN",
    ))
}

pub fn list() -> Result<String> {
    ublk_list_output()
}
