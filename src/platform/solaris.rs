//! illumos / Solaris block frontend: lofi loopback devices.
//!
//! illumos and Solaris expose files as block devices through the lofi
//! loopback driver, controlled by `lofiadm(8)`:
//!
//! | Operation | Command | Device |
//! |---|---|---|
//! | Attach read/write | `lofiadm -a IMAGE` | `/dev/lofi/N` |
//! | Attach read-only (illumos) | `lofiadm -r -a IMAGE` | `/dev/lofi/N` |
//! | Attach read-only (Solaris 11.4) | `lofiadm -r IMAGE` (removable lofi) | `/dev/lofi/N` |
//! | Detach | `lofiadm -d /dev/lofi/N` | — |
//! | List | `lofiadm` | — |
//!
//! `lofiadm` picks an unused unit and prints its full device path. Default
//! (unlabeled) loopback devices are used so the entire image is visible at
//! `/dev/lofi/N` (character device `/dev/rlofi/N`), without creating
//! `/dev/{dsk,rdsk}` links or requiring a partition table. Mappings are not
//! persistent across reboots and state-changing operations require write
//! access to `/dev/lofictl` (normally root).
//!
//! Only a single raw/sparse image file can be attached this way; memory
//! disks, RAID sets, encrypted volumes, image containers and other composed
//! topologies should be served over NBD (`buse nbd`) or iSCSI (`buse iscsi`).

use crate::backends::BackendSpec;
use crate::error::{Error, Result};
use std::path::Path;
use std::process::{Command, Output};

fn lofiadm_command() -> Command {
    let system = Path::new("/usr/sbin/lofiadm");
    if system.exists() {
        Command::new(system)
    } else {
        Command::new("lofiadm")
    }
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).trim().to_string()
}

fn run(cmd: &mut Command) -> Result<Output> {
    match cmd.output() {
        Ok(out) => Ok(out),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::unsupported(
            "lofiadm not found; install illumos/Solaris lofi tools or serve the backend with `buse nbd`",
        )),
        Err(e) => Err(e.into()),
    }
}

fn require_image(spec: &BackendSpec) -> Result<&Path> {
    let path = spec.file_path().ok_or_else(|| {
        Error::unsupported(
            "Solaris/illumos attach requires a single raw/sparse image file; serve other \
             topologies over NBD (`buse nbd <backend>`) or iSCSI instead",
        )
    })?;
    if !path.exists() {
        return Err(Error::invalid(format!(
            "image does not exist: {}",
            path.display()
        )));
    }
    Ok(path)
}

fn parse_attach_device(stdout: &[u8]) -> Result<String> {
    let text = String::from_utf8_lossy(stdout);
    let raw = text.trim();
    let unit = raw.strip_prefix("/dev/lofi/");
    if let Some(unit) = unit {
        if !unit.is_empty() && unit.chars().all(|c| c.is_ascii_digit()) {
            return Ok(raw.to_string());
        }
    }
    Err(Error::invalid(format!(
        "lofiadm reported unexpected device name '{raw}'"
    )))
}

fn normalize_device(target: &str) -> Option<String> {
    let raw = target.trim();
    let rest = raw
        .strip_prefix("/dev/lofi/")
        .or_else(|| raw.strip_prefix("lofi/"))
        .or_else(|| raw.strip_prefix("lofi"))
        .unwrap_or(raw);
    if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
        return Some(format!("/dev/lofi/{rest}"));
    }
    None
}

pub fn attach(spec: &BackendSpec, read_only: bool) -> Result<()> {
    let path = require_image(spec)?;
    let mut cmd = lofiadm_command();
    if read_only {
        // illumos: `-r` before `-a` opens the backing file read-only.
        #[cfg(target_os = "illumos")]
        {
            cmd.arg("-r");
            cmd.arg("-a");
        }
        // Oracle Solaris 11.4: `-r FILE` adds a read-only removable lofi.
        #[cfg(target_os = "solaris")]
        {
            cmd.arg("-r");
        }
    } else {
        cmd.arg("-a");
    }
    cmd.arg(path);
    let out = run(&mut cmd)?;
    if !out.status.success() {
        return Err(Error::invalid(format!(
            "lofiadm failed: {}",
            stderr_of(&out)
        )));
    }
    let device = parse_attach_device(&out.stdout)?;
    println!("{device}");
    Ok(())
}

pub fn detach(target: &str) -> Result<()> {
    let device = normalize_device(target).ok_or_else(|| {
        Error::invalid("Solaris/illumos detach expects /dev/lofi/N, lofiN, lofi/N or a unit number")
    })?;
    let mut cmd = lofiadm_command();
    cmd.args(["-d", &device]);
    let out = run(&mut cmd)?;
    if !out.status.success() {
        return Err(Error::invalid(format!(
            "lofiadm -d {device} failed: {}",
            stderr_of(&out)
        )));
    }
    println!("detached {device}");
    Ok(())
}

pub fn list() -> Result<String> {
    let mut cmd = lofiadm_command();
    let out = run(&mut cmd)?;
    if !out.status.success() {
        return Err(Error::invalid(format!(
            "lofiadm failed: {}",
            stderr_of(&out)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
