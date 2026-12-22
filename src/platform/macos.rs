//! macOS block frontend: DiskImages / `diskutil image attach` (or `hdiutil`).
//!
//! macOS has no user-space virtual block driver framework in the FUSE sense
//! (BlockStorageDeviceDriverKit is for real hardware and needs an Apple
//! entitlement), so buse uses a raw/sparse image file attached by the built-in
//! DiskImages driver. The resulting `/dev/diskN` is a local block device — it
//! is not a network volume, so it does not hit the TCC NetworkVolumes gate.

use crate::backends::BackendSpec;
use crate::error::{Error, Result};
use std::process::{Command, Output};

fn parse_device(stdout: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stdout);
    for line in text.lines() {
        for token in line.split_whitespace() {
            if token.starts_with("/dev/disk") {
                return Some(token.to_string());
            }
        }
    }
    None
}

fn stderr_of(out: &Output) -> String {
    let s = String::from_utf8_lossy(&out.stderr);
    s.trim().to_string()
}

pub fn attach(spec: &BackendSpec, read_only: bool) -> Result<()> {
    let path = spec.file_path().ok_or_else(|| {
        Error::unsupported(
            "macOS attach requires a single raw image file; memory and driver \
             backends can only be served over NBD (e.g. `buse nbd <backend>`)",
        )
    })?;
    if !path.exists() {
        return Err(Error::invalid(format!(
            "image does not exist: {}",
            path.display()
        )));
    }

    // Preferred: modern `diskutil image attach` (macOS 26+).
    let mut cmd = Command::new("diskutil");
    cmd.arg("image")
        .arg("attach")
        .arg("--mountPolicy")
        .arg("noMount");
    if read_only {
        cmd.arg("--readOnly");
    }
    cmd.arg(path);
    if let Ok(out) = cmd.output() {
        if out.status.success() {
            if let Some(dev) = parse_device(&out.stdout) {
                println!("{dev}");
                return Ok(());
            }
        }
    }

    // Fallback: `hdiutil attach` (older macOS; deprecated on macOS 27 but works).
    let mut hdi = Command::new("hdiutil");
    hdi.arg("attach")
        .arg("-nomount")
        .arg("-noverify")
        .arg("-imagekey")
        .arg("diskimage-class=CRawDiskImage");
    if read_only {
        hdi.arg("-readonly");
    }
    hdi.arg(path);
    let out = hdi.output()?;
    if out.status.success() {
        if let Some(dev) = parse_device(&out.stdout) {
            println!("{dev}");
            return Ok(());
        }
        return Err(Error::invalid("hdiutil did not report a /dev/disk device"));
    }
    Err(Error::invalid(format!(
        "failed to attach {}: {}",
        path.display(),
        stderr_of(&out)
    )))
}

pub fn detach(target: &str) -> Result<()> {
    if !target.starts_with("/dev/disk") {
        return Err(Error::invalid(
            "macOS detach expects a device node such as /dev/disk4",
        ));
    }
    // Modern path.
    if let Ok(out) = Command::new("diskutil").arg("eject").arg(target).output() {
        if out.status.success() {
            println!("ejected {target}");
            return Ok(());
        }
    }
    // Fallback.
    let out = Command::new("hdiutil").arg("detach").arg(target).output()?;
    if out.status.success() {
        println!("detached {target}");
        Ok(())
    } else {
        Err(Error::invalid(format!(
            "failed to detach {target}: {}",
            stderr_of(&out)
        )))
    }
}

pub fn list() -> Result<String> {
    let out = Command::new("diskutil").arg("list").output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(Error::invalid(format!(
            "diskutil list failed: {}",
            stderr_of(&out)
        )))
    }
}
