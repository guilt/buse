//! BSD block frontend: native vnode-backed disks.
//!
//! Each BSD has a small kernel vnode-disk driver that turns a raw/sparse image
//! file into a real block device, so no NBD client or kernel extension is
//! needed for a single file-backed image:
//!
//! | OS | Attach | Device | Detach | List |
//! |---|---|---|---|---|
//! | FreeBSD | `mdconfig -a -t vnode -f IMAGE [-o readonly]` | `/dev/mdN` | `mdconfig -d -u mdN` | `mdconfig -l -v` |
//! | DragonFly BSD | `vnconfig -c vn IMAGE` | `/dev/vnN` | `vnconfig -u vnN` | `vnconfig -l` |
//! | NetBSD | `vndconfig -c [-r] vndN IMAGE` | `/dev/vndNd` | `vndconfig -u vndN` | `vndconfig -l` |
//! | OpenBSD | `vnconfig IMAGE` | `/dev/vndNc` | `vnconfig -u vndN` | `vnconfig -l` |
//!
//! FreeBSD (`mdconfig -o readonly`) and NetBSD (`vndconfig -r`) support
//! read-only attach; DragonFly and OpenBSD reject `--read-only` and point at
//! `buse nbd --read-only` instead. Memory
//! disks, RAID sets, encrypted volumes, image containers and other composed
//! topologies are not image files, so serve them over NBD (`buse nbd`) or
//! iSCSI (`buse iscsi` on FreeBSD/NetBSD/OpenBSD where an initiator exists).

use crate::backends::BackendSpec;
use crate::error::{Error, Result};
use std::path::Path;
use std::process::{Command, Output};

fn stderr_of(out: &Output) -> String {
    let text = String::from_utf8_lossy(&out.stderr);
    text.trim().to_string()
}

fn run(cmd: &mut Command, tool: &str) -> Result<Output> {
    match cmd.output() {
        Ok(out) => Ok(out),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::unsupported(format!(
            "{tool} not found; install it or serve the backend with `buse nbd`"
        ))),
        Err(e) => Err(e.into()),
    }
}

fn require_image(spec: &BackendSpec) -> Result<&Path> {
    let path = spec.file_path().ok_or_else(|| {
        Error::unsupported(
            "BSD attach requires a single raw/sparse image file; serve other \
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

fn require_success(out: &Output, what: &str) -> Result<()> {
    if out.status.success() {
        Ok(())
    } else {
        Err(Error::invalid(format!("{what} failed: {}", stderr_of(out))))
    }
}

#[cfg(any(target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd"))]
fn parse_unit(stdout: &[u8], prefix: &str, what: &str) -> Result<String> {
    let text = String::from_utf8_lossy(stdout);
    let raw = text
        .split_whitespace()
        .last()
        .unwrap_or("")
        .trim_start_matches("/dev/");
    let valid = raw.starts_with(prefix)
        && raw.len() > prefix.len()
        && raw[prefix.len()..].chars().all(|c| c.is_ascii_digit());
    if valid {
        Ok(raw.to_string())
    } else {
        Err(Error::invalid(format!(
            "{what} reported unexpected device name '{raw}'"
        )))
    }
}

/// Extract `prefix + digits` from `prefix + digits + optional suffix`.
#[cfg(any(target_os = "dragonfly", target_os = "netbsd", target_os = "openbsd"))]
fn unit_with_prefix(target: &str, prefix: &str, what: &str) -> Result<String> {
    let raw = target.trim().trim_start_matches("/dev/");
    let Some(rest) = raw.strip_prefix(prefix) else {
        return Err(Error::invalid(what));
    };
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty()
        || !rest[digits.len()..]
            .chars()
            .all(|c| c.is_ascii_alphabetic())
    {
        return Err(Error::invalid(what));
    }
    Ok(format!("{prefix}{digits}"))
}

// ---------------------------------------------------------------- FreeBSD md

#[cfg(target_os = "freebsd")]
fn freebsd_unit(target: &str) -> Option<String> {
    let raw = target.trim().trim_start_matches("/dev/");
    if let Some(rest) = raw.strip_prefix("md") {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return Some(format!("md{rest}"));
        }
    }
    if !raw.is_empty() && raw.chars().all(|c| c.is_ascii_digit()) {
        return Some(format!("md{raw}"));
    }
    None
}

#[cfg(target_os = "freebsd")]
pub fn attach(spec: &BackendSpec, read_only: bool) -> Result<()> {
    let path = require_image(spec)?;
    let mut cmd = Command::new("mdconfig");
    cmd.args(["-a", "-t", "vnode", "-f"]).arg(path);
    if read_only {
        cmd.args(["-o", "readonly"]);
    }
    let out = run(&mut cmd, "mdconfig")?;
    if !out.status.success() {
        return Err(Error::invalid(format!(
            "mdconfig failed: {}",
            stderr_of(&out)
        )));
    }
    let unit = parse_unit(&out.stdout, "md", "mdconfig")?;
    println!("/dev/{unit}");
    Ok(())
}

#[cfg(target_os = "freebsd")]
pub fn detach(target: &str) -> Result<()> {
    let unit = freebsd_unit(target)
        .ok_or_else(|| Error::invalid("FreeBSD detach expects mdN, /dev/mdN or a unit number"))?;
    let mut cmd = Command::new("mdconfig");
    cmd.args(["-d", "-u", &unit]);
    let out = run(&mut cmd, "mdconfig")?;
    require_success(&out, &format!("mdconfig -d -u {unit}"))?;
    println!("detached {unit}");
    Ok(())
}

#[cfg(target_os = "freebsd")]
pub fn list() -> Result<String> {
    let mut cmd = Command::new("mdconfig");
    cmd.args(["-l", "-v"]);
    let out = run(&mut cmd, "mdconfig")?;
    require_success(&out, "mdconfig -l -v")?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

// ------------------------------------------------------- DragonFly BSD vn(4)

#[cfg(target_os = "dragonfly")]
pub fn attach(spec: &BackendSpec, read_only: bool) -> Result<()> {
    let path = require_image(spec)?;
    if read_only {
        return Err(Error::unsupported(
            "DragonFly vnconfig has no read-only attach mode; use `buse nbd <backend> --read-only`",
        ));
    }
    // `vn` asks vnconfig for an autocloned unit and prints its name.
    let mut cmd = Command::new("vnconfig");
    cmd.args(["-c", "vn"]).arg(path);
    let out = run(&mut cmd, "vnconfig")?;
    if !out.status.success() {
        return Err(Error::invalid(format!(
            "vnconfig failed: {}",
            stderr_of(&out)
        )));
    }
    let unit = parse_unit(&out.stdout, "vn", "vnconfig")?;
    println!("/dev/{unit}");
    Ok(())
}

#[cfg(target_os = "dragonfly")]
pub fn detach(target: &str) -> Result<()> {
    let unit = unit_with_prefix(target, "vn", "DragonFly detach expects vnN or /dev/vnN")?;
    let mut cmd = Command::new("vnconfig");
    cmd.args(["-u", &unit]);
    let out = run(&mut cmd, "vnconfig")?;
    require_success(&out, &format!("vnconfig -u {unit}"))?;
    println!("detached {unit}");
    Ok(())
}

#[cfg(target_os = "dragonfly")]
pub fn list() -> Result<String> {
    let mut cmd = Command::new("vnconfig");
    cmd.arg("-l");
    let out = run(&mut cmd, "vnconfig")?;
    require_success(&out, "vnconfig -l")?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

// -------------------------------------------------------------- NetBSD vnd(4)

#[cfg(target_os = "netbsd")]
fn netbsd_free_units() -> Vec<String> {
    let mut units = Vec::new();
    if let Ok(out) = Command::new("vndconfig").arg("-l").output() {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some((name, status)) = line.split_once(':') {
                    let name = name.trim();
                    let valid = name.strip_prefix("vnd").is_some_and(|rest| {
                        !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
                    });
                    if valid && status.to_ascii_lowercase().contains("not") {
                        units.push(name.to_string());
                    }
                }
            }
        }
    }
    units
}

#[cfg(target_os = "netbsd")]
pub fn attach(spec: &BackendSpec, read_only: bool) -> Result<()> {
    let path = require_image(spec)?;
    let mut candidates = netbsd_free_units();
    if candidates.is_empty() {
        candidates.extend((0..16).map(|n| format!("vnd{n}")));
    }
    let mut last_error = String::new();
    for unit in candidates {
        let mut cmd = Command::new("vndconfig");
        cmd.arg("-c");
        if read_only {
            cmd.arg("-r");
        }
        cmd.arg(&unit).arg(path);
        let out = run(&mut cmd, "vndconfig")?;
        if out.status.success() {
            println!("/dev/{unit}d");
            return Ok(());
        }
        last_error = stderr_of(&out);
        let lower = last_error.to_ascii_lowercase();
        if !(lower.contains("in use") || lower.contains("already") || lower.contains("configured"))
        {
            break;
        }
    }
    Err(Error::invalid(format!("vndconfig failed: {last_error}")))
}

#[cfg(target_os = "netbsd")]
pub fn detach(target: &str) -> Result<()> {
    let unit = unit_with_prefix(target, "vnd", "NetBSD detach expects vndN or /dev/vndNd")?;
    let mut cmd = Command::new("vndconfig");
    cmd.args(["-u", &unit]);
    let out = run(&mut cmd, "vndconfig")?;
    require_success(&out, &format!("vndconfig -u {unit}"))?;
    println!("detached {unit}");
    Ok(())
}

#[cfg(target_os = "netbsd")]
pub fn list() -> Result<String> {
    let mut cmd = Command::new("vndconfig");
    cmd.arg("-l");
    let out = run(&mut cmd, "vndconfig")?;
    require_success(&out, "vndconfig -l")?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

// ------------------------------------------------------------- OpenBSD vnd(4)

#[cfg(target_os = "openbsd")]
pub fn attach(spec: &BackendSpec, read_only: bool) -> Result<()> {
    let path = require_image(spec)?;
    if read_only {
        return Err(Error::unsupported(
            "OpenBSD vnconfig has no read-only attach mode; use `buse nbd <backend> --read-only`",
        ));
    }
    // Omitting the device asks vnconfig to allocate one and print its name.
    let mut cmd = Command::new("vnconfig");
    cmd.arg(path);
    let out = run(&mut cmd, "vnconfig")?;
    if !out.status.success() {
        return Err(Error::invalid(format!(
            "vnconfig failed: {}",
            stderr_of(&out)
        )));
    }
    let unit = parse_unit(&out.stdout, "vnd", "vnconfig")?;
    println!("/dev/{unit}c");
    Ok(())
}

#[cfg(target_os = "openbsd")]
pub fn detach(target: &str) -> Result<()> {
    let unit = unit_with_prefix(target, "vnd", "OpenBSD detach expects vndN or /dev/vndNc")?;
    let mut cmd = Command::new("vnconfig");
    cmd.args(["-u", &unit]);
    let out = run(&mut cmd, "vnconfig")?;
    require_success(&out, &format!("vnconfig -u {unit}"))?;
    println!("detached {unit}");
    Ok(())
}

#[cfg(target_os = "openbsd")]
pub fn list() -> Result<String> {
    let mut cmd = Command::new("vnconfig");
    cmd.arg("-l");
    let out = run(&mut cmd, "vnconfig")?;
    require_success(&out, "vnconfig -l")?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
