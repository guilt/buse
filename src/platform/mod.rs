use crate::backends::BackendSpec;
use crate::error::Result;

#[cfg(any(
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
pub mod bsd;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(any(target_os = "illumos", target_os = "solaris"))]
pub mod solaris;
#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(all(target_os = "windows", feature = "iscsi"))]
pub mod windows_iscsi;

/// Attach `spec` as an OS block volume.
///
/// * Linux     — starts an in-process NBD server and creates a ublk device.
/// * macOS     — attaches a raw image via DiskImages (`diskutil image attach`).
/// * BSDs      — attaches a raw image as a vnode disk (`mdconfig` on FreeBSD,
///   `vnconfig` on DragonFly/OpenBSD, `vndconfig` on NetBSD).
/// * illumos / Solaris — attaches a raw image as a lofi loopback device
///   (`lofiadm`).
/// * Windows   — attaches a VHD/VHDX via the Virtual Disk API (`virtdisk.dll`),
///   or any backend through a local iSCSI target when built with
///   `--features iscsi`.
pub fn attach(spec: &BackendSpec, read_only: bool, export: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = export;
        macos::attach(spec, read_only)
    }
    #[cfg(target_os = "linux")]
    {
        linux::attach(spec, read_only, export)
    }
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        let _ = export;
        bsd::attach(spec, read_only)
    }
    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    {
        let _ = export;
        solaris::attach(spec, read_only)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = export;
        windows::attach(spec, read_only)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris"
    )))]
    {
        let _ = (spec, read_only, export);
        Err(crate::Error::unsupported(
            "no platform attach backend for this OS",
        ))
    }
}

/// Detach a previously attached volume.
pub fn detach(target: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        macos::detach(target)
    }
    #[cfg(target_os = "linux")]
    {
        linux::detach(target)
    }
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        bsd::detach(target)
    }
    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    {
        solaris::detach(target)
    }
    #[cfg(target_os = "windows")]
    {
        windows::detach(target)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris"
    )))]
    {
        let _ = target;
        Err(crate::Error::unsupported(
            "no platform detach backend for this OS",
        ))
    }
}

/// List attached volumes using the OS tooling.
pub fn list() -> Result<String> {
    #[cfg(target_os = "macos")]
    {
        macos::list()
    }
    #[cfg(target_os = "linux")]
    {
        linux::list()
    }
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        bsd::list()
    }
    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    {
        solaris::list()
    }
    #[cfg(target_os = "windows")]
    {
        windows::list()
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris"
    )))]
    {
        Err(crate::Error::unsupported(
            "no platform list backend for this OS",
        ))
    }
}
