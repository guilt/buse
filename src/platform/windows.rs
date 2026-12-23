//! Windows block frontend: Virtual Disk API (`virtdisk.dll`) for VHD/VHDX,
//! plus the `iscsi` module for arbitrary backends when built with
//! `--features iscsi`.
//!
//! Attaches VHD/VHDX image files as Windows disks. `buse create --vhd` or
//! `buse make-vhd` can produce fixed VHD files from raw images. Attaching
//! requires Administrator privileges.
//!
//! Compatibility:
//! * Windows Vista — no Virtual Disk API (`virtdisk.dll` was added in
//!   Windows 7 / Server 2008 R2). The rest of buse (CLI, VHD creation, NBD)
//!   works; `attach`/`detach` return a clear unsupported error because the
//!   DLL is loaded dynamically at runtime rather than imported at load time.
//! * Windows 7 / Server 2008 R2 — VHD attach/detach.
//! * Windows 8 / Server 2012+ — VHD and VHDX attach/detach.

use crate::backends::BackendSpec;
use crate::error::{Error, Result};
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

type Handle = *mut c_void;
type Dword = u32;
type Bool = i32;

const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

const VIRTUAL_STORAGE_TYPE_DEVICE_VHD: u32 = 2;
const VIRTUAL_STORAGE_TYPE_DEVICE_VHDX: u32 = 3;

const VIRTUAL_DISK_ACCESS_READ: u32 = 0x000d_0000;
const VIRTUAL_DISK_ACCESS_ALL: u32 = 0x003f_0000;

const ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY: u32 = 0x0000_0001;
const ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME: u32 = 0x0000_0004;

const OPEN_VIRTUAL_DISK_VERSION_1: u32 = 1;
const ATTACH_VIRTUAL_DISK_VERSION_1: u32 = 1;

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const VENDOR_MICROSOFT: Guid = Guid {
    data1: 0xEC98_4AEC,
    data2: 0xA0F9,
    data3: 0x47E9,
    data4: [0x90, 0x1F, 0x71, 0x41, 0x5A, 0x66, 0x34, 0x5B],
};

#[repr(C)]
struct VirtualStorageType {
    device_id: u32,
    vendor_id: Guid,
}

#[repr(C)]
struct OpenVirtualDiskParameters {
    version: u32,
    // Version 1: ULONG RWDepth. The real union is larger in later versions
    // (GUIDs etc.), so reserve plenty of zeroed space; keeping u32 alignment
    // places RWDepth at the offset Windows expects (4).
    data: [u32; 16],
}

#[repr(C)]
struct AttachVirtualDiskParameters {
    version: u32,
    reserved: u32,
}

// The Virtual Disk API is loaded at runtime instead of via `#[link(name =
// "virtdisk")]`, so the executable still starts on Windows Vista (which has
// no virtdisk.dll) and can report a clean "requires Windows 7+" error.
type OpenVirtualDiskFn = unsafe extern "system" fn(
    virtual_storage_type: *const VirtualStorageType,
    path: *const u16,
    virtual_disk_access_mask: u32,
    flags: u32,
    parameters: *mut OpenVirtualDiskParameters,
    handle: *mut Handle,
) -> Dword;
type AttachVirtualDiskFn = unsafe extern "system" fn(
    virtual_disk_handle: Handle,
    security_descriptor: *const c_void,
    flags: u32,
    provider_specific_flags: u32,
    parameters: *const AttachVirtualDiskParameters,
    overlapped: *mut c_void,
) -> Dword;
type DetachVirtualDiskFn = unsafe extern "system" fn(
    virtual_disk_handle: Handle,
    flags: u32,
    provider_specific_flags: u32,
) -> Dword;
type GetVirtualDiskPhysicalPathFn = unsafe extern "system" fn(
    virtual_disk_handle: Handle,
    disk_path_size_in_bytes: *mut u32,
    disk_path: *mut u16,
) -> Dword;

struct Virtdisk {
    _module: *mut c_void,
    open_virtual_disk: OpenVirtualDiskFn,
    attach_virtual_disk: AttachVirtualDiskFn,
    detach_virtual_disk: DetachVirtualDiskFn,
    get_virtual_disk_physical_path: GetVirtualDiskPhysicalPathFn,
}

// The function pointers and module handle are immutable and only call
// thread-safe Win32 APIs.
unsafe impl Send for Virtdisk {}
unsafe impl Sync for Virtdisk {}

#[link(name = "kernel32")]
extern "system" {
    fn CloseHandle(handle: Handle) -> Bool;
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> Bool;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *const c_void;
}

unsafe fn load_proc(module: *mut c_void, name: &[u8]) -> Option<*const c_void> {
    let p = GetProcAddress(module, name.as_ptr());
    if p.is_null() {
        None
    } else {
        Some(p)
    }
}

fn load_virtdisk() -> Option<Virtdisk> {
    let name: Vec<u16> = "virtdisk.dll"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let module = unsafe { LoadLibraryW(name.as_ptr()) };
    if module.is_null() {
        return None;
    }
    unsafe {
        let loaded = (|| {
            let open = load_proc(module, b"OpenVirtualDisk\0")?;
            let attach = load_proc(module, b"AttachVirtualDisk\0")?;
            let detach = load_proc(module, b"DetachVirtualDisk\0")?;
            let physical = load_proc(module, b"GetVirtualDiskPhysicalPath\0")?;
            Some(Virtdisk {
                _module: module,
                open_virtual_disk: std::mem::transmute::<*const c_void, OpenVirtualDiskFn>(open),
                attach_virtual_disk: std::mem::transmute::<*const c_void, AttachVirtualDiskFn>(
                    attach,
                ),
                detach_virtual_disk: std::mem::transmute::<*const c_void, DetachVirtualDiskFn>(
                    detach,
                ),
                get_virtual_disk_physical_path: std::mem::transmute::<
                    *const c_void,
                    GetVirtualDiskPhysicalPathFn,
                >(physical),
            })
        })();
        if loaded.is_none() {
            FreeLibrary(module);
        }
        loaded
    }
}

fn virtdisk() -> Result<&'static Virtdisk> {
    static LIB: OnceLock<Option<Virtdisk>> = OnceLock::new();
    LIB.get_or_init(load_virtdisk).as_ref().ok_or_else(|| {
        Error::unsupported(
            "Virtual Disk API (virtdisk.dll) is not available on this Windows version; \
             attach/detach requires Windows 7 / Server 2008 R2 or later",
        )
    })
}

fn wide(path: &Path) -> Vec<u16> {
    OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn last_error(context: &str, code: Dword) -> Error {
    let io = std::io::Error::from_raw_os_error(code as i32);
    Error::invalid(format!("{context} failed (error {code}: {io})"))
}

fn open_virtual_disk(path: &Path, access: u32) -> Result<Handle> {
    let lib = virtdisk()?;
    let is_vhdx = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("vhdx"))
        .unwrap_or(false);
    let storage = VirtualStorageType {
        device_id: if is_vhdx {
            VIRTUAL_STORAGE_TYPE_DEVICE_VHDX
        } else {
            VIRTUAL_STORAGE_TYPE_DEVICE_VHD
        },
        vendor_id: VENDOR_MICROSOFT,
    };
    let wide_path = wide(path);
    let mut params = OpenVirtualDiskParameters {
        version: OPEN_VIRTUAL_DISK_VERSION_1,
        data: [0u32; 16],
    };
    let mut handle: Handle = INVALID_HANDLE_VALUE;
    let rc = unsafe {
        (lib.open_virtual_disk)(
            &storage,
            wide_path.as_ptr(),
            access,
            0,
            &mut params,
            &mut handle,
        )
    };
    if rc != 0 {
        return Err(last_error("OpenVirtualDisk", rc));
    }
    Ok(handle)
}

fn is_vhd_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    ext == "vhd" || ext == "vhdx"
}

pub fn attach(spec: &BackendSpec, read_only: bool) -> Result<()> {
    if let Some(path) = spec.file_path() {
        if is_vhd_path(path) {
            return attach_vhd(path, read_only);
        }
        #[cfg(not(feature = "iscsi"))]
        {
            if !path.exists() {
                return Err(Error::invalid(format!(
                    "image does not exist: {}",
                    path.display()
                )));
            }
            return Err(Error::invalid(format!(
                "Windows attach needs a .vhd or .vhdx image, got '{}'; \
                 run `buse make-vhd {} <out.vhd>` first, or rebuild with \
                 `--features iscsi` to attach arbitrary backends",
                path.display(),
                path.display()
            )));
        }
    }
    #[cfg(feature = "iscsi")]
    {
        crate::platform::windows_iscsi::attach(spec, read_only)
    }
    #[cfg(not(feature = "iscsi"))]
    {
        Err(Error::unsupported(
            "Windows attach requires a VHD/VHDX file; create one with \
             `buse create disk.vhd --size <size> --vhd` or `buse make-vhd` \
             (or rebuild with `--features iscsi` to attach arbitrary backends)",
        ))
    }
}

fn attach_vhd(path: &Path, read_only: bool) -> Result<()> {
    if !path.exists() {
        return Err(Error::invalid(format!(
            "image does not exist: {}",
            path.display()
        )));
    }

    let lib = virtdisk()?;
    let access = if read_only {
        VIRTUAL_DISK_ACCESS_READ
    } else {
        VIRTUAL_DISK_ACCESS_ALL
    };
    let handle = open_virtual_disk(path, access)?;
    let mut flags = ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME;
    if read_only {
        flags |= ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY;
    }
    let params = AttachVirtualDiskParameters {
        version: ATTACH_VIRTUAL_DISK_VERSION_1,
        reserved: 0,
    };
    let rc = unsafe {
        (lib.attach_virtual_disk)(
            handle,
            std::ptr::null(),
            flags,
            0,
            &params,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        unsafe { CloseHandle(handle) };
        return Err(last_error("AttachVirtualDisk (run as Administrator?)", rc));
    }

    let mut buf = [0u16; 260];
    let mut size_bytes = (buf.len() * 2) as u32;
    let rc =
        unsafe { (lib.get_virtual_disk_physical_path)(handle, &mut size_bytes, buf.as_mut_ptr()) };
    let physical = if rc == 0 {
        let len = (size_bytes as usize / 2).min(buf.len());
        let s = String::from_utf16_lossy(&buf[..len]);
        s.trim_end_matches('\0').to_string()
    } else {
        String::new()
    };
    unsafe { CloseHandle(handle) };

    if physical.is_empty() {
        println!("attached {}", path.display());
    } else {
        println!("{physical}");
    }
    Ok(())
}

pub fn detach(target: &str) -> Result<()> {
    #[cfg(feature = "iscsi")]
    {
        if crate::platform::windows_iscsi::try_detach(target)? {
            return Ok(());
        }
    }
    detach_vhd(target)
}

fn detach_vhd(target: &str) -> Result<()> {
    let lib = virtdisk()?;
    let path = Path::new(target);
    let handle = open_virtual_disk(path, VIRTUAL_DISK_ACCESS_ALL)?;
    let rc = unsafe { (lib.detach_virtual_disk)(handle, 0, 0) };
    unsafe { CloseHandle(handle) };
    if rc != 0 {
        return Err(last_error("DetachVirtualDisk (run as Administrator?)", rc));
    }
    println!("detached {target}");
    Ok(())
}

pub fn list() -> Result<String> {
    // `Get-Disk` needs the Storage module (Windows 8 / Server 2012+). On
    // Vista / 7 fall back to `wmic`, which ships with those versions.
    let ps_error = match Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "Get-Disk | Format-Table -AutoSize",
        ])
        .output()
    {
        Ok(out) if out.status.success() => {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_string(),
        Err(e) => e.to_string(),
    };

    match Command::new("wmic")
        .args(["diskdrive", "list", "brief"])
        .output()
    {
        Ok(out) if out.status.success() => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
        Ok(out) => Err(Error::invalid(format!(
            "powershell Get-Disk failed: {ps_error}; wmic failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
        Err(e) => Err(Error::invalid(format!(
            "powershell Get-Disk failed: {ps_error}; wmic failed: {e}"
        ))),
    }
}
