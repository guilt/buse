//! Windows iSCSI attach frontend.
//!
//! Arbitrary buse backends (RAID, md, encrypted volumes, composed drivers,
//! raw images, memory disks) are exposed as real Windows disks by running a
//! local iSCSI target helper process (`buse iscsi`) and connecting
//! Windows' built-in iSCSI Initiator to it. No kernel driver is required.

use crate::backends::BackendSpec;
use crate::error::{Error, Result};
use std::ffi::c_void;
use std::fs;
use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
const ISCSI_PORTAL_ADDRESS: &str = "127.0.0.1";

type Handle = *mut c_void;

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: Handle,
    h_std_output: Handle,
    h_std_error: Handle,
}

#[repr(C)]
struct ProcessInformation {
    h_process: Handle,
    h_thread: Handle,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *mut c_void,
        lp_thread_attributes: *mut c_void,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *mut c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *mut StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn TerminateProcess(handle: Handle, exit_code: u32) -> i32;
}

fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                if backslashes > 0 {
                    out.push_str(&"\\".repeat(backslashes));
                    backslashes = 0;
                }
                out.push(c);
            }
        }
    }
    if backslashes > 0 {
        out.push_str(&"\\".repeat(backslashes * 2));
    }
    out.push('"');
    out
}

/// A detached helper process spawned with `bInheritHandles = FALSE`, so it
/// never keeps the caller's stdout/stderr pipes open.
struct DetachedChild {
    pid: u32,
    handle: Handle,
}

impl DetachedChild {
    fn spawn(exe: &Path, args: &[String]) -> Result<Self> {
        let exe_wide: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut cmdline = quote_arg(&exe.to_string_lossy());
        for arg in args {
            cmdline.push(' ');
            cmdline.push_str(&quote_arg(arg));
        }
        let mut cmd_wide: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();

        let base_flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT;
        let mut last_error = 0;
        for flags in [base_flags | CREATE_BREAKAWAY_FROM_JOB, base_flags] {
            let mut si: StartupInfoW = unsafe { std::mem::zeroed() };
            si.cb = std::mem::size_of::<StartupInfoW>() as u32;
            let mut pi: ProcessInformation = unsafe { std::mem::zeroed() };
            let ok = unsafe {
                CreateProcessW(
                    exe_wide.as_ptr(),
                    cmd_wide.as_mut_ptr(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    flags,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    &mut si,
                    &mut pi,
                )
            };
            if ok != 0 {
                unsafe { CloseHandle(pi.h_thread) };
                return Ok(Self {
                    pid: pi.dw_process_id,
                    handle: pi.h_process,
                });
            }
            last_error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        }
        Err(Error::invalid(format!(
            "failed to start iSCSI helper: {}",
            std::io::Error::from_raw_os_error(last_error)
        )))
    }

    fn has_exited(&self) -> bool {
        unsafe { WaitForSingleObject(self.handle, 0) == 0 }
    }

    fn terminate(&self) {
        unsafe {
            TerminateProcess(self.handle, 1);
        }
    }
}

impl Drop for DetachedChild {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

struct IscsiState {
    target: String,
    port: u16,
    physical: String,
    disk: u32,
    pid: u32,
    spec_hash: String,
    read_only: bool,
    path: PathBuf,
}

impl IscsiState {
    fn log_path(&self) -> PathBuf {
        self.path.with_extension("log")
    }
}

fn state_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("buse").join("iscsi")
}

fn state_path(target: &str) -> PathBuf {
    let stem: String = target
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    state_dir().join(format!("{stem}.state"))
}

fn spec_hash(spec: &BackendSpec) -> String {
    // FNV-1a: stable across runs and avoids writing key material into state.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in spec.to_string().as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn format_state(state: &IscsiState) -> String {
    format!(
        "target={}\nport={}\nphysical={}\ndisk={}\npid={}\nspec_hash={}\nread_only={}\n",
        state.target,
        state.port,
        state.physical,
        state.disk,
        state.pid,
        state.spec_hash,
        if state.read_only { 1 } else { 0 },
    )
}

fn parse_state(path: &Path, text: &str) -> Option<IscsiState> {
    let mut target = None;
    let mut port = None;
    let mut physical = None;
    let mut disk = None;
    let mut pid = None;
    let mut spec_hash = None;
    let mut read_only = false;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "target" => target = Some(value.to_string()),
            "port" => port = value.parse::<u16>().ok(),
            "physical" => physical = Some(value.to_string()),
            "disk" => disk = value.parse::<u32>().ok(),
            "pid" => pid = value.parse::<u32>().ok(),
            "spec_hash" => spec_hash = Some(value.to_string()),
            "read_only" => read_only = value == "1",
            _ => {}
        }
    }
    Some(IscsiState {
        target: target?,
        port: port?,
        physical: physical?,
        disk: disk?,
        pid: pid?,
        spec_hash: spec_hash?,
        read_only,
        path: path.to_path_buf(),
    })
}

fn load_states() -> Vec<IscsiState> {
    let dir = state_dir();
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut states = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("state") {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&path) {
            if let Some(state) = parse_state(&path, &text) {
                states.push(state);
            }
        }
    }
    states
}

fn write_state(state: &IscsiState) -> Result<()> {
    fs::create_dir_all(state_dir())?;
    let tmp = state.path.with_extension("state.tmp");
    fs::write(&tmp, format_state(state))?;
    fs::rename(&tmp, &state.path)?;
    Ok(())
}

fn run_powershell(script: &str) -> Result<String> {
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| Error::invalid(format!("failed to run powershell: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(Error::invalid(format!(
            "Windows iSCSI initiator command failed: {detail}"
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn cleanup_script(target: &str, port: u16) -> String {
    format!(
        "$ErrorActionPreference = 'SilentlyContinue'\n\
         $ProgressPreference = 'SilentlyContinue'\n\
         Start-Service MSiSCSI -ErrorAction SilentlyContinue\n\
         Disconnect-IscsiTarget -NodeAddress '{target}' -Confirm:$false -ErrorAction SilentlyContinue\n\
         & iscsicli RemoveTargetPortal {addr} {port} 2>$null | Out-Null\n",
        target = target,
        addr = ISCSI_PORTAL_ADDRESS,
        port = port,
    )
}

fn log_tail(path: &Path) -> String {
    let mut text = String::new();
    if let Ok(mut file) = fs::File::open(path) {
        let _ = file.read_to_string(&mut text);
    }
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(20);
    lines[start..].join("\n")
}

fn pick_free_port() -> Result<u16> {
    let listener = TcpListener::bind((ISCSI_PORTAL_ADDRESS, 0))?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

fn make_target_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mixed = nanos ^ (u64::from(std::process::id()) << 17);
    format!("iqn.2026-12.buse:{:08x}", mixed as u32)
}

fn wait_for_server(child: &DetachedChild, port: u16, log: &Path) -> Result<()> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return Ok(());
        }
        if child.has_exited() {
            let tail = log_tail(log);
            let detail = if tail.is_empty() {
                String::new()
            } else {
                format!(": {tail}")
            };
            return Err(Error::invalid(format!("iSCSI helper exited early{detail}")));
        }
        if Instant::now() >= deadline {
            let tail = log_tail(log);
            let detail = if tail.is_empty() {
                String::new()
            } else {
                format!(": {tail}")
            };
            return Err(Error::invalid(format!(
                "iSCSI helper did not start listening on {addr}{detail}"
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn attach(spec: &BackendSpec, read_only: bool) -> Result<()> {
    // Validate the backend and get its logical size before spawning the helper.
    let device = spec.open(read_only)?;
    let raw_size = device.size();
    drop(device);
    if raw_size < 512 {
        return Err(Error::invalid(
            "iSCSI attach needs a backend of at least 512 bytes",
        ));
    }
    let disk_size = raw_size / 512 * 512;

    let port = pick_free_port()?;
    let target = make_target_name();
    fs::create_dir_all(state_dir())?;
    let path = state_path(&target);
    let log_path = path.with_extension("log");

    let mut helper_args = vec![
        "iscsi".to_string(),
        "--spec".to_string(),
        spec.to_string(),
        "--listen".to_string(),
        format!("{ISCSI_PORTAL_ADDRESS}:{port}"),
        "--target".to_string(),
        target.clone(),
        "--quiet".to_string(),
    ];
    if read_only {
        helper_args.push("--read-only".to_string());
    }
    if std::env::var_os("BUSE_ISCSI_LOG").is_some() {
        helper_args.push("--log-file".to_string());
        helper_args.push(log_path.to_string_lossy().into_owned());
    }
    let child = DetachedChild::spawn(&std::env::current_exe()?, &helper_args)?;
    let pid = child.pid;

    let result = (|| -> Result<u32> {
        wait_for_server(&child, port, &log_path)?;
        let script = format!(
            "$ErrorActionPreference = 'Stop'\n\
             $ProgressPreference = 'SilentlyContinue'\n\
             try {{ Start-Service MSiSCSI -ErrorAction Stop }} catch {{ throw \"Windows iSCSI Initiator service (MSiSCSI) is not available: $($_.Exception.Message)\" }}\n\
             $port = {port}\n\
             $target = '{target}'\n\
             $expected = [uint64]{disk_size}\n\
             New-IscsiTargetPortal -TargetPortalAddress {addr} -TargetPortalPortNumber $port | Out-Null\n\
             $found = $false\n\
             for ($i = 0; $i -lt 20; $i++) {{\n\
               $t = Get-IscsiTarget -ErrorAction SilentlyContinue | Where-Object {{ $_.NodeAddress -eq $target }}\n\
               if ($t) {{ $found = $true; break }}\n\
               Start-Sleep -Milliseconds 250\n\
             }}\n\
             if (-not $found) {{ throw \"iSCSI target $target was not discovered on {addr}:$port\" }}\n\
             $before = @(Get-Disk -ErrorAction SilentlyContinue | ForEach-Object {{ [int]$_.Number }})\n\
             Connect-IscsiTarget -NodeAddress $target -TargetPortalAddress {addr} -TargetPortalPortNumber $port -IsPersistent $false -IsMultipathEnabled $false | Out-Null\n\
             $disk = $null\n\
             for ($i = 0; $i -lt 60; $i++) {{\n\
               Start-Sleep -Milliseconds 500\n\
               $disk = Get-Disk -ErrorAction SilentlyContinue | Where-Object {{ $_.BusType -eq 'iSCSI' -and ($before -notcontains [int]$_.Number) -and ([uint64]$_.Size -eq $expected) }} | Select-Object -First 1\n\
               if ($disk) {{ break }}\n\
             }}\n\
             if (-not $disk) {{\n\
               $disk = Get-Disk -ErrorAction SilentlyContinue | Where-Object {{ $_.BusType -eq 'iSCSI' -and ($before -notcontains [int]$_.Number) }} | Select-Object -First 1\n\
             }}\n\
             if (-not $disk) {{ throw 'iSCSI disk did not appear' }}\n\
             Set-Disk -Number $disk.Number -IsReadOnly {read_only} | Out-Null\n\
             Write-Output ([string]$disk.Number)\n",
            port = port,
            target = target,
            disk_size = disk_size,
            addr = ISCSI_PORTAL_ADDRESS,
            read_only = if read_only { "$true" } else { "$false" },
        );
        let out = run_powershell(&script)?;
        let disk = out
            .lines()
            .rev()
            .find_map(|line| line.trim().parse::<u32>().ok())
            .ok_or_else(|| {
                Error::invalid(format!(
                    "Windows iSCSI initiator did not report a disk number (output: {out:?})"
                ))
            })?;
        Ok(disk)
    })();

    let disk = match result {
        Ok(disk) => disk,
        Err(err) => {
            let _ = run_powershell(&cleanup_script(&target, port));
            child.terminate();
            let _ = fs::remove_file(&log_path);
            return Err(err);
        }
    };

    let physical = format!(r"\\.\PhysicalDrive{disk}");
    let state = IscsiState {
        target: target.clone(),
        port,
        physical: physical.clone(),
        disk,
        pid,
        spec_hash: spec_hash(spec),
        read_only,
        path,
    };
    if let Err(err) = write_state(&state) {
        let _ = run_powershell(&cleanup_script(&target, port));
        child.terminate();
        let _ = fs::remove_file(state.log_path());
        return Err(err);
    }
    drop(child);
    println!("{physical}");
    Ok(())
}

fn normalize_physical(target: &str) -> String {
    let lower = target.trim().to_ascii_lowercase();
    let lower = lower
        .strip_prefix(r"\\.\")
        .or_else(|| lower.strip_prefix(r"\\?\"))
        .unwrap_or(&lower);
    lower.to_string()
}

fn matches_target(state: &IscsiState, target: &str) -> bool {
    if state.target.eq_ignore_ascii_case(target) {
        return true;
    }
    let wanted = normalize_physical(target);
    if normalize_physical(&state.physical) == wanted {
        return true;
    }
    if let Ok(spec) = BackendSpec::parse(target) {
        if spec_hash(&spec) == state.spec_hash {
            return true;
        }
    }
    false
}

fn detach_state(state: &IscsiState) -> Result<()> {
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $ProgressPreference = 'SilentlyContinue'\n\
         Start-Service MSiSCSI -ErrorAction SilentlyContinue\n\
         $target = '{target}'\n\
         $port = {port}\n\
         $disk = {disk}\n\
         $childPid = {pid}\n\
         try {{ Disconnect-IscsiTarget -NodeAddress $target -Confirm:$false -ErrorAction Stop }} catch {{ }}\n\
         & iscsicli RemoveTargetPortal {addr} $port 2>$null | Out-Null\n\
         $proc = Get-Process -Id $childPid -ErrorAction SilentlyContinue\n\
         if ($proc -and $proc.ProcessName -eq 'buse') {{ Stop-Process -Id $childPid -Force -ErrorAction SilentlyContinue }}\n\
         for ($i = 0; $i -lt 40; $i++) {{\n\
           if (-not (Get-Disk -Number $disk -ErrorAction SilentlyContinue)) {{ break }}\n\
           Start-Sleep -Milliseconds 250\n\
         }}\n\
         if (Get-Disk -Number $disk -ErrorAction SilentlyContinue) {{ throw \"disk $disk is still present after disconnect\" }}\n\
         Write-Output 'ok'\n",
        target = state.target,
        port = state.port,
        disk = state.disk,
        pid = state.pid,
        addr = ISCSI_PORTAL_ADDRESS,
    );
    run_powershell(&script)?;
    let _ = fs::remove_file(&state.path);
    let _ = fs::remove_file(state.log_path());
    Ok(())
}

/// Try to detach an iSCSI-attached volume. Returns `Ok(true)` if a matching
/// state record was found and detached, `Ok(false)` if nothing matched.
pub fn try_detach(target: &str) -> Result<bool> {
    let states = load_states();
    let Some(state) = states.iter().find(|s| matches_target(s, target)) else {
        return Ok(false);
    };
    detach_state(state)?;
    println!("detached {target} (iSCSI target {})", state.target);
    Ok(true)
}
