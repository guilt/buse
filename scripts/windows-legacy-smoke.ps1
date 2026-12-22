# Smoke test for a prebuilt legacy Windows buse.exe (rust9x build).
# Compatible with Windows PowerShell 5.1 on Windows Server 2012 R2 / Windows
# 7+ and Windows 8.1+. Must be run elevated (Administrator) so the Virtual
# Disk API attach and raw physical-drive I/O are permitted.
param(
    [Parameter(Mandatory = $true)]
    [string]$BuseExe
)

$ErrorActionPreference = "Stop"

function Assert-ExitCode([string]$what) {
    if ($LASTEXITCODE -ne 0) {
        throw "$what failed with exit code $LASTEXITCODE"
    }
}

function Write-DiskBytes([string]$path, [long]$offset, [byte[]]$bytes) {
    $fs = [System.IO.File]::Open(
        $path,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::ReadWrite,
        [System.IO.FileShare]::ReadWrite)
    try {
        [void]$fs.Seek($offset, [System.IO.SeekOrigin]::Begin)
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush()
    } finally {
        $fs.Close()
    }
}

function Read-DiskBytes([string]$path, [long]$offset, [int]$len) {
    $fs = [System.IO.File]::Open(
        $path,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite)
    try {
        [void]$fs.Seek($offset, [System.IO.SeekOrigin]::Begin)
        $buf = New-Object byte[] $len
        $read = 0
        while ($read -lt $len) {
            $n = $fs.Read($buf, $read, $len - $read)
            if ($n -le 0) { break }
            $read += $n
        }
        if ($read -ne $len) {
            throw "short read from $path ($read of $len bytes)"
        }
        return $buf
    } finally {
        $fs.Close()
    }
}

function Assert-BytesEqual([byte[]]$a, [byte[]]$b, [string]$what) {
    if ([System.BitConverter]::ToString($a) -ne [System.BitConverter]::ToString($b)) {
        throw "${what}: byte mismatch"
    }
}

if (-not (Test-Path $BuseExe)) {
    throw "buse executable not found: $BuseExe"
}
$BuseExe = (Resolve-Path $BuseExe).Path
$version = (& $BuseExe --version | Out-String).Trim()
Assert-ExitCode "buse --version"
Write-Host "buse version: $version"
if ($version -notmatch '^buse \d+\.\d+\.\d+') {
    throw "unexpected --version output: $version"
}

$info = (& $BuseExe info "raid5@4K:mem:64K,mem:64K,mem:64K" | Out-String)
Assert-ExitCode "buse info"
if ($info -notmatch '131072') {
    throw "unexpected info output: $info"
}

$dir = Join-Path $env:TEMP ("buse-legacy-smoke-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $dir | Out-Null
$vhd = Join-Path $dir "disk.vhd"

try {
    & $BuseExe create $vhd --size 16M --vhd | Out-Null
    Assert-ExitCode "buse create --vhd"

    $attachOut = (& $BuseExe attach $vhd 2>&1 | Out-String)
    Assert-ExitCode "buse attach"
    $m = [regex]::Match($attachOut, 'PhysicalDrive\d+')
    if (-not $m.Success) {
        throw "attach printed no physical drive path: $attachOut"
    }
    $phys = "\\.\" + $m.Value
    $diskNum = $m.Value -replace 'PhysicalDrive', ''
    Write-Host "attached $vhd -> $phys"

    # `buse list` should work too (Get-Disk on 2012 R2+, wmic fallback on Vista/7).
    & $BuseExe list | Out-Null
    Assert-ExitCode "buse list"

    $data = New-Object byte[] 4096
    for ($i = 0; $i -lt $data.Length; $i++) {
        $data[$i] = [byte](($i * 37 + 11) % 256)
    }
    Write-DiskBytes $phys 4096 $data
    $back = Read-DiskBytes $phys 4096 $data.Length
    Assert-BytesEqual $data $back "readback via $phys"
    $inVhd = Read-DiskBytes $vhd 4096 $data.Length
    Assert-BytesEqual $data $inVhd "backing VHD data at offset 4096"

    & $BuseExe detach $vhd | Out-Null
    Assert-ExitCode "buse detach"
    Start-Sleep -Milliseconds 500
    if (Get-Command Get-Disk -ErrorAction SilentlyContinue) {
        $still = Get-Disk -Number ([int]$diskNum) -ErrorAction SilentlyContinue
        if ($still) {
            throw "disk $diskNum is still present after detach"
        }
    }

    # Read-only attach: reads work, writes are rejected, image stays intact.
    $roOut = (& $BuseExe attach --read-only $vhd 2>&1 | Out-String)
    Assert-ExitCode "buse attach --read-only"
    $m = [regex]::Match($roOut, 'PhysicalDrive\d+')
    if (-not $m.Success) {
        throw "read-only attach printed no physical drive path: $roOut"
    }
    $physRo = "\\.\" + $m.Value
    $roData = Read-DiskBytes $physRo 4096 $data.Length
    Assert-BytesEqual $data $roData "read-only readback"

    $writeRejected = $false
    try {
        Write-DiskBytes $physRo 0 $data
    } catch {
        $writeRejected = $true
    }
    if (-not $writeRejected) {
        throw "write to read-only attached VHD unexpectedly succeeded"
    }

    & $BuseExe detach $vhd | Out-Null
    Assert-ExitCode "buse detach (read-only)"

    $unchanged = Read-DiskBytes $vhd 0 4096
    $zeros = New-Object byte[] 4096
    Assert-BytesEqual $zeros $unchanged "read-only attach left image unchanged"

    Write-Host "SMOKE OK: $BuseExe"
} finally {
    try {
        & $BuseExe detach $vhd 2>$null | Out-Null
    } catch {
    }
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
}
