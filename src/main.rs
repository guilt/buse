use buse::aead::AEAD_CIPHERS;
use buse::backends::{parse_size, BackendSpec, FileBackend};
use buse::ciphers::CIPHERS;
use buse::{platform, vhd, BlockDevice, NbdListener, NbdServer};
use std::process::ExitCode;

const USAGE: &str = "\
buse — cross-platform userspace block volumes (ublk / DiskImages / VHD + NBD)

USAGE:
    buse <command> [options]

COMMANDS:
    create <path> --size <size> [--vhd]
        Create a raw sparse image (default) or a fixed VHD (--vhd).

    make-vhd <raw> [out.vhd]
        Wrap a raw image in a fixed VHD (for Windows attach).
        Defaults to <raw>.vhd; use the same path for <raw> and <out.vhd>
        to append in place.

    info <backend>
        Print size, block size and read-only state of a backend.

    nbd <backend> [--listen ADDR] [--unix PATH] [--export NAME] [--read-only]
        [--tls-cert PEM --tls-key PEM [--tls-client-ca PEM]]
        Serve a backend over NBD (default listen: 127.0.0.1:10809);
        --tls-cert/--tls-key require the tls feature and reject plaintext clients;
        --tls-client-ca additionally requires a verified client certificate.

    iscsi <backend> [--listen ADDR] [--target IQN] [--log-file PATH] [--read-only] [--quiet]
        Serve a backend over iSCSI (iscsi feature; --listen also accepts --bind;
        default listen: 127.0.0.1:3260, default target: iqn.2026-12.buse:disk).

    attach <backend> [--read-only] [--export NAME]
        Attach a backend as an OS block volume:
          Linux   -> ublk device /dev/ublkbN (foreground; Ctrl-C detaches)
          macOS   -> DiskImages raw image (/dev/diskN)
          Windows -> VHD/VHDX via Virtual Disk API, or any backend via
                     iSCSI (--features iscsi; Administrator + MSiSCSI)

    detach <target>
        Detach a volume:
          Linux   -> ublk id or /dev/ublkbN
          macOS   -> /dev/diskN
          Windows -> .vhd/.vhdx path, backend spec, iSCSI target IQN, or
                     \\\\.\\PhysicalDriveN

    list
        List attached volumes using the OS tooling (alias: ls).

    ciphers
        List supported encryption ciphers, key lengths, modes, audit/hardware
        status, availability and aliases.

    parts <backend>
        Probe a backend for GPT, MBR, APM, BSD disklabel/disklabel64 or Sun
        VTOC and print scheme, sector size, optional disk id and partitions
        (index, type, name, start offset, size, boot, raw flags).

    init <backend>
        Initialize driver-owned metadata/authenticated records (e.g. write
        authenticated zero sectors for an uninitialized `aead`/`enc` AEAD
        backing store) on a writable backend.

BACKENDS:
    file:<path>     raw image file (plain <path> also works)
    mem:<size>      in-memory RAM disk (e.g. mem:64M)
    nbd://host[:port]/export
                    NBD client backend (default port 10809)
    nbds://host[:port]/export[?ca=PEM&name=NAME&cert=PEM&key=PEM]
                    TLS NBD client backend (tls feature; verifies the server
                    against system roots or the percent-encoded ca PEM file;
                    cert/key provide a client identity for mutual TLS)

DRIVERS (comma-separated members: file:, mem:, or paths; wrap a nested
topology in parentheses, e.g. raid0:(raid1:mem:64K,mem:64K),(raid1:mem:64K,mem:64K)):
    raid0[@CHUNK]:<m>,<m>,...           stripe, no redundancy
    raid1[@quorum=N]:<m>,<m>,...        N-way mirror (quorum write acknowledgements)
    raid4[@CHUNK]:<m>,<m>,<m>,...       dedicated parity disk
    raid5[@CHUNK]:<m>,<m>,<m>,...       distributed rotating parity
    raidz[@SECTOR]:<m>,<m>,<m>,...      ZFS-style variable-width parity
    escrow[@quorum=N]:<m>,...,<m>       k-way bit escrow + majority vote (write quorum)
    multipath:<path>,<path>,...         identical paths; failover reads/writes
    cache[@SIZE]:<member>               bounded LRU read cache (write-through)
    enc@CIPHER:\"<key-spec>\":(<m>)       sector encryption (crypto feature;
                                        raw XTS/stream ciphers are
                                        unauthenticated; aes-256-gcm or
                                        chacha20-poly1305 automatically use
                                        AEAD records; see `buse ciphers`)
    aead@CIPHER:\"<key-spec>\":(<m>)      explicit authenticated per-sector
                                        encryption (crypto feature; equivalent
                                        to enc@ with an AEAD cipher; 540-byte
                                        record per 512-byte sector)
    split@<t>:<m>,<m>,...               threshold secret sharing (crypto feature;
                                        any t of N shares reconstruct; writes
                                        update all members; 2..255 members)
    vault@CIPHER:<pass|mlkem768|x25519-mlkem768>:\"<key-spec>\":(<image>)
                                        native authenticated volume with 4 KiB
                                        header + key slots (crypto feature; pass =
                                        Argon2id, mlkem768 = ML-KEM-768 PQC,
                                        x25519-mlkem768 = hybrid PQ slot; run
                                        `buse init` once before reading)

    vault add-slot <backend> <kind> <key-spec>
    vault remove-slot <backend>
        Manage `vault@` key slots: add a pass/mlkem768/x25519-mlkem768 slot
        using the backend's current key, or remove the slot matched by the
        backend's key spec (never the last slot).

    vault sign <backend> <signing-key-spec>
    vault verify <backend> <verify-key-spec>
        Sign the vault header/key-slot area with ML-DSA-65 (32-byte signing
        seed), or verify its signature (32-byte seed or verifying key).

    vault backup-header <vault-backend> <out-file>
    vault restore-header <backing-backend> <header-file>
        Export/restore the raw 8 KiB vault header for offline recovery (data
        records are untouched; restore validates header magic/version/cipher).

    shares split <key-spec> --threshold <t> <out1> <out2> ...
        Split a key into threshold share files (requires the crypto feature);
        reconstruct with key spec `shares@<t>:<share1>,<share2>,...`.
    md:<m>,<m>,...                      assemble Linux md RAID (0.90/1.x;
                                        linear/0/1/4/5/6/10 near/far/offset/far-sets;
                                        degraded assembly for 1/4/5/6/10;
                                        active reshape; write-intent journal;
                                        clustered metadata)
    luks:\"<key-spec>\":(<image>)         unlock LUKS1/LUKS2 (crypto feature;
                                        XTS/CBC ciphers, dm-integrity HMAC/AEAD,
                                        re-encryption metadata)
    bitlocker:\"<key-spec>\":(<image>)    unlock BitLocker password/recovery,
                                        clear-key or startup-key (.bek/32-byte
                                        key) volume; Elephant diffuser supported
    filevault:\"<key-spec>\":(<image>)    unlock Apple CoreStorage/FileVault 2
                                        volume (crypto feature)
    veracrypt[@opts]:\"<key-spec>\":(<image>)
                                        unlock VeraCrypt standard/hidden/system/
                                        hidden-system volume (crypto feature;
                                        opts: pim=,kdf=,hidden=,backup=,protect=,
                                        keyfile=; SHA-512/SHA-256/BLAKE2s/Whirlpool/
                                        Streebog KDFs, Argon2id, cascades; system/
                                        hidden-system/partial writable)
    gpt@N:(<disk>)                       slice GPT partition N (1-based)
    mbr@N:(<disk>)                       slice MBR partition N (logical 5+)
    apm@N:(<disk>)                       slice Apple Partition Map entry N
    disklabel@N:(<disk>)                 slice BSD disklabel partition N
    disklabel64@N:(<disk>)               slice DragonFly BSD disklabel64 partition N
    vtoc@N:(<disk>)                      slice Sun VTOC partition N (SPARC/x86)
    lvm@VG/LV:(<pv>),(<pv>)              Linux LVM2 linear/striped/mirror/RAID1/5/6/
                                        thin/snapshot LV (thin allocation/COW writable)
    slice@<offset>+<length>:(<disk>)     arbitrary byte-range slice
    vhd:<image> / vhdx:<image>           VHD / VHDX disk image wrappers
    qcow2[@snapshot]:<image>             qcow2 image wrapper (snapshot = read-only)
    qcow2@key:\"<key-spec>\":<image>
                                        legacy AES or embedded LUKS qcow2 (crypto feature)
    vmdk:<image>                         VMware sparse/flat/stream-optimized/
                                        SESPARSE image wrapper
    (default CHUNK 64K, default SECTOR 4K; max nesting depth 32;
     quote paths containing commas, parentheses or spaces)

KEY SPECS (for enc@.../aead@.../vault/luks/bitlocker/filevault/veracrypt/qcow2@key; prefer env:/file: over inline keys):
    hex:<hex>   base64:<b64> | b64:<b64>   env:<VAR>
    file:<path>   utf8:<text> | text:<text>
    (plain hex/base64 also accepted; e.g. enc@aes-256-xts:env:BUSE_KEY:(file:disk.img);
     LUKS accepts several quoted passphrases joined by '+', e.g.
     luks:\"utf8:old\"+\"utf8:new\":(file:disk.img))

SIZES:
    64M, 1G, 512K, 4096, 10MiB ... (binary multiples: K/M/G/T = 1024^n)
";

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} {}", bytes, UNITS[i])
    } else {
        format!("{:.2} {}", v, UNITS[i])
    }
}

fn need_arg(args: &[String], i: &mut usize, flag: &str) -> buse::Result<String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| buse::Error::invalid(format!("missing value for {flag}")))
}

fn cmd_create(args: &[String]) -> buse::Result<()> {
    let mut path: Option<String> = None;
    let mut size: Option<u64> = None;
    let mut vhd_flag = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--size" => {
                let v = need_arg(args, &mut i, "--size")?;
                size = Some(parse_size(&v)?);
            }
            "--vhd" => vhd_flag = true,
            s if s.starts_with("--size=") => {
                size = Some(parse_size(&s["--size=".len()..])?);
            }
            s if s.starts_with('-') => {
                return Err(buse::Error::invalid(format!("unknown option: {s}")));
            }
            s => {
                if path.is_some() {
                    return Err(buse::Error::invalid("create takes one path"));
                }
                path = Some(s.to_string());
            }
        }
        i += 1;
    }
    let path = path.ok_or_else(|| buse::Error::invalid("create requires <path>"))?;
    let size = size.ok_or_else(|| buse::Error::invalid("create requires --size"))?;
    if vhd_flag {
        let disk_size = vhd::create_empty_fixed_vhd(&path, size)?;
        println!(
            "created fixed VHD {path} (disk {} bytes, {})",
            disk_size,
            human_size(disk_size)
        );
    } else {
        let backend = FileBackend::create(&path, size, false)?;
        println!(
            "created raw image {} ({} bytes, {})",
            backend.path().display(),
            backend.size(),
            human_size(backend.size())
        );
    }
    Ok(())
}

fn cmd_make_vhd(args: &[String]) -> buse::Result<()> {
    if args.is_empty() || args.len() > 2 {
        return Err(buse::Error::invalid("make-vhd requires <raw> [out.vhd]"));
    }
    let raw = &args[0];
    let out = if args.len() == 2 {
        args[1].clone()
    } else {
        format!("{raw}.vhd")
    };
    let disk_size = vhd::create_fixed_vhd_from_raw(raw, &out)?;
    println!(
        "created fixed VHD {out} from {raw} (disk {} bytes, {})",
        disk_size,
        human_size(disk_size)
    );
    Ok(())
}

fn cmd_info(args: &[String]) -> buse::Result<()> {
    let spec_str = args
        .first()
        .ok_or_else(|| buse::Error::invalid("info requires <backend>"))?;
    let spec = BackendSpec::parse(spec_str)?;
    let dev = spec.open(true)?;
    println!("backend: {spec_str}");
    println!("size: {} bytes ({})", dev.size(), human_size(dev.size()));
    println!("block_size: {}", dev.block_size());
    println!("read_only: {}", dev.read_only());
    Ok(())
}

fn cmd_nbd(args: &[String]) -> buse::Result<()> {
    let mut spec_str: Option<String> = None;
    let mut listen = "127.0.0.1:10809".to_string();
    let mut unix_path: Option<String> = None;
    let mut export = "buse".to_string();
    let mut read_only = false;
    let mut tls_cert: Option<String> = None;
    let mut tls_key: Option<String> = None;
    let mut tls_client_ca: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => listen = need_arg(args, &mut i, "--listen")?,
            "--unix" => unix_path = Some(need_arg(args, &mut i, "--unix")?),
            "--export" => export = need_arg(args, &mut i, "--export")?,
            "--tls-cert" => tls_cert = Some(need_arg(args, &mut i, "--tls-cert")?),
            "--tls-key" => tls_key = Some(need_arg(args, &mut i, "--tls-key")?),
            "--tls-client-ca" => tls_client_ca = Some(need_arg(args, &mut i, "--tls-client-ca")?),
            "--read-only" | "--readonly" => read_only = true,
            s if s.starts_with("--listen=") => listen = s["--listen=".len()..].to_string(),
            s if s.starts_with("--unix=") => unix_path = Some(s["--unix=".len()..].to_string()),
            s if s.starts_with("--export=") => export = s["--export=".len()..].to_string(),
            s if s.starts_with("--tls-cert=") => {
                tls_cert = Some(s["--tls-cert=".len()..].to_string())
            }
            s if s.starts_with("--tls-key=") => tls_key = Some(s["--tls-key=".len()..].to_string()),
            s if s.starts_with("--tls-client-ca=") => {
                tls_client_ca = Some(s["--tls-client-ca=".len()..].to_string())
            }
            s if s.starts_with('-') => {
                return Err(buse::Error::invalid(format!("unknown option: {s}")));
            }
            s => {
                if spec_str.is_some() {
                    return Err(buse::Error::invalid("nbd takes one backend"));
                }
                spec_str = Some(s.to_string());
            }
        }
        i += 1;
    }
    let spec_str = spec_str.ok_or_else(|| buse::Error::invalid("nbd requires <backend>"))?;
    let spec = BackendSpec::parse(&spec_str)?;
    let dev = spec.open(read_only)?;
    #[cfg(feature = "tls")]
    let mut server = NbdServer::new(dev, export.clone(), read_only);
    #[cfg(not(feature = "tls"))]
    let server = NbdServer::new(dev, export.clone(), read_only);
    match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => {
            #[cfg(feature = "tls")]
            {
                server = match tls_client_ca.as_deref() {
                    Some(ca) => server.with_mtls(&cert, &key, ca)?,
                    None => server.with_tls(&cert, &key)?,
                };
            }
            #[cfg(not(feature = "tls"))]
            {
                let _ = (cert, key, tls_client_ca);
                return Err(buse::Error::unsupported(
                    "nbd: TLS support requires the 'tls' feature",
                ));
            }
        }
        (None, None) => {
            if tls_client_ca.is_some() {
                return Err(buse::Error::invalid(
                    "nbd: --tls-client-ca requires --tls-cert and --tls-key",
                ));
            }
        }
        _ => {
            return Err(buse::Error::invalid(
                "nbd: --tls-cert and --tls-key must be used together",
            ))
        }
    }

    let listener = if let Some(p) = unix_path {
        #[cfg(unix)]
        {
            NbdListener::unix(&p)?
        }
        #[cfg(not(unix))]
        {
            let _ = p;
            return Err(buse::Error::unsupported(
                "Unix sockets are not supported on this platform; use --listen",
            ));
        }
    } else {
        NbdListener::tcp(&listen)?
    };
    let addr = listener.local_addr()?;
    println!("serving {spec_str} as NBD export '{export}' on {addr}");
    server.serve(listener)
}

fn cmd_attach(args: &[String]) -> buse::Result<()> {
    let mut spec_str: Option<String> = None;
    let mut read_only = false;
    let mut export = "buse".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--read-only" | "--readonly" => read_only = true,
            "--export" => export = need_arg(args, &mut i, "--export")?,
            s if s.starts_with("--export=") => export = s["--export=".len()..].to_string(),
            s if s.starts_with('-') => {
                return Err(buse::Error::invalid(format!("unknown option: {s}")));
            }
            s => {
                if spec_str.is_some() {
                    return Err(buse::Error::invalid("attach takes one backend"));
                }
                spec_str = Some(s.to_string());
            }
        }
        i += 1;
    }
    let spec_str = spec_str.ok_or_else(|| buse::Error::invalid("attach requires <backend>"))?;
    let spec = BackendSpec::parse(&spec_str)?;
    platform::attach(&spec, read_only, &export)
}

fn cmd_detach(args: &[String]) -> buse::Result<()> {
    let target = args
        .first()
        .ok_or_else(|| buse::Error::invalid("detach requires <target>"))?;
    platform::detach(target)
}

#[cfg(feature = "iscsi")]
fn cmd_iscsi(args: &[String]) -> buse::Result<()> {
    let mut spec_str: Option<String> = None;
    let mut listen = String::from("127.0.0.1:3260");
    let mut target_name = String::from("iqn.2026-12.buse:disk");
    let mut log_file: Option<String> = None;
    let mut read_only = false;
    let mut quiet = false;
    let set_spec = |value: String, spec_str: &mut Option<String>| -> buse::Result<()> {
        if spec_str.replace(value).is_some() {
            return Err(buse::Error::invalid("iscsi: takes exactly one backend"));
        }
        Ok(())
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" => {
                let value = need_arg(args, &mut i, "--spec")?;
                set_spec(value, &mut spec_str)?;
            }
            "--listen" => listen = need_arg(args, &mut i, "--listen")?,
            "--bind" => listen = need_arg(args, &mut i, "--bind")?,
            "--target" => target_name = need_arg(args, &mut i, "--target")?,
            "--log-file" => log_file = Some(need_arg(args, &mut i, "--log-file")?),
            "--read-only" | "--readonly" => read_only = true,
            "--quiet" | "-q" => quiet = true,
            s if s.starts_with("--spec=") => {
                set_spec(s["--spec=".len()..].to_string(), &mut spec_str)?;
            }
            s if s.starts_with("--listen=") => listen = s["--listen=".len()..].to_string(),
            s if s.starts_with("--bind=") => listen = s["--bind=".len()..].to_string(),
            s if s.starts_with("--target=") => target_name = s["--target=".len()..].to_string(),
            s if s.starts_with("--log-file=") => {
                log_file = Some(s["--log-file=".len()..].to_string());
            }
            s if s.starts_with('-') => {
                return Err(buse::Error::invalid(format!("iscsi: unknown option '{s}'")));
            }
            s => set_spec(s.to_string(), &mut spec_str)?,
        }
        i += 1;
    }
    let spec_str = spec_str.ok_or_else(|| buse::Error::invalid("iscsi: missing <backend>"))?;
    let spec = buse::backends::BackendSpec::parse(&spec_str)?;
    let dev = spec.open(read_only)?;
    if !quiet {
        println!("serving {spec_str} as iSCSI target '{target_name}' on {listen}");
    }
    buse::iscsi::serve_with_log(
        dev,
        &listen,
        &target_name,
        log_file.as_deref().map(std::path::Path::new),
    )
}

fn cmd_list() -> buse::Result<()> {
    print!("{}", platform::list()?);
    Ok(())
}

fn cmd_ciphers() -> buse::Result<()> {
    let available = cfg!(feature = "crypto");
    println!(
        "{:<20} {:>4} {:<14} {:<9} {:<12} {:<10} ALIASES",
        "CIPHER", "KEY", "MODE", "AUDIT", "HARDWARE", "AVAILABLE"
    );
    let yes_no = if available { "yes" } else { "no" };
    let print_row =
        |name: &str, key_len: usize, mode: &str, audit: &str, hardware: &str, aliases: &str| {
            println!(
            "{name:<20} {key_len:>4} {mode:<14} {audit:<9} {hardware:<12} {yes_no:<10} {aliases}"
        );
        };
    for c in CIPHERS {
        let aliases = c.aliases.join(",");
        print_row(
            c.name,
            c.key_len,
            c.mode.as_str(),
            c.audit.as_str(),
            c.hardware.as_str(),
            &aliases,
        );
    }
    for c in AEAD_CIPHERS {
        let aliases = c.aliases.join(",");
        print_row(
            c.name,
            c.key_len,
            "aead",
            c.audit.as_str(),
            c.hardware.as_str(),
            &aliases,
        );
    }
    if !available {
        println!("\nThis build has no cipher implementations; rebuild with --features crypto.");
    }
    Ok(())
}

#[cfg(feature = "crypto")]
fn cmd_shares(args: &[String]) -> buse::Result<()> {
    if args.first().map(String::as_str) != Some("split") {
        return Err(buse::Error::invalid(
            "shares requires: shares split <key-spec> --threshold <t> <out1> <out2> ...",
        ));
    }
    let mut key_spec = None;
    let mut threshold = None;
    let mut outputs = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--threshold" => {
                let value = need_arg(args, &mut i, "--threshold")?;
                threshold = Some(value.parse::<usize>().map_err(|_| {
                    buse::Error::invalid(format!("shares: invalid threshold '{value}'"))
                })?);
            }
            s if s.starts_with("--threshold=") => {
                let value = &s["--threshold=".len()..];
                threshold = Some(value.parse::<usize>().map_err(|_| {
                    buse::Error::invalid(format!("shares: invalid threshold '{value}'"))
                })?);
            }
            s if s.starts_with('-') => {
                return Err(buse::Error::invalid(format!(
                    "shares: unknown option '{s}'"
                )));
            }
            s => {
                if key_spec.is_none() {
                    key_spec = Some(s.to_string());
                } else {
                    outputs.push(s.to_string());
                }
            }
        }
        i += 1;
    }
    let key_spec =
        key_spec.ok_or_else(|| buse::Error::invalid("shares split requires <key-spec>"))?;
    let threshold =
        threshold.ok_or_else(|| buse::Error::invalid("shares split requires --threshold <t>"))?;
    if outputs.is_empty() {
        return Err(buse::Error::invalid(
            "shares split requires at least two output share paths",
        ));
    }
    let secret = buse::keys::KeySpec::parse(&key_spec)?.resolve()?;
    let files = buse::keys::split_secret(&secret, threshold, outputs.len())?;
    for (path, bytes) in outputs.iter().zip(files) {
        std::fs::write(path, bytes)
            .map_err(|e| buse::Error::invalid(format!("shares: cannot write {path}: {e}")))?;
    }
    println!(
        "wrote {} shares (threshold {}) for {}",
        outputs.len(),
        threshold,
        key_spec
    );
    Ok(())
}

#[cfg(not(feature = "crypto"))]
fn cmd_vault(_args: &[String]) -> buse::Result<()> {
    Err(buse::Error::unsupported(
        "vault commands require the 'crypto' feature",
    ))
}

#[cfg(feature = "crypto")]
fn cmd_vault(args: &[String]) -> buse::Result<()> {
    match args.first().map(String::as_str) {
        Some("add-slot") => {
            if args.len() != 4 {
                return Err(buse::Error::invalid(
                    "vault add-slot requires <backend> <kind> <key-spec>",
                ));
            }
            let spec = BackendSpec::parse(&args[1])?;
            let dev = spec.open(false)?;
            let key = buse::keys::KeySpec::parse(&args[3])?.resolve()?;
            dev.add_key_slot(&args[2], &key)?;
            println!("vault: added {} key slot", args[2]);
            Ok(())
        }
        Some("remove-slot") => {
            if args.len() != 2 {
                return Err(buse::Error::invalid("vault remove-slot requires <backend>"));
            }
            let spec = BackendSpec::parse(&args[1])?;
            let dev = spec.open(false)?;
            dev.remove_key_slot()?;
            println!("vault: removed key slot");
            Ok(())
        }
        Some("sign") => {
            if args.len() != 3 {
                return Err(buse::Error::invalid(
                    "vault sign requires <backend> <signing-key-spec>",
                ));
            }
            let spec = BackendSpec::parse(&args[1])?;
            let dev = spec.open(false)?;
            let key = buse::keys::KeySpec::parse(&args[2])?.resolve()?;
            dev.sign_header(&key)?;
            println!("vault: signed header with ML-DSA-65");
            Ok(())
        }
        Some("verify") => {
            if args.len() != 3 {
                return Err(buse::Error::invalid(
                    "vault verify requires <backend> <verify-key-spec>",
                ));
            }
            let spec = BackendSpec::parse(&args[1])?;
            let dev = spec.open(false)?;
            let key = buse::keys::KeySpec::parse(&args[2])?.resolve()?;
            dev.verify_signature(&key)?;
            println!("vault: ML-DSA-65 signature valid");
            Ok(())
        }
        Some("backup-header") => {
            if args.len() != 3 {
                return Err(buse::Error::invalid(
                    "vault backup-header requires <vault-backend> <out-file>",
                ));
            }
            let spec = BackendSpec::parse(&args[1])?;
            let dev = spec.open(false)?;
            let header = dev.vault_header()?;
            std::fs::write(&args[2], header).map_err(|e| {
                buse::Error::invalid(format!("vault: cannot write {}: {e}", args[2]))
            })?;
            println!("vault: wrote header backup to {}", args[2]);
            Ok(())
        }
        Some("restore-header") => {
            if args.len() != 3 {
                return Err(buse::Error::invalid(
                    "vault restore-header requires <backing-backend> <header-file>",
                ));
            }
            let header = std::fs::read(&args[2]).map_err(|e| {
                buse::Error::invalid(format!("vault: cannot read {}: {e}", args[2]))
            })?;
            buse::drivers::validate_vault_header(&header)?;
            let spec = BackendSpec::parse(&args[1])?;
            let dev = spec.open(false)?;
            if dev.size() < header.len() as u64 {
                return Err(buse::Error::invalid(
                    "vault: backing device is smaller than the header",
                ));
            }
            dev.write_at(0, &header)?;
            dev.flush()?;
            println!("vault: restored header from {}", args[2]);
            Ok(())
        }
        _ => Err(buse::Error::invalid(
            "vault requires add-slot, remove-slot, sign, verify, backup-header or restore-header",
        )),
    }
}

fn cmd_init(args: &[String]) -> buse::Result<()> {
    let spec_str = args
        .first()
        .ok_or_else(|| buse::Error::invalid("init requires <backend>"))?;
    let spec = BackendSpec::parse(spec_str)?;
    let dev = spec.open(false)?;
    dev.initialize()?;
    println!("initialized {spec_str}");
    Ok(())
}

fn cmd_parts(args: &[String]) -> buse::Result<()> {
    let spec_str = args
        .first()
        .ok_or_else(|| buse::Error::invalid("parts requires <backend>"))?;
    let spec = BackendSpec::parse(spec_str)?;
    let dev = spec.open(true)?;
    let table = buse::volumes::probe(&*dev)?;
    println!("scheme: {}", table.scheme.as_str());
    println!("sector_size: {}", table.sector_size);
    if let Some(id) = &table.disk_id {
        println!("disk_id: {id}");
    }
    if table.partitions.is_empty() {
        println!("(no partitions)");
    }
    for p in &table.partitions {
        let type_label = p.type_name.as_deref().unwrap_or("-");
        let name_label = p.name.as_deref().unwrap_or("-");
        let boot = if p.bootable { " [boot]" } else { "" };
        let flags = if p.flags != 0 {
            format!(" flags=0x{:x}", p.flags)
        } else {
            String::new()
        };
        println!(
            "{}: type={} ({}) name={} start={} size={} ({}){}{}",
            p.index,
            p.type_id,
            type_label,
            name_label,
            p.start,
            p.len,
            human_size(p.len),
            boot,
            flags
        );
    }
    Ok(())
}

fn run(args: &[String]) -> buse::Result<()> {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return Ok(());
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("buse {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    match args[0].as_str() {
        "create" => cmd_create(&args[1..]),
        "make-vhd" => cmd_make_vhd(&args[1..]),
        "info" => cmd_info(&args[1..]),
        "nbd" => cmd_nbd(&args[1..]),
        #[cfg(feature = "iscsi")]
        "iscsi" => cmd_iscsi(&args[1..]),
        #[cfg(not(feature = "iscsi"))]
        "iscsi" => Err(buse::Error::unsupported(
            "compiled without the 'iscsi' feature (rebuild with --features iscsi)",
        )),
        "attach" => cmd_attach(&args[1..]),
        "detach" => cmd_detach(&args[1..]),
        "list" | "ls" => cmd_list(),
        "ciphers" => cmd_ciphers(),
        "parts" => cmd_parts(&args[1..]),
        "init" => cmd_init(&args[1..]),
        "vault" => cmd_vault(&args[1..]),
        #[cfg(feature = "crypto")]
        "shares" => cmd_shares(&args[1..]),
        #[cfg(not(feature = "crypto"))]
        "shares" => Err(buse::Error::unsupported(
            "shares: requires the 'crypto' feature to generate random shares",
        )),
        other => Err(buse::Error::invalid(format!(
            "unknown command '{other}' (try --help)"
        ))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("buse: {e}");
            ExitCode::FAILURE
        }
    }
}
