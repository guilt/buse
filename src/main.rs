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

    info <backend> [--json]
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
          Linux     -> ublk device /dev/ublkbN (foreground; Ctrl-C detaches)
          macOS     -> DiskImages raw image (/dev/diskN)
          FreeBSD   -> md(4) vnode disk via mdconfig (/dev/mdN)
          DragonFly -> vnode disk via vnconfig (/dev/vnN)
          NetBSD    -> vnode disk via vndconfig (/dev/vndNd)
          OpenBSD   -> vnode disk via vnconfig (/dev/vndNc)
          illumos   -> lofi loopback device via lofiadm (/dev/lofi/N)
          Solaris   -> lofi loopback device via lofiadm (-r FILE read-only)
          Windows   -> VHD/VHDX via Virtual Disk API, or any backend via
                       iSCSI (--features iscsi; Administrator + MSiSCSI)
        On macOS, the BSDs and illumos/Solaris, attach takes a single
        raw/sparse image file; serve other topologies with `buse nbd` (or
        `buse iscsi` with an initiator). Linux supports any backend; Windows
        uses VHD/VHDX or iSCSI.

    detach <target>
        Detach a volume:
          Linux     -> ublk id or /dev/ublkbN
          macOS     -> /dev/diskN
          FreeBSD   -> mdn, /dev/mdN or a unit number
          DragonFly -> vnN or /dev/vnN
          NetBSD    -> vndN or /dev/vndNd
          OpenBSD   -> vndN or /dev/vndNc
          illumos   -> /dev/lofi/N, lofiN or a unit number
          Solaris   -> /dev/lofi/N, lofiN or a unit number
          Windows   -> .vhd/.vhdx path, backend spec, iSCSI target IQN, or
                       \\\\.\\PhysicalDriveN

    list [--json]
        List attached volumes using the OS tooling (alias: ls); --json wraps
        the raw tool output as {\"output\": \"...\"}.

    ciphers [--json]
        List supported encryption ciphers, key lengths, modes, audit/hardware
        status, availability and aliases.

    features [--json]
        Report compiled optional features (crypto, iscsi, tls).

    parts <backend> [--json]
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
                                        native authenticated volume with 8 KiB
                                        header + up to 3 key slots + ML-DSA-65
                                        signature (crypto feature; pass =
                                        Argon2id, mlkem768 = ML-KEM-768 PQC,
                                        x25519-mlkem768 = hybrid PQ slot; run
                                        `buse init` once before reading)

    vault add-slot <backend> <kind> <key-spec> [--json]
    vault remove-slot <backend> [--json]
        Manage `vault@` key slots: add a pass/mlkem768/x25519-mlkem768 slot
        using the backend's current key, or remove the slot matched by the
        backend's key spec (never the last slot).

    vault sign <backend> <signing-key-spec> [--json]
    vault verify <backend> <verify-key-spec> [--json]
        Sign the vault header/key-slot area with ML-DSA-65 (32-byte signing
        seed), or verify its signature (32-byte seed or verifying key).

    vault backup-header <vault-backend> <out-file> [--json]
    vault restore-header <backing-backend> <header-file> [--json]
        Export/restore the raw 8 KiB vault header for offline recovery (data
        records are untouched; restore validates header magic/version/cipher).
        Vault management subcommands accept --json for a compact status line.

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
    shares@<t>:<path>,<path>,...   threshold share files from `buse shares split`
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

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_optional_string(value: Option<&str>) -> String {
    value.map(json_string).unwrap_or_else(|| "null".to_string())
}

fn feature_table() -> [(&'static str, bool, &'static str); 3] {
    [
        (
            "crypto",
            cfg!(feature = "crypto"),
            "encryption layer (enc/aead/split/vault, key specs)",
        ),
        (
            "iscsi",
            cfg!(feature = "iscsi"),
            "iSCSI target (`buse iscsi`)",
        ),
        (
            "tls",
            cfg!(feature = "tls"),
            "NBD TLS/mTLS (`buse nbd --tls-*`, `nbds://`)",
        ),
    ]
}

fn features_label() -> String {
    let enabled: Vec<&str> = feature_table()
        .into_iter()
        .filter(|(_, enabled, _)| *enabled)
        .map(|(name, _, _)| name)
        .collect();
    if enabled.is_empty() {
        "none".to_string()
    } else {
        enabled.join(",")
    }
}

/// Description of one long option accepted by a CLI command.
#[derive(Clone, Copy)]
struct OptDef {
    key: &'static str,
    names: &'static [&'static str],
    takes_value: bool,
}

const OPT_JSON: OptDef = OptDef {
    key: "json",
    names: &["--json"],
    takes_value: false,
};

const OPT_READ_ONLY: OptDef = OptDef {
    key: "read_only",
    names: &["--read-only", "--readonly"],
    takes_value: false,
};

const OPT_EXPORT: OptDef = OptDef {
    key: "export",
    names: &["--export"],
    takes_value: true,
};

/// Normalized result of parsing a command's arguments.
#[derive(Debug, Default)]
struct ParsedArgs {
    flags: Vec<&'static str>,
    values: Vec<(&'static str, String)>,
    positionals: Vec<String>,
}

impl ParsedArgs {
    fn flag(&self, key: &str) -> bool {
        self.flags.contains(&key)
    }

    fn value(&self, key: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    }

    fn single_positional(&self, required: &str, multiple: &str) -> buse::Result<String> {
        match self.positionals.as_slice() {
            [] => Err(buse::Error::invalid(required)),
            [only] => Ok(only.clone()),
            _ => Err(buse::Error::invalid(multiple)),
        }
    }

    fn no_positionals(&self, message: &str) -> buse::Result<()> {
        if self.positionals.is_empty() {
            Ok(())
        } else {
            Err(buse::Error::invalid(message))
        }
    }
}

/// Parse options (`--flag`, `--key value`, `--key=value`, `-q`) and
/// positionals for a command. `--` ends option parsing.
fn parse_args(args: &[String], opts: &[OptDef]) -> buse::Result<ParsedArgs> {
    let mut parsed = ParsedArgs::default();
    let mut i = 0;
    let mut positional_only = false;
    while i < args.len() {
        let arg = &args[i];
        if positional_only || arg == "-" || !arg.starts_with('-') {
            parsed.positionals.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (arg.as_str(), None),
        };
        let def = opts
            .iter()
            .find(|opt| opt.names.contains(&name))
            .ok_or_else(|| buse::Error::invalid(format!("unknown option: {arg}")))?;
        if def.takes_value {
            let value = match inline {
                Some(value) => value.to_string(),
                None => {
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| buse::Error::invalid(format!("missing value for {name}")))?
                }
            };
            parsed.values.push((def.key, value));
        } else if inline.is_some() {
            return Err(buse::Error::invalid(format!(
                "option {name} does not take a value"
            )));
        } else {
            parsed.flags.push(def.key);
        }
        i += 1;
    }
    Ok(parsed)
}

fn cmd_create(args: &[String]) -> buse::Result<()> {
    let parsed = parse_args(
        args,
        &[
            OptDef {
                key: "size",
                names: &["--size"],
                takes_value: true,
            },
            OptDef {
                key: "vhd",
                names: &["--vhd"],
                takes_value: false,
            },
        ],
    )?;
    let path = parsed.single_positional("create requires <path>", "create takes one path")?;
    let size_str = parsed
        .value("size")
        .ok_or_else(|| buse::Error::invalid("create requires --size"))?;
    let size = parse_size(size_str)?;
    if parsed.flag("vhd") {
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
    let parsed = parse_args(args, &[])?;
    let raw = parsed
        .positionals
        .first()
        .ok_or_else(|| buse::Error::invalid("make-vhd requires <raw> [out.vhd]"))?;
    if parsed.positionals.len() > 2 {
        return Err(buse::Error::invalid("make-vhd requires <raw> [out.vhd]"));
    }
    let out = parsed
        .positionals
        .get(1)
        .cloned()
        .unwrap_or_else(|| format!("{raw}.vhd"));
    let disk_size = vhd::create_fixed_vhd_from_raw(raw, &out)?;
    println!(
        "created fixed VHD {out} from {raw} (disk {} bytes, {})",
        disk_size,
        human_size(disk_size)
    );
    Ok(())
}

fn cmd_info(args: &[String]) -> buse::Result<()> {
    let parsed = parse_args(args, &[OPT_JSON])?;
    let spec_str = parsed.single_positional("info requires <backend>", "info takes one backend")?;
    let spec = BackendSpec::parse(&spec_str)?;
    let dev = spec.open(true)?;
    if parsed.flag("json") {
        println!(
            "{{\"backend\":{},\"size\":{},\"human_size\":{},\"block_size\":{},\"read_only\":{}}}",
            json_string(&spec_str),
            dev.size(),
            json_string(&human_size(dev.size())),
            dev.block_size(),
            dev.read_only()
        );
        return Ok(());
    }
    println!("backend: {spec_str}");
    println!("size: {} bytes ({})", dev.size(), human_size(dev.size()));
    println!("block_size: {}", dev.block_size());
    println!("read_only: {}", dev.read_only());
    Ok(())
}

fn cmd_nbd(args: &[String]) -> buse::Result<()> {
    let parsed = parse_args(
        args,
        &[
            OptDef {
                key: "listen",
                names: &["--listen"],
                takes_value: true,
            },
            OptDef {
                key: "unix",
                names: &["--unix"],
                takes_value: true,
            },
            OPT_EXPORT,
            OPT_READ_ONLY,
            OptDef {
                key: "tls_cert",
                names: &["--tls-cert"],
                takes_value: true,
            },
            OptDef {
                key: "tls_key",
                names: &["--tls-key"],
                takes_value: true,
            },
            OptDef {
                key: "tls_client_ca",
                names: &["--tls-client-ca"],
                takes_value: true,
            },
        ],
    )?;
    let spec_str = parsed.single_positional("nbd requires <backend>", "nbd takes one backend")?;
    let listen = parsed
        .value("listen")
        .unwrap_or("127.0.0.1:10809")
        .to_string();
    let unix_path = parsed.value("unix").map(str::to_string);
    let export = parsed.value("export").unwrap_or("buse").to_string();
    let read_only = parsed.flag("read_only");
    let mut tls_cert = parsed.value("tls_cert").map(str::to_string);
    let mut tls_key = parsed.value("tls_key").map(str::to_string);
    let tls_client_ca = parsed.value("tls_client_ca").map(str::to_string);
    let spec = BackendSpec::parse(&spec_str)?;
    let dev = spec.open(read_only)?;
    #[cfg(feature = "tls")]
    let mut server = NbdServer::new(dev, export.clone(), read_only);
    #[cfg(not(feature = "tls"))]
    let server = NbdServer::new(dev, export.clone(), read_only);
    match (tls_cert.take(), tls_key.take()) {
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
    let parsed = parse_args(args, &[OPT_READ_ONLY, OPT_EXPORT])?;
    let spec_str =
        parsed.single_positional("attach requires <backend>", "attach takes one backend")?;
    let export = parsed.value("export").unwrap_or("buse");
    let spec = BackendSpec::parse(&spec_str)?;
    platform::attach(&spec, parsed.flag("read_only"), export)
}

fn cmd_detach(args: &[String]) -> buse::Result<()> {
    let parsed = parse_args(args, &[])?;
    let target = parsed.single_positional("detach requires <target>", "detach takes one target")?;
    platform::detach(&target)
}

#[cfg(feature = "iscsi")]
fn cmd_iscsi(args: &[String]) -> buse::Result<()> {
    let parsed = parse_args(
        args,
        &[
            OptDef {
                key: "spec",
                names: &["--spec"],
                takes_value: true,
            },
            OptDef {
                key: "listen",
                names: &["--listen", "--bind"],
                takes_value: true,
            },
            OptDef {
                key: "target",
                names: &["--target"],
                takes_value: true,
            },
            OptDef {
                key: "log_file",
                names: &["--log-file"],
                takes_value: true,
            },
            OPT_READ_ONLY,
            OptDef {
                key: "quiet",
                names: &["--quiet", "-q"],
                takes_value: false,
            },
        ],
    )?;
    let mut specs = parsed.positionals.clone();
    if let Some(spec) = parsed.value("spec") {
        specs.push(spec.to_string());
    }
    let spec_str = match specs.as_slice() {
        [] => return Err(buse::Error::invalid("iscsi: missing <backend>")),
        [only] => only.clone(),
        _ => return Err(buse::Error::invalid("iscsi: takes exactly one backend")),
    };
    let listen = parsed.value("listen").unwrap_or("127.0.0.1:3260");
    let target_name = parsed.value("target").unwrap_or("iqn.2026-12.buse:disk");
    let log_file = parsed.value("log_file");
    let read_only = parsed.flag("read_only");
    let quiet = parsed.flag("quiet");
    let spec = buse::backends::BackendSpec::parse(&spec_str)?;
    let dev = spec.open(read_only)?;
    if !quiet {
        println!("serving {spec_str} as iSCSI target '{target_name}' on {listen}");
    }
    buse::iscsi::serve_with_log(dev, listen, target_name, log_file.map(std::path::Path::new))
}

fn cmd_list(args: &[String]) -> buse::Result<()> {
    let parsed = parse_args(args, &[OPT_JSON])?;
    parsed.no_positionals("list takes no arguments")?;
    let output = platform::list()?;
    if parsed.flag("json") {
        println!("{{\"output\":{}}}", json_string(&output));
    } else {
        print!("{output}");
    }
    Ok(())
}

fn cmd_features(args: &[String]) -> buse::Result<()> {
    let parsed = parse_args(args, &[OPT_JSON])?;
    parsed.no_positionals("features takes no arguments")?;
    let rows = feature_table();
    if parsed.flag("json") {
        let mut out = String::from("{");
        for (i, (name, enabled, _)) in rows.into_iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!("\"{name}\":{enabled}"));
        }
        out.push('}');
        println!("{out}");
        return Ok(());
    }
    println!("{:<8} {:<8} PURPOSE", "FEATURE", "ENABLED");
    for (name, enabled, purpose) in rows {
        println!(
            "{name:<8} {:<8} {purpose}",
            if enabled { "yes" } else { "no" }
        );
    }
    Ok(())
}

fn cmd_ciphers(args: &[String]) -> buse::Result<()> {
    let parsed = parse_args(args, &[OPT_JSON])?;
    parsed.no_positionals("ciphers takes no arguments")?;
    let available = cfg!(feature = "crypto");
    if parsed.flag("json") {
        let mut rows: Vec<String> = Vec::new();
        for c in CIPHERS {
            rows.push(format!(
                "{{\"name\":{},\"key_len\":{},\"mode\":{},\"audit\":{},\"hardware\":{},\"available\":{},\"aliases\":[{}]}}",
                json_string(c.name),
                c.key_len,
                json_string(c.mode.as_str()),
                json_string(c.audit.as_str()),
                json_string(c.hardware.as_str()),
                available,
                c.aliases
                    .iter()
                    .map(|a| json_string(a))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        for c in AEAD_CIPHERS {
            rows.push(format!(
                "{{\"name\":{},\"key_len\":{},\"mode\":\"aead\",\"audit\":{},\"hardware\":{},\"available\":{},\"aliases\":[{}]}}",
                json_string(c.name),
                c.key_len,
                json_string(c.audit.as_str()),
                json_string(c.hardware.as_str()),
                available,
                c.aliases
                    .iter()
                    .map(|a| json_string(a))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        println!(
            "{{\"available\":{},\"ciphers\":[{}]}}",
            available,
            rows.join(",")
        );
        return Ok(());
    }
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
    let parsed = parse_args(
        args,
        &[OptDef {
            key: "threshold",
            names: &["--threshold"],
            takes_value: true,
        }],
    )?;
    let Some((subcommand, rest)) = parsed.positionals.split_first() else {
        return Err(buse::Error::invalid(
            "shares: missing subcommand (expected split)",
        ));
    };
    if subcommand != "split" {
        return Err(buse::Error::invalid(format!(
            "shares: unknown subcommand '{subcommand}' (expected split)"
        )));
    }
    let mut rest = rest.iter().map(String::as_str);
    let key_spec = rest
        .next()
        .ok_or_else(|| buse::Error::invalid("shares split: missing value for <key-spec>"))?;
    let outputs: Vec<&str> = rest.collect();
    if outputs.len() < 2 {
        return Err(buse::Error::invalid(
            "shares split: missing value for <out1> <out2> ...",
        ));
    }
    let threshold_str = parsed
        .value("threshold")
        .ok_or_else(|| buse::Error::invalid("missing value for --threshold"))?;
    let threshold = threshold_str.parse::<usize>().map_err(|_| {
        buse::Error::invalid(format!("shares: invalid threshold '{threshold_str}'"))
    })?;
    let secret = buse::keys::KeySpec::parse(key_spec)?.resolve()?;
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
fn cmd_shares(_args: &[String]) -> buse::Result<()> {
    Err(buse::Error::unsupported(
        "shares: requires the 'crypto' feature to generate random shares",
    ))
}

#[cfg(not(feature = "crypto"))]
fn cmd_vault(_args: &[String]) -> buse::Result<()> {
    Err(buse::Error::unsupported(
        "vault commands require the 'crypto' feature",
    ))
}

#[cfg(feature = "crypto")]
fn vault_args<'a, const N: usize>(
    action: &str,
    supplied: &'a [String],
    labels: [&str; N],
) -> buse::Result<[&'a str; N]> {
    let mut supplied = supplied.iter().map(String::as_str);
    let mut values = [""; N];
    for (slot, label) in values.iter_mut().zip(labels) {
        *slot = supplied.next().ok_or_else(|| {
            buse::Error::invalid(format!("vault {action}: missing value for <{label}>"))
        })?;
    }
    if let Some(extra) = supplied.next() {
        return Err(buse::Error::invalid(format!(
            "vault {action}: unexpected argument '{extra}'"
        )));
    }
    Ok(values)
}

#[cfg(feature = "crypto")]
fn cmd_vault(args: &[String]) -> buse::Result<()> {
    let parsed = parse_args(args, &[OPT_JSON])?;
    let json = parsed.flag("json");
    let Some((action, rest)) = parsed.positionals.split_first() else {
        return Err(buse::Error::invalid(
            "vault: missing subcommand (expected add-slot, remove-slot, sign, verify, backup-header or restore-header)",
        ));
    };
    match action.as_str() {
        "add-slot" => {
            let [backend, kind, key_spec] =
                vault_args("add-slot", rest, ["backend", "kind", "key-spec"])?;
            let spec = BackendSpec::parse(backend)?;
            let dev = spec.open(false)?;
            let key = buse::keys::KeySpec::parse(key_spec)?.resolve()?;
            dev.add_key_slot(kind, &key)?;
            if json {
                println!(
                    "{{\"ok\":true,\"action\":\"add-slot\",\"kind\":{}}}",
                    json_string(kind)
                );
            } else {
                println!("vault: added {kind} key slot");
            }
            Ok(())
        }
        "remove-slot" => {
            let [backend] = vault_args("remove-slot", rest, ["backend"])?;
            let spec = BackendSpec::parse(backend)?;
            let dev = spec.open(false)?;
            dev.remove_key_slot()?;
            if json {
                println!("{{\"ok\":true,\"action\":\"remove-slot\"}}");
            } else {
                println!("vault: removed key slot");
            }
            Ok(())
        }
        "sign" => {
            let [backend, signing_key] =
                vault_args("sign", rest, ["backend", "signing-key-spec"])?;
            let spec = BackendSpec::parse(backend)?;
            let dev = spec.open(false)?;
            let key = buse::keys::KeySpec::parse(signing_key)?.resolve()?;
            dev.sign_header(&key)?;
            if json {
                println!("{{\"ok\":true,\"action\":\"sign\"}}");
            } else {
                println!("vault: signed header with ML-DSA-65");
            }
            Ok(())
        }
        "verify" => {
            let [backend, verify_key] = vault_args("verify", rest, ["backend", "verify-key-spec"])?;
            let spec = BackendSpec::parse(backend)?;
            let dev = spec.open(false)?;
            let key = buse::keys::KeySpec::parse(verify_key)?.resolve()?;
            dev.verify_signature(&key)?;
            if json {
                println!("{{\"ok\":true,\"action\":\"verify\"}}");
            } else {
                println!("vault: ML-DSA-65 signature valid");
            }
            Ok(())
        }
        "backup-header" => {
            let [backend, out_file] =
                vault_args("backup-header", rest, ["vault-backend", "out-file"])?;
            let spec = BackendSpec::parse(backend)?;
            let dev = spec.open(false)?;
            let header = dev.vault_header()?;
            std::fs::write(out_file, header).map_err(|e| {
                buse::Error::invalid(format!("vault: cannot write {out_file}: {e}"))
            })?;
            if json {
                println!("{{\"ok\":true,\"action\":\"backup-header\"}}");
            } else {
                println!("vault: wrote header backup to {out_file}");
            }
            Ok(())
        }
        "restore-header" => {
            let [backend, header_file] =
                vault_args("restore-header", rest, ["backing-backend", "header-file"])?;
            let header = std::fs::read(header_file).map_err(|e| {
                buse::Error::invalid(format!("vault: cannot read {header_file}: {e}"))
            })?;
            buse::drivers::validate_vault_header(&header)?;
            let spec = BackendSpec::parse(backend)?;
            let dev = spec.open(false)?;
            if dev.size() < header.len() as u64 {
                return Err(buse::Error::invalid(
                    "vault: backing device is smaller than the header",
                ));
            }
            dev.write_at(0, &header)?;
            dev.flush()?;
            if json {
                println!("{{\"ok\":true,\"action\":\"restore-header\"}}");
            } else {
                println!("vault: restored header from {header_file}");
            }
            Ok(())
        }
        other => Err(buse::Error::invalid(format!(
            "vault: unknown subcommand '{other}' (expected add-slot, remove-slot, sign, verify, backup-header or restore-header)"
        ))),
    }
}

fn cmd_init(args: &[String]) -> buse::Result<()> {
    let parsed = parse_args(args, &[])?;
    let spec_str = parsed.single_positional("init requires <backend>", "init takes one backend")?;
    let spec = BackendSpec::parse(&spec_str)?;
    let dev = spec.open(false)?;
    dev.initialize()?;
    println!("initialized {spec_str}");
    Ok(())
}

fn cmd_parts(args: &[String]) -> buse::Result<()> {
    let parsed = parse_args(args, &[OPT_JSON])?;
    let spec_str =
        parsed.single_positional("parts requires <backend>", "parts takes one backend")?;
    let spec = BackendSpec::parse(&spec_str)?;
    let dev = spec.open(true)?;
    let table = buse::volumes::probe(&*dev)?;
    if parsed.flag("json") {
        let mut out = String::from("{");
        out.push_str(&format!("\"backend\":{},", json_string(&spec_str)));
        out.push_str(&format!(
            "\"scheme\":{},",
            json_string(table.scheme.as_str())
        ));
        out.push_str(&format!("\"sector_size\":{},", table.sector_size));
        out.push_str(&format!(
            "\"disk_id\":{},",
            json_optional_string(table.disk_id.as_deref())
        ));
        out.push_str("\"partitions\":[");
        for (i, p) in table.partitions.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"index\":{},\"type_id\":{},\"type_name\":{},\"name\":{},\"start\":{},\"size\":{},\"bootable\":{},\"flags\":{}}}",
                p.index,
                json_string(&p.type_id),
                json_optional_string(p.type_name.as_deref()),
                json_optional_string(p.name.as_deref()),
                p.start,
                p.len,
                p.bootable,
                p.flags
            ));
        }
        out.push_str("]}");
        println!("{out}");
        return Ok(());
    }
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
        println!("features: {}", features_label());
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
        "list" | "ls" => cmd_list(&args[1..]),
        "ciphers" => cmd_ciphers(&args[1..]),
        "features" => cmd_features(&args[1..]),
        "parts" => cmd_parts(&args[1..]),
        "init" => cmd_init(&args[1..]),
        "vault" => cmd_vault(&args[1..]),
        "shares" => cmd_shares(&args[1..]),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_string_escapes_special_characters() {
        assert_eq!(
            json_string("a\"b\\c\n\r\t\u{1}"),
            "\"a\\\"b\\\\c\\n\\r\\t\\u0001\""
        );
        assert_eq!(json_optional_string(None), "null");
        assert_eq!(json_optional_string(Some("x")), "\"x\"");
    }

    #[test]
    fn option_parser_handles_equals_and_terminator() {
        let args = vec![
            "--json".to_string(),
            "--export=data".to_string(),
            "--".to_string(),
            "--not-an-option".to_string(),
        ];
        let parsed = parse_args(&args, &[OPT_JSON, OPT_EXPORT]).unwrap();
        assert!(parsed.flag("json"));
        assert_eq!(parsed.value("export"), Some("data"));
        assert_eq!(parsed.positionals, vec!["--not-an-option".to_string()]);

        let err = parse_args(&["--json=1".to_string()], &[OPT_JSON]).unwrap_err();
        assert!(err.to_string().contains("does not take a value"));
        let err = parse_args(&["--export".to_string()], &[OPT_EXPORT]).unwrap_err();
        assert!(err.to_string().contains("missing value"));
        let err = parse_args(&["--bogus".to_string()], &[OPT_JSON]).unwrap_err();
        assert!(err.to_string().contains("unknown option: --bogus"));
    }

    #[test]
    fn features_label_lists_only_enabled_features() {
        let mut expected = Vec::new();
        if cfg!(feature = "crypto") {
            expected.push("crypto");
        }
        if cfg!(feature = "iscsi") {
            expected.push("iscsi");
        }
        if cfg!(feature = "tls") {
            expected.push("tls");
        }
        let expected = if expected.is_empty() {
            "none".to_string()
        } else {
            expected.join(",")
        };
        assert_eq!(features_label(), expected);
    }
}
