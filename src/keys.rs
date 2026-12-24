//! Key material specifications for encrypted layers.
//!
//! Keys can be written as a URI-like `scheme:payload` string:
//!
//! * `hex:<hex>` — hex-encoded key bytes (optional `0x` prefix)
//! * `base64:<b64>` / `b64:<b64>` — standard or URL-safe base64, padding optional
//! * `env:<VAR>` — read the key from an environment variable (the value is
//!   parsed as a key spec, or auto-detected as hex/base64, or used as raw UTF-8)
//! * `file:<path>` — read raw key bytes from a file (trailing CR/LF stripped)
//! * `utf8:<text>` / `text:<text>` — raw UTF-8 bytes (e.g. a passphrase)
//! * `shares@<t>:<path>,<path>,...` — reconstruct a key from at least `t`
//!   threshold share files created by `buse shares split`
//! * bare hex/base64 — auto-detected when there is no `scheme:` prefix
//!
//! Passing keys via `env:`/`file:` is safer than putting them on the command
//! line, where they are visible in the process list and shell history.

use crate::crc32c;
use crate::error::{Error, Result};
use crate::gf256;
use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};

const MAX_KEY_RECURSION: usize = 8;

/// A parsed key specification (resolved lazily so `env:`/`file:` are read when
/// the device is opened, not while parsing a topology).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySpec {
    Hex(String),
    Base64(String),
    Env(String),
    File(PathBuf),
    Utf8(String),
    Auto(String),
    Shares {
        threshold: usize,
        paths: Vec<PathBuf>,
    },
}

const SHARE_MAGIC: &[u8; 8] = b"BUSESHR1";
const SHARE_VERSION: u8 = 1;
const SHARE_HEADER_SIZE: usize = 40;
const SHARE_CRC_OFFSET: usize = 36;

#[derive(Clone)]
struct ShareFile {
    threshold: usize,
    index: u8,
    total: u8,
    payload: Vec<u8>,
}

impl KeySpec {
    /// Parse a key specification string.
    pub fn parse(spec: &str) -> Result<Self> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Err(Error::invalid("empty key specification"));
        }
        if let Some((scheme, payload)) = spec.split_once(':') {
            if let Some(t) = scheme.to_ascii_lowercase().strip_prefix("shares@") {
                let threshold: usize = t
                    .parse()
                    .map_err(|_| Error::invalid(format!("shares@: invalid threshold '{t}'")))?;
                if threshold == 0 || threshold > 255 {
                    return Err(Error::invalid(
                        "shares@: threshold must be between 1 and 255",
                    ));
                }
                let mut paths = Vec::new();
                let mut seen = HashSet::new();
                for raw in payload.split(',') {
                    let path = raw.trim();
                    if path.is_empty() {
                        return Err(Error::invalid("shares@: empty share path"));
                    }
                    let path = PathBuf::from(path);
                    if !seen.insert(path.clone()) {
                        return Err(Error::invalid(format!(
                            "shares@: duplicate share path {}",
                            path.display()
                        )));
                    }
                    paths.push(path);
                }
                if paths.len() < threshold {
                    return Err(Error::invalid(format!(
                        "shares@: {} share paths provided, but threshold is {threshold}",
                        paths.len()
                    )));
                }
                if paths.len() > 255 {
                    return Err(Error::invalid(
                        "shares@: at most 255 share paths are supported",
                    ));
                }
                return Ok(KeySpec::Shares { threshold, paths });
            }
            match scheme.to_ascii_lowercase().as_str() {
                "hex" => {
                    let payload = payload.trim();
                    decode_hex(payload)?;
                    Ok(KeySpec::Hex(payload.to_string()))
                }
                "base64" | "b64" => {
                    let payload = payload.trim();
                    decode_base64(payload)?;
                    Ok(KeySpec::Base64(payload.to_string()))
                }
                "env" => {
                    let name = payload.trim();
                    if name.is_empty() {
                        return Err(Error::invalid(
                            "env: key specification needs a variable name",
                        ));
                    }
                    Ok(KeySpec::Env(name.to_string()))
                }
                "file" => {
                    let path = payload.trim();
                    if path.is_empty() {
                        return Err(Error::invalid("file: key specification needs a path"));
                    }
                    Ok(KeySpec::File(PathBuf::from(path)))
                }
                "utf8" | "text" => {
                    if payload.is_empty() {
                        return Err(Error::invalid("utf8: key specification is empty"));
                    }
                    Ok(KeySpec::Utf8(payload.to_string()))
                }
                other => Err(Error::invalid(format!(
                    "unknown key scheme '{other}' (use hex:, base64:, env:, file:, utf8:, or shares@<t>:)"
                ))),
            }
        } else {
            auto_decode(spec)?;
            Ok(KeySpec::Auto(spec.to_string()))
        }
    }

    /// Resolve this specification to raw key bytes.
    pub fn resolve(&self) -> Result<Vec<u8>> {
        self.resolve_depth(0)
    }

    fn resolve_depth(&self, depth: usize) -> Result<Vec<u8>> {
        if depth > MAX_KEY_RECURSION {
            return Err(Error::invalid(
                "key specification nesting is too deep (environment/file loop?)",
            ));
        }
        match self {
            KeySpec::Hex(s) => decode_hex(s),
            KeySpec::Base64(s) => decode_base64(s),
            KeySpec::Utf8(s) => Ok(s.as_bytes().to_vec()),
            KeySpec::Auto(s) => auto_decode(s),
            KeySpec::Shares { threshold, paths } => resolve_shares(*threshold, paths),
            KeySpec::Env(name) => {
                let value = std::env::var(name).map_err(|_| {
                    Error::invalid(format!("key environment variable '{name}' is not set"))
                })?;
                let value = value.trim();
                if value.is_empty() {
                    return Err(Error::invalid(format!(
                        "key environment variable '{name}' is empty"
                    )));
                }
                resolve_env_value(value, depth + 1)
            }
            KeySpec::File(path) => {
                let mut bytes = std::fs::read(path).map_err(|e| {
                    Error::invalid(format!("cannot read key file {}: {e}", path.display()))
                })?;
                // Text key files usually end with a newline; strip trailing CR/LF
                // only, leaving all other bytes untouched.
                while matches!(bytes.last(), Some(b'\n') | Some(b'\r')) {
                    bytes.pop();
                }
                if bytes.is_empty() {
                    return Err(Error::invalid(format!(
                        "key file {} is empty",
                        path.display()
                    )));
                }
                Ok(bytes)
            }
        }
    }
}

fn resolve_env_value(value: &str, depth: usize) -> Result<Vec<u8>> {
    if depth > MAX_KEY_RECURSION {
        return Err(Error::invalid(
            "key specification nesting is too deep (environment loop?)",
        ));
    }
    // A scheme inside the environment variable is parsed recursively.
    if let Some((scheme, _)) = value.split_once(':') {
        if matches!(
            scheme.to_ascii_lowercase().as_str(),
            "hex" | "base64" | "b64" | "env" | "file" | "utf8" | "text"
        ) {
            return KeySpec::parse(value)?.resolve_depth(depth + 1);
        }
    }
    // Otherwise prefer hex/base64 auto-detection; fall back to raw UTF-8 bytes
    // so a long passphrase can be supplied directly via the environment.
    if let Ok(bytes) = auto_decode(value) {
        return Ok(bytes);
    }
    Ok(value.as_bytes().to_vec())
}

impl fmt::Display for KeySpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeySpec::Hex(s) => write!(f, "hex:{s}"),
            KeySpec::Base64(s) => write!(f, "base64:{s}"),
            KeySpec::Env(name) => write!(f, "env:{name}"),
            KeySpec::File(path) => write!(f, "file:{}", path.display()),
            KeySpec::Utf8(s) => write!(f, "utf8:{s}"),
            KeySpec::Auto(s) => write!(f, "{s}"),
            KeySpec::Shares { threshold, paths } => {
                write!(f, "shares@{threshold}:")?;
                for (index, path) in paths.iter().enumerate() {
                    if index > 0 {
                        write!(f, ",")?;
                    }
                    write!(f, "{}", path.display())?;
                }
                Ok(())
            }
        }
    }
}

fn share_checksum(prefix: &[u8], payload: &[u8]) -> u32 {
    let crc = crc32c::update(0xFFFF_FFFF, prefix);
    !crc32c::update(crc, payload)
}

#[cfg(feature = "crypto")]
fn encode_share(threshold: usize, index: usize, total: usize, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; SHARE_HEADER_SIZE + payload.len()];
    out[..8].copy_from_slice(SHARE_MAGIC);
    out[8] = SHARE_VERSION;
    out[9] = threshold as u8;
    out[10] = index as u8;
    out[11] = total as u8;
    out[12..20].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    out[SHARE_HEADER_SIZE..].copy_from_slice(payload);
    let crc = share_checksum(&out[..SHARE_CRC_OFFSET], payload);
    out[SHARE_CRC_OFFSET..SHARE_HEADER_SIZE].copy_from_slice(&crc.to_le_bytes());
    out
}

fn read_share(path: &Path) -> Result<ShareFile> {
    let bytes = std::fs::read(path).map_err(|e| {
        Error::invalid(format!(
            "shares@: cannot read share file {}: {e}",
            path.display()
        ))
    })?;
    if bytes.len() < SHARE_HEADER_SIZE {
        return Err(Error::invalid(format!(
            "shares@: share file {} is truncated",
            path.display()
        )));
    }
    if &bytes[..8] != SHARE_MAGIC {
        return Err(Error::invalid(format!(
            "shares@: {} is not a buse share file",
            path.display()
        )));
    }
    if bytes[8] != SHARE_VERSION {
        return Err(Error::unsupported(format!(
            "shares@: unsupported share version {} in {}",
            bytes[8],
            path.display()
        )));
    }
    let payload = &bytes[SHARE_HEADER_SIZE..];
    let expected = u64::from_le_bytes(bytes[12..20].try_into().expect("fixed slice"));
    if payload.len() as u64 != expected {
        return Err(Error::invalid(format!(
            "shares@: share file {} payload length mismatch",
            path.display()
        )));
    }
    let stored = u32::from_le_bytes(bytes[36..40].try_into().expect("fixed slice"));
    if share_checksum(&bytes[..SHARE_CRC_OFFSET], payload) != stored {
        return Err(Error::invalid(format!(
            "shares@: share file {} checksum mismatch",
            path.display()
        )));
    }
    let threshold = usize::from(bytes[9]);
    let index = bytes[10];
    let total = bytes[11];
    if threshold == 0
        || threshold > 255
        || total == 0
        || threshold > usize::from(total)
        || index == 0
        || index > total
    {
        return Err(Error::invalid(format!(
            "shares@: share file {} has invalid threshold/index/total",
            path.display()
        )));
    }
    Ok(ShareFile {
        threshold,
        index,
        total,
        payload: payload.to_vec(),
    })
}

fn resolve_shares(threshold: usize, paths: &[PathBuf]) -> Result<Vec<u8>> {
    if paths.len() < threshold {
        return Err(Error::invalid(format!(
            "shares@: {} paths provided for threshold {threshold}",
            paths.len()
        )));
    }
    let mut shares = Vec::with_capacity(paths.len());
    let mut seen_indices = HashSet::new();
    let total = read_share(&paths[0])?.total;
    let payload_len = read_share(&paths[0])?.payload.len();
    for path in paths {
        let share = read_share(path)?;
        if share.threshold != threshold {
            return Err(Error::invalid(format!(
                "shares@: {} has threshold {}, expected {threshold}",
                path.display(),
                share.threshold
            )));
        }
        if share.total != total {
            return Err(Error::invalid(
                "shares@: share files disagree on total share count",
            ));
        }
        if share.payload.len() != payload_len {
            return Err(Error::invalid(
                "shares@: share files disagree on secret length",
            ));
        }
        if !seen_indices.insert(share.index) {
            return Err(Error::invalid(format!(
                "shares@: duplicate share index {}",
                share.index
            )));
        }
        shares.push(share);
    }
    shares.sort_by_key(|share| share.index);
    let chosen = &shares[..threshold];
    let xs: Vec<u8> = chosen.iter().map(|share| share.index).collect();
    let weights = gf256::lagrange_weights_at_zero(&xs)?;
    let mut secret = vec![0u8; payload_len];
    for (byte, out) in secret.iter_mut().enumerate() {
        let mut value = 0u8;
        for (weight, share) in weights.iter().zip(chosen) {
            value ^= gf256::mul(*weight, share.payload[byte]);
        }
        *out = value;
    }
    // Verify any extra shares against the reconstructed polynomial.
    for extra in &shares[threshold..] {
        let extra_weights = gf256::lagrange_weights(&xs, extra.index)?;
        for byte in 0..payload_len {
            let mut value = 0u8;
            for (weight, share) in extra_weights.iter().zip(chosen) {
                value ^= gf256::mul(*weight, share.payload[byte]);
            }
            if value != extra.payload[byte] {
                return Err(Error::invalid(format!(
                    "shares@: share index {} is inconsistent/corrupt",
                    extra.index
                )));
            }
        }
    }
    Ok(secret)
}

/// Split `secret` into `total` threshold share files (header + payload bytes).
#[cfg(feature = "crypto")]
pub fn split_secret(secret: &[u8], threshold: usize, total: usize) -> Result<Vec<Vec<u8>>> {
    if secret.is_empty() {
        return Err(Error::invalid("shares@: cannot split an empty secret"));
    }
    if !(2..=255).contains(&total) || threshold == 0 || threshold > total {
        return Err(Error::invalid(format!(
            "shares@: need 1 <= threshold <= total <= 255 and total >= 2 (got t={threshold}, n={total})"
        )));
    }
    let coefficient_len = (threshold - 1) * secret.len();
    let mut coefficients = vec![0u8; coefficient_len];
    if coefficient_len != 0 {
        getrandom::getrandom(&mut coefficients)
            .map_err(|e| Error::invalid(format!("shares@: OS randomness unavailable: {e}")))?;
    }
    let mut files = Vec::with_capacity(total);
    for index in 1..=total {
        let x = index as u8;
        let mut powers = vec![0u8; threshold];
        powers[0] = 1;
        for degree in 1..threshold {
            powers[degree] = gf256::mul(powers[degree - 1], x);
        }
        let mut payload = vec![0u8; secret.len()];
        for (byte, out) in payload.iter_mut().enumerate() {
            let mut value = secret[byte];
            for degree in 1..threshold {
                value ^= gf256::mul(
                    coefficients[(degree - 1) * secret.len() + byte],
                    powers[degree],
                );
            }
            *out = value;
        }
        files.push(encode_share(threshold, index, total, &payload));
    }
    Ok(files)
}

fn decode_hex(input: &str) -> Result<Vec<u8>> {
    let s = input.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if s.is_empty() {
        return Err(Error::invalid("empty hex key"));
    }
    if !s.len().is_multiple_of(2) {
        return Err(Error::invalid("hex key must have an even number of digits"));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::invalid("invalid hex digit in key")),
    }
}

fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let raw: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if raw.is_empty() {
        return Err(Error::invalid("empty base64 key"));
    }
    let mut padding = 0usize;
    let mut end = raw.len();
    while end > 0 && raw[end - 1] == b'=' {
        padding += 1;
        end -= 1;
    }
    if padding > 2 {
        return Err(Error::invalid("invalid base64 padding in key"));
    }
    let body = &raw[..end];
    if body.is_empty() {
        return Err(Error::invalid("empty base64 key"));
    }
    let rem = body.len() % 4;
    if rem == 1 {
        return Err(Error::invalid("invalid base64 length in key"));
    }
    if padding > 0 && !(body.len() + padding).is_multiple_of(4) {
        return Err(Error::invalid("invalid base64 padding in key"));
    }
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 2);
    let mut i = 0;
    while i + 4 <= body.len() {
        let (a, b, c, d) = (
            b64_val(body[i])?,
            b64_val(body[i + 1])?,
            b64_val(body[i + 2])?,
            b64_val(body[i + 3])?,
        );
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    match body.len() - i {
        0 => {}
        2 => {
            let (a, b) = (b64_val(body[i])?, b64_val(body[i + 1])?);
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let (a, b, c) = (
                b64_val(body[i])?,
                b64_val(body[i + 1])?,
                b64_val(body[i + 2])?,
            );
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return Err(Error::invalid("invalid base64 length in key")),
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' | b'-' => Ok(62),
        b'/' | b'_' => Ok(63),
        _ => Err(Error::invalid("invalid base64 character in key")),
    }
}

fn auto_decode(input: &str) -> Result<Vec<u8>> {
    let s = input.trim();
    if s.is_empty() {
        return Err(Error::invalid("empty key"));
    }
    if let Ok(bytes) = decode_hex(s) {
        return Ok(bytes);
    }
    if let Ok(bytes) = decode_base64(s) {
        return Ok(bytes);
    }
    Err(Error::invalid(
        "key is neither valid hex nor base64 (use hex:, base64:, utf8:, env:, or file:)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_base64_decode() {
        assert_eq!(decode_hex("00ff10").unwrap(), vec![0x00, 0xff, 0x10]);
        assert_eq!(decode_hex("0x00ff10").unwrap(), vec![0x00, 0xff, 0x10]);
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
        // "hello" -> aGVsbG8=
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGVsbG8").unwrap(), b"hello");
        assert_eq!(decode_base64("aGVsbG8").unwrap(), b"hello");
        assert!(decode_base64("a").is_err());
        assert!(decode_base64("!!!!").is_err());
    }

    #[test]
    fn key_spec_schemes() {
        let hex = KeySpec::parse("hex:0011ff").unwrap();
        assert_eq!(hex.resolve().unwrap(), vec![0x00, 0x11, 0xff]);
        let b64 = KeySpec::parse("base64:aGVsbG8=").unwrap();
        assert_eq!(b64.resolve().unwrap(), b"hello");
        let auto_hex = KeySpec::parse("0011ff").unwrap();
        assert_eq!(auto_hex.resolve().unwrap(), vec![0x00, 0x11, 0xff]);
        let auto_b64 = KeySpec::parse("aGVsbG8=").unwrap();
        assert_eq!(auto_b64.resolve().unwrap(), b"hello");
        let text = KeySpec::parse("utf8:secret").unwrap();
        assert_eq!(text.resolve().unwrap(), b"secret");
        assert!(KeySpec::parse("nope:abc").is_err());
        assert!(KeySpec::parse("").is_err());
    }
}
