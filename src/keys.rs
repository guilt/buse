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
//! * bare hex/base64 — auto-detected when there is no `scheme:` prefix
//!
//! Passing keys via `env:`/`file:` is safer than putting them on the command
//! line, where they are visible in the process list and shell history.

use crate::error::{Error, Result};
use std::fmt;
use std::path::PathBuf;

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
}

impl KeySpec {
    /// Parse a key specification string.
    pub fn parse(spec: &str) -> Result<Self> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Err(Error::invalid("empty key specification"));
        }
        if let Some((scheme, payload)) = spec.split_once(':') {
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
                    "unknown key scheme '{other}' (use hex:, base64:, env:, file:, or utf8:)"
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
        }
    }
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
