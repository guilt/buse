//! VeraCrypt unlock options shared by the backend-spec grammar and the
//! encrypted-volume opener. Kept dependency-free so parsing works in builds
//! without the `crypto` feature.

use crate::error::{Error, Result};
use crate::keys::KeySpec;
use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VeraCryptHidden {
    /// Try the standard primary header first, then the hidden-volume header.
    #[default]
    Auto,
    /// Only try the standard primary header.
    Normal,
    /// Only try the hidden-volume header.
    Hidden,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VeraCryptKdf {
    /// PBKDF2-HMAC-SHA512 and PBKDF2-HMAC-SHA256.
    #[default]
    Pbkdf2,
    /// PBKDF2-HMAC-BLAKE2s (boot iteration schedule on system volumes).
    Blake2s,
    /// PBKDF2-HMAC-Whirlpool.
    Whirlpool,
    /// PBKDF2-HMAC-Streebog (boot iteration schedule on system volumes).
    Streebog,
    /// Argon2id.
    Argon2,
    /// Try the supported PBKDF2 PRFs, then Argon2id.
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VeraCryptBackup {
    /// Only the primary volume headers.
    #[default]
    Primary,
    /// Only the backup headers at the end of the container.
    Backup,
    /// Try the primary headers first, then the backup headers.
    Auto,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VeraCryptOptions {
    pub pim: u32,
    pub hidden: VeraCryptHidden,
    pub kdf: VeraCryptKdf,
    pub backup: VeraCryptBackup,
    pub protect: Option<KeySpec>,
    pub keyfiles: Vec<PathBuf>,
}

impl VeraCryptOptions {
    pub fn parse(spec: &str) -> Result<Self> {
        let mut options = Self::default();
        let mut seen_pim = false;
        let mut seen_hidden = false;
        let mut seen_kdf = false;
        let mut seen_backup = false;
        let mut seen_protect = false;
        for part in split_options(spec)? {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (key, raw_value) = part
                .split_once('=')
                .ok_or_else(|| Error::invalid(format!("veracrypt: invalid option '{part}'")))?;
            let key = key.trim().to_ascii_lowercase();
            let value = parse_value(raw_value)?;
            match key.as_str() {
                "pim" => {
                    if seen_pim {
                        return Err(Error::invalid("veracrypt: duplicate pim option"));
                    }
                    seen_pim = true;
                    let pim: u32 = value
                        .parse()
                        .map_err(|_| Error::invalid(format!("veracrypt: invalid PIM '{value}'")))?;
                    if pim > 65535 {
                        return Err(Error::invalid("veracrypt: PIM must be between 0 and 65535"));
                    }
                    options.pim = pim;
                }
                "hidden" => {
                    if seen_hidden {
                        return Err(Error::invalid("veracrypt: duplicate hidden option"));
                    }
                    seen_hidden = true;
                    options.hidden = match value.to_ascii_lowercase().as_str() {
                        "auto" => VeraCryptHidden::Auto,
                        "normal" | "standard" | "0" | "false" | "no" => VeraCryptHidden::Normal,
                        "hidden" | "1" | "true" | "yes" => VeraCryptHidden::Hidden,
                        other => {
                            return Err(Error::invalid(format!(
                            "veracrypt: invalid hidden mode '{other}' (use auto, normal or hidden)"
                        )))
                        }
                    };
                }
                "kdf" => {
                    if seen_kdf {
                        return Err(Error::invalid("veracrypt: duplicate kdf option"));
                    }
                    seen_kdf = true;
                    options.kdf = match value.to_ascii_lowercase().as_str() {
                        "pbkdf2" | "sha2" => VeraCryptKdf::Pbkdf2,
                        "blake2s" | "blake2" => VeraCryptKdf::Blake2s,
                        "whirlpool" => VeraCryptKdf::Whirlpool,
                        "streebog" => VeraCryptKdf::Streebog,
                        "argon2" | "argon2id" => VeraCryptKdf::Argon2,
                        "auto" => VeraCryptKdf::Auto,
                        other => {
                            return Err(Error::invalid(format!(
                                "veracrypt: invalid kdf '{other}' (use pbkdf2, blake2s, whirlpool, streebog, argon2 or auto)"
                            )))
                        }
                    };
                }
                "backup" | "headers" => {
                    if seen_backup {
                        return Err(Error::invalid("veracrypt: duplicate backup/headers option"));
                    }
                    seen_backup = true;
                    options.backup = match value.to_ascii_lowercase().as_str() {
                        "primary" | "0" | "false" | "no" => VeraCryptBackup::Primary,
                        "backup" | "1" | "true" | "yes" => VeraCryptBackup::Backup,
                        "auto" => VeraCryptBackup::Auto,
                        other => {
                            return Err(Error::invalid(format!(
                                "veracrypt: invalid backup header mode '{other}' (use primary, backup or auto)"
                            )))
                        }
                    };
                }
                "protect" => {
                    if seen_protect {
                        return Err(Error::invalid("veracrypt: duplicate protect option"));
                    }
                    seen_protect = true;
                    if value.is_empty() {
                        return Err(Error::invalid("veracrypt: empty protect key specification"));
                    }
                    options.protect = Some(KeySpec::parse(&value)?);
                }
                "keyfile" => {
                    if value.is_empty() {
                        return Err(Error::invalid("veracrypt: empty keyfile path"));
                    }
                    options.keyfiles.push(PathBuf::from(value));
                }
                other => {
                    return Err(Error::invalid(format!(
                        "veracrypt: unknown option '{other}' (use pim=, hidden=, kdf=, backup=, keyfile=)"
                    )))
                }
            }
        }
        Ok(options)
    }

    /// Canonical option string, or `None` when every option is the default.
    pub fn canonical(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.pim != 0 {
            parts.push(format!("pim={}", self.pim));
        }
        if self.hidden != VeraCryptHidden::Auto {
            parts.push(format!(
                "hidden={}",
                match self.hidden {
                    VeraCryptHidden::Auto => "auto",
                    VeraCryptHidden::Normal => "normal",
                    VeraCryptHidden::Hidden => "hidden",
                }
            ));
        }
        if self.kdf != VeraCryptKdf::Pbkdf2 {
            parts.push(format!(
                "kdf={}",
                match self.kdf {
                    VeraCryptKdf::Pbkdf2 => "pbkdf2",
                    VeraCryptKdf::Blake2s => "blake2s",
                    VeraCryptKdf::Whirlpool => "whirlpool",
                    VeraCryptKdf::Streebog => "streebog",
                    VeraCryptKdf::Argon2 => "argon2",
                    VeraCryptKdf::Auto => "auto",
                }
            ));
        }
        if self.backup != VeraCryptBackup::Primary {
            parts.push(format!(
                "backup={}",
                match self.backup {
                    VeraCryptBackup::Primary => "primary",
                    VeraCryptBackup::Backup => "backup",
                    VeraCryptBackup::Auto => "auto",
                }
            ));
        }
        if let Some(protect) = &self.protect {
            parts.push(format!("protect={}", format_value(&protect.to_string())));
        }
        for keyfile in &self.keyfiles {
            let text = keyfile.to_string_lossy();
            parts.push(format!("keyfile={}", format_value(&text)));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(";"))
        }
    }
}

impl fmt::Display for VeraCryptOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.canonical() {
            Some(s) => write!(f, "{s}"),
            None => Ok(()),
        }
    }
}

fn split_options(spec: &str) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in spec.chars() {
        if let Some(q) = quote {
            cur.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
            cur.push(c);
        } else if c == ';' {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    if quote.is_some() {
        return Err(Error::invalid("veracrypt: unterminated quote in options"));
    }
    parts.push(cur);
    Ok(parts)
}

fn parse_value(raw: &str) -> Result<String> {
    let raw = raw.trim();
    let Some(quote) = raw.chars().next().filter(|c| *c == '"' || *c == '\'') else {
        return Ok(raw.to_string());
    };
    let mut out = String::new();
    let mut chars = raw[quote.len_utf8()..].chars();
    let mut escaped = false;
    while let Some(c) = chars.next() {
        if escaped {
            if c == '\\' || c == quote {
                out.push(c);
            } else {
                // Keep Windows-style separators literal unless they escape a
                // quote or another backslash.
                out.push('\\');
                out.push(c);
            }
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == quote {
            if chars.any(|rest| !rest.is_whitespace()) {
                return Err(Error::invalid(
                    "veracrypt: trailing characters after quoted option value",
                ));
            }
            return Ok(out);
        } else {
            out.push(c);
        }
    }
    Err(Error::invalid(
        "veracrypt: unterminated quoted option value",
    ))
}

fn format_value(value: &str) -> String {
    let needs_quote = value.is_empty()
        || value.chars().any(|c| {
            c == ';'
                || c == '='
                || c == ':'
                || c == '\\'
                || c == '"'
                || c == '\''
                || c.is_whitespace()
        });
    if !needs_quote {
        return value.to_string();
    }
    let mut out = String::new();
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_windows_paths_roundtrip() {
        let raw = r#"keyfile="C:\\vols\\key file.bin""#;
        let options = VeraCryptOptions::parse(raw).unwrap();
        assert_eq!(
            options.keyfiles,
            vec![PathBuf::from(r"C:\vols\key file.bin")]
        );
        let single = VeraCryptOptions::parse(r#"keyfile="C:\vols\key file.bin""#).unwrap();
        assert_eq!(single.keyfiles, options.keyfiles);
        let canonical = options.canonical().unwrap();
        assert_eq!(canonical, r#"keyfile="C:\\vols\\key file.bin""#);
        assert_eq!(VeraCryptOptions::parse(&canonical).unwrap(), options);
    }
}
