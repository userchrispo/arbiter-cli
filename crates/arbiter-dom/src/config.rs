use super::{ArbiterConfig, DomError};
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::Path;

const MAX_BYTES: u64 = 64 * 1024;

// Keep strict file validation independent of the public graph's JSON schema.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    #[serde(default, alias = "custom_sanitizers")]
    sanitizers: Vec<String>,
    #[serde(default, alias = "conservation")]
    conservation_invariants: Vec<String>,
    #[serde(default)]
    max_quantity: Option<u64>,
    #[serde(default)]
    max_string_length: Option<u64>,
}

/// Compatibility helper for callers that expect a default on read errors.
/// Use `try_load_arbiter_config` to distinguish a bad file from an absent one.
pub fn load_arbiter_config(path: &Path) -> ArbiterConfig {
    try_load_arbiter_config(path).unwrap_or_default()
}

/// Only a missing file means default policy. Never silently apply a partial policy.
pub fn try_load_arbiter_config(path: &Path) -> Result<ArbiterConfig, DomError> {
    let dir = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(Path::new("."))
    };
    let file = dir.join("arbiter.toml");
    let invalid = |reason: &str| DomError::Config(file.clone(), reason.to_owned());
    let unreadable = |e: std::io::Error| invalid(&e.to_string());
    let metadata = match fs::symlink_metadata(&file) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(ArbiterConfig::default()),
        Err(e) => return Err(unreadable(e)),
    };
    if !metadata.is_file() {
        return Err(invalid("expected a regular file without a symlink"));
    }
    let mut raw = String::new();
    File::open(&file)
        .and_then(|f| f.take(MAX_BYTES + 1).read_to_string(&mut raw))
        .map_err(unreadable)?;
    if raw.len() as u64 > MAX_BYTES {
        return Err(invalid("arbiter.toml exceeds 64 KiB"));
    }
    let config: FileConfig = toml::from_str(&raw).map_err(|e| {
        // TOML diagnostics can include source excerpts. Avoid echoing file data
        // into CI and MCP, even if the file contains secrets or control codes.
        let start = e.span().map_or(0, |s| s.start.min(raw.len()));
        let line = 1 + raw.as_bytes()[..start].iter().filter(|&&b| b == b'\n').count();
        invalid(&format!("line {line}, expected TOML string arrays named sanitizers or conservation_invariants (aliases custom_sanitizers and conservation) and positive integers max_quantity and max_string_length"))
    })?;
    if config.sanitizers.len() > 256 || config.sanitizers.iter().any(|s| !call_name(s)) {
        return Err(invalid(
            "expected at most 256 sanitizer names such as Verify or Shop.Validate",
        ));
    }
    if config.max_quantity == Some(0) || config.max_string_length == Some(0) {
        return Err(invalid(
            "max_quantity and max_string_length must be positive integers",
        ));
    }
    Ok(ArbiterConfig {
        sanitizers: config.sanitizers,
        conservation_invariants: config.conservation_invariants,
        max_quantity: config.max_quantity,
        max_string_length: config.max_string_length,
    })
}

fn call_name(s: &str) -> bool {
    let ident = |p: &str| {
        // A reserved word cannot be a sanitizer identifier. In particular,
        // "function" would match the start of anonymous handler declarations.
        if matches!(
            p,
            "and"
                | "break"
                | "do"
                | "else"
                | "elseif"
                | "end"
                | "false"
                | "for"
                | "function"
                | "if"
                | "in"
                | "local"
                | "nil"
                | "not"
                | "or"
                | "repeat"
                | "return"
                | "then"
                | "true"
                | "until"
                | "while"
        ) {
            return false;
        }
        let mut chars = p.bytes();
        matches!(chars.next(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_'))
            && chars.all(|c| c.is_ascii_alphanumeric() || c == b'_')
    };
    let (prefix, method) = s.split_once(':').map_or((s, None), |(p, m)| (p, Some(m)));
    prefix.split('.').all(ident) && method.is_none_or(ident)
}
