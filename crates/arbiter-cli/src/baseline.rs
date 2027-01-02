//! A snapshot only carries target metadata and hashes. Never serialize a Finding
//! here: the source line can contain credentials, even on unrelated rules.
use arbiter_taint::{Finding, ScanReport};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

const VERSION: u32 = 1;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    version: u32,
    target: String,
    source_format: String,
    fingerprints: Vec<String>,
}

#[derive(Serialize)]
pub struct Comparison {
    pub new_finding_indices: Vec<usize>,
    pub unchanged: usize,
    pub no_longer_seen: usize,
}

// Omit line numbers so inserting a comment doesn't make old work look new.
// Length prefixes keep field boundaries unambiguous even for unusual paths.
fn fingerprint(f: &Finding) -> String {
    let mut hash = blake3::Hasher::new();
    for field in [
        f.rule_id.as_str(),
        f.roblox_path.as_str(),
        f.severity.as_str(),
        f.confidence.as_str(),
        f.target_param.as_deref().unwrap_or_default(),
        f.code_excerpt.trim(),
    ] {
        hash.update(&(field.len() as u64).to_le_bytes());
        hash.update(field.as_bytes());
    }
    hash.finalize().to_hex().to_string()
}

impl Baseline {
    pub fn capture(report: &ScanReport) -> Self {
        let mut fingerprints: Vec<_> = report.findings.iter().map(fingerprint).collect();
        fingerprints.sort_unstable();
        Self {
            version: VERSION,
            target: report.target_name.clone(),
            source_format: report.source_format.clone(),
            fingerprints,
        }
    }

    pub fn compare(path: &Path, report: &ScanReport) -> Result<Comparison, String> {
        let file = File::open(path)
            .map_err(|e| format!("cannot open baseline {}: {e}", path.display()))?;
        let saved: Self = serde_json::from_reader(BufReader::new(file)).map_err(|e| {
            format!(
                "invalid baseline {}: {e}. Generate it with `arbiter baseline`.",
                path.display()
            )
        })?;
        if saved.version != VERSION {
            return Err(format!(
                "unsupported baseline version {} (expected {VERSION})",
                saved.version
            ));
        }
        if saved.target != report.target_name || saved.source_format != report.source_format {
            return Err(format!(
                "baseline is for {:?} ({:?}). Scan the same target or create a fresh baseline.",
                saved.target, saved.source_format
            ));
        }

        // One saved occurrence can account for at most one current occurrence.
        let mut counts = HashMap::<_, usize>::new();
        for key in &saved.fingerprints {
            if key.len() != 64
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(
                    "invalid baseline fingerprint. Regenerate with `arbiter baseline`.".into(),
                );
            }
            *counts.entry(key.as_str()).or_default() += 1;
        }
        let mut new_finding_indices = Vec::new();
        for (index, finding) in report.findings.iter().enumerate() {
            match counts.get_mut(fingerprint(finding).as_str()) {
                Some(n) if *n > 0 => *n -= 1,
                _ => new_finding_indices.push(index),
            }
        }
        let unchanged = report.findings.len() - new_finding_indices.len();
        Ok(Comparison {
            new_finding_indices,
            unchanged,
            no_longer_seen: saved.fingerprints.len() - unchanged,
        })
    }
}
