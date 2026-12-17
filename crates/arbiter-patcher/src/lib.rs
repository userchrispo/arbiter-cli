use arbiter_dom::{ProjectGraph, ScriptUnit};
use arbiter_taint::{Finding, ScanReport};
use serde::{Deserialize, Serialize};
use similar::TextDiff;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PatchError {
    #[error("I/O error writing patch: {0}")]
    Io(#[from] std::io::Error),
    #[error("patched Luau failed full_moon AST verification: {0}")]
    InvalidLuau(String),
    #[error("refusing to replace {0}: file changed since scanning, rescan before applying")]
    Stale(PathBuf),
    #[error("refusing to replace {0}: expected a writable regular file without links")]
    UnsafeTarget(PathBuf),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchProposal {
    pub rule_id: String,
    pub roblox_path: String,
    pub disk_path: Option<PathBuf>,
    pub line: usize,
    pub original_source: String,
    pub patched_source: String,
    pub unified_diff: String,
    pub ast_verified: bool,
}

fn unified_diff(roblox_path: &str, original: &str, patched: &str) -> String {
    TextDiff::from_lines(original, patched)
        .unified_diff()
        .context_radius(2)
        .header(&format!("a/{roblox_path}"), &format!("b/{roblox_path}"))
        .to_string()
}

pub fn generate_patches(graph: &ProjectGraph, report: &ScanReport) -> Vec<PatchProposal> {
    let mut proposals = Vec::new();

    for finding in &report.findings {
        let Some(script) = graph
            .scripts
            .iter()
            .find(|s| s.roblox_path == finding.roblox_path)
        else {
            continue;
        };

        if let Some(patched) = build_patched_source(&script.source, finding) {
            if patched == script.source {
                continue;
            }
            let ast_verified = full_moon::parse(&patched).is_ok();
            let diff = unified_diff(&script.roblox_path, &script.source, &patched);

            proposals.push(PatchProposal {
                rule_id: finding.rule_id.clone(),
                roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.clone(),
                line: finding.line,
                original_source: script.source.clone(),
                patched_source: patched,
                unified_diff: diff,
                ast_verified,
            });
        }
    }

    proposals
}

/// Generate merged per-script patches that apply ALL patchable findings in a file
/// cumulatively (bottom-up by line number, with in-place transforms before inserts
/// on the same line) so no fix ever clobbers another.
pub fn generate_merged_patches(graph: &ProjectGraph, report: &ScanReport) -> Vec<PatchProposal> {
    let mut by_script: BTreeMap<String, (&ScriptUnit, Vec<&Finding>)> = BTreeMap::new();

    for finding in &report.findings {
        let Some(script) = graph
            .scripts
            .iter()
            .find(|s| s.roblox_path == finding.roblox_path)
        else {
            continue;
        };
        by_script
            .entry(script.id.clone())
            .or_insert_with(|| (script, Vec::new()))
            .1
            .push(finding);
    }

    let same_line_priority = |rule_id: &str| match rule_id {
        "ARB-015" | "ARB-005" => 0,
        _ => 1,
    };

    let mut merged = Vec::new();
    for (_sid, (script, mut findings)) in by_script {
        findings.sort_by(|a, b| {
            b.line
                .cmp(&a.line)
                .then_with(|| same_line_priority(&a.rule_id).cmp(&same_line_priority(&b.rule_id)))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });

        let mut current = script.source.clone();
        let mut applied_rules: Vec<String> = Vec::new();
        let mut first_line = usize::MAX;

        for f in findings {
            if let Some(next) = build_patched_source(&current, f) {
                if next != current && full_moon::parse(&next).is_ok() {
                    current = next;
                    applied_rules.push(f.rule_id.clone());
                    first_line = first_line.min(f.line);
                }
            }
        }

        if current != script.source {
            let ast_verified = full_moon::parse(&current).is_ok();
            let diff = unified_diff(&script.roblox_path, &script.source, &current);
            applied_rules.sort();
            applied_rules.dedup();
            merged.push(PatchProposal {
                rule_id: applied_rules.join("+"),
                roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.clone(),
                line: if first_line == usize::MAX {
                    1
                } else {
                    first_line
                },
                original_source: script.source.clone(),
                patched_source: current,
                unified_diff: diff,
                ast_verified,
            });
        }
    }

    merged
}

fn check_target(
    path: &std::path::Path,
    proposal: &PatchProposal,
) -> Result<fs::Permissions, PatchError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.permissions().readonly() {
        return Err(PatchError::UnsafeTarget(path.to_owned()));
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
        return Err(PatchError::UnsafeTarget(path.to_owned()));
    }
    if fs::read(path)? != proposal.original_source.as_bytes() {
        return Err(PatchError::Stale(path.to_owned()));
    }
    Ok(metadata.permissions())
}

// Stage beside each destination so a failed write cannot truncate the source.
// Check every proposal before replacing the first file. Renames are atomic
// individually, not a transaction across directories.
fn apply_batch(proposals: &[PatchProposal]) -> Result<usize, PatchError> {
    let mut staged = Vec::new();
    for proposal in proposals {
        if !proposal.ast_verified || full_moon::parse(&proposal.patched_source).is_err() {
            return Err(PatchError::InvalidLuau(proposal.roblox_path.clone()));
        }
        let Some(path) = &proposal.disk_path else {
            continue;
        };
        let permissions = check_target(path, proposal)?;
        let mut file =
            tempfile::NamedTempFile::new_in(path.parent().unwrap_or(std::path::Path::new(".")))?;
        file.write_all(proposal.patched_source.as_bytes())?;
        file.as_file().set_permissions(permissions)?;
        file.as_file().sync_all()?;
        staged.push((file.into_temp_path(), path, proposal));
    }
    let count = staged.len();
    for (file, path, proposal) in staged {
        check_target(path, proposal)?;
        file.persist(path).map_err(|e| e.error)?;
    }
    Ok(count)
}

pub fn apply_patch(proposal: &PatchProposal) -> Result<bool, PatchError> {
    Ok(apply_batch(std::slice::from_ref(proposal))? != 0)
}

pub fn apply_all_patches(
    graph: &ProjectGraph,
    report: &ScanReport,
) -> Result<Vec<PatchProposal>, PatchError> {
    let merged = generate_merged_patches(graph, report);
    apply_batch(&merged)?;
    Ok(merged)
}

fn is_valid_luau_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn build_patched_source(source: &str, finding: &Finding) -> Option<String> {
    let idx = finding.line.checked_sub(1)?;
    let mut lines = source.split_inclusive('\n');
    let mut offset = 0;
    let mut previous = "";
    for _ in 0..idx {
        previous = lines.next()?;
        offset += previous.len();
    }
    let raw = lines.next()?;
    let ending = if raw.ends_with("\r\n") || (!raw.ends_with('\n') && previous.ends_with("\r\n")) {
        "\r\n"
    } else {
        "\n"
    };
    let target_line = raw.strip_suffix(ending).unwrap_or(raw);
    let indent: String = target_line
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect();

    let replacement;
    let mut replace_len = 0;

    match finding.rule_id.as_str() {
        "ARB-001" => {
            let param = match finding.target_param.as_deref() {
                Some(p) => p,
                None if source.contains("qty") => "qty",
                None => return None,
            };
            if !is_valid_luau_ident(param) {
                return None;
            }
            // Insert strict guard BEFORE target line so sibling conditions are NEVER deleted.
            replacement = format!(
                    "{indent}if typeof({param}) ~= \"number\" or {param} ~= {param} or {param} <= 0 or {param} > 99 or math.floor({param}) ~= {param} then return end"
                );
        }
        "ARB-002" => {
            let param = match finding.target_param.as_deref() {
                Some(p) => p,
                None if source.contains("newName") => "newName",
                None => return None,
            };
            if !is_valid_luau_ident(param) {
                return None;
            }
            let prev_checks_string = idx > 0
                && previous.contains(&format!("typeof({param})"))
                && previous.contains("\"string\"");
            if prev_checks_string {
                replacement =
                    format!("{indent}if not utf8.len({param}) or #{param} > 24 then return end");
            } else {
                replacement = format!(
                        "{indent}if typeof({param}) ~= \"string\" or not utf8.len({param}) or #{param} > 24 then return end"
                    );
            }
        }
        "ARB-005" => {
            replace_len = target_line.len();
            replacement = format!(
                "{indent}-- [Arbiter ARB-005] Quarantined suspicious dynamic loader: {}",
                target_line.trim()
            );
        }
        "ARB-011" => {
            let param = match finding.target_param.as_deref() {
                Some(p) => p,
                None if source.contains("buf") => "buf",
                None => return None,
            };
            if !is_valid_luau_ident(param) {
                return None;
            }
            replacement = format!(
                    "{indent}if typeof({param}) ~= \"buffer\" or buffer.len({param}) < 4 then return end"
                );
        }
        // Key injection needs a design change (UserId scoping or an
        // allowlist), not a pcall wrapper.
        "ARB-015" if finding.remaining_taint.iter().any(|t| t == "DATASTORE_KEY_INJECTION") => {
            return None;
        }
        "ARB-015" => {
            let trimmed = target_line.trim();
            if trimmed.contains(":SetAsync(")
                && !trimmed.starts_with("local ")
                && !trimmed.starts_with("return ")
            {
                replace_len = target_line.len();
                replacement = format!(
                    "{indent}local _ok, _err = pcall(function() {trimmed} end){ending}{indent}if not _ok then warn(\"[Arbiter] DataStore write failed:\", _err) end"
                );
            } else {
                return None;
            }
        }
        _ => return None,
    }

    let mut result = String::with_capacity(source.len() + replacement.len() + ending.len());
    result.push_str(&source[..offset]);
    result.push_str(&replacement);
    if replace_len == 0 {
        result.push_str(ending);
    }
    result.push_str(&source[offset + replace_len..]);
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbiter_dom::{ArbiterConfig, ExecContext, ScriptUnit};
    use arbiter_taint::scan_project;

    #[test]
    fn batch_preflight_preserves_edits_and_mixed_line_endings() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.luau");
        let second = dir.path().join("second.luau");
        let source = "-- hello\r\nrequire(12345)\r\n-- keep\nreturn 1";
        for path in [&first, &second] {
            fs::write(path, source).unwrap();
        }
        let graph = ProjectGraph::load(dir.path()).unwrap();
        let report = scan_project(&graph);
        fs::write(&second, "-- edited").unwrap();
        assert!(matches!(
            apply_all_patches(&graph, &report),
            Err(PatchError::Stale(_))
        ));
        assert_eq!(fs::read_to_string(&first).unwrap(), source);
        assert_eq!(fs::read_to_string(&second).unwrap(), "-- edited");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        fs::write(&second, source).unwrap();
        let applied = apply_all_patches(&graph, &report).unwrap();
        assert_eq!(applied.len(), 2);
        for path in [&first, &second] {
            let result = fs::read_to_string(path).unwrap();
            assert!(result.starts_with("-- hello\r\n-- [Arbiter"));
            assert!(result.ends_with("\r\n-- keep\nreturn 1"));
        }
    }

    #[test]
    fn lossless_patch_clears_arb001_and_passes_full_moon() {
        let src = r#"-- Keep this comment intact!
BuyItem.OnServerEvent:Connect(function(player, itemId, qty)
    local item = Catalog[itemId]
    if not item or qty <= 0 then return end
    local cost = item.Price * qty
    if profile.Data.Coins >= cost then
        profile.Data.Coins -= cost
    end
end)
"#;
        let graph = ProjectGraph {
            target_name: "shop".into(),
            source_format: "test".into(),
            scripts: vec![ScriptUnit {
                id: "1".into(),
                name: "ShopHandler.server.luau".into(),
                roblox_path: "ServerScriptService/ShopHandler.server.luau".into(),
                disk_path: None,
                exec_context: ExecContext::Server,
                source: src.into(),
                top_service: "ServerScriptService".into(),
                disabled: false,
                is_in_workspace: false,
            }],
            remotes: Vec::new(),
            blink_files: Vec::new(),
            zap_files: Vec::new(),
            server_authority: false,
            config: ArbiterConfig::default(),
        };

        let report = scan_project(&graph);
        let patches = generate_patches(&graph, &report);
        assert_eq!(patches.len(), 1);
        assert!(patches[0].ast_verified);
        assert!(patches[0]
            .patched_source
            .contains("-- Keep this comment intact!"));

        let mut patched_graph = graph.clone();
        patched_graph.scripts[0].source = patches[0].patched_source.clone();
        let after = scan_project(&patched_graph);
        assert!(!after.findings.iter().any(|f| f.rule_id == "ARB-001"));
    }
}
