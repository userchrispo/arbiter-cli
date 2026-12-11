use arbiter_dom::{ProjectGraph, ScriptUnit};
use arbiter_taint::{Finding, ScanReport};
use serde::{Deserialize, Serialize};
use similar::TextDiff;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PatchError {
    #[error("I/O error writing patch: {0}")]
    Io(#[from] std::io::Error),
    #[error("patched Luau failed full_moon AST verification: {0}")]
    InvalidLuau(String),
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

pub fn apply_patch(proposal: &PatchProposal) -> Result<bool, PatchError> {
    if !proposal.ast_verified {
        return Err(PatchError::InvalidLuau(proposal.roblox_path.clone()));
    }
    let Some(path) = &proposal.disk_path else {
        return Ok(false);
    };
    let existing = fs::read(path)?;
    if String::from_utf8(existing).is_err() {
        return Err(PatchError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "Refusing to overwrite non-UTF-8 file `{}` (fix encoding before auto-patching)",
                path.display()
            ),
        )));
    }
    fs::write(path, &proposal.patched_source)?;
    Ok(true)
}

pub fn apply_all_patches(
    graph: &ProjectGraph,
    report: &ScanReport,
) -> Result<Vec<PatchProposal>, PatchError> {
    let merged = generate_merged_patches(graph, report);
    for proposal in &merged {
        apply_patch(proposal)?;
    }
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
    let lines: Vec<&str> = source.lines().collect();
    if finding.line == 0 || finding.line > lines.len() {
        return None;
    }
    let idx = finding.line - 1;
    let target_line = lines[idx];
    let indent: String = target_line
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect();

    let mut out: Vec<String> = lines.iter().map(|l| (*l).to_string()).collect();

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
            out.insert(
                idx,
                format!(
                    "{indent}if typeof({param}) ~= \"number\" or {param} ~= {param} or {param} <= 0 or {param} > 99 or math.floor({param}) ~= {param} then return end"
                ),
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
                && lines[idx - 1].contains(&format!("typeof({param})"))
                && lines[idx - 1].contains("\"string\"");
            if prev_checks_string {
                out.insert(
                    idx,
                    format!("{indent}if not utf8.len({param}) or #{param} > 24 then return end"),
                );
            } else {
                out.insert(
                    idx,
                    format!(
                        "{indent}if typeof({param}) ~= \"string\" or not utf8.len({param}) or #{param} > 24 then return end"
                    ),
                );
            }
        }
        "ARB-005" => {
            out[idx] = format!(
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
            out.insert(
                idx,
                format!(
                    "{indent}if typeof({param}) ~= \"buffer\" or buffer.len({param}) < 4 then return end"
                ),
            );
        }
        "ARB-015" => {
            let trimmed = target_line.trim();
            if trimmed.contains(":SetAsync(")
                && !trimmed.starts_with("local ")
                && !trimmed.starts_with("return ")
            {
                out[idx] = format!(
                    "{indent}local _ok, _err = pcall(function() {trimmed} end)\n{indent}if not _ok then warn(\"[Arbiter] DataStore write failed:\", _err) end"
                );
            } else {
                return None;
            }
        }
        _ => return None,
    }

    let mut joined = out.join("\n");
    if source.ends_with('\n') {
        joined.push('\n');
    }
    Some(joined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbiter_dom::{ArbiterConfig, ExecContext, ScriptUnit};
    use arbiter_taint::scan_project;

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
