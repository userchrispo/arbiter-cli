use arbiter_dom::ProjectGraph;
use arbiter_taint::{Finding, ScanReport};
use serde::{Deserialize, Serialize};
use similar::TextDiff;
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
            let diff = TextDiff::from_lines(&script.source, &patched)
                .unified_diff()
                .context_radius(2)
                .header(
                    &format!("a/{}", script.roblox_path),
                    &format!("b/{}", script.roblox_path),
                )
                .to_string();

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

pub fn apply_patch(proposal: &PatchProposal) -> Result<bool, PatchError> {
    if !proposal.ast_verified {
        return Err(PatchError::InvalidLuau(proposal.roblox_path.clone()));
    }
    let Some(path) = &proposal.disk_path else {
        return Ok(false);
    };
    fs::write(path, &proposal.patched_source)?;
    Ok(true)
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
            if target_line.contains("qty <= 0") {
                out[idx] = format!(
                    "{indent}if typeof(qty) ~= \"number\" or not math.isfinite(qty) or qty <= 0 or qty > 99 or math.floor(qty) ~= qty then return end"
                );
                if target_line.contains("not item") {
                    out.insert(idx, format!("{indent}if not item then return end"));
                }
            } else {
                out.insert(
                    idx,
                    format!(
                        "{indent}if typeof(qty) ~= \"number\" or not math.isfinite(qty) or qty <= 0 or qty > 99 or math.floor(qty) ~= qty then return end"
                    ),
                );
            }
        }
        "ARB-002" => {
            let prev_checks_string = idx > 0
                && lines[idx - 1].contains("typeof(")
                && lines[idx - 1].contains("\"string\"");
            if prev_checks_string {
                out.insert(
                    idx,
                    format!("{indent}if not utf8.len(newName) or #newName > 24 then return end"),
                );
            } else {
                out.insert(
                    idx,
                    format!(
                        "{indent}if typeof(newName) ~= \"string\" or not utf8.len(newName) or #newName > 24 then return end"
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
            out.insert(
                idx,
                format!(
                    "{indent}if typeof(buf) ~= \"buffer\" or buffer.len(buf) < 4 then return end"
                ),
            );
        }
        "ARB-018" => {
            out.insert(
                idx + 1,
                format!("{indent}if not player.Parent then return end -- [Arbiter ARB-018] post-yield liveness re-check"),
            );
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
    use arbiter_dom::{ExecContext, ScriptUnit};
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
            config: Default::default(),
        };

        let report = scan_project(&graph);
        let patches = generate_patches(&graph, &report);
        assert_eq!(patches.len(), 1);
        assert!(patches[0].ast_verified);
        assert!(patches[0].patched_source.contains("-- Keep this comment intact!"));

        // Re-scan patched code and verify ARB-001 is completely gone!
        let mut patched_graph = graph.clone();
        patched_graph.scripts[0].source = patches[0].patched_source.clone();
        let after = scan_project(&patched_graph);
        assert!(!after.findings.iter().any(|f| f.rule_id == "ARB-001"));
    }
}
