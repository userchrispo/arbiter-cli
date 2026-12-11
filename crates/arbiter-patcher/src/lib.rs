use arbiter_dom::{ArbiterConfig, ProjectGraph, ScriptUnit};
use arbiter_taint::{luau_parses, Finding, ScanReport};
use serde::{Deserialize, Serialize};
use similar::TextDiff;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PatchError {
    #[error("I/O error writing patch: {0}")]
    Io(#[from] std::io::Error),
    #[error("patched Luau failed full_moon AST verification: {0}")]
    InvalidLuau(String),
    #[error(
        "refusing to patch `{0}`: the file changed on disk since it was scanned (re-run the scan)"
    )]
    Stale(String),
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
    /// The patched source parses as Luau. Patches are only applied when it does.
    pub ast_verified: bool,
    /// Every finding this patch fixes was computed by the AST engine (not a line
    /// heuristic).
    #[serde(default)]
    pub findings_ast_verified: bool,
}

impl PatchProposal {
    /// One-line label for terminal output: where the findings came from and whether
    /// the patched source parses.
    pub fn label(&self) -> String {
        format!(
            "findings: {}, patched Luau parses: {}",
            if self.findings_ast_verified {
                "AST-confirmed"
            } else {
                "heuristic"
            },
            if self.ast_verified { "yes" } else { "no" }
        )
    }
}

fn unified_diff(roblox_path: &str, original: &str, patched: &str) -> String {
    TextDiff::from_lines(original, patched)
        .unified_diff()
        .context_radius(2)
        .header(&format!("a/{roblox_path}"), &format!("b/{roblox_path}"))
        .to_string()
}

/// Resolves the script a finding belongs to. Prefers the stable script id, since
/// sibling instances in a place file can share a Roblox path.
fn script_for<'g>(graph: &'g ProjectGraph, finding: &Finding) -> Option<&'g ScriptUnit> {
    if !finding.script_id.is_empty() {
        if let Some(s) = graph.scripts.iter().find(|s| s.id == finding.script_id) {
            return Some(s);
        }
    }
    graph
        .scripts
        .iter()
        .find(|s| s.roblox_path == finding.roblox_path)
}

pub fn generate_patches(graph: &ProjectGraph, report: &ScanReport) -> Vec<PatchProposal> {
    let mut proposals = Vec::new();

    for finding in &report.findings {
        let Some(script) = script_for(graph, finding) else {
            continue;
        };

        if let Some(patched) = build_patched_source(&script.source, finding, &graph.config) {
            if patched == script.source {
                continue;
            }
            let ast_verified = luau_parses(&patched);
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
                findings_ast_verified: finding.ast_verified,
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
        let Some(script) = script_for(graph, finding) else {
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
        let mut all_ast = true;

        for f in findings {
            if let Some(next) = build_patched_source(&current, f, &graph.config) {
                if next != current && luau_parses(&next) {
                    current = next;
                    applied_rules.push(f.rule_id.clone());
                    first_line = first_line.min(f.line);
                    all_ast &= f.ast_verified;
                }
            }
        }

        if current != script.source {
            let ast_verified = luau_parses(&current);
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
                findings_ast_verified: all_ast,
            });
        }
    }

    merged
}

/// Fails unless the file on disk still holds exactly the source the patch was built from.
fn verify_unchanged_on_disk(path: &Path, original_source: &str) -> Result<(), PatchError> {
    let existing = fs::read(path)?;
    let Ok(text) = String::from_utf8(existing) else {
        return Err(PatchError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "Refusing to overwrite non-UTF-8 file `{}` (fix encoding before auto-patching)",
                path.display()
            ),
        )));
    };
    if text != original_source {
        return Err(PatchError::Stale(path.display().to_string()));
    }
    Ok(())
}

/// Writes via a temp file + rename in the same directory, so an interrupted write
/// never leaves a truncated script behind. Symlinks are resolved and the target's
/// permissions are kept.
fn write_atomically(path: &Path, contents: &str) -> std::io::Result<()> {
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "script".into());
    let tmp = dir.join(format!(".{name}.arbiter-{}.tmp", std::process::id()));

    let result = (|| {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        if let Ok(meta) = fs::metadata(&target) {
            fs::set_permissions(&tmp, meta.permissions())?;
        }
        fs::rename(&tmp, &target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub fn apply_patch(proposal: &PatchProposal) -> Result<bool, PatchError> {
    if !proposal.ast_verified {
        return Err(PatchError::InvalidLuau(proposal.roblox_path.clone()));
    }
    let Some(path) = &proposal.disk_path else {
        return Ok(false);
    };
    verify_unchanged_on_disk(path, &proposal.original_source)?;
    write_atomically(path, &proposal.patched_source)?;
    Ok(true)
}

/// Applies all merged patches. Every target is validated (AST-verified, unchanged on
/// disk, UTF-8) before any file is written, so a validation failure never leaves the
/// project half-patched.
pub fn apply_all_patches(
    graph: &ProjectGraph,
    report: &ScanReport,
) -> Result<Vec<PatchProposal>, PatchError> {
    let merged = generate_merged_patches(graph, report);
    for proposal in &merged {
        if !proposal.ast_verified {
            return Err(PatchError::InvalidLuau(proposal.roblox_path.clone()));
        }
        if let Some(path) = &proposal.disk_path {
            verify_unchanged_on_disk(path, &proposal.original_source)?;
        }
    }
    for proposal in &merged {
        if let Some(path) = &proposal.disk_path {
            write_atomically(path, &proposal.patched_source)?;
        }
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

fn contains_word(haystack: &str, word: &str) -> bool {
    haystack
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| tok == word)
}

/// True when line `line` declares `ident` as a function parameter, `local`, or loop variable.
fn line_binds(line: &str, ident: &str) -> bool {
    let code = line.split("--").next().unwrap_or("");

    // Function parameters: `function(a, b)` / `function Name.Client:Method(a, b)`.
    let mut search = 0;
    while let Some(rel) = code[search..].find("function") {
        let after = &code[search + rel + "function".len()..];
        if let (Some(open), Some(close)) = (after.find('('), after.find(')')) {
            if open < close
                && after[open + 1..close]
                    .split(',')
                    .any(|p| p.split(':').next().unwrap_or("").trim() == ident)
            {
                return true;
            }
        }
        search += rel + "function".len();
    }

    // `local a, b = ...`, `local function name`, `for k, v in ...`, `for i = ...`.
    for kw in ["local", "for"] {
        let mut search = 0;
        while let Some(rel) = code[search..].find(kw) {
            let start = search + rel;
            let end = start + kw.len();
            search = end;
            let bounded = (start == 0 || !code.as_bytes()[start - 1].is_ascii_alphanumeric())
                && code
                    .as_bytes()
                    .get(end)
                    .is_some_and(|b| b.is_ascii_whitespace());
            if !bounded {
                continue;
            }
            let rest = &code[end..];
            let names_end = [rest.find('='), rest.find(" in ")]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(rest.len());
            let names = rest[..names_end].trim_start();
            let names = names.strip_prefix("function ").unwrap_or(names);
            if names
                .split(',')
                .any(|n| n.split(':').next().unwrap_or("").trim() == ident)
            {
                return true;
            }
        }
    }
    false
}

/// Conservative check that `ident` is bound (not a stray global) at line `idx`.
/// Inserting `if typeof(x) ~= ... then return end` for an unbound `x` would make the
/// handler return on every call, silently disabling it.
fn ident_bound_at(lines: &[(String, &str)], idx: usize, ident: &str) -> bool {
    lines[..=idx]
        .iter()
        .rev()
        .any(|(body, _)| contains_word(body, ident) && line_binds(body, ident))
}

/// Splits `source` into (body, line-ending) pairs so every original line ending
/// (`\n` or `\r\n`) is reproduced byte-for-byte.
fn split_lines_keep_eol(source: &str) -> Vec<(String, &str)> {
    source
        .split_inclusive('\n')
        .map(|l| {
            if let Some(body) = l.strip_suffix("\r\n") {
                (body.to_string(), "\r\n")
            } else if let Some(body) = l.strip_suffix('\n') {
                (body.to_string(), "\n")
            } else {
                (l.to_string(), "")
            }
        })
        .collect()
}

/// ARB-001 guard: rejects non-numbers, NaN (`x ~= x`), non-positive and fractional
/// values, and +inf. The upper bound is the project's `max_quantity` when configured;
/// Arbiter never invents a game-specific cap on its own.
fn numeric_guard(indent: &str, p: &str, max_quantity: Option<u64>) -> String {
    let upper = match max_quantity {
        Some(max) => format!("{p} > {max}"),
        None => format!("{p} == math.huge"),
    };
    format!(
        "{indent}if typeof({p}) ~= \"number\" or {p} ~= {p} or {p} <= 0 or {upper} or math.floor({p}) ~= {p} then return end"
    )
}

fn build_patched_source(source: &str, finding: &Finding, config: &ArbiterConfig) -> Option<String> {
    let mut lines = split_lines_keep_eol(source);
    if finding.line == 0 || finding.line > lines.len() {
        return None;
    }
    let idx = finding.line - 1;
    let default_eol = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let eol = match lines[idx].1 {
        "" => default_eol,
        e => e,
    };
    let target_line = lines[idx].0.clone();
    let indent: String = target_line
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect();

    // Guards are only inserted for a parameter that the scanner traced and that is
    // provably bound at the insertion point.
    let bound_param = |lines: &[(String, &str)]| -> Option<String> {
        let param = finding.target_param.as_deref()?;
        (is_valid_luau_ident(param) && ident_bound_at(lines, idx, param)).then(|| param.to_string())
    };

    match finding.rule_id.as_str() {
        "ARB-001" => {
            let param = bound_param(&lines)?;
            // Insert strict guard BEFORE target line so sibling conditions are NEVER deleted.
            lines.insert(
                idx,
                (numeric_guard(&indent, &param, config.max_quantity), eol),
            );
        }
        "ARB-002" => {
            let param = bound_param(&lines)?;
            let prev_checks_string = idx > 0
                && lines[idx - 1].0.contains(&format!("typeof({param})"))
                && lines[idx - 1].0.contains("\"string\"");
            let max_len = config.max_string_length();
            let guard = if prev_checks_string {
                format!("{indent}if not utf8.len({param}) or #{param} > {max_len} then return end")
            } else {
                format!(
                    "{indent}if typeof({param}) ~= \"string\" or not utf8.len({param}) or #{param} > {max_len} then return end"
                )
            };
            lines.insert(idx, (guard, eol));
        }
        "ARB-005" => {
            lines[idx].0 = format!(
                "{indent}-- [Arbiter ARB-005] Quarantined suspicious dynamic loader: {}",
                target_line.trim()
            );
        }
        "ARB-011" => {
            let param = bound_param(&lines)?;
            lines.insert(
                idx,
                (
                    format!(
                        "{indent}if typeof({param}) ~= \"buffer\" or buffer.len({param}) < 4 then return end"
                    ),
                    eol,
                ),
            );
        }
        "ARB-015" => {
            let trimmed = target_line.trim();
            if trimmed.contains(":SetAsync(")
                && !trimmed.starts_with("local ")
                && !trimmed.starts_with("return ")
            {
                let original_eol = lines[idx].1;
                lines[idx] = (
                    format!("{indent}local _ok, _err = pcall(function() {trimmed} end)"),
                    eol,
                );
                lines.insert(
                    idx + 1,
                    (
                        format!(
                            "{indent}if not _ok then warn(\"[Arbiter] DataStore write failed:\", _err) end"
                        ),
                        original_eol,
                    ),
                );
            } else {
                return None;
            }
        }
        _ => return None,
    }

    Some(
        lines
            .iter()
            .map(|(body, eol)| format!("{body}{eol}"))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbiter_dom::{ArbiterConfig, ExecContext, ScriptUnit};
    use arbiter_taint::scan_project;

    fn graph_with(scripts: Vec<ScriptUnit>) -> ProjectGraph {
        ProjectGraph {
            target_name: "shop".into(),
            source_format: "test".into(),
            scripts,
            remotes: Vec::new(),
            blink_files: Vec::new(),
            zap_files: Vec::new(),
            server_authority: false,
            config: ArbiterConfig::default(),
        }
    }

    fn script(id: &str, roblox_path: &str, src: &str) -> ScriptUnit {
        ScriptUnit {
            id: id.into(),
            name: "ShopHandler.server.luau".into(),
            roblox_path: roblox_path.into(),
            disk_path: None,
            exec_context: ExecContext::Server,
            source: src.into(),
            top_service: "ServerScriptService".into(),
            disabled: false,
            is_in_workspace: false,
        }
    }

    const SHOP: &str = r#"-- Keep this comment intact!
BuyItem.OnServerEvent:Connect(function(player, itemId, qty)
    local item = Catalog[itemId]
    if not item or qty <= 0 then return end
    local cost = item.Price * qty
    if profile.Data.Coins >= cost then
        profile.Data.Coins -= cost
    end
end)
"#;

    #[test]
    fn lossless_patch_clears_arb001_and_passes_full_moon() {
        let graph = graph_with(vec![script(
            "1",
            "ServerScriptService/ShopHandler.server.luau",
            SHOP,
        )]);

        let report = scan_project(&graph);
        let patches = generate_patches(&graph, &report);
        assert_eq!(patches.len(), 1);
        assert!(patches[0].ast_verified);
        assert!(patches[0].findings_ast_verified);
        assert_eq!(
            patches[0].label(),
            "findings: AST-confirmed, patched Luau parses: yes"
        );
        assert!(patches[0]
            .patched_source
            .contains("-- Keep this comment intact!"));

        let mut patched_graph = graph.clone();
        patched_graph.scripts[0].source = patches[0].patched_source.clone();
        let after = scan_project(&patched_graph);
        assert!(!after.findings.iter().any(|f| f.rule_id == "ARB-001"));
    }

    #[test]
    fn crlf_line_endings_are_preserved_byte_for_byte() {
        let crlf = SHOP.replace('\n', "\r\n");
        let graph = graph_with(vec![script("1", "SSS/Shop", &crlf)]);
        let report = scan_project(&graph);
        let patches = generate_merged_patches(&graph, &report);
        assert_eq!(patches.len(), 1);
        let patched = &patches[0].patched_source;
        assert_eq!(
            patched.matches('\n').count(),
            patched.matches("\r\n").count()
        );
        assert_eq!(patched.lines().count(), crlf.lines().count() + 1);
        // Every original line survives untouched.
        for line in crlf.split_inclusive('\n') {
            assert!(patched.contains(line), "lost line {line:?}");
        }
        assert!(
            patches[0]
                .unified_diff
                .lines()
                .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
                .count()
                == 1
        );
    }

    #[test]
    fn guards_are_never_inserted_for_unbound_identifiers() {
        // `payload.data` is not a plain identifier; the old fallback guarded an unbound
        // global `buf`, which made the handler return on every call.
        let src = "Net.OnServerEvent:Connect(function(player, payload)\n    local n = buffer.readu8(payload.data, 0)\nend)\n";
        let graph = graph_with(vec![script("1", "SSS/Net", src)]);
        let report = scan_project(&graph);
        assert!(report.findings.iter().any(|f| f.rule_id == "ARB-011"));
        assert!(generate_patches(&graph, &report)
            .iter()
            .all(|p| !p.rule_id.contains("ARB-011")));

        // A bound parameter is still patched.
        let src = "Net.OnServerEvent:Connect(function(player, buf)\n    local n = buffer.readu8(buf, 0)\nend)\n";
        let graph = graph_with(vec![script("1", "SSS/Net", src)]);
        let report = scan_project(&graph);
        let patches = generate_patches(&graph, &report);
        assert!(patches
            .iter()
            .any(|p| p.rule_id == "ARB-011"
                && p.patched_source.contains("typeof(buf) ~= \"buffer\"")));
    }

    #[test]
    fn duplicate_roblox_paths_patch_the_right_script() {
        let clean = "print('hello')\n";
        let graph = graph_with(vec![
            script("dom-1", "SSS/Shop", clean),
            script("dom-2", "SSS/Shop", SHOP),
        ]);
        let report = scan_project(&graph);
        let patches = generate_patches(&graph, &report);
        assert!(!patches.is_empty());
        for p in &patches {
            assert_eq!(p.original_source, SHOP);
        }
    }

    #[test]
    fn numeric_guard_bound_comes_from_config_not_a_hardcoded_cap() {
        let mut graph = graph_with(vec![script("1", "SSS/Shop", SHOP)]);
        let report = scan_project(&graph);
        let default = generate_patches(&graph, &report);
        assert!(default[0].patched_source.contains("qty == math.huge"));
        assert!(!default[0].patched_source.contains("> 99"));

        graph.config.max_quantity = Some(500);
        let capped = generate_patches(&graph, &report);
        assert!(capped[0].patched_source.contains("qty > 500"));

        // Both variants must clear ARB-001 on rescan.
        for p in default.iter().chain(capped.iter()) {
            let mut g = graph.clone();
            g.scripts[0].source = p.patched_source.clone();
            assert!(!scan_project(&g)
                .findings
                .iter()
                .any(|f| f.rule_id == "ARB-001"));
        }
    }

    #[test]
    fn line_binding_detection() {
        assert!(line_binds(
            "X.OnServerEvent:Connect(function(player, qty: number)",
            "qty"
        ));
        assert!(line_binds("function Svc.Client:Buy(player, qty)", "qty"));
        assert!(line_binds("local a, qty = 1, 2", "qty"));
        assert!(line_binds("for _, qty in pairs(t) do", "qty"));
        assert!(line_binds("for qty = 1, 10 do", "qty"));
        assert!(!line_binds("profile.Data.Coins -= qty * 5", "qty"));
        assert!(!line_binds("-- local qty = 1", "qty"));
        assert!(!line_binds("localqty = 1", "qty"));
    }

    #[test]
    fn apply_refuses_stale_files_and_writes_atomically() {
        let dir = std::env::temp_dir().join(format!("arbiter_patch_apply_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("Shop.server.luau");
        fs::write(&path, SHOP).unwrap();

        let mut s = script("1", "SSS/Shop.server.luau", SHOP);
        s.disk_path = Some(path.clone());
        let graph = graph_with(vec![s]);
        let report = scan_project(&graph);

        // Someone edits the file after the scan: nothing may be written.
        fs::write(&path, format!("{SHOP}-- edited\n")).unwrap();
        assert!(matches!(
            apply_all_patches(&graph, &report),
            Err(PatchError::Stale(_))
        ));
        assert!(fs::read_to_string(&path).unwrap().ends_with("-- edited\n"));

        fs::write(&path, SHOP).unwrap();
        let applied = apply_all_patches(&graph, &report).unwrap();
        assert_eq!(applied.len(), 1);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            applied[0].patched_source
        );
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
