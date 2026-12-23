use arbiter_dom::{ArbiterConfig, ProjectGraph, ScriptUnit};
use arbiter_taint::{luau_parses, Finding, ScanReport, Severity};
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
    #[error("refusing to replace {0}: expected a writable regular file without links")]
    UnsafeTarget(PathBuf),
    #[error("refusing to auto-apply the {rule_id} patch to `{path}`: {reason}")]
    NeedsReview {
        rule_id: String,
        path: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchProposal {
    pub rule_id: String,
    pub roblox_path: String,
    /// Where the script sits in Studio's DataModel, for hosts that send the patch to
    /// the Studio plugin. Equal to `roblox_path` for place files and Rojo projects. A
    /// plain folder or a single file has no instance tree, so its file path is mapped
    /// the way `rojo init`'s default project would sync it (`src/server/Shop.server.luau`
    /// -> `ServerScriptService/Server/Shop`); that mapping is a best guess, and the
    /// plugin refuses the patch if no script there has the scanned source.
    #[serde(default)]
    pub studio_path: String,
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
    /// Set when the patch could break working code, so it is only shown for a person
    /// to review and is never written by `--apply`. The text says why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_required: Option<String>,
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
        ) + if self.review_required.is_some() {
            ", review only: not applied by --apply"
        } else {
            ""
        }
    }
}

/// Findings worth patching: `Info` findings are notes, not vulnerabilities.
fn patchable(finding: &Finding) -> bool {
    finding.severity != Severity::Info
}

fn code_of(line: &str) -> &str {
    line.split("--").next().unwrap_or("")
}

/// Names assigned by a `local a, b = ...` or `a.b, c = ...` line (root names for
/// field targets). Empty when the line is not an assignment.
fn assigned_names(code: &str) -> Vec<String> {
    let code = code.trim();
    let lhs = match code.strip_prefix("local ") {
        Some(rest) => match rest.find('=') {
            Some(eq) => &rest[..eq],
            None => return Vec::new(),
        },
        None => {
            // A plain `=`, not `==`, `~=`, `<=`, `>=`, before any call or string.
            let bytes = code.as_bytes();
            let stop = code.find(['(', '"', '\'', '{']).unwrap_or(code.len());
            let eq = (0..stop).find(|&i| {
                bytes[i] == b'='
                    && bytes.get(i + 1) != Some(&b'=')
                    && (i == 0 || !matches!(bytes[i - 1], b'=' | b'~' | b'<' | b'>'))
            });
            match eq {
                Some(eq) => &code[..eq],
                None => return Vec::new(),
            }
        }
    };
    lhs.split(',')
        .filter_map(|target| {
            let target = target.split(':').next().unwrap_or("").trim();
            let root: String = target
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            (is_valid_luau_ident(&root) && root != "_").then_some(root)
        })
        .collect()
}

/// Why commenting out line `idx` (an ARB-005 quarantine) could break the game's own
/// code, so the patch has to be reviewed by a person instead of auto-applied.
/// Quarantining a free model under Workspace is meant to stop it, so it needs no review.
fn quarantine_review_reason(script: &ScriptUnit, line: usize) -> Option<String> {
    if script.is_in_workspace {
        return None;
    }
    let lines: Vec<&str> = script.source.lines().collect();
    let idx = line.checked_sub(1)?;
    let code = code_of(lines.get(idx)?).trim();
    let first_word: String = code
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if first_word == "return" {
        return Some(
            "it comments out a `return`, so the function would return nothing and everything that loads through it would stop working"
                .into(),
        );
    }
    for name in assigned_names(code) {
        if lines[idx + 1..]
            .iter()
            .any(|l| contains_word(code_of(l), &name))
        {
            return Some(format!(
                "it removes the value assigned to `{name}`, which later code uses"
            ));
        }
    }
    None
}

/// Review reason for the patch that fixes `finding` in `script`, if any.
fn review_reason(script: &ScriptUnit, finding: &Finding) -> Option<String> {
    match finding.rule_id.as_str() {
        "ARB-005" => quarantine_review_reason(script, finding.line),
        _ => None,
    }
}

/// The path a patch's `---`/`+++` headers name. A script loaded from a file gets
/// that file's path, relative to the working directory when it lies under it, so
/// the diff works with `git apply` even when the script's game path (for a Rojo
/// project, `ServerScriptService/...`) differs from where it lives on disk. A script
/// with no file falls back to its game path.
fn diff_header_path(script: &ScriptUnit) -> String {
    let Some(disk) = &script.disk_path else {
        return script.roblox_path.clone();
    };
    let disk = std::fs::canonicalize(disk).unwrap_or_else(|_| disk.clone());
    let shown = std::env::current_dir()
        .ok()
        .and_then(|cwd| std::fs::canonicalize(cwd).ok())
        .and_then(|cwd| disk.strip_prefix(cwd).ok().map(Path::to_path_buf))
        .unwrap_or(disk);
    shown.to_string_lossy().replace('\\', "/")
}

/// Services a file path may name, spelled as Studio names them.
const STUDIO_SERVICES: &[&str] = &[
    "Workspace",
    "Lighting",
    "ReplicatedFirst",
    "ReplicatedStorage",
    "ServerScriptService",
    "ServerStorage",
    "StarterGui",
    "StarterPack",
    "StarterPlayer",
    "SoundService",
    "Chat",
    "TextChatService",
];

/// The script's path in Studio. A script from a place file or a Rojo project already
/// has one; a script read straight from a file (a plain folder or a single `.luau`)
/// carries its file path, which is mapped here. See [`PatchProposal::studio_path`].
fn studio_path(script: &ScriptUnit) -> String {
    let path = &script.roblox_path;
    let last = path.rsplit('/').next().unwrap_or(path);
    let lower = last.to_ascii_lowercase();
    if script.disk_path.is_none() || !(lower.ends_with(".luau") || lower.ends_with(".lua")) {
        return path.clone();
    }

    let mut segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let file = segs.pop().unwrap_or("");
    let stem = ["server", "client"]
        .iter()
        .find_map(|kind| strip_script_suffix(file, kind))
        .or_else(|| strip_script_suffix(file, ""))
        .unwrap_or(file);
    // `init.*` makes its folder the script.
    if !stem.eq_ignore_ascii_case("init") || segs.is_empty() {
        segs.push(stem);
    }

    // `rojo init`'s project: src/server -> ServerScriptService/Server,
    // src/client -> StarterPlayer/StarterPlayerScripts/Client, src/shared ->
    // ReplicatedStorage/Shared.
    let rest: &[&str] = match segs.first() {
        Some(first) if first.eq_ignore_ascii_case("src") => &segs[1..],
        _ => &segs[..],
    };
    let template = rest
        .first()
        .and_then(|root| match root.to_ascii_lowercase().as_str() {
            "server" => Some("ServerScriptService/Server"),
            "client" => Some("StarterPlayer/StarterPlayerScripts/Client"),
            "shared" => Some("ReplicatedStorage/Shared"),
            _ => None,
        });
    if let Some(head) = template {
        return std::iter::once(head)
            .chain(rest[1..].iter().copied())
            .collect::<Vec<_>>()
            .join("/");
    }

    // Otherwise a folder named after a service anchors the path there.
    let service_at = segs.iter().position(|seg| {
        STUDIO_SERVICES.iter().any(|s| s.eq_ignore_ascii_case(seg))
            || seg.eq_ignore_ascii_case("StarterPlayerScripts")
            || seg.eq_ignore_ascii_case("StarterCharacterScripts")
    });
    if let Some(i) = service_at {
        let seg = segs[i];
        let head = if seg.eq_ignore_ascii_case("StarterPlayerScripts") {
            "StarterPlayer/StarterPlayerScripts".to_string()
        } else if seg.eq_ignore_ascii_case("StarterCharacterScripts") {
            "StarterPlayer/StarterCharacterScripts".to_string()
        } else {
            STUDIO_SERVICES
                .iter()
                .find(|s| s.eq_ignore_ascii_case(seg))
                .map(|s| (*s).to_string())
                .unwrap_or_else(|| seg.to_string())
        };
        return std::iter::once(head.as_str())
            .chain(segs[i + 1..].iter().copied())
            .collect::<Vec<_>>()
            .join("/");
    }

    let service = match script.top_service.as_str() {
        "StarterPlayerScripts" => "StarterPlayer/StarterPlayerScripts",
        other => other,
    };
    std::iter::once(service)
        .chain(rest.iter().copied())
        .collect::<Vec<_>>()
        .join("/")
}

/// `Shop.server.luau` with kind `server` -> `Shop`; kind `""` strips `.luau`/`.lua`.
fn strip_script_suffix<'a>(file: &'a str, kind: &str) -> Option<&'a str> {
    [".luau", ".lua"].iter().find_map(|ext| {
        let suffix = if kind.is_empty() {
            ext.to_string()
        } else {
            format!(".{kind}{ext}")
        };
        let lower = file.to_ascii_lowercase();
        lower
            .ends_with(&suffix)
            .then(|| &file[..file.len() - suffix.len()])
    })
}

fn unified_diff(script: &ScriptUnit, original: &str, patched: &str) -> String {
    let path = diff_header_path(script);
    let path = path.trim_start_matches('/');
    TextDiff::from_lines(original, patched)
        .unified_diff()
        .context_radius(2)
        .header(&format!("a/{path}"), &format!("b/{path}"))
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

    for finding in report.findings.iter().filter(|f| patchable(f)) {
        let Some(script) = script_for(graph, finding) else {
            continue;
        };

        if let Some(patched) = build_patched_source(&script.source, finding, &graph.config) {
            if patched == script.source {
                continue;
            }
            let ast_verified = luau_parses(&patched);
            let diff = unified_diff(script, &script.source, &patched);

            proposals.push(PatchProposal {
                rule_id: finding.rule_id.clone(),
                roblox_path: script.roblox_path.clone(),
                studio_path: studio_path(script),
                disk_path: script.disk_path.clone(),
                line: finding.line,
                original_source: script.source.clone(),
                patched_source: patched,
                unified_diff: diff,
                ast_verified,
                findings_ast_verified: finding.ast_verified,
                review_required: review_reason(script, finding),
            });
        }
    }

    proposals
}

/// Patches that [`generate_merged_patches`] leaves out because they could break
/// working code (see [`PatchProposal::review_required`]), one per finding, for a
/// person to look at.
pub fn generate_review_patches(graph: &ProjectGraph, report: &ScanReport) -> Vec<PatchProposal> {
    generate_patches(graph, report)
        .into_iter()
        .filter(|p| p.review_required.is_some())
        .collect()
}

/// Generate merged per-script patches that apply ALL patchable findings in a file
/// cumulatively (bottom-up by line number, with in-place transforms before inserts
/// on the same line) so no fix ever clobbers another. Fixes that need a person's
/// review are left out; [`generate_review_patches`] lists them.
pub fn generate_merged_patches(graph: &ProjectGraph, report: &ScanReport) -> Vec<PatchProposal> {
    let mut by_script: BTreeMap<String, (&ScriptUnit, Vec<&Finding>)> = BTreeMap::new();

    for finding in report.findings.iter().filter(|f| patchable(f)) {
        let Some(script) = script_for(graph, finding) else {
            continue;
        };
        if review_reason(script, finding).is_some() {
            continue;
        }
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
            let diff = unified_diff(script, &script.source, &current);
            applied_rules.sort();
            applied_rules.dedup();
            merged.push(PatchProposal {
                rule_id: applied_rules.join("+"),
                roblox_path: script.roblox_path.clone(),
                studio_path: studio_path(script),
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
                review_required: None,
            });
        }
    }

    merged
}

/// Fails unless `path` is a writable regular file with no other links (a symlink or
/// hard link would let the patch rewrite a file outside the project), and still holds
/// exactly the source the patch was built from. Returns the permissions to keep.
fn check_target(path: &Path, original_source: &str) -> Result<fs::Permissions, PatchError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.permissions().readonly() {
        return Err(PatchError::UnsafeTarget(path.to_owned()));
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
        return Err(PatchError::UnsafeTarget(path.to_owned()));
    }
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
    Ok(metadata.permissions())
}

fn check_proposal(proposal: &PatchProposal) -> Result<(), PatchError> {
    if !proposal.ast_verified || !luau_parses(&proposal.patched_source) {
        return Err(PatchError::InvalidLuau(proposal.roblox_path.clone()));
    }
    if let Some(reason) = &proposal.review_required {
        return Err(PatchError::NeedsReview {
            rule_id: proposal.rule_id.clone(),
            path: proposal.roblox_path.clone(),
            reason: reason.clone(),
        });
    }
    Ok(())
}

/// Checks every proposal, then stages each patched file beside its destination, and
/// only then renames them into place, re-checking each target just before. A failed
/// check or write never truncates a script or leaves the project half-checked. Each
/// rename is atomic on its own; the batch is not one transaction across directories.
fn apply_batch(proposals: &[PatchProposal]) -> Result<usize, PatchError> {
    for proposal in proposals {
        check_proposal(proposal)?;
        if let Some(path) = &proposal.disk_path {
            check_target(path, &proposal.original_source)?;
        }
    }
    let mut staged = Vec::new();
    for proposal in proposals {
        let Some(path) = &proposal.disk_path else {
            continue;
        };
        let permissions = check_target(path, &proposal.original_source)?;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(proposal.patched_source.as_bytes())?;
        file.as_file().set_permissions(permissions)?;
        file.as_file().sync_all()?;
        staged.push((file.into_temp_path(), path, proposal));
    }
    let count = staged.len();
    for (file, path, proposal) in staged {
        check_target(path, &proposal.original_source)?;
        file.persist(path).map_err(|e| e.error)?;
    }
    Ok(count)
}

pub fn apply_patch(proposal: &PatchProposal) -> Result<bool, PatchError> {
    check_proposal(proposal)?;
    Ok(apply_batch(std::slice::from_ref(proposal))? != 0)
}

/// Applies all merged patches. Every target is validated (AST-verified, a plain file,
/// unchanged on disk, UTF-8) before any file is written, so a validation failure never
/// leaves the project half-patched.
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
    fn studio_paths_for_scripts_read_from_files() {
        let from_file = |path: &str, top: &str| {
            let mut s = script("1", path, SHOP);
            s.disk_path = Some(PathBuf::from("/x").join(path));
            s.top_service = top.into();
            studio_path(&s)
        };
        // `rojo init` layout.
        assert_eq!(
            from_file("src/server/Economy/Shop.server.luau", "ServerScriptService"),
            "ServerScriptService/Server/Economy/Shop"
        );
        assert_eq!(
            from_file("src/server/init.server.luau", "ServerScriptService"),
            "ServerScriptService/Server"
        );
        assert_eq!(
            from_file("src/client/Ui.client.lua", "StarterPlayerScripts"),
            "StarterPlayer/StarterPlayerScripts/Client/Ui"
        );
        assert_eq!(
            from_file("src/shared/Util/init.luau", "ReplicatedStorage"),
            "ReplicatedStorage/Shared/Util"
        );
        // The template wins over a nested folder that happens to share a service name.
        assert_eq!(
            from_file("src/server/Chat/Filter.server.luau", "ServerScriptService"),
            "ServerScriptService/Server/Chat/Filter"
        );
        // Folders named after services.
        assert_eq!(
            from_file(
                "game/serverscriptservice/Shop.server.luau",
                "ServerScriptService"
            ),
            "ServerScriptService/Shop"
        );
        assert_eq!(
            from_file(
                "StarterPlayerScripts/Input.client.luau",
                "StarterPlayerScripts"
            ),
            "StarterPlayer/StarterPlayerScripts/Input"
        );
        // A single file: the loader already put the inferred service in front.
        assert_eq!(
            from_file(
                "ServerScriptService/Shop.server.luau",
                "ServerScriptService"
            ),
            "ServerScriptService/Shop"
        );
        // Anything else goes under the service the file name implies.
        assert_eq!(
            from_file("scripts/Shop.server.luau", "ServerScriptService"),
            "ServerScriptService/scripts/Shop"
        );

        // Place files and Rojo projects already carry the game path.
        let place = script("1", "ServerScriptService/Economy/Shop.server.luau", SHOP);
        assert_eq!(
            studio_path(&place),
            "ServerScriptService/Economy/Shop.server.luau"
        );
        let mut rojo = script("1", "ServerScriptService/Server/Shop", SHOP);
        rojo.disk_path = Some(PathBuf::from("/x/src/server/Shop.server.luau"));
        assert_eq!(studio_path(&rojo), "ServerScriptService/Server/Shop");
    }

    #[test]
    fn diff_headers_name_the_file_not_the_game_path() {
        let dir = std::env::temp_dir().join(format!("arbiter_patch_hdr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src/server")).unwrap();
        let path = dir.join("src/server/Shop.server.luau");
        fs::write(&path, SHOP).unwrap();

        // A Rojo project names the script by where it sits in the game.
        let mut s = script("1", "ServerScriptService/Server/Shop", SHOP);
        s.disk_path = Some(path.clone());
        let graph = graph_with(vec![s]);
        let patches = generate_patches(&graph, &scan_project(&graph));
        assert!(!patches.is_empty());
        let header = patches[0].unified_diff.lines().next().unwrap().to_string();
        assert!(header.starts_with("--- a/"), "{header}");
        assert!(header.ends_with("src/server/Shop.server.luau"), "{header}");
        assert!(!header.contains("ServerScriptService"), "{header}");
        assert_eq!(patches[0].roblox_path, "ServerScriptService/Server/Shop");
        assert_eq!(patches[0].studio_path, "ServerScriptService/Server/Shop");

        // With no file, the game path is all there is.
        let graph = graph_with(vec![script("1", "ServerScriptService/Server/Shop", SHOP)]);
        let patches = generate_patches(&graph, &scan_project(&graph));
        assert!(patches[0]
            .unified_diff
            .starts_with("--- a/ServerScriptService/Server/Shop"));
        let _ = fs::remove_dir_all(&dir);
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

    /// A patch never writes through a link: a symlink or a second hard link could point
    /// outside the project. A bad target anywhere in the batch stops every write.
    #[cfg(unix)]
    #[test]
    fn apply_refuses_linked_targets_before_writing_anything() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("A.server.luau");
        let second = dir.path().join("B.server.luau");
        let outside = dir.path().join("outside.luau");
        fs::write(&first, SHOP).unwrap();
        fs::write(&outside, SHOP).unwrap();
        std::os::unix::fs::symlink(&outside, &second).unwrap();

        let mut a = script("1", "SSS/A.server.luau", SHOP);
        a.disk_path = Some(first.clone());
        let mut b = script("2", "SSS/B.server.luau", SHOP);
        b.disk_path = Some(second.clone());
        let graph = graph_with(vec![a, b]);
        let report = scan_project(&graph);
        assert!(matches!(
            apply_all_patches(&graph, &report),
            Err(PatchError::UnsafeTarget(_))
        ));
        assert_eq!(fs::read_to_string(&first).unwrap(), SHOP);
        assert_eq!(fs::read_to_string(&outside).unwrap(), SHOP);

        fs::remove_file(&second).unwrap();
        fs::hard_link(&outside, &second).unwrap();
        assert!(matches!(
            apply_all_patches(&graph, &report),
            Err(PatchError::UnsafeTarget(_))
        ));
        assert_eq!(fs::read_to_string(&first).unwrap(), SHOP);
        assert_eq!(fs::read_to_string(&outside).unwrap(), SHOP);
    }

    /// Tow That Car: quarantining `return InsertService:LoadAsset(id)` would make every
    /// car load return nil. Such a patch is shown for review and never written.
    #[test]
    fn quarantine_that_removes_a_return_value_is_never_auto_applied() {
        const LOADER: &str = r#"local InsertService = game:GetService("InsertService")
local function build(assetId)
    local ok, loaded = pcall(function()
        return InsertService:LoadAsset(assetId)
    end)
    return loaded
end
Signal.Event:Connect(build)
"#;
        let dir = std::env::temp_dir().join(format!("arbiter_patch_review_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("CarPack.luau");
        fs::write(&path, LOADER).unwrap();
        let mut s = script("1", "ServerScriptService/CarPack", LOADER);
        s.disk_path = Some(path.clone());
        let graph = graph_with(vec![s]);
        let report = scan_project(&graph);
        let f = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-005")
            .unwrap();
        assert_eq!(f.severity, Severity::Critical, "id is untraced: {f:?}");

        let review = generate_review_patches(&graph, &report);
        assert_eq!(review.len(), 1);
        assert!(review[0]
            .review_required
            .as_deref()
            .unwrap()
            .contains("`return`"));
        assert!(review[0].label().contains("review only"));
        assert!(generate_merged_patches(&graph, &report).is_empty());
        assert!(matches!(
            apply_patch(&review[0]),
            Err(PatchError::NeedsReview { .. })
        ));
        assert!(apply_all_patches(&graph, &report).unwrap().is_empty());
        assert_eq!(fs::read_to_string(&path).unwrap(), LOADER);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_review_depends_on_later_use_and_location() {
        // The loaded model is used on the next line: review.
        let used = "local IS = game:GetService(\"InsertService\")\nlocal m = IS:LoadAsset(workspace:GetAttribute(\"Car\"))\nm.Parent = workspace\n";
        // A bare call statement: nothing depends on it, so it can be applied.
        let bare = "local IS = game:GetService(\"InsertService\")\nIS:LoadAsset(workspace:GetAttribute(\"Car\"))\n";
        for (src, needs_review) in [(used, true), (bare, false)] {
            let graph = graph_with(vec![script("1", "ServerScriptService/L", src)]);
            let report = scan_project(&graph);
            assert_eq!(
                generate_review_patches(&graph, &report).len(),
                usize::from(needs_review),
                "{src}"
            );
            assert_eq!(
                generate_merged_patches(&graph, &report).len(),
                usize::from(!needs_review),
                "{src}"
            );
        }

        // A free-model backdoor under Workspace is quarantined even though it breaks
        // the script: stopping it is the point.
        let backdoor = "local m = require(1482910421)\nm.start()\n";
        let mut s = script("1", "Workspace/Tree/Weld", backdoor);
        s.is_in_workspace = true;
        s.top_service = "Workspace".into();
        let graph = graph_with(vec![s]);
        let report = scan_project(&graph);
        assert!(generate_review_patches(&graph, &report).is_empty());
        let merged = generate_merged_patches(&graph, &report);
        assert_eq!(merged.len(), 1);
        assert!(merged[0]
            .patched_source
            .contains("-- [Arbiter ARB-005] Quarantined"));
    }

    #[test]
    fn info_findings_get_no_patch() {
        let src = "local IS = game:GetService(\"InsertService\")\nlocal IDS = table.freeze({ Car = 123456 })\nreturn IS:LoadAsset(IDS.Car)\n";
        let graph = graph_with(vec![script("1", "ServerScriptService/L", src)]);
        let report = scan_project(&graph);
        assert_eq!(report.findings[0].severity, Severity::Info);
        assert!(generate_patches(&graph, &report).is_empty());
        assert!(generate_merged_patches(&graph, &report).is_empty());
    }

    #[test]
    fn assigned_names_reads_assignment_targets_only() {
        assert_eq!(assigned_names("local a, b: Model = f()"), ["a", "b"]);
        assert_eq!(assigned_names("x.Parent = workspace"), ["x"]);
        assert!(assigned_names("local _ = getfenv()").is_empty());
        assert!(assigned_names("if a == b then return end").is_empty());
        assert!(assigned_names("print(\"a = b\")").is_empty());
    }
}
