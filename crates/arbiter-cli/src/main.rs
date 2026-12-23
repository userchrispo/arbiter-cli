use arbiter_dom::{cache, write_demo_vulnerable_rbxl, Cache, ProjectGraph};
use arbiter_fuzzer::redteam::{
    apply_verification_results, export_ci_regressions, generate_redteam_report_with_options,
    render_redteam_markdown, sample_trace_session, RedTeamGoal, RedTeamMode,
    StudioVerificationBatch, TraceSession,
};
use arbiter_fuzzer::{generate_fuzz_harness_for_project, FuzzMode};
use arbiter_patcher::{
    apply_all_patches, generate_merged_patches, generate_patches, generate_review_patches,
    PatchProposal,
};
use arbiter_taint::{
    all_rules, scan_project, scan_project_with_diff, to_sarif_json, today_utc_iso, Confidence,
    ScanReport, Severity,
};
use clap::{Parser, Subcommand, ValueEnum};

mod confirm;
use serde_json::json;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(Parser)]
#[command(
    name = "arbiter",
    version,
    about = "Pre-release Roblox exploit scanner, active fuzzer harness generator, lossless Luau patcher, and MCP server."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// Lowest severity that `--fail-on` fails the run for.
#[derive(Copy, Clone, ValueEnum)]
enum Threshold {
    Critical,
    High,
    Medium,
}

impl Threshold {
    fn includes(self, severity: Severity) -> bool {
        match self {
            Self::Critical => severity == Severity::Critical,
            Self::High => matches!(severity, Severity::Critical | Severity::High),
            Self::Medium => matches!(
                severity,
                Severity::Critical | Severity::High | Severity::Medium
            ),
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
    Sarif,
}

#[derive(Copy, Clone, ValueEnum)]
enum CliFuzzMode {
    Studio,
    OpenCloud,
}

#[derive(Copy, Clone, ValueEnum)]
enum RedTeamFormat {
    Markdown,
    Json,
}

#[derive(Copy, Clone, ValueEnum)]
enum CliRedTeamMode {
    Explore,
    Attack,
    Collusion,
}

// Parsed once per run, so a large variant costs nothing; boxing its fields would only
// hide them from clap. (PathBuf is bigger on Windows, where clippy flags this.)
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Commands {
    /// Scan a .rbxl, .rbxlx, Rojo directory, or .luau script for exploits and backdoors
    Scan {
        /// Path to .rbxl/.rbxlx place file, Rojo folder, or .luau script
        path: PathBuf,
        /// Output format: human-readable text, a JSON report, or SARIF 2.1.0
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
        /// Remove JSON/SARIF whitespace for smaller files and pipes
        #[arg(long)]
        compact: bool,
        /// Only report findings in files changed since <base-ref> (git diff blast radius)
        #[arg(long)]
        diff: Option<String>,
        /// Exit 1 for non-advisory findings at or above this severity
        #[arg(long, value_enum, conflicts_with = "fail_on_critical")]
        fail_on: Option<Threshold>,
        /// List each waived finding with its reason and expiry in human output
        #[arg(long)]
        show_waived: bool,
        /// Exit with code 1 when any High-Static or Confirmed Critical finding is detected
        /// (same as `--fail-on critical`)
        #[arg(long)]
        fail_on_critical: bool,
    },
    /// Emit the parser-enforced Coverage Ledger for all discovered client-triggerable surfaces
    Ledger {
        /// Path to .rbxl/.rbxlx place file, Rojo folder, or .luau script
        path: PathBuf,
        /// Print the ledger as JSON
        #[arg(long)]
        json: bool,
        /// Exit with code 1 if any attack surface remains Vulnerable or a finding in
        /// handler-hosting code cannot be attributed to a surface
        #[arg(long)]
        strict: bool,
        /// Exit with code 1 if any remote, prompt or IDL event has no discovered server
        /// handler (status NoHandlerFound), i.e. nothing about it was verified
        #[arg(long)]
        require_handlers: bool,
    },
    /// Preview or apply lossless full_moon-verified Luau patches
    Patch {
        /// Path to .rbxl/.rbxlx place file, Rojo folder, or .luau script
        path: PathBuf,
        /// Write verified patches directly to disk (Rojo / .luau files)
        #[arg(long)]
        apply: bool,
        /// Print the patch proposals as JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate a batched Roblox Studio / Open Cloud Luau fuzzer harness
    Fuzz {
        /// Path to .rbxl/.rbxlx place file, Rojo folder, or .luau script
        path: PathBuf,
        /// Execution runtime: studio (LocalScript Playtest) or open-cloud (server-side)
        #[arg(long, value_enum, default_value_t = CliFuzzMode::Studio)]
        mode: CliFuzzMode,
        /// Optional output file for the generated Luau fuzzer harness
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Run a single-pass combined scan + patch preview + fuzzer synthesis (JSON output)
    Analyze {
        /// Path to .rbxl/.rbxlx place file, Rojo folder, or .luau script
        path: PathBuf,
        /// Execution runtime for the generated fuzzer harness
        #[arg(long, value_enum, default_value_t = CliFuzzMode::Studio)]
        mode: CliFuzzMode,
    },
    /// Run Phase-2 deterministic Red-Team attack synthesis from a Studio trace & Coverage Ledger
    Redteam {
        /// Path to .rbxl/.rbxlx place file, Rojo folder, or .luau script
        path: PathBuf,
        /// Optional Phase-1 Studio Playtest trace.json recorded by ArbiterPlugin
        #[arg(long)]
        trace: Option<PathBuf>,
        /// Optional Studio verification results JSON to merge Proof-First exploit verdicts
        #[arg(long)]
        verify_results: Option<PathBuf>,
        /// Comma-separated attacker goals: dupe,currency,bypass,dos
        #[arg(long, default_value = "dupe,currency,bypass,dos")]
        goals: String,
        /// Red-team mode: explore (Phase 1), attack (Phase 2), or collusion (2-client Local Server)
        #[arg(long, value_enum, default_value_t = CliRedTeamMode::Attack)]
        mode: CliRedTeamMode,
        /// Number of simulated Studio clients (1 for Play Solo, 2 for Local Server collusion)
        #[arg(long, default_value_t = 1)]
        clients: u8,
        /// Field report format
        #[arg(long, value_enum, default_value_t = RedTeamFormat::Markdown)]
        format: RedTeamFormat,
        /// Optional output path for the Red-Team Field Report (Markdown or JSON)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Optional output path for the Studio Play Solo Phase-2 attack harness (.luau)
        #[arg(long)]
        harness_out: Option<PathBuf>,
        /// Optional output path for the Autonomous Phase-1 Explorer harness (.luau)
        #[arg(long)]
        explorer_out: Option<PathBuf>,
        /// Optional output path for the 2-Client Local Server Collusion harness (.luau)
        #[arg(long)]
        collusion_out: Option<PathBuf>,
        /// Export verified exploits (or high-risk candidates) as CI regression files into this directory
        #[arg(long)]
        export_ci: Option<PathBuf>,
        /// Write a sample Phase-1 trace.json for local testing and exit
        #[arg(long)]
        sample_trace: Option<PathBuf>,
        /// Exit with code 1 when any Verified Exploit is confirmed
        #[arg(long)]
        fail_on_verified: bool,
    },
    /// Run the game's server scripts in a sandboxed Luau runtime with fake players,
    /// and confirm exploits as replayable step-by-step files
    Confirm {
        /// Path to .rbxl/.rbxlx place file or Rojo folder
        path: PathBuf,
        /// Directory for replay files and the confirmed ledger
        #[arg(long, default_value = "arbiter-replays")]
        out: PathBuf,
        /// Re-run one replay file instead of fuzzing (exit 1 while it still reproduces)
        #[arg(long)]
        replay: Option<PathBuf>,
        /// Seconds to spend exploring and probing (shrinking takes a little longer)
        #[arg(long, default_value_t = 240)]
        budget: u64,
        /// Seed for the run (same seed, same game, same result)
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Number of fake players (1 to 3)
        #[arg(long, default_value_t = 2)]
        players: usize,
        /// Print the runtime report and the updated ledger as JSON
        #[arg(long)]
        json: bool,
        /// Exit with code 1 when any exploit is confirmed
        #[arg(long)]
        fail_on_confirmed: bool,
    },
    /// Run the JSON-RPC 2.0 MCP server over stdio for Cursor, Claude Code, and Devin
    Mcp,
    /// List all built-in Arbiter exploit detection rules
    Rules {
        /// Print the rule catalog as JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate a demo binary .rbxl place file with realistic Roblox vulnerabilities for testing
    InitDemo {
        /// Where to write the demo place file
        #[arg(default_value = "PetPlaza_Demo.rbxl")]
        out: PathBuf,
    },
}

/// Loads a project graph, reporting failures on stderr. Scripts extracted from place
/// and model files come from the on-disk cache when it has them for the same bytes.
fn load_graph(path: &Path) -> Option<ProjectGraph> {
    match ProjectGraph::load_cached(path, Cache::from_env().as_ref()) {
        Ok(g) => Some(g),
        Err(e) => {
            eprintln!("error: {e}");
            None
        }
    }
}

/// `scan_project`, reused across commands: `scan`, `ledger`, `patch`, `fuzz` and
/// `analyze` on unchanged sources share one analysis. The key covers the whole graph
/// (every script's source, path and context, remotes, IDL files, `arbiter.toml`), the
/// date (waivers expire) and the Arbiter build.
fn scan_cached(graph: &ProjectGraph) -> ScanReport {
    let cache = Cache::from_env();
    let key = cache.as_ref().and_then(|_| {
        let graph_json = serde_json::to_vec(graph).ok()?;
        cache::key(&[b"scan-report-v1", &graph_json, today_utc_iso().as_bytes()])
    });
    if let (Some(c), Some(k)) = (&cache, &key) {
        if let Some(report) = c
            .get("scan", k)
            .and_then(|raw| serde_json::from_slice::<ScanReport>(&raw).ok())
        {
            return report;
        }
    }
    let report = scan_project(graph);
    if let (Some(c), Some(k)) = (&cache, &key) {
        if let Ok(raw) = serde_json::to_vec(&report) {
            c.put("scan", k, &raw);
        }
    }
    report
}

/// Files changed since `base_ref` (committed, staged, unstaged and untracked) under the
/// directory that contains `path`, as absolute paths.
fn git_changed_files(path: &Path, base_ref: &str) -> Result<Vec<String>, String> {
    if base_ref.starts_with('-') {
        return Err("base ref must not start with '-'".into());
    }
    let dir = if path.is_dir() {
        path.to_path_buf()
    } else {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let run = |args: &[&str]| -> Result<Vec<String>, String> {
        let out = Command::new("git")
            .args(args)
            .current_dir(&dir)
            .output()
            .map_err(|e| format!("could not run git: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "`git {}` failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        // NUL-separated (`-z`), so names with spaces, quotes or newlines arrive as-is.
        Ok(String::from_utf8_lossy(&out.stdout)
            .split_terminator('\0')
            .filter(|s| !s.is_empty())
            .map(|rel| dir.join(rel).to_string_lossy().into_owned())
            .collect())
    };
    // Check the repository and the ref first, so a typo doesn't surface as raw git
    // output.
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(&dir)
            .output()
            .map_err(|e| format!("could not run git ({e}); is git installed and on PATH?"))
    };
    if !git(&["rev-parse", "--is-inside-work-tree"])?
        .status
        .success()
    {
        return Err(format!(
            "{} is not inside a git repository, so there is nothing to compare with",
            dir.display()
        ));
    }
    let commit = format!("{base_ref}^{{commit}}");
    if !git(&["rev-parse", "--verify", "--quiet", &commit])?
        .status
        .success()
    {
        return Err(format!(
            "`{base_ref}` is not a branch, tag or commit in this repository. Try `main`, `origin/main` or a commit hash; in a shallow clone, fetch the branch first."
        ));
    }
    let mut files = run(&[
        "diff",
        "--name-only",
        "--relative",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "-z",
        &commit,
        "--",
        ".",
    ])?;
    files.extend(run(&[
        "ls-files",
        "--others",
        "--exclude-standard",
        "-z",
        "--",
        ".",
    ])?);
    Ok(files)
}

/// Resolves `--diff` into the changed-file filter passed to the scanner.
///
/// Place files (`.rbxl`/`.rbxlx`/...) are a single unit on disk: when the file changed,
/// every finding in it is in scope (`None`); otherwise none are (`Some(vec![])`).
fn diff_scope(path: &Path, base_ref: &str) -> Result<Option<Vec<String>>, String> {
    let changed = git_changed_files(path, base_ref)?;
    // Configuration changes how every script is judged, so the whole target is in scope.
    let config_dir = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(Path::new("."))
    };
    let config = std::fs::canonicalize(config_dir.join("arbiter.toml")).ok();
    if config.is_some_and(|cfg| {
        changed
            .iter()
            .any(|c| std::fs::canonicalize(c).is_ok_and(|c| c == cfg))
    }) {
        eprintln!("--diff {base_ref}: arbiter.toml changed, scanning the entire target");
        return Ok(None);
    }
    let is_source_file = path.is_dir()
        || matches!(
            path.extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("lua" | "luau")
        );
    eprintln!(
        "--diff {base_ref}: {} changed file(s) in scope",
        changed.len()
    );
    if is_source_file {
        return Ok(Some(changed));
    }
    let target = std::fs::canonicalize(path).map_err(|e| e.to_string())?;
    let place_changed = changed
        .iter()
        .any(|c| std::fs::canonicalize(c).is_ok_and(|c| c == target));
    Ok(if place_changed {
        None
    } else {
        Some(Vec::new())
    })
}

/// Scripts whose file is among `changed` (absolute paths from `git_changed_files`).
fn scripts_in_scope(graph: &arbiter_dom::ProjectGraph, changed: &[String]) -> usize {
    let changed: Vec<PathBuf> = changed
        .iter()
        .map(|c| std::fs::canonicalize(c).unwrap_or_else(|_| PathBuf::from(c)))
        .collect();
    graph
        .scripts
        .iter()
        .filter(|s| {
            s.disk_path.as_ref().is_some_and(|p| {
                let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                changed.contains(&p)
            })
        })
        .count()
}

/// Why a patch for a place file was not written, by the format it was loaded from.
fn place_patch_hint(source_format: &str) -> &'static str {
    if source_format.starts_with("rbx_xml") {
        "XML place files (.rbxlx) are not rewritten in place; apply this patch in Studio with the Arbiter plugin, or patch the Rojo project the place is built from"
    } else if source_format.starts_with("rbx_binary") {
        "binary place files (.rbxl) are patched in Studio with the Arbiter plugin"
    } else {
        "this script has no file on disk to write; apply the patch in Studio with the Arbiter plugin"
    }
}

fn print_json(value: &impl serde::Serialize, compact: bool) -> io::Result<()> {
    let mut out = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
    if compact {
        serde_json::to_writer(&mut out, value)?;
    } else {
        serde_json::to_writer_pretty(&mut out, value)?;
    }
    writeln!(out)?;
    out.flush()
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
            format,
            compact,
            diff,
            fail_on,
            fail_on_critical,
            show_waived,
        } => {
            let Some(graph) = load_graph(&path) else {
                return ExitCode::from(2);
            };
            let changed_files = match diff.as_deref() {
                Some(base_ref) => match diff_scope(&path, base_ref) {
                    Ok(scope) => scope,
                    Err(e) => {
                        eprintln!("error: --diff {base_ref}: {e}");
                        return ExitCode::from(2);
                    }
                },
                None => None,
            };

            let report = if diff.is_none() {
                scan_cached(&graph)
            } else {
                scan_project_with_diff(&graph, diff, changed_files.as_deref())
            };
            match format {
                OutputFormat::Json => {
                    print_json(&report, compact).expect("writing JSON to stdout");
                }
                OutputFormat::Sarif => {
                    print_json(&to_sarif_json(&report), compact).expect("writing JSON to stdout");
                }
                OutputFormat::Human => {
                    let scripts = match (&report.diff_base, &changed_files) {
                        (Some(base), Some(changed)) => format!(
                            "{} scripts loaded, {} changed since {base}",
                            report.scripts_scanned,
                            scripts_in_scope(&graph, changed)
                        ),
                        (Some(base), None) => {
                            format!(
                                "{} scripts, place changed since {base}",
                                report.scripts_scanned
                            )
                        }
                        _ => format!("{} scripts", report.scripts_scanned),
                    };
                    println!(
                        "Arbiter scanned {} [{}] ({}, {} surfaces, ServerAuthority={}, waived={})",
                        report.target_name,
                        report.source_format,
                        scripts,
                        report.coverage_ledger.total_surfaces,
                        report.server_authority,
                        report.waived_findings.len()
                    );
                    if show_waived {
                        for w in &report.waived_findings {
                            println!(
                                "Waived {} {}:{} (expires {}): {}",
                                w.rule_id,
                                w.roblox_path,
                                w.line,
                                w.expires.as_deref().unwrap_or("never"),
                                w.reason
                            );
                        }
                    }
                    let nothing_changed = matches!(
                        (&report.diff_base, &changed_files),
                        (Some(_), Some(changed)) if scripts_in_scope(&graph, changed) == 0
                    );
                    if nothing_changed {
                        println!(
                            "No scripts changed since {}, so there is nothing to report.",
                            report.diff_base.as_deref().unwrap_or_default()
                        );
                    } else if report.findings.is_empty() {
                        println!("No vulnerabilities detected.");
                    } else {
                        for f in &report.findings {
                            println!(
                                "\n[{} | {}] {}  {}:{}",
                                f.severity.as_str().to_uppercase(),
                                f.confidence.as_str(),
                                f.rule_id,
                                f.roblox_path,
                                f.line
                            );
                            println!("  {}", f.title);
                            // The message also says why an inline waiver did not apply.
                            println!("  why:  {}", f.message);
                            println!("  code: {}", f.code_excerpt);
                            println!("  fix:  {}", f.remediation);
                        }
                        println!(
                            "\nTotal: {} finding(s) | Coverage Ledger: {}/{} safe, {} vulnerable, {} waived, {} without handler{}. Run `arbiter patch {}` to preview fixes.",
                            report.findings.len(),
                            report.coverage_ledger.verified_safe,
                            report.coverage_ledger.total_surfaces,
                            report.coverage_ledger.vulnerable,
                            report.coverage_ledger.waived,
                            report.coverage_ledger.no_handler,
                            if report.coverage_ledger.dispatcher_unresolved > 0 {
                                format!(
                                    ", {} unfollowed dispatcher(s)",
                                    report.coverage_ledger.dispatcher_unresolved
                                )
                            } else {
                                String::new()
                            },
                            path.display()
                        );
                    }
                }
            }

            let threshold = fail_on.or(fail_on_critical.then_some(Threshold::Critical));
            if threshold.is_some_and(|level| {
                report
                    .findings
                    .iter()
                    .any(|f| level.includes(f.severity) && f.confidence != Confidence::Advisory)
            }) {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }

        Commands::Ledger {
            path,
            json,
            strict,
            require_handlers,
        } => {
            let Some(graph) = load_graph(&path) else {
                return ExitCode::from(2);
            };
            let report = scan_cached(&graph);
            let ledger = &report.coverage_ledger;
            if json {
                print_json(ledger, false).expect("writing JSON to stdout");
            } else {
                println!(
                    "Arbiter Coverage Ledger for {} ({} surfaces: {} safe, {} vulnerable, {} waived, {} without handler{})",
                    report.target_name,
                    ledger.total_surfaces,
                    ledger.verified_safe,
                    ledger.vulnerable,
                    ledger.waived,
                    ledger.no_handler,
                    if ledger.dispatcher_unresolved > 0 {
                        format!(", {} unfollowed dispatcher(s)", ledger.dispatcher_unresolved)
                    } else {
                        String::new()
                    }
                );
                let name_width = ledger
                    .entries
                    .iter()
                    .map(|e| e.name.len())
                    .max()
                    .unwrap_or(0)
                    .clamp(20, 40);
                for entry in &ledger.entries {
                    println!(
                        "  [{:<20}] {:<name_width$} {:<21} {}:{} {:?}",
                        format!("{:?}", entry.status),
                        entry.name,
                        entry.adapter,
                        entry.source_path,
                        entry.line,
                        entry.finding_ids
                    );
                }
                if ledger.unattributed_findings > 0 {
                    println!(
                        "  note: {} finding(s) sit in handler scripts outside any handler and are not attributed to a surface; see `arbiter scan`.",
                        ledger.unattributed_findings
                    );
                }
                if ledger.dispatcher_unresolved > 0 {
                    println!(
                        "  note: DispatcherUnresolved surfaces pass client input on through a handler table that Arbiter could not fill in, so the handlers behind them were not checked. `--strict` fails on them."
                    );
                }
                if ledger.no_handler > 0 {
                    println!(
                        "  note: NoHandlerFound surfaces were not verified: no server handler for them was found in the scanned sources."
                    );
                }
            }
            if (strict && !ledger.all_resolved) || (require_handlers && ledger.no_handler > 0) {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }

        Commands::Patch { path, apply, json } => {
            let Some(graph) = load_graph(&path) else {
                return ExitCode::from(2);
            };
            let report = scan_cached(&graph);
            let review = generate_review_patches(&graph, &report);
            let print_review = |review: &[PatchProposal]| {
                if review.is_empty() {
                    return;
                }
                println!(
                    "\n{} patch(es) need your review and are never applied by --apply:",
                    review.len()
                );
                for p in review {
                    println!(
                        "=== {} ({}:{}) [{}] ===",
                        p.rule_id,
                        p.roblox_path,
                        p.line,
                        p.label()
                    );
                    if let Some(reason) = &p.review_required {
                        println!("Why: {reason}.");
                    }
                    println!("{}", p.unified_diff);
                }
            };

            if apply {
                match apply_all_patches(&graph, &report) {
                    Ok(merged) => {
                        for p in &merged {
                            if p.disk_path.is_some() {
                                eprintln!("Applied {} to {}", p.rule_id, p.roblox_path);
                            } else {
                                eprintln!(
                                    "Skipped {} ({}): {}",
                                    p.rule_id,
                                    p.roblox_path,
                                    place_patch_hint(&graph.source_format)
                                );
                            }
                        }
                        for p in &review {
                            eprintln!(
                                "Not applied {} ({}:{}): {}",
                                p.rule_id,
                                p.roblox_path,
                                p.line,
                                p.review_required.as_deref().unwrap_or("needs review")
                            );
                        }
                        if json {
                            print_json(&merged, false).expect("writing JSON to stdout");
                        } else {
                            if merged.is_empty() {
                                println!("No patches to apply automatically.");
                            }
                            for p in &merged {
                                println!(
                                    "=== {} ({}) [{}] ===",
                                    p.rule_id,
                                    p.roblox_path,
                                    p.label()
                                );
                                println!("{}", p.unified_diff);
                            }
                            print_review(&review);
                        }
                    }
                    Err(e) => {
                        eprintln!("Failed to apply patches: {}", e);
                        return ExitCode::from(2);
                    }
                }
            } else if json {
                let patches = generate_patches(&graph, &report);
                print_json(&patches, false).expect("writing JSON to stdout");
            } else {
                let patches = generate_merged_patches(&graph, &report);
                if patches.is_empty() && review.is_empty() {
                    println!("No auto-patchable findings.");
                }
                for p in &patches {
                    println!("=== {} ({}) [{}] ===", p.rule_id, p.roblox_path, p.label());
                    println!("{}", p.unified_diff);
                }
                print_review(&review);
            }
            ExitCode::SUCCESS
        }

        Commands::Fuzz { path, mode, out } => {
            let Some(graph) = load_graph(&path) else {
                return ExitCode::from(2);
            };
            let report = scan_cached(&graph);
            let fuzz_mode = match mode {
                CliFuzzMode::Studio => FuzzMode::StudioClient,
                CliFuzzMode::OpenCloud => FuzzMode::OpenCloudServer,
            };
            let plan = generate_fuzz_harness_for_project(&graph, &report, fuzz_mode);

            if let Some(out_path) = out {
                if let Err(e) = fs::write(&out_path, &plan.harness_luau) {
                    eprintln!("error writing {}: {}", out_path.display(), e);
                    return ExitCode::from(2);
                }
                println!(
                    "Wrote batched Luau fuzzer harness ({} remotes, {} Open Cloud task) to {}",
                    plan.total_remotes,
                    plan.batched_open_cloud_tasks,
                    out_path.display()
                );
            } else {
                print!("{}", plan.harness_luau);
            }
            ExitCode::SUCCESS
        }

        Commands::Analyze { path, mode } => {
            let Some(graph) = load_graph(&path) else {
                return ExitCode::from(2);
            };
            let report = scan_cached(&graph);
            let patches = generate_patches(&graph, &report);
            let fuzz_mode = match mode {
                CliFuzzMode::Studio => FuzzMode::StudioClient,
                CliFuzzMode::OpenCloud => FuzzMode::OpenCloudServer,
            };
            let fuzz = generate_fuzz_harness_for_project(&graph, &report, fuzz_mode);
            let combined = json!({
                "report": report,
                "patches": patches,
                "fuzz": fuzz,
            });
            print_json(&combined, false).expect("writing JSON to stdout");
            ExitCode::SUCCESS
        }

        Commands::Redteam {
            path,
            trace,
            verify_results,
            goals,
            mode,
            clients,
            format,
            out,
            harness_out,
            explorer_out,
            collusion_out,
            export_ci,
            sample_trace,
            fail_on_verified,
        } => {
            if let Some(sample_out) = sample_trace {
                let sample = sample_trace_session();
                if let Err(e) =
                    fs::write(&sample_out, serde_json::to_string_pretty(&sample).unwrap())
                {
                    eprintln!("error writing sample trace {}: {}", sample_out.display(), e);
                    return ExitCode::from(2);
                }
                println!("Wrote sample Phase-1 trace to {}", sample_out.display());
                return ExitCode::SUCCESS;
            }

            let Some(graph) = load_graph(&path) else {
                return ExitCode::from(2);
            };
            let scan_report = scan_cached(&graph);

            let trace_session = match trace {
                Some(ref tpath) => match fs::read_to_string(tpath) {
                    Ok(raw) => match serde_json::from_str::<TraceSession>(&raw) {
                        Ok(s) => Some(s),
                        Err(e) => {
                            eprintln!("error parsing trace {}: {}", tpath.display(), e);
                            return ExitCode::from(2);
                        }
                    },
                    Err(e) => {
                        eprintln!("error reading trace {}: {}", tpath.display(), e);
                        return ExitCode::from(2);
                    }
                },
                None => None,
            };

            let parsed_goals = RedTeamGoal::parse_csv(&goals);
            let rt_mode = match mode {
                CliRedTeamMode::Explore => RedTeamMode::Explore,
                CliRedTeamMode::Attack => RedTeamMode::Attack,
                CliRedTeamMode::Collusion => RedTeamMode::Collusion,
            };
            let effective_clients = if collusion_out.is_some() {
                clients.max(2)
            } else {
                clients
            };
            let mut rt_report = generate_redteam_report_with_options(
                &scan_report,
                trace_session.as_ref(),
                &parsed_goals,
                rt_mode,
                effective_clients,
            );

            if let Some(ref vpath) = verify_results {
                match fs::read_to_string(vpath)
                    .map_err(|e| e.to_string())
                    .and_then(|raw| {
                        serde_json::from_str::<StudioVerificationBatch>(&raw)
                            .map_err(|e| e.to_string())
                    }) {
                    Ok(batch) => apply_verification_results(&mut rt_report, &batch),
                    Err(e) => {
                        eprintln!("error loading verify-results {}: {}", vpath.display(), e);
                        return ExitCode::from(2);
                    }
                }
            }

            if let Some(ref h_out) = harness_out {
                if let Err(e) = fs::write(h_out, &rt_report.studio_attack_harness_luau) {
                    eprintln!("error writing harness {}: {}", h_out.display(), e);
                    return ExitCode::from(2);
                }
            }

            if let Some(ref e_out) = explorer_out {
                if let Err(e) = fs::write(e_out, &rt_report.explorer_harness_luau) {
                    eprintln!("error writing explorer harness {}: {}", e_out.display(), e);
                    return ExitCode::from(2);
                }
            }

            if let Some(ref c_out) = collusion_out {
                let src = rt_report.collusion_harness_luau.as_deref().unwrap_or("");
                if let Err(e) = fs::write(c_out, src) {
                    eprintln!("error writing collusion harness {}: {}", c_out.display(), e);
                    return ExitCode::from(2);
                }
            }

            if let Some(ref ci_dir) = export_ci {
                match export_ci_regressions(&rt_report, ci_dir) {
                    Ok(count) => eprintln!(
                        "Exported {} CI regression test(s) to {}",
                        count,
                        ci_dir.display()
                    ),
                    Err(e) => {
                        eprintln!(
                            "error exporting CI regressions to {}: {}",
                            ci_dir.display(),
                            e
                        );
                        return ExitCode::from(2);
                    }
                }
            }

            let rendered = match format {
                RedTeamFormat::Json => serde_json::to_string_pretty(&rt_report).unwrap(),
                RedTeamFormat::Markdown => render_redteam_markdown(&rt_report),
            };

            if let Some(ref out_path) = out {
                if let Err(e) = fs::write(out_path, &rendered) {
                    eprintln!("error writing report {}: {}", out_path.display(), e);
                    return ExitCode::from(2);
                }
                eprintln!(
                    "Wrote Red-Team Field Report ({} scenarios, {} verified) to {}",
                    rt_report.summary.total_scenarios,
                    rt_report.summary.verified_exploits,
                    out_path.display()
                );
            } else {
                println!("{}", rendered);
            }

            if fail_on_verified && rt_report.summary.verified_exploits > 0 {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }

        Commands::Mcp => {
            if let Err(e) = arbiter_mcp::run_stdio_server() {
                eprintln!("mcp error: {}", e);
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }

        Commands::Rules { json } => {
            let rules = all_rules();
            if json {
                print_json(&rules, false).expect("writing JSON to stdout");
            } else {
                for r in rules {
                    println!(
                        "{:<7} {:<8} {:<13} {}",
                        r.id,
                        r.severity.as_str(),
                        r.category,
                        r.name
                    );
                }
            }
            ExitCode::SUCCESS
        }

        Commands::Confirm {
            path,
            out,
            replay,
            budget,
            seed,
            players,
            json,
            fail_on_confirmed,
        } => {
            if let Some(file) = replay {
                return confirm::replay(&path, &file, json);
            }
            let Some(graph) = load_graph(&path) else {
                return ExitCode::from(2);
            };
            let mut report = scan_cached(&graph);
            confirm::run(
                confirm::ConfirmArgs {
                    path,
                    out,
                    budget,
                    seed,
                    players,
                    json,
                    fail_on_confirmed,
                },
                &graph,
                &mut report,
            )
        }

        Commands::InitDemo { out } => {
            if let Err(e) = write_demo_vulnerable_rbxl(&out) {
                eprintln!("error: {}", e);
                return ExitCode::from(2);
            }
            println!("Created demo vulnerable place file: {}", out.display());
            ExitCode::SUCCESS
        }
    }
}
