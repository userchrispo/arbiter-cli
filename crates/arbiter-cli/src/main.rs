mod baseline;
mod confirm;
mod diff;
mod guides;
mod hotspots;
mod optimize;
mod profile;
mod review;
mod scan;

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
use arbiter_taint::{all_rules, scan_project, today_utc_iso, ScanReport};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "arbiter",
    version,
    about = "Review Roblox code locally before you publish. Check Luau scripts and saved places, then verify changes in Studio.",
    after_help = "Getting started:
  arbiter scan MyGame.rbxl             Review a saved Studio place
  arbiter scan src --diff HEAD         Check local edits in Git
  arbiter explain ARB-007              Understand a warning and how to verify a fix
  arbiter baseline src -o before.json  Save a reference before editing
  arbiter scan src --baseline before.json --fail-on high"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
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

#[derive(Subcommand)]
enum Commands {
    /// Check Studio Heartbeat intervals and compare playtests against a budget
    Profile(profile::Profile),
    /// Review a script, source directory, place or model without running the game
    Scan(scan::Scan),
    /// Save a snapshot of current findings to compare after an edit
    Baseline {
        /// Use the same target for the later scan
        path: PathBuf,
        /// Create a new JSON file. Without this flag, write JSON to stdout
        #[arg(short, long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Explain a rule and how to check your change in Studio
    Explain {
        /// Rule ID from a scan, for example ARB-007
        id: String,
    },
    /// List recognized interactions and whether their scripts have findings
    Ledger {
        path: PathBuf,
        #[arg(long)]
        json: bool,
        /// Exit 1 if a listed interaction has an unwaived finding in its handler, a
        /// dispatcher could not be followed, or a finding in handler code belongs to no
        /// interaction
        #[arg(long)]
        strict: bool,
        /// Exit 1 if any remote, prompt or IDL event has no discovered server handler
        /// (status NoHandlerFound), i.e. nothing about it was verified
        #[arg(long)]
        require_handlers: bool,
    },
    /// Preview suggested changes to Luau code. Add --apply to write source files
    Patch {
        path: PathBuf,
        /// Write proposed edits to local .lua and .luau files
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
    /// Generate a batched Roblox Studio / Open Cloud Luau fuzzer harness
    Fuzz {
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
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = CliFuzzMode::Studio)]
        mode: CliFuzzMode,
    },
    /// Run Phase-2 deterministic Red-Team attack synthesis from a Studio trace & Coverage Ledger
    Redteam {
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
    /// Rank sampled CPU costs from a Roblox Script Profiler v2 JSON export
    Hotspots(hotspots::Hotspots),
    /// Run the JSON-RPC 2.0 MCP server over stdio
    Mcp,
    /// List available checks. Use `arbiter explain <ID>` for help with one rule
    Rules {
        #[arg(long)]
        json: bool,
    },
    /// Create a sample .rbxl for trying a scan locally
    InitDemo {
        #[arg(default_value = "PetPlaza_Demo.rbxl")]
        out: PathBuf,
    },
    /// Rank potential per-frame costs in Luau without running or editing the game
    Optimize(optimize::Optimize),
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
pub(crate) fn scan_cached(graph: &ProjectGraph) -> ScanReport {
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

pub(crate) fn print_json(value: &impl serde::Serialize, compact: bool) -> io::Result<()> {
    let mut out = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
    if compact {
        serde_json::to_writer(&mut out, value)?;
    } else {
        serde_json::to_writer_pretty(&mut out, value)?;
    }
    writeln!(out)?;
    out.flush()
}

fn input_error(message: String) -> ExitCode {
    eprintln!("error: {message}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Profile(options) => options.run().unwrap_or_else(input_error),
        Commands::Scan(options) => options.run().unwrap_or_else(input_error),
        Commands::Baseline { path, out } => {
            scan::baseline(&path, out.as_deref()).unwrap_or_else(input_error)
        }
        Commands::Explain { id } => guides::explain(&id)
            .map(|()| ExitCode::SUCCESS)
            .unwrap_or_else(input_error),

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

        Commands::Hotspots(options) => options.run().unwrap_or_else(input_error),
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
                        "{:<7} {:<8} {:<15} {}",
                        r.id,
                        r.severity.as_str(),
                        r.category,
                        guides::guide(r.id).map_or(r.name, |g| g.title)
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
            println!(
                "Created sample place at {}. Use it for a local scan only.",
                out.display()
            );
            ExitCode::SUCCESS
        }
        Commands::Optimize(options) => options.run().unwrap_or_else(input_error),
    }
}
