mod skill;
mod profile;
mod baseline;
mod diff;
mod guides;
mod optimize;
mod review;
mod scan;
mod hotspots;

use arbiter_dom::{write_demo_vulnerable_rbxl, ProjectGraph};
use arbiter_fuzzer::redteam::{
    apply_verification_results, export_ci_regressions, generate_redteam_report_with_options,
    render_redteam_markdown, sample_trace_session, RedTeamGoal, RedTeamMode,
    StudioVerificationBatch, TraceSession,
};
use arbiter_fuzzer::{generate_fuzz_harness_with_mode, FuzzMode};
use arbiter_patcher::{apply_all_patches, generate_merged_patches, generate_patches};
use arbiter_taint::{all_rules, scan_project};
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{self, Write};
use std::fs;
use std::path::PathBuf;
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
    /// Preview or install the Arbiter agent skill in the current project
    #[command(subcommand)]
    Skill(skill::Skill),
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
        /// Exit 1 if a listed interaction has an unwaived finding in its script
        #[arg(long)]
        strict: bool,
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

fn input_error(message: String) -> ExitCode {
    eprintln!("error: {message}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Skill(command) => command.run().unwrap_or_else(input_error),
        Commands::Profile(options) => options.run().unwrap_or_else(input_error),
        Commands::Scan(options) => options.run().unwrap_or_else(input_error),
        Commands::Baseline { path, out } => {
            scan::baseline(&path, out.as_deref()).unwrap_or_else(input_error)
        }
        Commands::Explain { id } => guides::explain(&id)
            .map(|()| ExitCode::SUCCESS)
            .unwrap_or_else(input_error),

        Commands::Ledger { path, json, strict } => {
            let graph = match ProjectGraph::load(&path) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return ExitCode::from(2);
                }
            };
            let report = scan_project(&graph);
            let ledger = &report.coverage_ledger;
            if json {
                print_json(ledger, false).expect("writing JSON to stdout");
            } else {
                println!(
                    "Arbiter Coverage Ledger for {} ({} surfaces: {} without findings, {} flagged, {} waived)",
                    report.target_name,
                    ledger.total_surfaces,
                    ledger.verified_safe,
                    ledger.vulnerable,
                    ledger.waived
                );
                for entry in &ledger.entries {
                    println!(
                        "  [{:<12}] {:<20} {:<20} {}:{} {:?}",
                        match entry.status {
                            arbiter_taint::SurfaceStatus::VerifiedSafe => "No findings",
                            arbiter_taint::SurfaceStatus::Vulnerable => "Flagged",
                            arbiter_taint::SurfaceStatus::Waived => "Waived",
                        },
                        entry.name,
                        entry.adapter,
                        entry.source_path,
                        entry.line,
                        entry.finding_ids
                    );
                }
            }
            if strict && !ledger.all_resolved {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }

        Commands::Patch { path, apply, json } => {
            let graph = match ProjectGraph::load(&path) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return ExitCode::from(2);
                }
            };
            let report = scan_project(&graph);

            if apply {
                match apply_all_patches(&graph, &report) {
                    Ok(merged) => {
                        for p in &merged {
                            if p.disk_path.is_some() {
                                eprintln!("Applied {} to {}", p.rule_id, p.roblox_path);
                            } else {
                                eprintln!(
                                    "Skipped {} ({}): binary .rbxl files are patched via Roblox Studio Plugin",
                                    p.rule_id, p.roblox_path
                                );
                            }
                        }
                        if json {
                            print_json(&merged, false).expect("writing JSON to stdout");
                        } else if merged.is_empty() {
                            println!("No auto-patchable findings.");
                        } else {
                            for p in &merged {
                                println!(
                                    "=== {} ({}) [AST verified: {}] ===",
                                    p.rule_id, p.roblox_path, p.ast_verified
                                );
                                println!("{}", p.unified_diff);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Failed to apply patches: {}", e);
                        return ExitCode::from(2);
                    }
                }
            } else {
                let patches = if json {
                    generate_patches(&graph, &report)
                } else {
                    generate_merged_patches(&graph, &report)
                };
                if json {
                    print_json(&patches, false).expect("writing JSON to stdout");
                } else if patches.is_empty() {
                    println!("No auto-patchable findings.");
                } else {
                    for p in &patches {
                        println!(
                            "=== {} ({}) [AST verified: {}] ===",
                            p.rule_id, p.roblox_path, p.ast_verified
                        );
                        println!("{}", p.unified_diff);
                    }
                }
            }
            ExitCode::SUCCESS
        }

        Commands::Fuzz { path, mode, out } => {
            let graph = match ProjectGraph::load(&path) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return ExitCode::from(2);
                }
            };
            let report = scan_project(&graph);
            let fuzz_mode = match mode {
                CliFuzzMode::Studio => FuzzMode::StudioClient,
                CliFuzzMode::OpenCloud => FuzzMode::OpenCloudServer,
            };
            let plan = generate_fuzz_harness_with_mode(&report, fuzz_mode);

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
            let graph = match ProjectGraph::load(&path) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return ExitCode::from(2);
                }
            };
            let report = scan_project(&graph);
            let patches = generate_patches(&graph, &report);
            let fuzz_mode = match mode {
                CliFuzzMode::Studio => FuzzMode::StudioClient,
                CliFuzzMode::OpenCloud => FuzzMode::OpenCloudServer,
            };
            let fuzz = generate_fuzz_harness_with_mode(&report, fuzz_mode);
            #[derive(serde::Serialize)]
            struct Analysis<F, P, R> {
                fuzz: F,
                patches: P,
                report: R,
            }
            let combined = Analysis { fuzz, patches, report };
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
                if let Err(e) = fs::write(&sample_out, serde_json::to_string_pretty(&sample).unwrap()) {
                    eprintln!("error writing sample trace {}: {}", sample_out.display(), e);
                    return ExitCode::from(2);
                }
                println!("Wrote sample Phase-1 trace to {}", sample_out.display());
                return ExitCode::SUCCESS;
            }

            let graph = match ProjectGraph::load(&path) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return ExitCode::from(2);
                }
            };
            let scan_report = scan_project(&graph);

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
                        eprintln!("error exporting CI regressions to {}: {}", ci_dir.display(), e);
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

        Commands::InitDemo { out } => {
            if let Err(e) = write_demo_vulnerable_rbxl(&out) {
                eprintln!("error: {}", e);
                return ExitCode::from(2);
            }
            println!("Created sample place at {}. Use it for a local scan only.", out.display());
            ExitCode::SUCCESS
        }
        Commands::Optimize(options) => options.run().unwrap_or_else(input_error),
    }
}
