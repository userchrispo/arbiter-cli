use arbiter_dom::{write_demo_vulnerable_rbxl, ProjectGraph};
use arbiter_fuzzer::{generate_fuzz_harness_with_mode, FuzzMode};
use arbiter_patcher::{apply_all_patches, generate_merged_patches, generate_patches};
use arbiter_taint::{all_rules, scan_project, scan_project_with_diff, to_sarif_json, Confidence};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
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

#[derive(Subcommand)]
enum Commands {
    /// Scan a .rbxl, .rbxlx, Rojo directory, or .luau script for exploits and backdoors
    Scan {
        /// Path to .rbxl/.rbxlx place file, Rojo folder, or .luau script
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
        /// Only report findings in files changed since <base-ref> (git diff blast radius)
        #[arg(long)]
        diff: Option<String>,
        /// Exit with code 1 when any High-Static or Confirmed Critical finding is detected
        #[arg(long)]
        fail_on_critical: bool,
    },
    /// Emit the parser-enforced Coverage Ledger for all discovered client-triggerable surfaces
    Ledger {
        path: PathBuf,
        #[arg(long)]
        json: bool,
        /// Exit with code 1 if any attack surface remains Vulnerable
        #[arg(long)]
        strict: bool,
    },
    /// Preview or apply lossless full_moon-verified Luau patches
    Patch {
        path: PathBuf,
        /// Write verified patches directly to disk (Rojo / .luau files)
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
    /// Run the JSON-RPC 2.0 MCP server over stdio for Cursor, Claude Code, and Devin
    Mcp,
    /// List all built-in Arbiter exploit detection rules
    Rules {
        #[arg(long)]
        json: bool,
    },
    /// Generate a demo binary .rbxl place file with realistic Roblox vulnerabilities for testing
    InitDemo {
        #[arg(default_value = "PetPlaza_Demo.rbxl")]
        out: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
            format,
            diff,
            fail_on_critical,
        } => {
            let graph = match ProjectGraph::load(&path) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return ExitCode::from(2);
                }
            };
            let changed_files = diff.as_deref().map(|base_ref| {
                let dir = if path.is_dir() {
                    path.as_path()
                } else {
                    path.parent().unwrap_or(std::path::Path::new("."))
                };
                let out = Command::new("git")
                    .args(["diff", "--name-only", base_ref])
                    .current_dir(dir)
                    .output();
                match out {
                    Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>(),
                    _ => Vec::new(),
                }
            });

            let report = scan_project_with_diff(&graph, diff, changed_files.as_deref());
            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                }
                OutputFormat::Sarif => {
                    println!("{}", serde_json::to_string_pretty(&to_sarif_json(&report)).unwrap());
                }
                OutputFormat::Human => {
                    println!(
                        "Arbiter scanned {} [{}] ({} scripts, {} surfaces, ServerAuthority={}, waived={})",
                        report.target_name,
                        report.source_format,
                        report.scripts_scanned,
                        report.coverage_ledger.total_surfaces,
                        report.server_authority,
                        report.waived_findings.len()
                    );
                    if report.findings.is_empty() {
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
                            println!("  code: {}", f.code_excerpt);
                            println!("  fix:  {}", f.remediation);
                        }
                        println!(
                            "\nTotal: {} finding(s) | Coverage Ledger: {}/{} safe, {} vulnerable, {} waived. Run `arbiter patch {}` to preview fixes.",
                            report.findings.len(),
                            report.coverage_ledger.verified_safe,
                            report.coverage_ledger.total_surfaces,
                            report.coverage_ledger.vulnerable,
                            report.coverage_ledger.waived,
                            path.display()
                        );
                    }
                }
            }

            if fail_on_critical
                && report.findings.iter().any(|f| {
                    matches!(f.severity, arbiter_taint::Severity::Critical)
                        && !matches!(f.confidence, Confidence::Advisory)
                })
            {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }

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
                println!("{}", serde_json::to_string_pretty(ledger).unwrap());
            } else {
                println!(
                    "Arbiter Coverage Ledger for {} ({} surfaces: {} safe, {} vulnerable, {} waived)",
                    report.target_name,
                    ledger.total_surfaces,
                    ledger.verified_safe,
                    ledger.vulnerable,
                    ledger.waived
                );
                for entry in &ledger.entries {
                    println!(
                        "  [{:<12}] {:<20} {:<20} {}:{} {:?}",
                        format!("{:?}", entry.status),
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
                            println!("{}", serde_json::to_string_pretty(&merged).unwrap());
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
                    println!("{}", serde_json::to_string_pretty(&patches).unwrap());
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
            let combined = json!({
                "report": report,
                "patches": patches,
                "fuzz": fuzz,
            });
            println!("{}", serde_json::to_string_pretty(&combined).unwrap());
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
                println!("{}", serde_json::to_string_pretty(&rules).unwrap());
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
