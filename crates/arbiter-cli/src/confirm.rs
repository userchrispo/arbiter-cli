//! `arbiter confirm`: run the game in the sandboxed Luau runtime, confirm exploits and
//! write each one as a replay file.

use arbiter_dom::ProjectGraph;
use arbiter_fuzzer::game_model::derive_game_model;
use arbiter_runtime::fuzz::{
    run_replay, FuzzOptions, FuzzReport, Fuzzer, Replay, RuntimeFinding, Suspect, PLAYERS,
};
use arbiter_runtime::Program;
use arbiter_taint::{ScanReport, SurfaceStatus};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::time::{Duration, Instant};

pub struct ConfirmArgs {
    pub path: PathBuf,
    pub out: PathBuf,
    pub budget: u64,
    pub seed: u64,
    pub players: usize,
    pub json: bool,
    pub fail_on_confirmed: bool,
}

fn load_program(path: &Path) -> Option<Rc<Program>> {
    let t = Instant::now();
    match Program::load(path) {
        Ok(p) => {
            eprintln!(
                "Loaded {} instances and {} scripts ({} start on the server) in {:.1}s",
                p.nodes.len(),
                p.scripts.len(),
                p.boot_scripts.len(),
                t.elapsed().as_secs_f64()
            );
            Some(Rc::new(p))
        }
        Err(e) => {
            eprintln!("error: {e}");
            None
        }
    }
}

/// Re-runs one replay file. Exit 1 when it still reproduces (the bug is still there).
pub fn replay(path: &Path, file: &Path, json: bool) -> ExitCode {
    let raw = match fs::read_to_string(file) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error reading {}: {e}", file.display());
            return ExitCode::from(2);
        }
    };
    let replay: Replay = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {} is not an Arbiter replay: {e}", file.display());
            return ExitCode::from(2);
        }
    };
    let Some(program) = load_program(path) else {
        return ExitCode::from(2);
    };
    let f = &replay.finding;
    let result = run_replay(&program, &replay);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "id": f.id,
                "title": f.title,
                "reproduced": result.is_some(),
                "evidence": result,
            }))
            .unwrap()
        );
    } else {
        match &result {
            Some(ev) => {
                println!("STILL EXPLOITABLE: {} ({})", f.title, f.surface);
                println!("  {}", ev.summary);
            }
            None => println!("Fixed: {} no longer reproduces ({})", f.title, f.surface),
        }
    }
    if result.is_some() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

pub fn run(args: ConfirmArgs, graph: &ProjectGraph, report: &mut ScanReport) -> ExitCode {
    let Some(program) = load_program(&args.path) else {
        return ExitCode::from(2);
    };
    let model = derive_game_model(Some(graph), &report.remotes);
    let suspects: Vec<Suspect> = report
        .coverage_ledger
        .entries
        .iter()
        .filter(|e| e.status == SurfaceStatus::Vulnerable)
        .flat_map(|e| {
            e.finding_ids.iter().map(|id| Suspect {
                surface: e.name.clone(),
                rule_id: id.clone(),
            })
        })
        .collect();
    let opts = FuzzOptions {
        seed: args.seed,
        players: args.players.clamp(1, PLAYERS.len()),
        budget: Duration::from_secs(args.budget.max(5)),
        ..FuzzOptions::default()
    };
    eprintln!(
        "Fuzzing for up to {}s with {} fake players...",
        opts.budget.as_secs(),
        opts.players
    );
    let fuzzer = Fuzzer::new(program, model, suspects, opts);
    let economy = fuzzer.economy.clone();
    let fuzz = fuzzer.run();

    // Replays for everything that reproduced; the ledger marks those surfaces Confirmed.
    let mut written: Vec<(String, PathBuf)> = Vec::new();
    let confirmed: Vec<&RuntimeFinding> = fuzz.findings.iter().filter(|f| f.reproduced).collect();
    if !confirmed.is_empty() {
        if let Err(e) = fs::create_dir_all(&args.out) {
            eprintln!("error creating {}: {e}", args.out.display());
            return ExitCode::from(2);
        }
    }
    let project = args.path.display().to_string();
    for f in &confirmed {
        let file = args.out.join(format!("{}.json", f.id));
        let replay = Replay::new(&project, &economy, f);
        if let Err(e) = fs::write(&file, serde_json::to_string_pretty(&replay).unwrap()) {
            eprintln!("error writing {}: {e}", file.display());
            return ExitCode::from(2);
        }
        let adapter = if f.surface.starts_with("MarketplaceService") {
            "MarketplaceService"
        } else {
            "Runtime"
        };
        report.coverage_ledger.mark_confirmed(
            &f.surface,
            &f.id,
            &file.display().to_string(),
            adapter,
        );
        written.push((f.id.clone(), file));
    }
    if !confirmed.is_empty() {
        let ledger_file = args.out.join("ledger.json");
        let _ = fs::write(
            &ledger_file,
            serde_json::to_string_pretty(&report.coverage_ledger).unwrap(),
        );
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "runtime": fuzz,
                "coverage_ledger": report.coverage_ledger,
            }))
            .unwrap()
        );
    } else {
        print_human(&fuzz, &written, report);
    }
    if args.fail_on_confirmed && !confirmed.is_empty() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn print_human(fuzz: &FuzzReport, written: &[(String, PathBuf)], report: &ScanReport) {
    let confirmed = fuzz.findings.iter().filter(|f| f.reproduced).count();
    println!(
        "Arbiter runtime: {} confirmed exploit(s) in {} ({} worlds, {} steps, {:.0}s)",
        confirmed,
        report.target_name,
        fuzz.worlds,
        fuzz.steps,
        fuzz.elapsed_ms as f64 / 1000.0
    );
    for f in &fuzz.findings {
        let tag = if f.reproduced {
            "CONFIRMED"
        } else {
            "unconfirmed"
        };
        let rule = f
            .rule_id
            .as_deref()
            .map(|r| format!(" confirms {r}"))
            .unwrap_or_default();
        println!();
        println!("[{}] {} {} ({}){}", tag, f.id, f.title, f.severity, rule);
        println!("  surface: {}", f.surface);
        println!("  what happens: {}", f.evidence.summary);
        println!("  steps:");
        for (i, s) in f.prefix.iter().enumerate() {
            println!("    {}. {}", i + 1, s.describe());
        }
        let n = f.prefix.len();
        for (i, s) in f.tail.iter().enumerate() {
            println!("    {}. {}", n + i + 1, s.describe());
        }
        if let Some(base) = &f.baseline {
            let honest: Vec<String> = base.iter().map(|s| s.describe()).collect();
            println!("  compared with: {}", honest.join(", then "));
        }
        if let Some((_, file)) = written.iter().find(|(id, _)| *id == f.id) {
            println!("  replay: {}", file.display());
        }
    }
    println!();
    println!(
        "Exercised {} of {} client actions.",
        fuzz.reached.len(),
        fuzz.reached.len() + fuzz.unreached.len()
    );
    if !fuzz.unreached.is_empty() {
        let list: Vec<&str> = fuzz.unreached.iter().take(12).map(String::as_str).collect();
        println!(
            "  never did anything: {}{}",
            list.join(", "),
            if fuzz.unreached.len() > 12 {
                ", ..."
            } else {
                ""
            }
        );
    }
    if !fuzz.script_errors.is_empty() {
        println!("Script errors while fuzzing (first lines):");
        for (ctx, msg, n) in fuzz.script_errors.iter().take(8) {
            println!("  {n}x {ctx}: {msg}");
        }
    }
    if !fuzz.unmodelled.is_empty() {
        println!(
            "Engine members the runtime does not model yet (calls returned defaults): {}",
            fuzz.unmodelled.join(", ")
        );
    }
    for n in &fuzz.notes {
        println!("note: {n}");
    }
    if !written.is_empty() {
        println!(
            "Re-run a replay with: arbiter confirm <path> --replay <file>  (exit 1 while it still reproduces)"
        );
    }
}
