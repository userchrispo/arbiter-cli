//! Read-only performance triage. Security scans and patch generation are independent.
mod analysis;
mod rules;

use crate::{diff::Scope, print_json, review::line, scan};
use arbiter_dom::ProjectGraph;
use clap::{Args, ValueEnum};
use rules::Rule;
use serde::Serialize;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Copy, Clone, ValueEnum)]
enum Format {
    Human,
    Json,
}

#[derive(Args)]
#[command(after_help = "Examples:
  arbiter optimize MyGame.rbxl
  arbiter optimize src --diff HEAD --limit 10 --format json

Reviews inline RunService callbacks. Confirm activity and cost in Studio.
Exit 0 on completion, 2 on input, candidate analysis or output error.")]
pub struct Optimize {
    /// Luau file, source directory, saved place or model
    path: PathBuf,
    /// Review whole files changed since this Git revision, including untracked files
    #[arg(long, value_name = "REV")]
    diff: Option<String>,
    /// Show the highest ranked script and rule pairs in either format
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u16).range(1..=100))]
    limit: u16,
    #[arg(long, value_enum, default_value_t = Format::Human)]
    format: Format,
}

#[derive(Serialize)]
struct Report<'a> {
    scope: &'static str,
    checked: usize,
    disabled: usize,
    parsed: usize,
    groups: usize,
    omitted: usize,
    findings: Vec<Finding<'a>>,
}

#[derive(Serialize)]
struct Finding<'a> {
    path: &'a str,
    sites: usize,
    #[serde(flatten)]
    site: Site,
}

#[derive(Serialize)]
struct Site {
    #[serde(flatten)]
    rule: &'static Rule,
    priority: u8,
    confidence: &'static str,
    callback: &'static str,
    operation: String,
    in_loop: bool,
    conditional: bool,
    kind: &'static str,
    line: usize,
    column: usize,
}

fn analyze(graph: &ProjectGraph, scope: Scope, limit: usize) -> Result<Report<'_>, String> {
    let mut report = Report {
        scope: match scope {
            Scope::Full => "full",
            Scope::ChangedFiles => "changed files",
            Scope::ConfigChanged => "full after configuration change",
        },
        checked: 0,
        disabled: 0,
        parsed: 0,
        groups: 0,
        omitted: 0,
        findings: Vec::new(),
    };
    for script in &graph.scripts {
        if script.disabled {
            report.disabled += 1;
            continue;
        }
        report.checked += 1;
        // Every supported callback requires both a RunService reference and a
        // registration. Skip unrelated files, including large generated modules.
        let source = &script.source;
        if !source.contains("RunService")
            || !(source.contains("Connect") || source.contains("BindToRenderStep"))
        {
            continue;
        }
        let path = if graph.source_format == "Luau source" {
            graph.target_name.as_str()
        } else {
            script.roblox_path.as_str()
        };
        let groups = analysis::inspect(source)
            .map_err(|why| format!("cannot complete performance review of {}{why}", line(path)))?;
        report.parsed += 1;
        if groups.is_empty() {
            continue;
        }
        report.groups += groups.len();
        report
            .findings
            .extend(
                groups
                    .into_values()
                    .map(|(sites, site)| Finding { path, sites, site }),
            );
        // Keep only the requested leaders across files. Input order resolves
        // exact ties, including duplicate instance names in a saved place.
        report.findings.sort_by_key(|f| {
            (
                std::cmp::Reverse(f.site.priority),
                f.path,
                f.site.line,
                f.site.column,
            )
        });
        report.findings.truncate(limit);
    }
    if report.checked == 0 && scope != Scope::ChangedFiles {
        return Err(scan::empty_message(false, report.disabled > 0).into());
    }
    report.omitted = report.groups - report.findings.len();
    Ok(report)
}

impl Report<'_> {
    fn human(&self) -> io::Result<()> {
        let mut out = io::BufWriter::new(io::stdout().lock());
        writeln!(out, "Static RunService review ({}) · {} scripts checked · {} disabled · {} candidates parsed", self.scope, self.checked, self.disabled, self.parsed)?;
        writeln!(
            out,
            "{} groups · {} omitted · Confirm frequency and cost in Studio.",
            self.groups, self.omitted
        )?;
        for f in &self.findings {
            let s = &f.site;
            let r = s.rule;
            writeln!(
                out,
                "\n[{} · {} confidence] {}:{}:{} · {} call site{}",
                r.id,
                s.confidence,
                line(f.path),
                s.line,
                s.column,
                f.sites,
                if f.sites == 1 { "" } else { "s" }
            )?;
            writeln!(
                out,
                "  {} in {}{} · {}",
                s.operation,
                s.callback,
                if s.in_loop { " loop body" } else { "" },
                r.explanation
            )?;
            if s.conditional {
                writeln!(
                    out,
                    "  Conditional path. Check whether the guard already limits this call."
                )?;
            }
            writeln!(out, "  Cost model  {}", r.cost)?;
            writeln!(out, "  Review  {} {}", r.remediation, r.benefit)?;
            writeln!(out, "  Risk    {}", r.risk)?;
            writeln!(out, "  Verify  {}", r.verify)?;
        }
        out.flush()
    }
}

impl Optimize {
    pub fn run(self) -> Result<ExitCode, String> {
        let (graph, scope) =
            scan::load(&self.path, self.diff.as_deref()).map_err(|error| line(&error))?;
        // full_moon parses recursively. Use a fixed stack for the whole review
        // in addition to the per-candidate guard in analysis::inspect.
        let report = std::thread::scope(|s| {
            std::thread::Builder::new()
                .stack_size(64 * 1024 * 1024)
                .spawn_scoped(s, || analyze(&graph, scope, usize::from(self.limit)))
                .map_err(|e| format!("cannot start performance review: {e}"))?
                .join()
                .map_err(|_| "performance review interrupted".to_owned())?
        })?;
        match self.format {
            Format::Human => report.human(),
            Format::Json => print_json(&report, true),
        }
        .map_err(|e| format!("cannot write performance report: {e}"))?;
        Ok(ExitCode::SUCCESS)
    }
}
