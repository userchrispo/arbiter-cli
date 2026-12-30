mod brief;

use crate::baseline::{Baseline, Comparison};
use crate::diff::{self, Scope};
use crate::{print_json, review};
use arbiter_dom::ProjectGraph;
use arbiter_taint::{
    scan_project_with_diff, to_sarif_json, Confidence, Finding, ScanReport, Severity,
};
use clap::{Args, ValueEnum};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Copy, Clone, ValueEnum)]
pub enum Threshold {
    Critical,
    High,
    Medium,
}

impl Threshold {
    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
        }
    }

    pub fn blocks(self, f: &Finding) -> bool {
        f.confidence != Confidence::Advisory
            && match self {
                Self::Critical => f.severity == Severity::Critical,
                Self::High => matches!(f.severity, Severity::Critical | Severity::High),
                Self::Medium => true,
            }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
    Sarif,
    Markdown,
    Brief,
}

#[derive(Args)]
#[command(after_help = "Examples:
  arbiter scan MyGame.rbxl
  arbiter scan src --diff HEAD --format brief
  arbiter scan src --baseline before.json --fail-on high --format markdown

Exit codes: 0 completed, 1 severity threshold reached, 2 input or output error.")]
pub struct Scan {
    /// Luau file, source directory, or saved .rbxl, .rbxlx, .rbxm or .rbxmx file
    path: PathBuf,
    /// Use brief for grouped JSON without source lines, or markdown for a guided review
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,
    /// Remove JSON/SARIF whitespace for smaller files and pipes
    #[arg(long)]
    compact: bool,
    /// Review whole files changed since this Git revision, including untracked files
    #[arg(long, value_name = "REV")]
    diff: Option<String>,
    /// Compare a full scan to a saved snapshot. Only new findings count toward --fail-on
    #[arg(long, value_name = "FILE", conflicts_with = "diff")]
    baseline: Option<PathBuf>,
    /// Treat a scan with no enabled scripts as an input error (exit 2)
    #[arg(long)]
    require_scripts: bool,
    /// Exit 1 for non-advisory findings at or above this severity
    #[arg(long, value_enum, conflicts_with = "fail_on_critical")]
    fail_on: Option<Threshold>,
    /// Show waiver reasons and expiry dates in terminal output
    #[arg(long)]
    show_waived: bool,
    /// Include source excerpts in terminal output. These may contain private data
    #[arg(long)]
    show_code: bool,
    /// Shorthand for --fail-on critical
    #[arg(long)]
    fail_on_critical: bool,
}

pub struct Review<'a> {
    pub report: &'a ScanReport,
    pub comparison: Option<Comparison>,
    pub threshold: Option<Threshold>,
    pub scope: Scope,
    pub enabled: usize,
    pub show_waived: bool,
    pub show_code: bool,
}

impl Review<'_> {
    pub fn selected(&self) -> impl Iterator<Item = &Finding> {
        let all = &self.report.findings;
        let indices = self.comparison.as_ref().map(|c| &c.new_finding_indices);
        (0..indices.map_or(all.len(), Vec::len)).map(move |i| &all[indices.map_or(i, |ids| ids[i])])
    }

    pub fn blocked(&self) -> bool {
        self.threshold
            .is_some_and(|level| self.selected().any(|f| level.blocks(f)))
    }

    fn json(&self, compact: bool) -> io::Result<()> {
        #[derive(serde::Serialize)]
        struct Compared<'a> {
            #[serde(flatten)]
            report: &'a ScanReport,
            baseline: &'a Comparison,
        }
        match &self.comparison {
            Some(baseline) => print_json(
                &Compared {
                    report: self.report,
                    baseline,
                },
                compact,
            ),
            None => print_json(self.report, compact),
        }
    }

    fn sarif(&self, compact: bool) -> io::Result<()> {
        let mut sarif = to_sarif_json(self.report);
        if let Some(c) = &self.comparison {
            let results = sarif["runs"][0]["results"]
                .as_array_mut()
                .ok_or_else(|| io::Error::other("missing SARIF results"))?;
            let mut new = c.new_finding_indices.iter().copied().peekable();
            for (index, result) in results.iter_mut().enumerate() {
                let state = if new.next_if_eq(&index).is_some() {
                    "new"
                } else {
                    "unchanged"
                };
                result["baselineState"] = state.into();
            }
        }
        print_json(&sarif, compact)
    }
}

pub fn empty_message(is_diff: bool, disabled_only: bool) -> &'static str {
    if disabled_only {
        "All scripts in scope are disabled. No enabled scripts were checked."
    } else if is_diff {
        "No changed scripts in scope. Run a full scan to review the entire target."
    } else {
        "No scripts found. Scan a folder of .lua or .luau files, or pass a saved place or model directly (for example, arbiter scan MyGame.rbxl)."
    }
}

pub(super) fn load(path: &Path, base: Option<&str>) -> Result<(ProjectGraph, Scope), String> {
    if path.is_file()
        && path.file_name().is_some_and(|name| {
            name.to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".project.json")
        })
    {
        return Err("For Rojo, pass the directory containing your .project.json file or the Luau source folder.".into());
    }
    match base {
        Some(base) => diff::load(path, base),
        None => ProjectGraph::load(path)
            .map(|graph| (graph, Scope::Full))
            .map_err(|e| e.to_string()),
    }
}

pub fn baseline(path: &Path, out: Option<&Path>) -> Result<ExitCode, String> {
    let (graph, _) = load(path, None)?;
    if !graph.scripts.iter().any(|s| !s.disabled) {
        return Err(empty_message(false, !graph.scripts.is_empty()).into());
    }
    let snapshot = Baseline::capture(&arbiter_taint::scan_project(&graph));
    if let Some(file) = out {
        // Never overwrite a script or silently replace a known-good reference.
        let output = std::fs::File::create_new(file)
            .map_err(|e| format!("cannot create baseline {}: {e}", file.display()))?;
        let mut writer = io::BufWriter::new(output);
        let mut write = || -> io::Result<()> {
            serde_json::to_writer_pretty(&mut writer, &snapshot)?;
            writeln!(writer)?;
            writer.flush()
        };
        write().map_err(|e| format!("cannot write baseline {}: {e}", file.display()))?;
        eprintln!("Saved baseline to {}", file.display());
    } else {
        print_json(&snapshot, false).map_err(|e| format!("cannot write baseline: {e}"))?;
    }
    Ok(ExitCode::SUCCESS)
}

impl Scan {
    pub fn run(self) -> Result<ExitCode, String> {
        let (graph, scope) = load(&self.path, self.diff.as_deref())?;
        let enabled = graph.scripts.iter().filter(|s| !s.disabled).count();
        if enabled == 0 && (self.require_scripts || self.baseline.is_some()) {
            return Err(
                empty_message(scope == Scope::ChangedFiles, !graph.scripts.is_empty()).into(),
            );
        }
        let report = scan_project_with_diff(&graph, self.diff, None);
        drop(graph);
        let comparison = self
            .baseline
            .as_deref()
            .map(|p| Baseline::compare(p, &report))
            .transpose()?;
        let review = Review {
            report: &report,
            comparison,
            threshold: self
                .fail_on
                .or(self.fail_on_critical.then_some(Threshold::Critical)),
            scope,
            enabled,
            show_waived: self.show_waived,
            show_code: self.show_code,
        };
        match self.format {
            OutputFormat::Json => review.json(self.compact),
            OutputFormat::Sarif => review.sarif(self.compact),
            OutputFormat::Human => review::human(&review),
            OutputFormat::Markdown => review::markdown(&review),
            OutputFormat::Brief => brief::write(&review),
        }
        .map_err(|e| format!("cannot write scan report: {e}"))?;
        Ok(if review.blocked() {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        })
    }
}
