use super::{summarize, Context, Format, Profile, Summary};
use crate::review::line;
use serde::Serialize;
use std::collections::HashSet;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const MAX_RUNS: usize = 30;

#[derive(Serialize)]
struct Range {
    min: f64,
    median: f64,
    max: f64,
}

impl Range {
    fn new(mut values: Vec<f64>) -> Self {
        values.sort_unstable_by(f64::total_cmp);
        let last = values.len() - 1;
        Self {
            min: values[0],
            median: (values[last / 2] + values[values.len() / 2]) / 2.0,
            max: values[last],
        }
    }
}

#[derive(Serialize)]
struct Group {
    runs: usize,
    p95_ms: Range,
    runs_over_budget: usize,
    worst_ms: Range,
    worst_run: usize,
    worst_frame: usize,
    worst_start_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    sampled_fps: Option<Range>,
}

impl Group {
    fn from_runs(runs: &[Summary], budget: f64) -> Self {
        let (index, worst) = runs
            .iter()
            .enumerate()
            .rev()
            .max_by(|(_, a), (_, b)| a.worst_ms.total_cmp(&b.worst_ms))
            .expect("repeat groups have at least two runs");
        Self {
            runs: runs.len(),
            p95_ms: Range::new(runs.iter().map(|r| r.p95_ms).collect()),
            runs_over_budget: runs.iter().filter(|r| r.p95_ms > budget).count(),
            worst_ms: Range::new(runs.iter().map(|r| r.worst_ms).collect()),
            worst_run: index + 1,
            worst_frame: worst.worst_frame,
            worst_start_ms: worst.worst_start_ms,
            sampled_fps: runs
                .iter()
                .map(|r| r.sampled_fps)
                .collect::<Option<_>>()
                .map(Range::new),
        }
    }

    fn human(&self, out: &mut impl Write, label: &str) -> io::Result<()> {
        let p = &self.p95_ms;
        writeln!(out, "{label} · {} runs", self.runs)?;
        writeln!(
            out,
            "  Update p95   {:.4} ms median (range {:.3} to {:.3} ms)",
            p.median, p.min, p.max
        )?;
        writeln!(
            out,
            "  {} of {} runs exceeded the p95 budget",
            self.runs_over_budget, self.runs
        )?;
        writeln!(
            out,
            "  Longest wait   {:.3} ms in run {} at +{:.3} s (update #{})",
            self.worst_ms.max,
            self.worst_run,
            self.worst_start_ms / 1000.0,
            self.worst_frame
        )?;
        if let Some(fps) = &self.sampled_fps {
            writeln!(
                out,
                "  Sampled FPS   {:.2} median (range {:.2} to {:.2})",
                fps.median, fps.min, fps.max
            )?;
        } else {
            writeln!(out, "  Sampled FPS unavailable for one or more runs.")?;
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    context: Context,
    budget_ms: f64,
    current: Group,
    #[serde(flatten)]
    comparison: Option<Comparison>,
}

#[derive(Serialize)]
struct Comparison {
    baseline: Group,
    p95_delta_ms: f64,
    p95_ranges_overlap: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    sampled_fps_delta: Option<f64>,
}

impl Comparison {
    fn new(current: &Group, baseline: Group) -> Self {
        let (after, before) = (&current.p95_ms, &baseline.p95_ms);
        Self {
            // An even run count can place the median halfway between two microseconds.
            p95_delta_ms: ((after.median - before.median) * 2000.0).round() / 2000.0,
            p95_ranges_overlap: after.min <= before.max && before.min <= after.max,
            sampled_fps_delta: current
                .sampled_fps
                .as_ref()
                .zip(baseline.sampled_fps.as_ref())
                .map(|(a, b)| a.median - b.median),
            baseline,
        }
    }
}

impl Report {
    fn human(&self, mut out: impl Write) -> io::Result<()> {
        writeln!(
            out,
            "Studio {:?} · {} ms update budget",
            self.context, self.budget_ms
        )?;
        writeln!(
            out,
            "In each run, at least 95 in 100 updates arrived within the p95 time."
        )?;
        writeln!(
            out,
            "The median is the middle result across runs. Shorter waits are better."
        )?;
        if let Some(c) = &self.comparison {
            c.baseline.human(&mut out, "Before")?;
            self.current.human(&mut out, "After")?;
            let change = if c.p95_delta_ms > 0.0 {
                "longer waits"
            } else if c.p95_delta_ms < 0.0 {
                "shorter waits"
            } else {
                "no change"
            };
            writeln!(
                out,
                "Change in median p95   {:+.4} ms ({change})",
                c.p95_delta_ms
            )?;
            if let Some(fps) = c.sampled_fps_delta {
                writeln!(out, "Change in median sampled FPS   {fps:+.2}")?;
            }
            if c.p95_ranges_overlap {
                writeln!(
                    out,
                    "The p95 ranges overlap. The change may be normal variation."
                )?;
            } else {
                writeln!(out, "The p95 ranges are separate for these recordings.")?;
            }
        } else {
            self.current.human(&mut out, "Current")?;
        }
        writeln!(
            out,
            "Replay the same action on the same device with MicroProfiler to investigate long waits."
        )
    }
}

pub(super) fn run(args: &Profile) -> Result<ExitCode, String> {
    let n = args.repeat.len() + 1;
    if n > MAX_RUNS || args.baseline_repeat.len() >= MAX_RUNS {
        return Err(format!("use at most {MAX_RUNS} recordings per group"));
    }
    if args.baseline.is_some() && args.baseline_repeat.len() != args.repeat.len() {
        return Err("use one --baseline-repeat for each --repeat when comparing runs".into());
    }
    let mut seen = HashSet::<PathBuf>::new();
    let mut runs = Vec::<Summary>::new();
    for path in std::iter::once(&args.path)
        .chain(&args.repeat)
        .chain(&args.baseline)
        .chain(&args.baseline_repeat)
    {
        let file = path
            .canonicalize()
            .map_err(|e| format!("cannot read profile {}: {e}", line(&path.to_string_lossy())))?;
        if !file.is_file() {
            return Err("each repeat must be a regular capture file".into());
        }
        if !seen.insert(file) {
            return Err("use a separate recording for every run, including the baseline".into());
        }
        let run = summarize(path, args.budget_ms)?;
        if runs.first().is_some_and(|r| r.context != run.context) {
            return Err("all recordings must use the same Studio context".into());
        }
        runs.push(run);
    }
    let current = Group::from_runs(&runs[..n], args.budget_ms);
    let report = Report {
        schema: "arbiter.repeated-profile.v1",
        context: runs[0].context,
        budget_ms: args.budget_ms,
        comparison: args
            .baseline
            .as_ref()
            .map(|_| Comparison::new(&current, Group::from_runs(&runs[n..], args.budget_ms))),
        current,
    };
    match args.format {
        Format::Human => report.human(io::stdout().lock()),
        Format::Json => crate::print_json(&report, false),
    }
    .map_err(|e| format!("cannot write profile report: {e}"))?;
    Ok(ExitCode::SUCCESS)
}
