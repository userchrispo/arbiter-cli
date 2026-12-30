//! Offline reader for Studio plugin captures. Never execute or edit game code.
mod repeated;

use crate::review::line;
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const SCHEMA: &str = "arbiter.heartbeat.v1";
const MAX_BYTES: u64 = 64 * 1024;

#[derive(Copy, Clone, ValueEnum)]
enum Format {
    Human,
    Json,
}

#[derive(Args)]
#[command(after_help = "Example:
  arbiter profile after.json --baseline before.json --max-p95-increase-ms 2
  arbiter profile after.json --budget-ms 33.34 --fail-on-budget --format json
  arbiter profile a1.json --repeat a2.json --baseline b1.json --baseline-repeat b2.json

Repeat mode compares median p95 times and ranges across runs. Use 2 to 30
recordings per group, with the same number on both sides. Run CI limits on
individual pairs.

Use the Arbiter plugin's local capture during a Studio playtest. Intervals measure
simulation cadence. Use MicroProfiler to investigate the cause of a slow frame.
Exit codes: 0 completed, 1 requested limit exceeded, 2 invalid input or output error.")]
pub struct Profile {
    /// JSON copied from a recording in the Studio panel
    path: PathBuf,
    /// Compare a second capture from the same scenario and Studio context
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
    /// Add another current recording of the same action (repeatable)
    #[arg(long, value_name = "FILE", conflicts_with_all = ["fail_on_budget", "max_p95_increase_ms"])]
    repeat: Vec<PathBuf>,
    /// Add another recording from before the change (repeatable)
    #[arg(long, value_name = "FILE", requires_all = ["baseline", "repeat"])]
    baseline_repeat: Vec<PathBuf>,
    /// Heartbeat interval budget in milliseconds
    #[arg(long, default_value = "16.67")]
    budget_ms: f64,
    /// Exit 1 when the current p95 exceeds the budget
    #[arg(long)]
    fail_on_budget: bool,
    /// Exit 1 when p95 increases by more than this many milliseconds
    #[arg(long, requires = "baseline")]
    max_p95_increase_ms: Option<f64>,
    #[arg(long, value_enum, default_value_t = Format::Human)]
    format: Format,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Context {
    Client,
    Server,
    Run,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    memory_mb: f64,
    instances: u32,
    data_receive_kbps: f64,
    data_send_kbps: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema: String,
    context: Context,
    frames_us: Vec<u32>,
    // Optional sum of sampled client Stats.FrameTime, in microseconds.
    // Never estimate render speed from the simulation signal.
    render_sum_us: Option<u64>,
    start: Option<Snapshot>,
    finish: Option<Snapshot>,
}

#[derive(Serialize)]
struct Summary {
    context: Context,
    frames: usize,
    elapsed_ms: f64,
    heartbeat_hz: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    sampled_fps: Option<f64>,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    worst_ms: f64,
    worst_frame: usize,
    worst_start_ms: f64,
    over_budget: usize,
    over_double_budget: usize,
    start: Option<Snapshot>,
    finish: Option<Snapshot>,
}

fn read(path: &Path) -> Result<Capture, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("capture exceeds 64 KiB".into());
    }
    let capture: Capture = serde_json::from_slice(&bytes).map_err(|e| {
        format!(
            "expected a complete Arbiter capture (line {}, column {}). Copy the entire JSON field.",
            e.line(),
            e.column()
        )
    })?;
    if capture.schema != SCHEMA {
        return Err(format!("expected {SCHEMA} from the Arbiter Studio plugin"));
    }
    if !(100..=1200).contains(&capture.frames_us.len()) {
        return Err("record 100 to 1200 Heartbeat intervals per capture".into());
    }
    if capture
        .frames_us
        .iter()
        .any(|&x| !(1..=600_000_000).contains(&x))
    {
        return Err("intervals must be between 1 microsecond and 600 seconds".into());
    }
    if let Some(total) = capture.render_sum_us {
        let n = capture.frames_us.len() as u64;
        if capture.context != Context::Client || !(n..=n * 600_000_000).contains(&total) {
            return Err("invalid client render duration".into());
        }
    }
    for s in capture.start.iter().chain(&capture.finish) {
        if [s.memory_mb, s.data_receive_kbps, s.data_send_kbps]
            .iter()
            .any(|v| !v.is_finite() || *v < 0.0)
        {
            return Err("invalid Stats snapshot".into());
        }
    }
    Ok(capture)
}

fn summarize(path: &Path, budget: f64) -> Result<Summary, String> {
    let capture = read(path)
        .map_err(|e| format!("cannot read profile {}: {e}", line(&path.to_string_lossy())))?;
    let mut samples = capture.frames_us;
    let frames = samples.len();
    let mut elapsed_us = 0_u64;
    let (mut worst, mut worst_frame, mut worst_start_us) = (0, 0, 0);
    let (mut over_budget, mut over_double_budget) = (0, 0);
    for (i, &us) in samples.iter().enumerate() {
        if us > worst {
            (worst, worst_frame, worst_start_us) = (us, i + 1, elapsed_us);
        }
        let ms = f64::from(us) / 1000.0;
        over_budget += usize::from(ms > budget);
        over_double_budget += usize::from(ms > 2.0 * budget);
        elapsed_us += u64::from(us);
    }
    samples.sort_unstable();
    let quantile = |p: usize| f64::from(samples[(frames * p).div_ceil(100) - 1]) / 1000.0;
    Ok(Summary {
        context: capture.context,
        frames,
        elapsed_ms: elapsed_us as f64 / 1000.0,
        heartbeat_hz: frames as f64 * 1e6 / elapsed_us as f64,
        sampled_fps: capture
            .render_sum_us
            .map(|total| frames as f64 * 1e6 / total as f64),
        p50_ms: quantile(50),
        p95_ms: quantile(95),
        p99_ms: quantile(99),
        worst_ms: f64::from(worst) / 1000.0,
        worst_frame,
        worst_start_ms: worst_start_us as f64 / 1000.0,
        over_budget,
        over_double_budget,
        start: capture.start,
        finish: capture.finish,
    })
}

#[derive(Serialize)]
struct Report {
    budget_ms: f64,
    fail_on_budget: bool,
    max_p95_increase_ms: Option<f64>,
    current: Summary,
    baseline: Option<Summary>,
    p95_delta_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sampled_fps_delta: Option<f64>,
    budget_exceeded: bool,
    increase_exceeded: bool,
    blocked: bool,
}

impl Report {
    fn human(&self, mut out: impl Write) -> io::Result<()> {
        let s = &self.current;
        writeln!(
            out,
            "Studio {:?} · {} Heartbeats in {:.3} s · {:.2} Hz",
            s.context,
            s.frames,
            s.elapsed_ms / 1000.0,
            s.heartbeat_hz
        )?;
        writeln!(
            out,
            "Intervals (ms)   p50 {:.3}   p95 {:.3}   p99 {:.3}",
            s.p50_ms, s.p95_ms, s.p99_ms
        )?;
        writeln!(
            out,
            "{} above {} ms · {} above twice the budget",
            s.over_budget, self.budget_ms, s.over_double_budget
        )?;
        writeln!(
            out,
            "Worst interval   #{} at +{:.3} s, {:.3} ms",
            s.worst_frame,
            s.worst_start_ms / 1000.0,
            s.worst_ms
        )?;
        if let Some(fps) = s.sampled_fps {
            writeln!(out, "Client render samples   {fps:.2} FPS")?;
            if let Some(delta) = self.sampled_fps_delta {
                writeln!(out, "Change from baseline   {delta:+.2} FPS")?;
            }
        }
        for (label, snapshot) in [("Start", &s.start), ("End", &s.finish)] {
            if let Some(m) = snapshot {
                writeln!(out, "{label:5}   {:.2} MB · {} instances · DataReceiveKbps {:.2} · DataSendKbps {:.2}",
                    m.memory_mb, m.instances, m.data_receive_kbps, m.data_send_kbps)?;
            }
        }
        if let (Some(b), Some(delta)) = (&self.baseline, self.p95_delta_ms) {
            writeln!(
                out,
                "Baseline p95 {:.3} ms ({} frames) · change {delta:+.3} ms",
                b.p95_ms, b.frames
            )?;
        }
        if self.budget_exceeded && self.fail_on_budget {
            writeln!(out, "Failed p95 budget of {} ms", self.budget_ms)?;
        }
        if let Some(limit) = self.max_p95_increase_ms.filter(|_| self.increase_exceeded) {
            writeln!(out, "Failed p95 increase limit of {limit} ms")?;
        }
        writeln!(out, "Repeat the same playtest. Inspect slow frames with MicroProfiler to identify the cause.")
    }
}

impl Profile {
    pub fn run(self) -> Result<ExitCode, String> {
        if !(0.001..=600_000.0).contains(&self.budget_ms) {
            return Err("--budget-ms must be between 0.001 and 600000".into());
        }
        if self
            .max_p95_increase_ms
            .is_some_and(|v| !(0.0..=600_000.0).contains(&v))
        {
            return Err("--max-p95-increase-ms must be between 0 and 600000".into());
        }
        if !self.repeat.is_empty() {
            return repeated::run(&self);
        }
        let current = summarize(&self.path, self.budget_ms)?;
        let baseline = self
            .baseline
            .as_deref()
            .map(|p| summarize(p, self.budget_ms))
            .transpose()?;
        if baseline
            .as_ref()
            .is_some_and(|b| b.context != current.context)
        {
            return Err("baseline and current capture must use the same Studio context".into());
        }
        // Round the difference back to capture precision before comparing an inclusive limit.
        let p95_delta_ms = baseline
            .as_ref()
            .map(|b| ((current.p95_ms - b.p95_ms) * 1000.0).round() / 1000.0);
        let budget_exceeded = current.p95_ms > self.budget_ms;
        let increase_exceeded = p95_delta_ms
            .zip(self.max_p95_increase_ms)
            .is_some_and(|(delta, limit)| delta > limit);
        let blocked = (self.fail_on_budget && budget_exceeded) || increase_exceeded;
        let sampled_fps_delta = current
            .sampled_fps
            .zip(baseline.as_ref().and_then(|b| b.sampled_fps))
            .map(|(after, before)| after - before);
        let report = Report {
            sampled_fps_delta,
            budget_ms: self.budget_ms,
            fail_on_budget: self.fail_on_budget,
            max_p95_increase_ms: self.max_p95_increase_ms,
            current,
            baseline,
            p95_delta_ms,
            budget_exceeded,
            increase_exceeded,
            blocked,
        };
        match self.format {
            Format::Human => report.human(io::stdout().lock()),
            Format::Json => crate::print_json(&report, false),
        }
        .map_err(|e| format!("cannot write profile report: {e}"))?;
        Ok(ExitCode::from(u8::from(blocked)))
    }
}
