//! Offline consumer for the Functions view of Roblox Script Profiler v2.
//! Function costs may overlap. Never add parent and child totals together.
use crate::{print_json, review::line};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Human,
    Json,
}

#[derive(Args)]
#[command(
    after_help = "In Developer Console → ScriptProfiler, stop a session and choose Export.
  arbiter hotspots client.json
  arbiter hotspots after.json --baseline before.json --growth --format json

Use the same device, actions, client/server side and sampling frequency.
Totals can overlap. Compare individual functions, never sum the rows."
)]
pub struct Hotspots {
    /// Local JSON export (16 MiB maximum)
    path: PathBuf,
    /// Compare CPU milliseconds per recorded second at unique, matching locations
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Show only increases, ranked by the change in ms/s. Unmatched rows are excluded
    #[arg(long, requires = "baseline")]
    growth: bool,
    /// Maximum functions to show
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u16).range(1..=100))]
    limit: u16,
    #[arg(long, value_enum, default_value_t = Format::Human)]
    format: Format,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Export {
    version: u32,
    session_start_time: u64,
    session_end_time: u64,
    #[serde(deserialize_with = "read_functions")]
    functions: Vec<Function>,
}

// Stop decoding early even for tiny repeated records. --limit only affects
// presentation because comparisons need to detect duplicates anywhere.
fn read_functions<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Function>, D::Error> {
    struct Functions;
    impl<'de> serde::de::Visitor<'de> for Functions {
        type Value = Vec<Function>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("up to 100,000 functions")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut rows = Vec::new();
            while let Some(row) = seq.next_element::<Function>()? {
                if rows.len() == 100_000
                    || [row.source.as_deref(), row.name.as_deref()]
                        .into_iter()
                        .flatten()
                        .any(|s| s.len() > 4096)
                {
                    return Err(serde::de::Error::custom("function limit exceeded"));
                }
                rows.push(row);
            }
            Ok(rows)
        }
    }
    d.deserialize_seq(Functions)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all(deserialize = "PascalCase"))]
struct Function {
    #[serde(rename(serialize = "total_us"))]
    total_duration: u64,
    source: Option<String>,
    line: Option<i32>,
    name: Option<String>,
    flags: Option<u32>,
}

#[derive(PartialEq, Eq, Hash)]
struct Location<'a> {
    source: &'a str,
    line: i32,
    name: Option<&'a str>,
    flags: Option<u32>,
}

impl Function {
    fn location(&self) -> Option<Location<'_>> {
        let source = self.source.as_deref()?;
        let line = self.line?;
        if source.trim().is_empty() || source == "[C]" || line < 1 {
            return None;
        }
        Some(Location {
            source,
            line,
            name: self.name.as_deref(),
            flags: self.flags,
        })
    }
}

impl Export {
    fn load(path: &Path) -> Result<Self, String> {
        let mut data = Vec::new();
        File::open(path)
            .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut data))
            .map_err(|e| format!("cannot read {}: {e}", line(&path.to_string_lossy())))?;
        if data.len() as u64 > MAX_BYTES {
            return Err("Script Profiler export exceeds 16 MiB. Record a shorter session.".into());
        }
        let export: Self = serde_json::from_slice(&data).map_err(|e| format!(
            "expected Script Profiler v2 JSON in {} (line {}, column {}). Use Export after recording (100,000 functions, 4 KiB per label maximum).",
            line(&path.to_string_lossy()), e.line(), e.column()
        ))?;
        if export.version != 2 {
            return Err(format!(
                "unsupported Script Profiler version {} (expected 2)",
                export.version
            ));
        }
        if export.session_start_time >= export.session_end_time || export.functions.is_empty() {
            return Err("expected a positive recording interval with at least one function".into());
        }
        Ok(export)
    }

    fn elapsed_ms(&self) -> u64 {
        self.session_end_time - self.session_start_time
    }

    fn index(&self) -> HashMap<Location<'_>, Option<u64>> {
        let mut index = HashMap::new();
        for f in &self.functions {
            if let Some(key) = f.location() {
                // Multiple closures can share a source and line. An ambiguous
                // row is not a one-to-one comparison, even with equal totals.
                index
                    .entry(key)
                    .and_modify(|v| *v = None)
                    .or_insert(Some(f.total_duration));
            }
        }
        index
    }
}

#[derive(Serialize)]
struct Row<'a> {
    #[serde(flatten)]
    function: &'a Function,
    cpu_ms_per_second: f64,
    baseline_ms_per_second: Option<f64>,
    change_ms_per_second: Option<f64>,
}

#[derive(Serialize)]
struct Report<'a> {
    session_ms: u64,
    baseline_ms: Option<u64>,
    functions: usize,
    compared: usize,
    growth_only: bool,
    eligible: usize,
    rows: Vec<Row<'a>>,
}

fn rank<'a>(
    current: &'a Export,
    before: Option<&Export>,
    growth: bool,
    limit: usize,
) -> Report<'a> {
    let indexes = before.map(|b| (b.index(), current.index(), b.elapsed_ms()));
    let session_ms = current.elapsed_ms();
    let mut rows = Vec::new();
    let mut compared = 0;

    for function in &current.functions {
        // Microseconds per millisecond and milliseconds per second have the same numeric value.
        let cpu_ms_per_second = function.total_duration as f64 / session_ms as f64;
        let matched = indexes.as_ref().and_then(|(old, new, elapsed)| {
            let key = function.location()?;
            new.get(&key)?.as_ref()?;
            let previous = old.get(&key)?.as_ref()?;
            Some((*previous, *elapsed))
        });
        compared += usize::from(matched.is_some());
        let baseline_ms_per_second = matched.map(|(us, ms)| us as f64 / ms as f64);
        let change_ms_per_second = matched.map(|(us, ms)| {
            // Cross-multiply before converting so equal rates remain equal.
            let now = u128::from(function.total_duration) * u128::from(ms);
            let prev = u128::from(us) * u128::from(session_ms);
            let sign = if now >= prev { 1.0 } else { -1.0 };
            sign * now.abs_diff(prev) as f64 / (ms as f64 * session_ms as f64)
        });
        if !growth || change_ms_per_second.is_some_and(|d| d > 0.0) {
            rows.push(Row {
                function,
                cpu_ms_per_second,
                baseline_ms_per_second,
                change_ms_per_second,
            });
        }
    }
    rows.sort_by(|a, b| {
        if growth {
            b.change_ms_per_second
                .unwrap_or_default()
                .total_cmp(&a.change_ms_per_second.unwrap_or_default())
        } else {
            b.function.total_duration.cmp(&a.function.total_duration)
        }
    });
    let eligible = rows.len();
    rows.truncate(limit);
    Report {
        session_ms,
        baseline_ms: before.map(Export::elapsed_ms),
        functions: current.functions.len(),
        compared,
        growth_only: growth,
        eligible,
        rows,
    }
}

impl Report<'_> {
    fn human(&self) -> io::Result<()> {
        let mut out = io::BufWriter::new(io::stdout().lock());
        writeln!(
            out,
            "Script Profiler · {} ms · {} functions · sampled CPU ms/s",
            self.session_ms, self.functions
        )?;
        if let Some(ms) = self.baseline_ms {
            writeln!(
                out,
                "Baseline {ms} ms · {} compared · {} unmatched or ambiguous",
                self.compared,
                self.functions - self.compared
            )?;
        }
        if self.rows.is_empty() {
            writeln!(out, "No increases among comparable functions. Review unmatched functions without --growth.")?;
        }
        for r in &self.rows {
            let f = r.function;
            write!(out, "{:9.3}", r.cpu_ms_per_second)?;
            if let Some(delta) = r.change_ms_per_second {
                write!(out, " ({delta:+.3})")?;
            } else if self.baseline_ms.is_some() {
                write!(out, " (unmatched)")?;
            }
            write!(
                out,
                "  {}",
                line(f.source.as_deref().unwrap_or("<unknown source>"))
            )?;
            if let Some(n) = f.line.filter(|&n| n > 0) {
                write!(out, ":{n}")?;
            }
            if let Some(name) = &f.name {
                write!(out, "  {}", line(name))?;
            }
            let flags = f.flags.unwrap_or(0);
            if flags & 1 != 0 {
                write!(out, " [native]")?;
            }
            if flags & 2 != 0 {
                write!(out, " [plugin]")?;
            }
            writeln!(out)?;
        }
        writeln!(out, "Showing {} of {}. Costs can overlap. Inspect callers in Callgraph and repeat the same playtest.", self.rows.len(), self.eligible)?;
        out.flush()
    }
}

impl Hotspots {
    pub fn run(self) -> Result<ExitCode, String> {
        let current = Export::load(&self.path)?;
        let baseline = self.baseline.as_deref().map(Export::load).transpose()?;
        let report = rank(&current, baseline.as_ref(), self.growth, self.limit.into());
        match self.format {
            Format::Human => report.human(),
            Format::Json => print_json(&report, false),
        }
        .map_err(|e| format!("cannot write hotspots report: {e}"))?;
        Ok(ExitCode::SUCCESS)
    }
}
