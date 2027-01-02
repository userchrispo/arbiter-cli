use crate::diff::Scope;
use crate::guides::guide;
use crate::scan::{empty_message, Review};
use arbiter_taint::{Confidence, Finding, Severity};
use std::io::{self, Write};

// Paths, Git refs and waiver text can contain newlines or terminal escapes.
// Markdown uses code spans with embedded backticks replaced. Limit path length
// there too so the summary stays small even for deeply nested place files.
pub(super) fn line(text: &str) -> String {
    let mut result = String::new();
    for c in text.chars() {
        if c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            result.extend(c.escape_default());
        } else {
            result.push(c);
        }
    }
    result
}

fn span(text: &str) -> String {
    let mut shortened: String = text.chars().take(240).collect();
    if shortened.len() < text.len() {
        shortened = text.chars().take(100).collect();
        shortened.push('…');
        // Preserve the filename and line number at the end of long paths.
        let tail = text.char_indices().rev().nth(138).unwrap().0;
        shortened.push_str(&text[tail..]);
    }
    format!("` {} `", line(&shortened).replace('`', "\\u0060"))
}

fn noun(n: usize, singular: &'static str, plural: &'static str) -> &'static str {
    if n == 1 {
        singular
    } else {
        plural
    }
}

fn label(f: &Finding) -> &'static str {
    match f.confidence {
        Confidence::Advisory => "advisory",
        _ => "static check",
    }
}

fn summary(out: &mut impl Write, review: &Review, markdown: bool) -> io::Result<()> {
    let r = review.report;
    let field = if markdown { span } else { line };
    let gap = if markdown { "\n" } else { "" };
    writeln!(
        out,
        "{} · {} {} checked · {} disabled · {} waived{gap}",
        field(&r.target_name),
        review.enabled,
        noun(review.enabled, "script", "scripts"),
        r.scripts_scanned - review.enabled,
        r.waived_findings.len()
    )?;
    if review.scope == Scope::ConfigChanged {
        writeln!(out, "Full scan because arbiter.toml changed.{gap}")?;
    } else if let Some(base) = &r.diff_base {
        writeln!(
            out,
            "Git changes since {} (whole files, including untracked files).{gap}",
            field(base)
        )?;
    }
    if review.enabled == 0 {
        return writeln!(
            out,
            "{}",
            empty_message(review.scope == Scope::ChangedFiles, r.scripts_scanned > 0)
        );
    }
    if let Some(c) = &review.comparison {
        writeln!(
            out,
            "Baseline comparison · {} new · {} unchanged · {} no longer seen{gap}",
            c.new_finding_indices.len(),
            c.unchanged,
            c.no_longer_seen
        )?;
    }
    let mut counts = [0; 4];
    let mut advisory = 0;
    let mut blocked = 0;
    for f in review.selected() {
        counts[match f.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Info => 3,
        }] += 1;
        advisory += usize::from(f.confidence == Confidence::Advisory);
        blocked += usize::from(review.threshold.is_some_and(|t| t.blocks(f)));
    }
    let total: usize = counts.iter().sum();
    let scope = if review.comparison.is_some() {
        "new "
    } else {
        ""
    };
    if total == 0 {
        writeln!(out, "No {scope}unwaived findings in scope.{gap}")?;
    } else {
        write!(
            out,
            "{} {scope}{} · {} critical · {} high · {} medium",
            total,
            noun(total, "finding", "findings"),
            counts[0],
            counts[1],
            counts[2]
        )?;
        if counts[3] > 0 {
            write!(out, " · {} info", counts[3])?;
        }
        if advisory > 0 {
            write!(
                out,
                " (includes {advisory} {})",
                noun(advisory, "advisory", "advisories")
            )?;
        }
        writeln!(out, "{gap}")?;
    }
    if let Some(level) = review.threshold {
        let verdict = if blocked > 0 { "FAIL" } else { "PASS" };
        writeln!(out, "{verdict} · {blocked} {scope}{} at {} or above, excluding advisories and waivers.{gap}", noun(blocked, "finding", "findings"), level.label())?;
    }
    Ok(())
}

pub fn human(review: &Review) -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    summary(&mut out, review, false)?;
    if review.show_waived {
        for w in &review.report.waived_findings {
            writeln!(
                out,
                "Waived {} {}:{} (expires {}) · {}",
                w.rule_id,
                line(&w.roblox_path),
                w.line,
                w.expires.as_deref().unwrap_or("never"),
                line(&w.reason)
            )?;
        }
    }
    for f in review.selected() {
        let location = f.disk_path.as_deref().unwrap_or(&f.roblox_path);
        writeln!(
            out,
            "\n[{} · {} · {}] {}:{}",
            f.severity.as_str(),
            f.rule_id,
            label(f),
            line(location),
            f.line
        )?;
        if review.show_code && f.rule_id != "ARB-010" {
            writeln!(out, "  | {}", line(&f.code_excerpt))?;
        }
        if let Some(g) = guide(&f.rule_id) {
            writeln!(out, "  {}\n  {}\n  {}", g.title, g.why, g.review)?;
        } else {
            writeln!(out, "  {}\n  {}", line(&f.title), line(&f.remediation))?;
        }
    }
    if let Some(first) = review.selected().next() {
        writeln!(
            out,
            "\nRun `arbiter explain {}` for a verification step. Rerun the scan after editing.",
            first.rule_id
        )?;
    } else if review.enabled > 0 {
        writeln!(
            out,
            "Playtest the change in Studio. Static checks cannot confirm gameplay."
        )?;
    }
    out.flush()
}

pub fn markdown(review: &Review) -> io::Result<()> {
    const MAX_LOCATIONS: usize = 3;
    struct Group<'a> {
        first: &'a Finding,
        count: usize,
        locations: Vec<&'a Finding>,
    }

    let mut out = io::BufWriter::new(io::stdout().lock());
    writeln!(out, "## Arbiter review\n")?;
    summary(&mut out, review, true)?;
    // Keep severity order and show every matched rule, even if a single rule
    // accounts for thousands of findings. No source excerpts or waiver reasons.
    let mut groups: Vec<Group<'_>> = Vec::new();
    for f in review.selected() {
        if let Some(group) = groups.iter_mut().find(|g| g.first.rule_id == f.rule_id) {
            group.count += 1;
            if group.locations.len() < MAX_LOCATIONS {
                group.locations.push(f);
            }
        } else {
            groups.push(Group {
                first: f,
                count: 1,
                locations: vec![f],
            });
        }
    }
    for group in groups {
        let f = group.first;
        let g = guide(&f.rule_id);
        writeln!(
            out,
            "\n### {} · {} · {}\n",
            f.severity.as_str(),
            f.rule_id,
            g.as_ref().map_or("Review this rule", |g| g.title)
        )?;
        for item in &group.locations {
            writeln!(
                out,
                "- {} ({})",
                span(&format!(
                    "{}:{}",
                    if review.report.source_format == "Luau source" {
                        &review.report.target_name
                    } else {
                        &item.roblox_path
                    },
                    item.line
                )),
                label(item)
            )?;
        }
        if group.count > group.locations.len() {
            writeln!(
                out,
                "- {} more. See the full JSON report.",
                group.count - group.locations.len()
            )?;
        }
        if let Some(g) = g {
            writeln!(
                out,
                "\n{}\n\n**Review**  {}\n\n**Verify**  {}",
                g.why, g.review, g.verify
            )?;
        }
    }
    writeln!(
        out,
        "\n_Rerun the same check after editing. Playtest the change in Studio before publishing._"
    )?;
    out.flush()
}
