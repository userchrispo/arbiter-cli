//! An allowlist for summaries a developer may choose to share with a tool.
//! Never flatten a full Finding or ScanReport here. Both contain private data.
use super::{Review, Scope, Threshold};
use crate::{print_json, review};
use arbiter_taint::{Confidence, Severity};
use serde::Serialize;
use std::io;

#[derive(Serialize)]
struct Brief<'a> {
    schema: &'static str,
    scope: &'static str,
    checked: usize,
    disabled: usize,
    waived: usize,
    total: usize,
    omitted: usize,
    baseline: Option<Baseline>,
    fail_on: Option<&'static str>,
    blocked: usize,
    groups: Vec<Group<'a>>,
}

#[derive(Serialize)]
struct Baseline {
    unchanged: usize,
    no_longer_seen: usize,
}

#[derive(Serialize)]
struct Group<'a> {
    rule_id: &'a str,
    severity: Severity,
    confidence: Confidence,
    count: usize,
    path: String,
    line: usize,
    path_truncated: bool,
}

// Preserve the filename. Limit work before escaping, then cap the displayed label.
fn label(raw: &str) -> (String, bool) {
    const LIMIT: usize = 240;
    let start = raw.ceil_char_boundary(raw.len().saturating_sub(LIMIT));
    let mut path = review::line(&raw[start..]);
    let truncated = start > 0 || path.len() > LIMIT;
    if truncated {
        let cut = path.ceil_char_boundary(path.len().saturating_sub(LIMIT - "…".len()));
        path.replace_range(..cut, "…");
    }
    (path, truncated)
}

pub(super) fn write(review: &Review<'_>) -> io::Result<()> {
    let report = review.report;
    let mut groups: Vec<Group<'_>> = Vec::new();
    let mut total = 0;
    let mut blocked = 0;
    for f in review.selected() {
        total += 1;
        blocked += usize::from(review.threshold.is_some_and(|t| t.blocks(f)));
        // The scanner sorts by severity, confidence, rule, path and line.
        // Baseline selection preserves that order, so equal keys are adjacent.
        if let Some(group) = groups.last_mut().filter(|g| {
            g.severity == f.severity && g.confidence == f.confidence && g.rule_id == f.rule_id
        }) {
            group.count += 1;
            continue;
        }
        let (path, path_truncated) = label(if report.source_format == "Luau source" {
            &report.target_name
        } else {
            &f.roblox_path
        });
        groups.push(Group {
            rule_id: &f.rule_id,
            severity: f.severity,
            confidence: f.confidence,
            count: 1,
            path,
            line: f.line,
            path_truncated,
        });
    }
    print_json(
        &Brief {
            schema: "arbiter.scan.brief.v1",
            scope: match review.scope {
                Scope::Full => "full",
                Scope::ChangedFiles => "changed_files",
                Scope::ConfigChanged => "config_changed",
            },
            checked: review.enabled,
            disabled: report.scripts_scanned - review.enabled,
            waived: report.waived_findings.len(),
            total,
            omitted: total - groups.len(),
            baseline: review.comparison.as_ref().map(|c| Baseline {
                unchanged: c.unchanged,
                no_longer_seen: c.no_longer_seen,
            }),
            fail_on: review.threshold.map(Threshold::label),
            blocked,
            groups,
        },
        true,
    )
}
