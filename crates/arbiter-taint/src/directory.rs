//! Session-local memoization of whole-directory scans (the MCP server's repeated
//! `scan_place` calls). Arbiter's analysis follows calls across scripts (required
//! modules, dispatch tables, Bindables, competing callbacks), so one script's
//! findings depend on the others: results are reused only when the entire input,
//! its configuration and today's date (waiver expiry) are unchanged.
use super::{scan_project, today_utc_iso, ProjectGraph, ScanReport};
use blake3::{Hash, Hasher};

/// Largest report kept in memory between requests.
const MAX_BYTES: usize = 4 * 1024 * 1024;

/// Bounded, local cache for repeated scans of freshly loaded source directories.
#[derive(Default)]
pub struct DirectoryCache {
    last: Option<(Hash, ScanReport)>,
}

fn fingerprint(graph: &ProjectGraph) -> Option<Hash> {
    let mut hash = Hasher::new();
    // The graph, serialized, is self-delimiting; the date keeps waivers honest.
    serde_json::to_writer(&mut hash, &(today_utc_iso(), graph)).ok()?;
    Some(hash.finalize())
}

impl DirectoryCache {
    pub fn scan(&mut self, graph: &ProjectGraph) -> ScanReport {
        let directory = matches!(
            graph.source_format.as_str(),
            "Rojo project" | "Luau directory"
        );
        let Some(key) = directory.then(|| fingerprint(graph)).flatten() else {
            self.last = None;
            return scan_project(graph);
        };
        if let Some((k, report)) = &self.last {
            if *k == key {
                return report.clone();
            }
        }
        let report = scan_project(graph);
        let small = serde_json::to_vec(&report).is_ok_and(|v| v.len() <= MAX_BYTES);
        self.last = small.then(|| (key, report.clone()));
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbiter_dom::{ExecContext, ScriptUnit};

    fn project(sources: &[(&str, &str)]) -> ProjectGraph {
        ProjectGraph {
            target_name: "Game".into(),
            source_format: "Rojo project".into(),
            scripts: sources
                .iter()
                .enumerate()
                .map(|(i, (name, source))| ScriptUnit {
                    id: format!("fs-{}", i + 1),
                    name: (*name).into(),
                    roblox_path: format!("ServerScriptService/{name}"),
                    disk_path: None,
                    exec_context: ExecContext::Server,
                    source: (*source).into(),
                    top_service: "ServerScriptService".into(),
                    disabled: false,
                    is_in_workspace: false,
                })
                .collect(),
            remotes: Vec::new(),
            blink_files: Vec::new(),
            zap_files: Vec::new(),
            server_authority: false,
            config: Default::default(),
        }
    }

    #[test]
    fn reuses_only_identical_input_and_sees_cross_script_changes() {
        let receipt =
            "MarketplaceService.ProcessReceipt = function(info) return info.PurchaseId end\n";
        let mut cache = DirectoryCache::default();
        let one = project(&[("A", receipt), ("B", "print(1)\n")]);
        let first = cache.scan(&one);
        assert!(!first.findings.iter().any(|f| f.rule_id == "ARB-026"));
        assert_eq!(cache.scan(&one).findings.len(), first.findings.len());
        // Changing only B changes a finding in A: no per-script reuse.
        let two = project(&[("A", receipt), ("B", receipt)]);
        let second = cache.scan(&two);
        assert_eq!(
            second
                .findings
                .iter()
                .filter(|f| f.rule_id == "ARB-026")
                .count(),
            2
        );
    }
}
