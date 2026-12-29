//! Session-local memoization of independent script results. Schema discovery,
//! waiver expiry, global ordering and ledger construction always run anew.
use super::{scan, scan_project, DiscoveredRemote, Finding, ProjectGraph, ScanReport, ScriptUnit};
use blake3::{Hash, Hasher};
use std::io::Cursor;

pub(super) const MAX_BYTES: usize = 256 * 1024;
const MAX_PER_SCRIPT: usize = 16 * 1024;
const MAX_ENTRIES: usize = 25_000;

pub(super) struct Entry {
    key: Hash,
    data: Box<[u8]>,
}

/// Bounded, local cache for repeated scans of freshly loaded source directories.
#[derive(Default)]
pub struct DirectoryCache {
    slots: Vec<Option<Entry>>,
    config: Option<Hash>,
}

impl DirectoryCache {
    pub fn scan(&mut self, graph: &ProjectGraph) -> ScanReport {
        let count = graph.scripts.len();
        let mut hasher = Hasher::new();
        if !matches!(
            graph.source_format.as_str(),
            "Rojo project" | "Luau directory"
        ) || count > MAX_ENTRIES
            || graph.server_authority
            || !graph.remotes.is_empty()
            || serde_json::to_writer(&mut hasher, &graph.config).is_err()
        {
            *self = Self::default();
            return scan_project(graph);
        }
        let config = hasher.finalize();
        if self.config.replace(config) != Some(config) {
            self.slots.clear();
        }
        self.slots
            .reserve_exact(count.saturating_sub(self.slots.len()));
        self.slots.resize_with(count, || None);
        scan(graph, None, &mut self.slots)
    }
}

fn fingerprint(script: &ScriptUnit) -> Option<Hash> {
    let ScriptUnit {
        id,
        name,
        roblox_path,
        disk_path,
        exec_context,
        source,
        top_service,
        disabled,
        is_in_workspace,
    } = script;
    let mut hash = Hasher::new();
    // A JSON tuple is self-delimiting. Hash raw source last to avoid escaping
    // potentially large modules. A non-UTF8 path can never produce a hit.
    let metadata = (
        id,
        name,
        roblox_path,
        disk_path,
        exec_context,
        top_service,
        disabled,
        is_in_workspace,
    );
    serde_json::to_writer(&mut hash, &metadata).ok()?;
    Some(hash.update(source.as_bytes()).finalize())
}

pub(super) fn reuse(
    slot: &mut Option<Entry>,
    budget: &mut usize,
    script: &ScriptUnit,
    remotes: &mut Vec<DiscoveredRemote>,
    raw: &mut Vec<Finding>,
    analyze: impl FnOnce(&mut Vec<DiscoveredRemote>, &mut Vec<Finding>),
) {
    let Some(key) = fingerprint(script) else {
        *slot = None;
        return analyze(remotes, raw);
    };
    if let Some(entry) = slot.take() {
        if entry.key == key && entry.data.len() <= *budget {
            if entry.data.is_empty() {
                *slot = Some(entry);
                return;
            }
            if let Ok((events, findings)) =
                serde_json::from_slice::<(Vec<DiscoveredRemote>, Vec<Finding>)>(&entry.data)
            {
                remotes.extend(events);
                raw.extend(findings);
                *budget -= entry.data.len();
                *slot = Some(entry);
                return;
            }
        }
    }
    let first = remotes.len();
    analyze(remotes, raw);
    if remotes.len() == first && raw.is_empty() {
        *slot = Some(Entry {
            key,
            data: Box::default(),
        });
    } else if *budget > 0 && !raw.iter().any(|f| f.rule_id == "ARB-010") {
        // Bound even the scratch allocation for unusually large diagnostics.
        let mut buf = [0u8; MAX_PER_SCRIPT];
        let mut out = Cursor::new(&mut buf[..(*budget).min(MAX_PER_SCRIPT)]);
        if serde_json::to_writer(&mut out, &(&remotes[first..], &raw)).is_ok() {
            let len = out.position() as usize;
            *budget -= len;
            *slot = Some(Entry {
                key,
                data: Box::from(&buf[..len]),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbiter_dom::{BlinkFile, ExecContext, RemoteNode};
    use time::{Date, Month};

    fn project(source: &str) -> ProjectGraph {
        ProjectGraph {
            target_name: "Game".into(),
            source_format: "Rojo project".into(),
            scripts: vec![ScriptUnit {
                id: "fs-1".into(),
                name: "Shop.server.luau".into(),
                roblox_path: "Shop.server.luau".into(),
                disk_path: Some("Game/Shop.server.luau".into()),
                exec_context: ExecContext::Server,
                source: source.into(),
                top_service: "ServerScriptService".into(),
                disabled: false,
                is_in_workspace: false,
            }],
            remotes: vec![],
            blink_files: vec![BlinkFile {
                path: "Game/Shop.blink".into(),
                source: "event Buy {\n    slot: u8,\n}\n".into(),
            }],
            zap_files: vec![],
            server_authority: false,
            config: Default::default(),
        }
    }

    fn check(cache: &mut DirectoryCache, graph: &ProjectGraph) -> ScanReport {
        let report = cache.scan(graph);
        assert_eq!(
            serde_json::to_vec(&report).unwrap(),
            serde_json::to_vec(&scan_project(graph)).unwrap()
        );
        assert_eq!(
            serde_json::to_vec(&report.remotes).unwrap(),
            serde_json::to_vec(&arbiter_adapters::discover_remotes(graph)).unwrap()
        );
        report
    }

    #[test]
    fn script_context_config_schema_and_dom_fallback() {
        let mut graph = project(
            "Buy.OnServerEvent:Connect(function(p, qty)\n    Verify(p)\n    p.Coins += qty\nend)",
        );
        let mut cache = DirectoryCache::default();
        check(&mut cache, &graph);
        assert_eq!(check(&mut cache, &graph).findings[0].rule_id, "ARB-001");
        graph.config.sanitizers.push("Verify".into());
        assert!(check(&mut cache, &graph).findings.is_empty());
        graph.config.sanitizers.clear();
        graph.scripts[0].disk_path = Some("Other/Shop.server.luau".into());
        check(&mut cache, &graph);
        graph.scripts[0].disabled = true;
        assert!(check(&mut cache, &graph).findings.is_empty());
        graph.scripts[0].disabled = false;
        graph.scripts[0].exec_context = ExecContext::Client;
        check(&mut cache, &graph);
        graph.blink_files[0].source = "event Price {\n    slot: u8,\n}\n".into();
        graph.zap_files.push(BlinkFile {
            path: "Game/Z.zap".into(),
            source: "event Sell = {}\n".into(),
        });
        graph.scripts[0].exec_context = ExecContext::Server;
        check(&mut cache, &graph);
        graph.zap_files[0].source = "event Quote = {}\n".into();
        check(&mut cache, &graph);

        graph.source_format = "rbx_xml 3.0.1".into();
        for name in ["Buy", "Price", "Quote", "Other", "Other"] {
            graph.remotes.push(RemoteNode {
                name: name.into(),
                class_name: "RemoteEvent".into(),
                roblox_path: name.into(),
            });
        }
        let report = check(&mut cache, &graph);
        assert!(cache.slots.is_empty());
        assert_eq!(
            report
                .remotes
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            ["Price", "Quote", "Buy", "Other", "Other"]
        );
    }

    #[test]
    fn hits_reapply_waivers_across_midnight() {
        let graph =
            project("-- arbiter-ignore ARB-007: legacy expires=2026-01-01\nRemote:InvokeClient(p)");
        let mut cache = DirectoryCache::default();
        check(&mut cache, &graph);
        let script = &graph.scripts[0];
        for day in [1, 2] {
            let mut raw = Vec::new();
            let mut budget = MAX_BYTES;
            reuse(
                &mut cache.slots[0],
                &mut budget,
                script,
                &mut Vec::new(),
                &mut raw,
                |_, _| panic!("expected a hit"),
            );
            assert!(budget < MAX_BYTES);
            let mut findings = Vec::new();
            let mut waived = Vec::new();
            super::super::waivers::apply(
                &script.source,
                Date::from_calendar_date(2026, Month::January, day).unwrap(),
                &mut raw,
                &mut findings,
                &mut waived,
            );
            assert_eq!(findings.is_empty(), day == 1);
            assert_eq!(waived.is_empty(), day == 2);
        }
    }

    #[test]
    fn size_limits_drop_entries_without_truncating_reports() {
        let mut graph = project("Remote:InvokeClient(p)");
        let mut cache = DirectoryCache::default();
        graph.scripts[0]
            .source
            .push_str(&format!(" -- {}", "x".repeat(MAX_PER_SCRIPT)));
        graph.scripts[0].roblox_path = "x".repeat(MAX_PER_SCRIPT);
        check(&mut cache, &graph);
        assert!(cache.slots[0].is_none());
        graph.scripts[0].roblox_path = "S".repeat(4096);
        graph.scripts.resize(80, graph.scripts[0].clone());
        for i in 0..3 {
            graph.scripts[0].source = format!("Remote:InvokeClient(p, {i})");
            assert_eq!(check(&mut cache, &graph).findings.len(), 80);
            assert!(
                cache
                    .slots
                    .iter()
                    .flatten()
                    .map(|s| s.data.len())
                    .sum::<usize>()
                    <= MAX_BYTES
            );
            assert!(cache.slots.iter().any(Option::is_none));
        }
    }

    #[test]
    fn secrets_and_unreadable_cache_entries_are_not_replayed() {
        let mut cache = DirectoryCache::default();
        let mut graph = project("Remote:InvokeClient(p)");
        check(&mut cache, &graph);
        cache.slots[0].as_mut().unwrap().data = Box::from(&b"invalid"[..]);
        assert_eq!(check(&mut cache, &graph).findings.len(), 1);
        graph.scripts[0].exec_context = ExecContext::Client;
        graph.scripts[0].source = r#"local dummy = "Bearer placeholder""#.into();
        assert_eq!(check(&mut cache, &graph).findings[0].rule_id, "ARB-010");
        assert!(cache.slots[0].is_none());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_paths_bypass_reuse() {
        use std::os::unix::ffi::OsStrExt;
        let mut graph = project("Remote:InvokeClient(p)");
        graph.scripts[0].disk_path = Some(std::ffi::OsStr::from_bytes(b"\xff.lua").into());
        let mut cache = DirectoryCache::default();
        check(&mut cache, &graph);
        assert!(cache.slots[0].is_none());
    }
}
