use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn run(dir: &Path, args: &[&str], code: i32) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(code), "{args:?} {out:?}");
    if code == 2 {
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
        return String::from_utf8(out.stderr).unwrap();
    }
    String::from_utf8(out.stdout).unwrap()
}

fn parse(report: &str) -> Value {
    serde_json::from_str(report).unwrap()
}

#[test]
fn one_way_notice_walkthrough_matches_the_readme() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = root.join("Notice.server.luau");
    let command = ["scan", "Notice.server.luau", "--fail-on", "high"];
    fs::write(&file, "Notice:InvokeClient(player, \"Ready\")\n").unwrap();
    let report = run(root, &command, 1);
    assert!(report.contains("Notice.server.luau:1"));
    assert!(report.contains("FAIL") && report.contains("arbiter explain ARB-007"));
    let guide = run(root, &["explain", "arb-007"], 0);
    assert!(guide.contains("OnClientEvent") && guide.contains("Verify"));
    assert!(run(root, &["explain", "ARB-000"], 2).contains("arbiter rules"));
    fs::write(file, "Notice:FireClient(player, \"Ready\")\n").unwrap();
    let fixed = run(root, &command, 0);
    assert!(fixed.contains("PASS") && fixed.contains("No unwaived findings"));
}

#[test]
fn baseline_tracks_occurrences_across_line_shifts_and_retains_full_reports() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = root.join("Library.luau");
    // ARB-005 reports each occurrence. Some other rules stop at the first match.
    let dependency = "local private_marker = require(12345)\n";
    fs::write(&file, dependency).unwrap();
    let saved = run(root, &["baseline", "."], 0);
    assert!(!saved.contains("private_marker") && !saved.contains("Library.luau"));
    fs::write(root.join("before.json"), &saved).unwrap();
    let args = [
        "scan",
        ".",
        "--baseline",
        "before.json",
        "--fail-on",
        "high",
    ];
    fs::write(&file, format!("-- shifted\n{dependency}")).unwrap();
    assert!(run(root, &args, 0).contains("0 new · 1 unchanged"));
    assert!(run(root, &["scan", ".", "--fail-on", "high"], 1).contains("FAIL"));
    fs::write(&file, format!("-- shifted\n{dependency}{dependency}")).unwrap();
    let mut comparison = args.to_vec();
    comparison.extend(["--format", "json", "--compact"]);
    let report = parse(&run(root, &comparison, 1));
    assert_eq!(
        report["baseline"],
        json!({
            "new_finding_indices": [1], "unchanged": 1, "no_longer_seen": 0
        })
    );
    let full = parse(&run(root, &["scan", ".", "--format", "json"], 0));
    assert_eq!(report["findings"], full["findings"]);
    assert_eq!(report["coverage_ledger"], full["coverage_ledger"]);
    assert!(full.get("baseline").is_none());
    comparison[7] = "sarif";
    let sarif = parse(&run(root, &comparison, 1));
    let results = &sarif["runs"][0]["results"];
    assert_eq!(results[0]["baselineState"], "unchanged");
    assert_eq!(results[1]["baselineState"], "new");
    comparison[7] = "markdown";
    let md = run(root, &comparison, 1);
    assert!(md.contains("Library.luau:3") && !md.contains("Library.luau:2"));
    assert!(md.contains("FAIL") && !md.contains("private_marker"));
    fs::write(&file, "return {}\n").unwrap();
    assert!(run(root, &args, 0).contains("1 no longer seen"));
}

#[test]
fn changes_to_path_or_source_do_not_inherit_the_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let a = root.join("a.lua");
    fs::write(&a, "Notice:InvokeClient(player)").unwrap();
    let saved = run(root, &["baseline", "."], 0);
    fs::write(root.join("before.json"), saved).unwrap();
    let args = [
        "scan",
        ".",
        "--baseline",
        "before.json",
        "--fail-on",
        "high",
    ];
    fs::rename(&a, root.join("b.lua")).unwrap();
    assert!(run(root, &args, 1).contains("1 new · 0 unchanged"));
    fs::rename(root.join("b.lua"), &a).unwrap();
    fs::write(&a, "OtherNotice:InvokeClient(player)").unwrap();
    assert!(run(root, &args, 1).contains("1 new · 0 unchanged"));
}

#[test]
fn waived_findings_never_enter_a_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = root.join("a.lua");
    let notice = "Notice:InvokeClient(player)";
    fs::write(
        &file,
        format!("-- arbiter-ignore ARB-007: temporary\n{notice}"),
    )
    .unwrap();
    let saved = run(root, &["baseline", "."], 0);
    assert_eq!(parse(&saved)["fingerprints"], json!([]));
    fs::write(root.join("before.json"), saved).unwrap();
    fs::write(file, notice).unwrap();
    assert!(run(
        root,
        &[
            "scan",
            ".",
            "--baseline",
            "before.json",
            "--fail-on",
            "high"
        ],
        1
    )
    .contains("1 new"));
}

#[test]
fn invalid_incompatible_and_partial_comparisons_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("a.lua"), "return 1").unwrap();
    let path = root.join("before.json");
    let args = ["scan", ".", "--baseline", "before.json", "--format", "json"];
    run(root, &args, 2);
    fs::write(&path, "{}").unwrap();
    assert!(run(root, &args, 2).contains("invalid baseline"));
    let mut saved = parse(&run(root, &["baseline", "."], 0));
    for (field, invalid) in [
        ("version", json!(99)),
        ("target", json!("other")),
        ("source_format", json!("other")),
        ("fingerprints", json!(["bad"])),
    ] {
        let old = saved[field].take();
        saved[field] = invalid;
        fs::write(&path, saved.to_string()).unwrap();
        run(root, &args, 2);
        saved[field] = old;
    }
    fs::write(&path, saved.to_string()).unwrap();
    run(
        root,
        &["scan", ".", "--baseline", "before.json", "--diff", "HEAD"],
        2,
    );
    fs::remove_file(root.join("a.lua")).unwrap();
    assert!(run(root, &args, 2).contains("No scripts"));
}

#[test]
fn no_scripts_is_distinct_from_no_findings() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("Game.rbxl"), []).unwrap();
    let empty = run(
        root,
        &["scan", ".", "--format", "markdown", "--fail-on", "high"],
        0,
    );
    assert!(empty.contains("MyGame.rbxl") && !empty.contains("PASS"));
    assert!(run(
        root,
        &["scan", ".", "--require-scripts", "--format", "json"],
        2
    )
    .contains("No scripts"));
    run(root, &["baseline", "."], 2);
    fs::write(root.join("empty.lua"), "return 1").unwrap();
    assert!(run(root, &["scan", ".", "--require-scripts"], 0).contains("No unwaived findings"));
}

#[test]
fn markdown_is_bounded_and_omits_source_waiver_text_and_absolute_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let code = "Notice:InvokeClient(player, \"private_marker\")\n";
    for i in 0..12 {
        fs::write(root.join(format!("{i}.lua")), code).unwrap();
    }
    fs::write(
        root.join("waived.lua"),
        format!("-- arbiter-ignore ARB-007: private_reason\n{code}"),
    )
    .unwrap();
    let md = run(
        root,
        &[
            "scan",
            root.to_str().unwrap(),
            "--format",
            "markdown",
            "--show-waived",
            "--fail-on",
            "high",
        ],
        1,
    );
    for secret in ["private_marker", "private_reason", root.to_str().unwrap()] {
        assert!(!md.contains(secret));
    }
    assert!(md.contains("12 findings") && md.contains("1 waived"));
    assert!(md.contains("9 more") && md.contains("**Verify**"));
    assert_eq!(md.matches(".lua:1").count(), 3);
    assert!(md.contains("FAIL"));
}

#[cfg(unix)]
#[test]
fn unusual_paths_cannot_add_markdown_headings_or_terminal_escapes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(
        root.join("a`\n## fake\u{1b}.lua"),
        "Notice:InvokeClient(player)",
    )
    .unwrap();
    let md = run(root, &["scan", ".", "--format", "markdown"], 0);
    assert!(!md.contains("\n## fake") && !md.contains('\u{1b}'));
    assert!(md.contains("\\u0060\\n## fake"));
    let text = run(root, &["scan", "."], 0);
    assert!(!text.contains("\n## fake") && !text.contains('\u{1b}'));
}

#[test]
fn baseline_output_is_portable_and_cannot_replace_a_file() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = root.join("a.lua");
    let code = "Notice:InvokeClient(player)";
    fs::write(&file, code).unwrap();
    let args = ["baseline", ".", "-o", "before.json"];
    assert!(run(root, &args, 0).is_empty());
    let saved = fs::read_to_string(root.join("before.json")).unwrap();
    assert_eq!(saved, run(root, &["baseline", "."], 0));
    run(root, &args, 2);
    run(root, &["baseline", ".", "-o", "a.lua"], 2);
    assert_eq!(fs::read_to_string(&file).unwrap(), code);
    assert_eq!(fs::read_to_string(root.join("before.json")).unwrap(), saved);
}

#[test]
fn source_lines_are_opt_in_and_only_printed_to_the_terminal_format() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(
        root.join("Notice.lua"),
        "Notice:InvokeClient(player, \"private_marker\")",
    )
    .unwrap();
    assert!(!run(root, &["scan", "."], 0).contains("private_marker"));
    assert!(run(root, &["scan", ".", "--show-code"], 0).contains("private_marker"));
    assert!(!run(
        root,
        &["scan", ".", "--show-code", "--format", "markdown"],
        0
    )
    .contains("private_marker"));
}

#[test]
fn rojo_manifest_and_its_directory_give_the_same_review() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join("src")).unwrap();
    fs::write(
        root.join("default.project.json"),
        r#"{"name":"Game","tree":{"$className":"DataModel","ServerScriptService":{"$path":"src"}}}"#,
    )
    .unwrap();
    fs::write(root.join("src/Shop.server.luau"), "require(12345)\n").unwrap();
    let by_file = parse(&run(
        root,
        &["scan", "default.project.json", "--format", "json"],
        0,
    ));
    let by_dir = parse(&run(root, &["scan", ".", "--format", "json"], 0));
    let key = |r: &Value| {
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f["rule_id"].clone(),
                    f["roblox_path"].clone(),
                    f["line"].clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(key(&by_file), key(&by_dir));
    assert_eq!(
        by_file["findings"][0]["roblox_path"],
        "ServerScriptService/Shop"
    );
}

#[test]
fn bundled_report_matches_the_example() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    run(root, &["init-demo", "PetPlaza.rbxl"], 0);
    let md = run(
        root,
        &[
            "scan",
            "PetPlaza.rbxl",
            "--format",
            "markdown",
            "--fail-on",
            "high",
        ],
        1,
    );
    assert_eq!(
        md,
        include_str!("../../../docs/example.md").replace("\r\n", "\n")
    );
}

#[test]
fn summaries_keep_the_line_number_on_long_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let folder = root.join("one".repeat(45)).join("two".repeat(45));
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("Notice.lua"), "Notice:InvokeClient(player)").unwrap();
    let md = run(root, &["scan", ".", "--format", "markdown"], 0);
    assert!(md.contains("…") && md.contains("Notice.lua:1"));
}
