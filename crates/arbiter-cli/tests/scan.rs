use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn git(dir: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn scan(dir: &Path, args: &[&str], code: i32) -> Value {
    scan_as(dir, "json", args, code)
}

fn scan_as(dir: &Path, format: &str, args: &[&str], code: i32) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(dir)
        .args(["scan", "--format", format])
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    if code == 2 {
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
        return Value::Null;
    }
    serde_json::from_slice(&out.stdout).unwrap()
}

fn project() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    git(root, &["init", "-q"]);
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join("src/old.luau"), "require(12345)").unwrap();
    fs::write(root.join("src/notold.luau"), "print(1)").unwrap();
    fs::write(root.join("src/.gitignore"), "ignore.luau").unwrap();
    git(root, &["add", "."]);
    git(
        root,
        &[
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture",
        ],
    );
    tmp
}

#[test]
fn diff_scopes_counts_waivers_and_findings_to_exact_paths() {
    let tmp = project();
    let root = tmp.path();
    let dir = root.join("src");
    let args = ["src", "--diff", "HEAD", "--fail-on", "high"];
    assert_eq!(scan(root, &args, 0)["scripts_scanned"], 0);
    fs::write(dir.join("notold.luau"), "print(2)").unwrap();
    git(root, &["add", "src/notold.luau"]);
    fs::write(dir.join("ignore.luau"), "require(12345)").unwrap();
    fs::write(
        dir.join("a b.luau"),
        "-- arbiter-ignore ARB-005: fixture\nrequire(12345)",
    )
    .unwrap();
    let report = scan(root, &args, 0);
    assert_eq!(report["scripts_scanned"], 2);
    assert_eq!(report["waived_findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"], serde_json::json!([]));
    #[cfg(unix)]
    let name = "a\nfile.luau";
    #[cfg(not(unix))]
    let name = "a file.luau";
    fs::write(dir.join(name), "require(12345)").unwrap();
    assert_eq!(scan(root, &args, 1)["findings"][0]["roblox_path"], name);
    assert_eq!(
        scan(&dir, &[name, "--diff", "HEAD", "--fail-on-critical"], 1)["scripts_scanned"],
        1
    );
    fs::write(dir.join("arbiter.toml"), "# changed").unwrap();
    assert_eq!(scan(root, &args, 1)["scripts_scanned"], 5);
    let summary = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(root)
        .args(["scan", "src", "--diff", "HEAD", "--format", "markdown"])
        .output()
        .unwrap();
    assert!(summary.status.success());
    let text = String::from_utf8(summary.stdout).unwrap();
    assert!(text.contains("Full scan because arbiter.toml changed"));
    assert!(!text.contains("Git changes since"));
}

#[test]
fn invalid_diff_and_incomplete_walk_are_errors() {
    let tmp = project();
    scan(tmp.path(), &["src", "--diff", "nonexistent"], 2);
    scan(tmp.path(), &["src", "--diff=--stat"], 2);
    let deep = tmp.path().join("x/".repeat(33));
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("test.lua"), "return 1").unwrap();
    scan(tmp.path(), &["."], 2);
}

#[test]
fn thresholds_leave_report_intact() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(
        tmp.path().join("test.server.lua"),
        "Prompt:InvokeClient(player)",
    )
    .unwrap();
    let report = scan(tmp.path(), &[".", "--fail-on", "critical"], 0);
    assert_eq!(
        report,
        scan(tmp.path(), &[".", "--fail-on", "high", "--compact"], 1)
    );
    assert_eq!(report, scan(tmp.path(), &[".", "--fail-on", "medium"], 1));
}

#[test]
fn waivers_require_real_comments_exact_ids_and_valid_dates() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("test.luau");
    let args = ["test.luau", "--fail-on-critical"];
    for comment in [
        "local s = '-- arbiter-ignore ARB-005: string'",
        "--[[ -- arbiter-ignore ARB-005: block ]]",
        "-- arbiter-ignore ARB-0050: wrong id",
        "-- arbiter-ignore ARB-005: old expires=2000-01-01",
        "-- arbiter-ignore ARB-005: invalid expires=9999-02-29",
        "-- arbiter-ignore ARB-005: missing expires=",
    ] {
        fs::write(&file, format!("{comment}\nrequire(12345)")).unwrap();
        assert_eq!(
            scan(tmp.path(), &args, 1)["waived_findings"],
            serde_json::json!([])
        );
    }
    fs::write(
        &file,
        "require(12345) -- arbiter-ignore ARB-005: reviewed expires=9996-02-29",
    )
    .unwrap();
    assert_eq!(
        scan(tmp.path(), &args, 0)["waived_findings"][0]["reason"],
        "reviewed"
    );
}

#[test]
fn trailing_waiver_does_not_suppress_next_line_or_similar_filename() {
    let tmp = tempfile::tempdir().unwrap();
    let handler = "Example.OnServerEvent:Connect(function(player) end)\n";
    fs::write(tmp.path().join("old.lua"), handler).unwrap();
    fs::write(
        tmp.path().join("notold.lua"),
        format!("{handler}require(12345) -- arbiter-ignore ARB-005: reviewed\nrequire(23456)"),
    )
    .unwrap();
    let report = scan(tmp.path(), &[".", "--fail-on", "critical"], 1);
    assert_eq!(report["waived_findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"][0]["line"], 3);
    assert_eq!(report["coverage_ledger"]["total_surfaces"], 2);
    assert_eq!(report["coverage_ledger"]["vulnerable"], 1);
    assert_eq!(report["coverage_ledger"]["waived"], 0);
}

#[test]
fn brief_groups_selected_findings_and_never_emits_source_or_waiver_reasons() {
    let tmp = tempfile::tempdir().unwrap();
    let name = "Notice.server.luau";
    fs::write(
        tmp.path().join(name),
        "Notice:InvokeClient(player, \"PrivateMessage\")\n\
         local private_variable = require(12345)\nrequire(67890)\n\
         -- arbiter-ignore ARB-005: private_exception\nrequire(11111)",
    )
    .unwrap();
    let report = scan_as(
        tmp.path(),
        "brief",
        &[
            name,
            "--show-code",
            "--show-waived",
            "--fail-on",
            "critical",
        ],
        1,
    );
    assert_eq!(
        report,
        serde_json::json!({
            "schema": "arbiter.scan.brief.v1", "scope": "full",
            "checked": 1, "disabled": 0, "waived": 1, "total": 3, "omitted": 1,
            "baseline": null, "fail_on": "critical", "blocked": 2,
            "groups": [
                {"rule_id":"ARB-005","severity":"Critical","confidence":"HighStatic",
                 "count":2,"path":name,"line":2,"path_truncated":false},
                {"rule_id":"ARB-007","severity":"High","confidence":"HighStatic",
                 "count":1,"path":name,"line":1,"path_truncated":false}
            ]
        })
    );
}

#[test]
fn brief_distinguishes_empty_diff_from_full_configuration_review() {
    let tmp = project();
    let root = tmp.path();
    let args = ["src", "--diff", "HEAD", "--fail-on", "medium"];
    let empty = scan_as(root, "brief", &args, 0);
    assert_eq!(empty["scope"], "changed_files");
    assert_eq!(empty["checked"], 0);
    scan_as(
        root,
        "brief",
        &["src", "--diff", "HEAD", "--require-scripts"],
        2,
    );
    fs::write(
        root.join("src/check.server.luau"),
        "Event.OnServerEvent:Connect(function(player)\n\
         if player.Character.Humanoid.WalkSpeed > 16 then warn('fast') end\nend)",
    )
    .unwrap();
    let edited = scan_as(root, "brief", &args, 0);
    assert_eq!(edited["checked"], 1);
    assert_eq!(edited["groups"][0]["confidence"], "Advisory");
    assert_eq!(edited["blocked"], 0);
    fs::write(root.join("src/arbiter.toml"), "# changed").unwrap();
    let full = scan_as(root, "brief", &args, 1);
    assert_eq!(full["scope"], "config_changed");
    assert_eq!(full["checked"], 3);
    assert_eq!(full["total"], 2);
    assert_eq!(full["blocked"], 1);
}

#[test]
fn brief_limits_unicode_paths_and_counts_only_new_baseline_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let model = root.join("model.rbxmx");
    let save = |copies| {
        let name = "雪".repeat(100);
        let source = "require(12345)\n".repeat(copies);
        fs::write(
            &model,
            format!(
                r#"<roblox version="4">
                    <Item class="Script" referent="1"><Properties>
                      <string name="Name">{name}&#x202E;File</string>
                      <ProtectedString name="Source">{source}</ProtectedString>
                    </Properties></Item>
                    <Item class="Script" referent="2"><Properties>
                      <bool name="Disabled">true</bool>
                      <ProtectedString name="Source">require(22222)</ProtectedString>
                    </Properties></Item>
                </roblox>"#
            ),
        )
        .unwrap();
    };
    save(1);
    assert!(Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(root)
        .args(["baseline", "model.rbxmx", "-o", "before.json"])
        .output()
        .unwrap()
        .status
        .success());
    let args = [
        "model.rbxmx",
        "--baseline",
        "before.json",
        "--fail-on-critical",
    ];
    let same = scan_as(root, "brief", &args, 0);
    assert_eq!(same["checked"], 1);
    assert_eq!(same["disabled"], 1);
    assert_eq!(same["total"], 0);
    assert_eq!(same["groups"], serde_json::json!([]));
    save(101);
    let changed = scan_as(root, "brief", &args, 1);
    assert_eq!(
        changed["baseline"],
        serde_json::json!({"unchanged":1,"no_longer_seen":0})
    );
    assert_eq!(changed["total"], 100);
    assert_eq!(changed["blocked"], 100);
    assert_eq!(changed["omitted"], 99);
    let group = &changed["groups"][0];
    assert_eq!(group["line"], 2);
    assert_eq!(group["path_truncated"], true);
    let path = group["path"].as_str().unwrap();
    assert!(path.len() <= 240 && path.ends_with(r"\u{202e}File"));
    assert!(!path.contains(&root.to_string_lossy().to_string()));
}
