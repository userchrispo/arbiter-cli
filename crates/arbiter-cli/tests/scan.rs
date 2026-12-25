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
    let out = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(dir)
        .args(["scan", "--format", "json"])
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
