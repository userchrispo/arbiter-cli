use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn capture(file: &Path, us: u32, samples: usize, last: u32, render_sum: Option<u64>) {
    let mut frames = vec![us; samples - 1];
    frames.push(last);
    let data = json!({"schema":"arbiter.heartbeat.v1", "context":"client",
                      "frames_us": frames, "render_sum_us": render_sum});
    fs::write(file, data.to_string()).unwrap();
}

fn run(dir: &Path, args: &[&str], code: i32) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(dir)
        .args(["profile", "after1"])
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    if code == 2 {
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
    output
}

#[test]
fn compares_per_run_medians_even_when_one_fast_run_has_most_samples() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    capture(&root.join("before1"), 18_000, 100, 23_000, Some(2_000_000));
    capture(&root.join("before2"), 17_800, 100, 23_000, Some(2_000_000));
    capture(&root.join("before3"), 18_200, 100, 23_000, Some(2_000_000));
    capture(&root.join("after1"), 12_000, 1200, 23_000, Some(12_000_000));
    capture(&root.join("after2"), 18_900, 100, 95_000, Some(2_500_000));
    capture(&root.join("after3"), 19_000, 100, 23_000, Some(4_000_000));
    let mut args = vec![
        "--repeat",
        "after2",
        "--repeat",
        "after3",
        "--baseline",
        "before1",
        "--baseline-repeat",
        "before2",
        "--baseline-repeat",
        "before3",
    ];
    let text = String::from_utf8(run(root, &args, 0).stdout).unwrap();
    for expected in [
        "+0.9000 ms (longer waits)",
        "95.000 ms in run 2",
        "-10.00",
        "overlap",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    args.extend(["--format", "json"]);
    let r: Value = serde_json::from_slice(&run(root, &args, 0).stdout).unwrap();
    assert_eq!(r["schema"], "arbiter.repeated-profile.v1");
    assert_eq!(r["context"], "client");
    assert_eq!(r["p95_delta_ms"], 0.9);
    assert_eq!(r["p95_ranges_overlap"], true);
    assert_eq!(r["sampled_fps_delta"], -10.0);
    assert_eq!(r["baseline"]["runs_over_budget"], 3);
    let now = &r["current"];
    assert_eq!(now["runs"], 3);
    assert_eq!(now["runs_over_budget"], 2);
    assert_eq!(
        now["p95_ms"],
        json!({"min":12.0, "median":18.9, "max":19.0})
    );
    assert_eq!(
        now["sampled_fps"],
        json!({"min":25.0, "median":40.0, "max":100.0})
    );
    assert_eq!(
        now["worst_ms"],
        json!({"min":23.0, "median":23.0, "max":95.0})
    );
    assert_eq!(now["worst_run"], 2);
    assert_eq!(now["worst_frame"], 100);
    assert_eq!(now["worst_start_ms"], 1871.1);
    assert_eq!(r["baseline"]["worst_run"], 1);
    assert!(r.get("blocked").is_none());
    assert!(!r.to_string().contains("after1"));
}

#[test]
fn server_only_runs_never_infer_fps_from_update_cadence() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (name, interval) in [
        ("after1", 16_000),
        ("after2", 17_000),
        ("before1", 19_000),
        ("before2", 19_000),
    ] {
        let data = json!({"schema":"arbiter.heartbeat.v1", "context":"server",
                          "frames_us":vec![interval; 100]});
        fs::write(root.join(name), data.to_string()).unwrap();
    }
    let mut args = vec![
        "--repeat",
        "after2",
        "--baseline",
        "before1",
        "--baseline-repeat",
        "before2",
        "--budget-ms",
        "17",
    ];
    let text = String::from_utf8(run(root, &args, 0).stdout).unwrap();
    assert!(text.contains("-2.5000 ms (shorter waits)"));
    assert!(text.contains("ranges are separate"));
    args.extend(["--format", "json"]);
    let result: Value = serde_json::from_slice(&run(root, &args, 0).stdout).unwrap();
    assert_eq!(result["context"], "server");
    assert_eq!(result["current"]["runs_over_budget"], 0);
    assert_eq!(result["baseline"]["runs_over_budget"], 2);
    assert!(!result.to_string().contains("sampled_fps"));
}

#[test]
fn even_groups_use_half_microseconds_and_require_complete_render_samples() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    capture(&root.join("after1"), 16_670, 100, 22_000, None);
    capture(&root.join("after2"), 16_671, 100, 22_000, Some(2_000_000));
    capture(&root.join("before1"), 16_671, 100, 22_000, Some(2_000_000));
    capture(&root.join("before2"), 16_671, 100, 22_000, Some(2_000_000));
    let mut args = vec!["--repeat", "after2", "--format", "json"];
    let only: Value = serde_json::from_slice(&run(root, &args, 0).stdout).unwrap();
    assert!(only.get("baseline").is_none() && only.get("p95_delta_ms").is_none());
    assert_eq!(only["current"]["runs_over_budget"], 1);
    args.extend(["--baseline", "before1", "--baseline-repeat", "before2"]);
    let result: Value = serde_json::from_slice(&run(root, &args, 0).stdout).unwrap();
    assert_eq!(result["p95_delta_ms"], -0.0005);
    assert_eq!(result["p95_ranges_overlap"], true);
    assert_eq!(result["baseline"]["sampled_fps"]["median"], 50.0);
    assert!(result["current"].get("sampled_fps").is_none());
    assert!(result.get("sampled_fps_delta").is_none());
    capture(&root.join("after2"), 16_000, 100, 19_000, None);
    let result: Value = serde_json::from_slice(&run(root, &args, 0).stdout).unwrap();
    assert_eq!(result["p95_ranges_overlap"], false);
}

#[test]
fn invalid_batches_produce_no_partial_report_or_misleading_exit_gate() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for path in ["after1", "after2", "before1", "before2"] {
        capture(&root.join(path), 16_000, 100, 33_000, None);
    }
    fs::write(root.join("broken"), "{").unwrap();
    fs::write(
        root.join("server"),
        include_str!("../../../examples/heartbeat-before.json").replace("client", "server"),
    )
    .unwrap();
    for args in [
        vec!["--baseline-repeat", "before2"],
        vec!["--repeat", "after2", "--baseline-repeat", "before2"],
        vec!["--repeat", "after2", "--baseline", "before1"],
        vec!["--repeat", "./after1"],
        vec![
            "--repeat",
            "after2",
            "--baseline",
            "after2",
            "--baseline-repeat",
            "before2",
        ],
        vec!["--repeat", "after2", "--fail-on-budget"],
        vec![
            "--repeat",
            "after2",
            "--baseline",
            "before1",
            "--baseline-repeat",
            "before2",
            "--max-p95-increase-ms",
            "0",
        ],
        vec!["--repeat", "server"],
        vec![
            "--repeat",
            "after2",
            "--baseline",
            "before1",
            "--baseline-repeat",
            "server",
        ],
        vec![
            "--repeat",
            "after2",
            "--baseline",
            "before1",
            "--baseline-repeat",
            "broken",
        ],
        vec!["--repeat", "."],
        vec!["--repeat", "missing"],
    ] {
        run(root, &args, 2);
    }
    let names: Vec<_> = (2..=31).map(|n| format!("after{n}")).collect();
    let mut args = Vec::new();
    for name in &names {
        capture(&root.join(name), 16_000, 100, 33_000, None);
        args.extend(["--repeat", name.as_str()]);
    }
    run(root, &args[..58], 0);
    run(root, &args, 2);
}
