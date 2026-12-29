use serde_json::{json, Value};
use std::fs;
use std::process::Command;

fn profile(input: &str, args: &[&str], code: i32) -> Value {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("current"), input).unwrap();
    fs::write(tmp.path().join("before"), BEFORE).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(tmp.path())
        .args(["profile", "current", "--format", "json"])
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

const BEFORE: &str = include_str!("../../../examples/heartbeat-before.json");
const AFTER: &str = include_str!("../../../examples/heartbeat-after.json");

#[test]
fn reports_nearest_rank_tails_elapsed_time_and_exact_budget_boundaries() {
    let before = profile(BEFORE, &["--fail-on-budget"], 0);
    assert_eq!(before["current"]["over_budget"], 0);
    assert_eq!(before["budget_exceeded"], false);
    assert!(before["baseline"].is_null());
    let result = profile(AFTER, &["--fail-on-budget"], 1);
    let s = &result["current"];
    assert_eq!(s["p50_ms"], 16.67);
    assert_eq!(s["p95_ms"], 18.5);
    assert_eq!(s["p99_ms"], 33.34);
    assert_eq!(s["over_budget"], 6);
    assert_eq!(s["over_double_budget"], 1);
    assert_eq!(s["worst_frame"], 36);
    assert_eq!(s["worst_start_ms"], 583.45);
    assert_eq!(s["worst_ms"], 50.3);
    assert_eq!(result["blocked"], true);
    assert_eq!(profile(AFTER, &[], 0)["blocked"], false);
}

#[test]
fn compare_respects_microsecond_precision_and_requires_matching_context() {
    let compare = |limit, code| {
        profile(
            AFTER,
            &["--baseline", "before", "--max-p95-increase-ms", limit],
            code,
        )
    };
    let result = compare("1.83", 0);
    assert_eq!(result["p95_delta_ms"], 1.83);
    assert_eq!(result["increase_exceeded"], false);
    assert_eq!(compare("1.829", 1)["increase_exceeded"], true);
    profile(AFTER, &["--max-p95-increase-ms", "0"], 2);
    profile(AFTER, &["--baseline", "missing"], 2);
    profile(
        &AFTER.replace("client", "server"),
        &["--baseline", "before"],
        2,
    );
}

#[test]
fn invalid_captures_and_unbounded_limits_fail_closed() {
    for bad in [
        "{}".into(),
        BEFORE[..BEFORE.len() / 2].into(),
        BEFORE.replace("v1", "v2"),
        BEFORE.replace("client", "live"),
        BEFORE.replace("16670", "0"),
        BEFORE.replace("16670", "16670.5"),
        BEFORE.replace("16670", "600000001"),
        BEFORE.replace("16670", "-1"),
        BEFORE.replace("16670", "1e999"),
        BEFORE.replace("16670", "null"),
        BEFORE.replace("{", r#"{"extra": 1,"#),
        BEFORE.replace("{", r#"{"start": {"memory_mb": -2, "instances": 1, "data_send_kbps": 2, "data_receive_kbps": 1},"#),
        format!("{BEFORE}{}", " ".repeat(65536)),
    ] {
        profile(&bad, &[], 2);
    }
    for n in [0, 99, 1201] {
        let data =
            json!({"schema": "arbiter.heartbeat.v1", "context":"run", "frames_us": vec![10; n]});
        profile(&data.to_string(), &[], 2);
    }
    for arg in ["0", "NaN", "inf", "1e20"] {
        profile(BEFORE, &["--budget-ms", arg], 2);
    }
    profile(
        BEFORE,
        &["--baseline", "before", "--max-p95-increase-ms", "NaN"],
        2,
    );
}

#[test]
fn long_intervals_use_wide_accumulators_and_rate_uses_elapsed_time() {
    let mut samples = vec![1; 1200];
    samples[600..].fill(600_000_000);
    let data = json!({"schema": "arbiter.heartbeat.v1", "context":"run", "frames_us": samples});
    let report = profile(&data.to_string(), &[], 0);
    let s = &report["current"];
    assert_eq!(s["frames"], 1200);
    assert_eq!(s["elapsed_ms"], 360000000.6);
    assert_eq!(s["worst_frame"], 601);
    assert!((s["heartbeat_hz"].as_f64().unwrap() - 1200. / 360000.0006).abs() < 1e-10);
}

#[test]
fn diagnostics_escape_paths_and_omit_untrusted_payloads() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("bad"), BEFORE.replace("client", "secret")).unwrap();
    for input in ["bad", "missing\n\x1b[31m"] {
        let out = Command::new(env!("CARGO_BIN_EXE_arbiter"))
            .current_dir(tmp.path())
            .args(["profile", input])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(!out.stderr.contains(&0x1b));
        let message = String::from_utf8(out.stderr).unwrap();
        assert_eq!(message.lines().count(), 1);
        assert!(!message.contains("secret"));
    }
}

#[test]
fn fps_requires_real_client_frame_time_samples_on_each_side() {
    let no_render = profile(BEFORE, &[], 0);
    assert!(no_render["current"].get("sampled_fps").is_none());
    let mut data: Value = serde_json::from_str(BEFORE).unwrap();
    data["render_sum_us"] = json!(2_000_000);
    let r = profile(&data.to_string(), &["--baseline", "before"], 0);
    assert_eq!(r["current"]["sampled_fps"], 50.0);
    assert!(r["current"]["heartbeat_hz"].as_f64().unwrap() > 59.9);
    assert!(r.get("sampled_fps_delta").is_none());
    for total in [0, 99, 60_000_000_001u64] {
        data["render_sum_us"] = json!(total);
        profile(&data.to_string(), &[], 2);
    }
    data["render_sum_us"] = json!(2_000_000);
    data["context"] = json!("server");
    profile(&data.to_string(), &[], 2);
    data["context"] = json!("client");
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("before"), data.to_string()).unwrap();
    data["render_sum_us"] = json!(1_600_000);
    fs::write(temp.path().join("after"), data.to_string()).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(temp.path())
        .args([
            "profile",
            "after",
            "--baseline",
            "before",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["current"]["sampled_fps"], 62.5);
    assert_eq!(report["sampled_fps_delta"], 12.5);
    assert_eq!(report["p95_delta_ms"], 0.0);
}
