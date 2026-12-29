use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn invoke(path: &Path, args: &[&str], code: i32) -> Output {
    let result = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .arg("hotspots")
        .arg(path)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(code), "{result:?}");
    result
}

#[test]
fn ranks_by_cpu_or_growth_after_normalizing_for_duration() {
    let before = "../../examples/cpu-before.json";
    let after = Path::new("../../examples/cpu-after.json");
    let run = |extra: &[&str]| -> Value {
        let args = [&["--baseline", before, "--format", "json"][..], extra].concat();
        serde_json::from_slice(&invoke(after, &args, 0).stdout).unwrap()
    };
    let all = run(&["--limit", "1"]);
    assert_eq!(all["compared"], 2);
    assert_eq!(all["eligible"], 2);
    assert_eq!(all["rows"].as_array().unwrap().len(), 1);
    assert_eq!(all["rows"][0]["name"], "advance");
    assert_eq!(all["rows"][0]["change_ms_per_second"], -1.0);
    let growth = run(&["--growth"]);
    assert_eq!(growth["eligible"], 1);
    assert_eq!(growth["rows"][0]["name"], "updateSigns");
    assert_eq!(growth["rows"][0]["total_us"], 160000);
    assert_eq!(growth["rows"][0]["cpu_ms_per_second"], 8.0);
    assert_eq!(growth["rows"][0]["change_ms_per_second"], 5.0);
    invoke(after, &["--growth"], 2);
    invoke(after, &["--limit", "0"], 2);
}

fn export(functions: Value) -> Value {
    json!({"Version":2,"SessionStartTime":100,"SessionEndTime":784,"Functions":functions})
}

#[test]
fn comparison_skips_ambiguous_missing_shifted_or_changed_context() {
    let dir = tempfile::tempdir().unwrap();
    let before = dir.path().join("before");
    let after = dir.path().join("after");
    let row = |n, flags| json!({"Source":"Track", "Line":n,"Flags":flags, "TotalDuration":7746});
    fs::write(
        &before,
        export(json!([
            row(1, 0),
            row(1, 0),
            row(2, 0),
            row(3, 0),
            row(4, 0),
            row(5, 0)
        ]))
        .to_string(),
    )
    .unwrap();
    fs::write(
        &after,
        export(
            json!([row(1,0),row(2,0),row(2,0),row(3,1),row(4,0),row(6,0),{"TotalDuration":2530}]),
        )
        .to_string(),
    )
    .unwrap();
    let result = invoke(
        &after,
        &["--format", "json", "--baseline", before.to_str().unwrap()],
        0,
    );
    let r: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(r["compared"], 1);
    assert_eq!(r["rows"][4]["line"], 4);
    assert_eq!(r["rows"][4]["change_ms_per_second"], 0.0);
    assert!(r["rows"][0]["change_ms_per_second"].is_null());
    assert_eq!(r["rows"][4]["cpu_ms_per_second"], 7746.0 / 684.0);
}

#[test]
fn rejects_bad_exports_and_escapes_untrusted_labels() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.json");
    let data = export(json!([{"Source":"\u{1b}[31m","Name":"x\ny","Flags":3,"TotalDuration":1}]));
    fs::write(&path, data.to_string()).unwrap();
    let text = String::from_utf8(invoke(&path, &[], 0).stdout).unwrap();
    assert!(text.contains("[native] [plugin]"));
    assert!(!text.contains('\u{1b}') && !text.contains("x\ny"));
    for invalid in [
        export(json!([])),
        export(json!([{"TotalDuration":-1}])),
        export(json!([{}])),
        export(json!([{"Name":"a".repeat(4097),"TotalDuration":1}])),
    ] {
        fs::write(&path, invalid.to_string()).unwrap();
        invoke(&path, &[], 2);
    }
    for (field, n) in [
        ("Version", 3),
        ("SessionStartTime", 784),
        ("SessionEndTime", 99),
    ] {
        let mut bad = data.clone();
        bad[field] = n.into();
        fs::write(&path, bad.to_string()).unwrap();
        invoke(&path, &[], 2);
    }
    fs::write(&path, "{").unwrap();
    invoke(&path, &[], 2);
    fs::File::create(&path)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    invoke(&path, &[], 2);
}

#[test]
fn a_small_output_limit_cannot_bypass_the_input_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.json");
    let rows = r#"{"TotalDuration":1},"#.repeat(100_000);
    fs::write(&path, format!(r#"{{"Version":2,"SessionStartTime":0,"SessionEndTime":10,"Functions":[{rows}{{"TotalDuration":1}}]}}"#)).unwrap();
    let result = invoke(&path, &["--limit", "1"], 2);
    assert!(String::from_utf8_lossy(&result.stderr).contains("100,000"));
}
