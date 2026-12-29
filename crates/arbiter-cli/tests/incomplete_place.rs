use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn incomplete_binary_chunks_fail_cleanly_and_do_not_end_an_editor_session() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("saved.rbxl");
    arbiter_dom::write_demo_vulnerable_rbxl(&good).unwrap();
    let bytes = fs::read(&good).unwrap();
    let mid = dir.path().join("partial.rbxm");
    let end = dir.path().join("partial.rbxl");
    fs::write(&mid, &bytes[..bytes.len() / 2]).unwrap();
    fs::write(&end, &bytes[..bytes.len() - 3]).unwrap();
    for path in [&mid, &end] {
        let output = Command::new(env!("CARGO_BIN_EXE_arbiter"))
            .arg("scan")
            .arg(path)
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty());
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(message.contains("binary .rbxl/.rbxm parse error"));
        if path == &end {
            assert!(message.contains("Wait for the save to finish and retry"));
        }
    }

    let mut server = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .arg("mcp")
        .current_dir(dir.path())
        .env("ARBITER_MCP_ROOT", dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut requests = server.stdin.take().unwrap();
    for (id, path) in [&good, &mid, &end, &good].into_iter().enumerate() {
        let request = json!({
            "jsonrpc": "2.0", "method": "tools/call", "id": id,
            "params": {"name": "scan_place", "arguments": {"path": path.file_name().unwrap().to_str().unwrap()}}
        });
        writeln!(requests, "{request}").unwrap();
    }
    drop(requests);
    let result = server.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(result.stderr.is_empty());
    let stdout = String::from_utf8(result.stdout).unwrap();
    let replies = stdout
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(replies.len(), 4);
    for (i, reply) in replies.iter().enumerate() {
        assert_eq!(reply["id"], i);
        let result = &reply["result"];
        if i == 1 || i == 2 {
            assert_eq!(result["isError"], true);
        } else {
            let report: Value =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(report["scripts_scanned"], 3);
        }
    }
    assert_eq!(replies[0]["result"], replies[3]["result"]);
}
