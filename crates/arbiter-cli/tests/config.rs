use std::{fs, path::Path, process::Command};

// A configured sanitizer vouches for the values passed to it, so it checks `qty`.
const SCRIPT: &str = "Shop.OnServerEvent:Connect(function(player, qty)
    if Verify(qty) then
        player.Coins.Value += qty * 2
    end
end)";

fn scan(dir: &Path, target: &str, code: i32) {
    let output = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(dir)
        .args(["scan", target, "--fail-on", "high", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    if code == 2 {
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(message.contains("arbiter.toml") && !message.contains("PRIVATE"));
        assert!(output.stdout.is_empty());
    } else {
        assert_eq!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains("ARB-001"),
            code == 1
        );
    }
}

#[test]
fn absent_config_and_supported_toml_have_distinct_results() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::write(dir.join("Shop.server.luau"), SCRIPT).unwrap();
    scan(dir, ".", 1);
    for config in [
        "sanitizers = [\"Verify\"] # reviewed\nconservation = ['coins, gems']",
        "custom_sanitizers = [\n 'Verify', 'Shop.Check', 'Helpers.Cash:Validate',\n]\nconservation_invariants = []",
    ] {
        fs::write(dir.join("arbiter.toml"), config).unwrap();
        scan(dir, ".", 0);
        scan(dir, "Shop.server.luau", 0);
    }
}

#[test]
fn malformed_config_never_silently_suppresses_a_finding() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::write(dir.join("Shop.server.luau"), SCRIPT).unwrap();
    let cfg = dir.join("arbiter.toml");
    for bad in [
        "sanitizers = Verify",
        "sanitizers = ['function']",
        "sanitizers = ['Shop.end']",
        "sanitizers = [\"Verify\"",
        "sanitizers = [\"Verify\", 7]",
        "sanitizers = [\"Verify\"]\ncustom_sanitizers = []",
        "sanitizers = [\"Verify\"]\nPRIVATE = true",
        "sanitizers = ['']",
        "sanitizers = ['Verify(', 'A::B']",
        "sanitizers = ['A..B']",
        "sanitizers = ['123']",
        &format!("sanitizers = [{}]", "'Verify',".repeat(257)),
        &format!("#{}", "x".repeat(65536)),
    ] {
        fs::write(&cfg, bad).unwrap();
        scan(dir, ".", 2);
    }
    fs::write(&cfg, [0xff]).unwrap();
    scan(dir, "Shop.server.luau", 2);
    fs::remove_file(&cfg).unwrap();
    fs::create_dir(&cfg).unwrap();
    scan(dir, ".", 2);
    #[cfg(unix)]
    {
        fs::remove_dir(&cfg).unwrap();
        fs::write(dir.join("other"), "sanitizers = ['Verify']").unwrap();
        std::os::unix::fs::symlink("other", &cfg).unwrap();
        scan(dir, ".", 2);
    }
}
