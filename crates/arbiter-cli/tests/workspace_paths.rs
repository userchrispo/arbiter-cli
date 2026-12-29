use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn findings(cwd: &Path, target: &Path) -> Vec<String> {
    let result = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(cwd)
        .args(["scan", "--format", "json"])
        .arg(target)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    let mut rules: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap().to_owned())
        .collect();
    rules.sort();
    rules
}

#[test]
fn workspace_is_a_directory_hint_not_a_filename_fragment() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("workspace")
        .join("project");
    for file in [
        "WorkspaceDebug.server.luau",
        "MyWorkspace/Test.server.lua",
        "WoRkSpAcE/Foo.server.lua",
        "WoRkSpAcE/Ignore.client.luau",
    ] {
        let path = root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "print('test')").unwrap();
    }
    let name = Path::new("WorkspaceDebug.server.luau");
    // Ambiguous absolute path outside a marked project retains the real folder.
    assert_eq!(findings(&root, &root.join(name)), ["ARB-016"]);
    for marker in [".git", "default.project.json"] {
        let marker = root.join(marker);
        fs::write(&marker, "{}").unwrap();
        for path in [name, Path::new("MyWorkspace/Test.server.lua")] {
            assert!(findings(&root, path).is_empty());
            assert!(findings(&root, &root.join(path)).is_empty());
        }
        let folder = root.join("WoRkSpAcE");
        let script = folder.join("Foo.server.lua");
        assert_eq!(findings(&root, &script), ["ARB-016"]);
        assert_eq!(findings(&root, &root), ["ARB-016"]);
        assert_eq!(findings(&root, &folder), ["ARB-016"]);
        fs::remove_file(marker).unwrap();
    }
}

#[test]
fn nested_project_markers_and_replication_hints_do_not_hide_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("Workspace")
        .join("game");
    let workspace = root.join("Workspace");
    let source = workspace.join("ReplicatedStorage").join("Foo.server.luau");
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    fs::create_dir(root.join(".git")).unwrap();
    fs::create_dir(workspace.join(".git")).unwrap();
    fs::write(&source, "print('x-api-key')").unwrap();
    for (cwd, target) in [
        (&root, root.as_path()),
        (&root, source.as_path()),
        (&workspace, source.as_path()),
        (&workspace, workspace.as_path()),
        (&workspace, Path::new(".")),
        (&workspace, Path::new("ReplicatedStorage/Foo.server.luau")),
    ] {
        assert_eq!(findings(cwd, target), ["ARB-010", "ARB-016"]);
    }
}

#[cfg(unix)]
#[test]
fn ambiguous_hints_remain_visible_without_dereferencing_markers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("Workspace/game");
    let script = root.join("Test.server.lua");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(&script, "print('test')").unwrap();
    std::os::unix::fs::symlink(&script, root.join(".git")).unwrap();
    assert_eq!(findings(&root, &script), ["ARB-016"]);
    fs::write(root.join("default.project.json"), "{}").unwrap();
    assert!(findings(&root, &script).is_empty());
    assert_eq!(
        findings(&root, &root.join("src/../Test.server.lua")),
        ["ARB-016"]
    );

    let shared = root.join("Workspace/shared/Test.server.luau");
    fs::create_dir_all(shared.parent().unwrap()).unwrap();
    fs::write(&shared, "print('x-api-key')").unwrap();
    assert_eq!(findings(&root, &shared), ["ARB-010", "ARB-016"]);
}
