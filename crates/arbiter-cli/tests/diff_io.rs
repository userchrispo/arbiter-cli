use arbiter_dom::ProjectGraph;
use std::fs;
use std::path::Path;
use std::process::Command;

#[test]
fn selection_preserves_full_graph_metadata_and_skips_unselected_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("src/nested")).unwrap();
    fs::create_dir(root.join("Packages")).unwrap();
    // A plain folder: a Rojo project is mapped whole and narrowed afterwards.
    fs::write(root.join("arbiter.toml"), r#"sanitizers = ["validate"]"#).unwrap();
    for name in [
        "Packages/ignored.lua",
        "src/a.lua",
        "src/b.blink",
        "src/c.zap",
        "src/nested/d.server.luau",
        "src/nested/e.blink",
        "src/nested/f.zap",
        "src/nested/g.lua",
    ] {
        fs::write(root.join(name), "return 1").unwrap();
    }

    // Compare with the original behavior of loading the entire tree, then
    // retaining selected entries. In particular, script IDs must stay stable.
    let mut expected = ProjectGraph::load(root).unwrap();
    let keep = |p: &Path| p.starts_with(root.join("src/nested"));
    expected
        .scripts
        .retain(|s| keep(s.disk_path.as_ref().unwrap()));
    expected.blink_files.retain(|f| keep(&f.path));
    expected.zap_files.retain(|f| keep(&f.path));
    let selected = ProjectGraph::load_filtered(root, |relative| {
        assert!(!relative.starts_with("Packages"));
        if relative.starts_with("src/nested") {
            return true;
        }
        // A rejected source must not be opened after selection.
        fs::remove_file(root.join(relative)).unwrap();
        false
    })
    .unwrap();
    assert_eq!(selected, expected);
    assert_eq!(selected.scripts[0].id, "fs-2");
    assert_eq!(selected.blink_files.len(), 1);
    assert_eq!(selected.zap_files.len(), 1);
}

#[test]
fn empty_diff_still_observes_directory_traversal_limits() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for args in [
        vec!["init", "-q"],
        vec![
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--allow-empty",
            "-qm",
            "fixture",
        ],
    ] {
        let status = Command::new("git")
            .current_dir(root)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    }
    // No tracked or untracked files. An empty selection must not bypass
    // errors from walking the full tree, including deeply nested folders.
    fs::create_dir_all(root.join("d/".repeat(33))).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(root)
        .args(["scan", ".", "--diff", "HEAD", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("32 directory levels"));
}

#[test]
fn filtering_a_single_file_uses_its_name_and_preserves_parse_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("nested.lua");
    fs::write(&file, "return 1").unwrap();
    let mut expected = ProjectGraph::load(&file).unwrap();
    expected.scripts.clear();
    let result = ProjectGraph::load_filtered(&file, |name| {
        assert_eq!(name, Path::new("nested.lua"));
        false
    })
    .unwrap();
    assert_eq!(result, expected);

    let place = tmp.path().join("broken.rbxl");
    fs::write(&place, b"not a place").unwrap();
    assert!(matches!(
        ProjectGraph::load_filtered(&place, |_| false),
        // The header, not the extension, picks the decoder, and either one must fail.
        Err(arbiter_dom::DomError::Binary(_) | arbiter_dom::DomError::Xml(_))
    ));
}
