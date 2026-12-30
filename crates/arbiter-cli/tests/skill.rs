use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const SKILL: &[u8] = include_bytes!("../../../skills/arbiter/SKILL.md");
const UI: &[u8] = include_bytes!("../../../skills/arbiter/agents/openai.yaml");

fn run(project: &Path, args: &[&str], code: i32) -> Output {
    let result = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(project)
        .arg("skill")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(code), "{result:?}");
    result
}

#[test]
fn show_is_read_only_and_install_is_scoped_and_repeatable() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("My Game 日本語");
    fs::create_dir(&project).unwrap();
    assert_eq!(run(&project, &["show"], 0).stdout, SKILL);
    run(&project, &["install", "unknown-client"], 2);
    assert_eq!(fs::read_dir(&project).unwrap().count(), 0);
    for (client, base) in [
        ("codex", ".agents"),
        ("cursor", ".cursor"),
        ("antigravity", ".agents"),
        ("claude-code", ".claude"),
    ] {
        let dest = project.join(base).join("skills/arbiter");
        for _ in 0..2 {
            run(&project, &["install", client], 0);
            assert_eq!(fs::read(dest.join("SKILL.md")).unwrap(), SKILL);
            assert_eq!(fs::read(dest.join("agents/openai.yaml")).unwrap(), UI);
        }
        assert_eq!(fs::read_dir(dest.parent().unwrap()).unwrap().count(), 1);
    }
    assert_eq!(fs::read_dir(&project).unwrap().count(), 3);
}

#[test]
fn leaves_custom_and_incomplete_skills_untouched() {
    let project = tempfile::tempdir().unwrap();
    let folder = project.path().join(".agents/skills/arbiter");
    fs::create_dir_all(&folder).unwrap();
    let custom = folder.join("SKILL.md");
    fs::write(&custom, b"custom instructions").unwrap();
    let failure = run(project.path(), &["install", "codex"], 2);
    assert!(!failure.stderr.is_empty());
    assert_eq!(fs::read(&custom).unwrap(), b"custom instructions");
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
    fs::write(&custom, SKILL).unwrap();
    run(project.path(), &["install", "codex"], 2);
    assert!(!folder.join("agents").exists());
}

#[cfg(unix)]
#[test]
fn refuses_links_at_each_component() {
    use std::os::unix::fs::symlink;
    let target = tempfile::tempdir().unwrap();
    for component in [".agents", ".agents/skills", ".agents/skills/arbiter"] {
        let project = tempfile::tempdir().unwrap();
        let link = project.path().join(component);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(target.path(), &link).unwrap();
        run(project.path(), &["install", "codex"], 2);
        assert!(fs::symlink_metadata(link).unwrap().is_symlink());
        assert_eq!(fs::read_dir(target.path()).unwrap().count(), 0);
    }
}

#[test]
fn concurrent_installers_publish_one_complete_copy_and_reject_extras() {
    let project = tempfile::tempdir().unwrap();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| run(project.path(), &["install", "codex"], 0));
        }
    });
    let base = project.path().join(".agents");
    assert_eq!(fs::read_dir(&base).unwrap().count(), 1);
    let dest = base.join("skills/arbiter");
    assert_eq!(fs::read(dest.join("SKILL.md")).unwrap(), SKILL);
    assert_eq!(fs::read(dest.join("agents/openai.yaml")).unwrap(), UI);
    fs::write(dest.join("notes.md"), "local changes").unwrap();
    run(project.path(), &["install", "codex"], 2);
    assert_eq!(fs::read(dest.join("notes.md")).unwrap(), b"local changes");
}
