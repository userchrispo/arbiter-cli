use arbiter_dom::ProjectGraph;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run git {} in {}: {e}", args[0], dir.display()))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|_| "Git returned a non-UTF-8 path".to_owned())
}

pub fn select(graph: &mut ProjectGraph, target: &Path, base: &str) -> Result<(), String> {
    let directory = target.is_dir();
    let root = if directory {
        target
    } else {
        target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    };
    let commit = git(
        root,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{base}^{{commit}}"),
        ],
    )
    .map_err(|e| format!("cannot resolve diff base {base:?}: {e}"))?;
    let tracked = git(
        root,
        &[
            "diff",
            "--relative",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--name-only",
            "-z",
            commit.trim(),
            "--",
            ".",
        ],
    )?;
    let untracked = git(
        root,
        &[
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            ".",
        ],
    )?;
    let paths: HashSet<PathBuf> = tracked
        .split_terminator('\0')
        .chain(untracked.split_terminator('\0'))
        .map(|name| root.join(name))
        .collect();

    // Configuration changes affect every script. A place is one Git artifact
    // even though it contains multiple scripts with virtual instance paths.
    if paths.contains(&root.join("arbiter.toml")) {
        eprintln!("arbiter.toml changed, scanning the entire target");
        return Ok(());
    }
    if directory {
        graph
            .scripts
            .retain(|s| s.disk_path.as_ref().is_some_and(|p| paths.contains(p)));
        graph.blink_files.retain(|f| paths.contains(&f.path));
        graph.zap_files.retain(|f| paths.contains(&f.path));
    } else if !paths.contains(&root.join(target.file_name().ok_or("missing file name")?)) {
        graph.scripts.clear();
        graph.remotes.clear();
    }
    Ok(())
}
