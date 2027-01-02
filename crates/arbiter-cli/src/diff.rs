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

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Full,
    ChangedFiles,
    ConfigChanged,
}

/// Files changed since `base` (committed, staged, unstaged and untracked), relative
/// to the directory Git ran in, and that directory.
fn changed(target: &Path, base: &str) -> Result<(PathBuf, HashSet<PathBuf>), String> {
    let root = if target.is_dir() {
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
    let paths = tracked
        .split_terminator('\0')
        .chain(untracked.split_terminator('\0'))
        .map(PathBuf::from)
        .collect();
    Ok((root.to_path_buf(), paths))
}

/// Loads only the changed sources (for per-file commands such as `optimize`).
pub fn load(target: &Path, base: &str) -> Result<(ProjectGraph, Scope), String> {
    let (_, paths) = changed(target, base)?;
    // Both Git commands return paths relative to the directory passed to Git.
    // Keep selection inside the normal loader so traversal rules still apply.
    if paths.contains(Path::new("arbiter.toml")) {
        eprintln!("arbiter.toml changed, scanning the entire target");
        return ProjectGraph::load(target)
            .map(|graph| (graph, Scope::ConfigChanged))
            .map_err(|e| e.to_string());
    }
    ProjectGraph::load_filtered(target, |relative| paths.contains(relative))
        .map(|graph| (graph, Scope::ChangedFiles))
        .map_err(|e| e.to_string())
}
