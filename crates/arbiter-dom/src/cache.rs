//! On-disk cache for work that repeats across `arbiter` commands.
//!
//! Entries are keyed by a BLAKE3 hash of everything they depend on, always including
//! the running executable's own bytes, so a rebuilt or upgraded Arbiter never reads an
//! entry an older build wrote. Writes are atomic (temp file + rename) and best-effort:
//! a cache that can't be read or written only costs time, never correctness.
//!
//! The cache lives in `ARBITER_CACHE_DIR`, else `$XDG_CACHE_HOME/arbiter`, else
//! `~/.cache/arbiter` (`%LOCALAPPDATA%\arbiter` on Windows). `ARBITER_NO_CACHE=1`
//! turns it off.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Oldest entries are removed once the cache holds more than this many files.
const MAX_ENTRIES: usize = 256;

#[derive(Debug, Clone)]
pub struct Cache {
    dir: PathBuf,
}

impl Cache {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Cache { dir: dir.into() }
    }

    /// The default cache, or `None` when `ARBITER_NO_CACHE` is set or no cache
    /// directory can be determined.
    pub fn from_env() -> Option<Self> {
        if std::env::var_os("ARBITER_NO_CACHE").is_some_and(|v| !v.is_empty() && v != "0") {
            return None;
        }
        default_cache_dir().map(Cache::new)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn entry_path(&self, kind: &str, key: &str) -> PathBuf {
        self.dir.join(format!("{kind}-{key}.json"))
    }

    pub fn get(&self, kind: &str, key: &str) -> Option<Vec<u8>> {
        fs::read(self.entry_path(kind, key)).ok()
    }

    pub fn put(&self, kind: &str, key: &str, bytes: &[u8]) {
        if create_private_dir(&self.dir).is_err() {
            return;
        }
        let final_path = self.entry_path(kind, key);
        let tmp = self
            .dir
            .join(format!(".{kind}-{key}.{}.tmp", std::process::id()));
        let written =
            fs::File::create(&tmp).and_then(|mut f| f.write_all(bytes).and_then(|_| f.sync_all()));
        if written.is_err() || fs::rename(&tmp, &final_path).is_err() {
            let _ = fs::remove_file(&tmp);
            return;
        }
        self.prune();
    }

    /// Keeps the cache bounded: drops the least recently written entries.
    fn prune(&self) {
        let Ok(read) = fs::read_dir(&self.dir) else {
            return;
        };
        let mut entries: Vec<(std::time::SystemTime, PathBuf)> = read
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
            .collect();
        if entries.len() <= MAX_ENTRIES {
            return;
        }
        entries.sort();
        let excess = entries.len() - MAX_ENTRIES;
        for (_, path) in entries.into_iter().take(excess) {
            let _ = fs::remove_file(path);
        }
    }
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

pub fn default_cache_dir() -> Option<PathBuf> {
    let non_empty = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    if let Some(d) = non_empty("ARBITER_CACHE_DIR") {
        return Some(PathBuf::from(d));
    }
    if cfg!(windows) {
        return non_empty("LOCALAPPDATA").map(|d| PathBuf::from(d).join("arbiter"));
    }
    if let Some(d) = non_empty("XDG_CACHE_HOME") {
        return Some(PathBuf::from(d).join("arbiter"));
    }
    non_empty("HOME").map(|h| PathBuf::from(h).join(".cache").join("arbiter"))
}

/// Hash of the running executable, so entries never outlive the build that wrote them.
/// `None` when the executable can't be read; callers then skip the cache.
pub fn build_id() -> Option<&'static str> {
    static ID: OnceLock<Option<String>> = OnceLock::new();
    ID.get_or_init(|| {
        let exe = std::env::current_exe().ok()?;
        let bytes = fs::read(exe).ok()?;
        Some(blake3::hash(&bytes).to_hex().to_string())
    })
    .as_deref()
}

/// Cache key over `parts` and the current build. `None` disables caching.
pub fn key(parts: &[&[u8]]) -> Option<String> {
    let build = build_id()?;
    let mut h = blake3::Hasher::new();
    h.update(build.as_bytes());
    for part in parts {
        // Length-prefix each part so ("ab","c") and ("a","bc") differ.
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    }
    Some(h.finalize().to_hex()[..32].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_round_trip_and_stay_bounded() {
        let dir = std::env::temp_dir().join(format!("arbiter_cache_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cache = Cache::new(&dir);
        let k = key(&[b"a", b"bc"]).expect("test binary is readable");
        assert_ne!(Some(k.clone()), key(&[b"ab", b"c"]));
        assert_eq!(cache.get("t", &k), None);
        cache.put("t", &k, b"hello");
        assert_eq!(cache.get("t", &k).as_deref(), Some(&b"hello"[..]));
        for i in 0..(MAX_ENTRIES + 5) {
            cache.put("t", &format!("{i}"), b"x");
        }
        let count = fs::read_dir(&dir).unwrap().count();
        assert!(count <= MAX_ENTRIES, "{count} entries kept");
        let _ = fs::remove_dir_all(&dir);
    }
}
