use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

const SKILL: &[u8] = include_bytes!("../../../skills/arbiter/SKILL.md");
const UI: &[u8] = include_bytes!("../../../skills/arbiter/agents/openai.yaml");

#[derive(clap::Subcommand)]
pub enum Skill {
    /// Print the review instructions without installing anything
    Show,
    /// Install in this directory only. Never overwrite a customized skill
    Install {
        /// Choose the app you use to review this project
        #[arg(value_enum)]
        client: Client,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Client {
    Codex,
    Cursor,
    Antigravity,
    #[value(alias = "claude")]
    ClaudeCode,
}

impl Skill {
    pub fn run(self) -> Result<ExitCode, String> {
        let mut out = io::stdout().lock();
        match self {
            Self::Show => out.write_all(SKILL),
            Self::Install { client } => {
                let base = Path::new(match client {
                    Client::Codex | Client::Antigravity => ".agents",
                    Client::Cursor => ".cursor",
                    Client::ClaudeCode => ".claude",
                });
                let parent = base.join("skills");
                let dest = parent.join("arbiter");
                let status = install(base, &parent, &dest)
                    .map_err(|e| format!("cannot install {}. {e}", dest.display()))?;
                writeln!(
                    out,
                    "{status} {}. Reopen the project and select the arbiter skill.",
                    dest.display()
                )
            }
        }
        .map_err(|e| format!("cannot write the result. {e}"))?;
        Ok(ExitCode::SUCCESS)
    }
}

// Check the component itself, including junctions on Windows.
fn plain(path: &Path) -> io::Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(io::Error::other(format!(
                "{} is a reparse point",
                path.display()
            )));
        }
    }
    if meta.is_symlink() {
        return Err(io::Error::other(format!(
            "{} is a symbolic link",
            path.display()
        )));
    }
    Ok(meta)
}

fn matches_file(path: &Path, expected: &[u8]) -> bool {
    plain(path).is_ok_and(|m| m.is_file() && m.len() == expected.len() as u64)
        && fs::read(path).is_ok_and(|bytes| bytes == expected)
}

fn existing(dir: &Path) -> io::Result<&'static str> {
    let agents = dir.join("agents");
    if plain(dir)?.is_dir()
        && fs::read_dir(dir)?.take(3).count() == 2
        && matches_file(&dir.join("SKILL.md"), SKILL)
        && plain(&agents).is_ok_and(|m| m.is_dir())
        && fs::read_dir(&agents)?.take(2).count() == 1
        && matches_file(&agents.join("openai.yaml"), UI)
    {
        return Ok("Already installed at");
    }
    Err(io::Error::other(
        "The destination differs. Review and move it aside before installing.",
    ))
}

fn install(base: &Path, parent: &Path, dest: &Path) -> io::Result<&'static str> {
    for dir in [base, parent] {
        match fs::create_dir(dir) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && plain(dir)?.is_dir() => (),
            Err(e) => return Err(e),
        }
    }
    match fs::symlink_metadata(dest) {
        Ok(_) => return existing(dest),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }

    // Stage outside the discovery directory. Publish both files in one rename.
    let stage = tempfile::tempdir_in(base)?;
    fs::create_dir(stage.path().join("agents"))?;
    fs::write(stage.path().join("agents/openai.yaml"), UI)?;
    fs::write(stage.path().join("SKILL.md"), SKILL)?;
    match fs::rename(stage.path(), dest) {
        Ok(()) => {
            let _ = stage.keep();
            Ok("Installed at")
        }
        Err(_) if fs::symlink_metadata(dest).is_ok() => existing(dest),
        Err(e) => Err(e),
    }
}
