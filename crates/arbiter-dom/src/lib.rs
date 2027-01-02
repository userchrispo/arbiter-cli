use rbx_dom_weak::types::{Enum, Variant};
use rbx_dom_weak::{InstanceBuilder, WeakDom};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use thiserror::Error;
use walkdir::WalkDir;

pub mod cache;
mod rojo;

pub use cache::Cache;

#[derive(Debug, Error)]
pub enum DomError {
    #[error("directory traversal failed: {0}")]
    Walk(#[from] walkdir::Error),
    #[error("incomplete scan of {0}: exceeded {1}")]
    Limit(PathBuf, &'static str),
    #[error("invalid configuration {0:?}: {1}")]
    Config(PathBuf, String),
    #[error("cannot read {0}: {1}")]
    Read(PathBuf, #[source] std::io::Error),
    #[error("path does not exist: {0}")]
    NotFound(PathBuf),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("binary .rbxl/.rbxm parse error: {0}")]
    Binary(String),
    #[error("xml .rbxlx/.rbxmx parse error: {0}")]
    Xml(String),
    #[error("Rojo project error: {0}")]
    Project(String),
    #[error("unsupported file format: {0}")]
    Unsupported(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecContext {
    Server,
    Client,
    Module,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScriptUnit {
    pub id: String,
    pub name: String,
    pub roblox_path: String,
    pub disk_path: Option<PathBuf>,
    pub exec_context: ExecContext,
    pub source: String,
    pub top_service: String,
    pub disabled: bool,
    pub is_in_workspace: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteNode {
    pub name: String,
    pub class_name: String,
    pub roblox_path: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlinkFile {
    pub path: PathBuf,
    pub source: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ArbiterConfig {
    #[serde(default)]
    pub sanitizers: Vec<String>,
    #[serde(default)]
    pub conservation_invariants: Vec<String>,
    /// Largest legitimate quantity a remote accepts. When set, generated ARB-001 guards
    /// enforce `x <= max_quantity`; otherwise they only reject NaN, infinities,
    /// non-positive and fractional values.
    #[serde(default)]
    pub max_quantity: Option<u64>,
    /// Longest client string generated ARB-002 guards accept (default
    /// [`DEFAULT_MAX_STRING_LENGTH`]).
    #[serde(default)]
    pub max_string_length: Option<u64>,
}

/// String length cap used by generated ARB-002 guards when `arbiter.toml` sets none.
pub const DEFAULT_MAX_STRING_LENGTH: u64 = 100;

impl ArbiterConfig {
    pub fn max_string_length(&self) -> u64 {
        self.max_string_length.unwrap_or(DEFAULT_MAX_STRING_LENGTH)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectGraph {
    pub target_name: String,
    pub source_format: String,
    pub scripts: Vec<ScriptUnit>,
    pub remotes: Vec<RemoteNode>,
    pub blink_files: Vec<BlinkFile>,
    #[serde(default)]
    pub zap_files: Vec<BlinkFile>,
    #[serde(default)]
    pub server_authority: bool,
    #[serde(default)]
    pub config: ArbiterConfig,
}

mod config;
pub use config::{load_arbiter_config, try_load_arbiter_config};

impl ProjectGraph {
    /// Loads a place file, Rojo project, folder or single script without a cache.
    pub fn load(path: &Path) -> Result<Self, DomError> {
        Self::load_cached(path, None)
    }

    /// Loads `path` and keeps only the sources `include` selects, by path relative to
    /// the target directory (for a single file, its file name). Places are decoded as a
    /// unit, so metadata and parse errors are kept even when the place is excluded.
    /// A plain folder never opens excluded files; a Rojo project is mapped whole and
    /// then narrowed, so instance paths match a full load exactly.
    pub fn load_filtered(path: &Path, include: impl Fn(&Path) -> bool) -> Result<Self, DomError> {
        if !path.exists() {
            return Err(DomError::NotFound(path.to_path_buf()));
        }
        // A plain folder skips reading unchanged sources altogether.
        if path.is_dir() && rojo_manifest(path).is_none() {
            return walk_directory(path, true, &include);
        }
        let mut graph = Self::load(path)?;
        if !path.is_dir() {
            if !include(path.file_name().map(Path::new).unwrap_or(path)) {
                graph.scripts.clear();
                graph.remotes.clear();
            }
            return Ok(graph);
        }
        // A Rojo project maps files to instances as a whole, then keeps the selection.
        let keep = |p: &Path| include(p.strip_prefix(path).unwrap_or(p));
        graph
            .scripts
            .retain(|s| s.disk_path.as_deref().is_some_and(&keep));
        graph.blink_files.retain(|f| keep(&f.path));
        graph.zap_files.retain(|f| keep(&f.path));
        Ok(graph)
    }

    /// Like [`ProjectGraph::load`], reusing the scripts and remotes extracted from a
    /// place or model file when `cache` already holds them for the file's exact bytes.
    pub fn load_cached(path: &Path, cache: Option<&Cache>) -> Result<Self, DomError> {
        if !path.exists() {
            return Err(DomError::NotFound(path.to_path_buf()));
        }
        if path.is_dir() {
            return load_directory(path, cache);
        }
        let is_project_file = path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.to_ascii_lowercase().ends_with(".project.json"));
        if is_project_file {
            let root = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            return load_rojo_project(root, path, cache);
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            // Studio happily saves either format under either name, so trust
            // the file's own header over its extension.
            "rbxl" | "rbxm" | "rbxlx" | "rbxmx" => load_place(path, cache),
            "luau" | "lua" => load_single_script(path),
            _ => Err(DomError::Unsupported(path.to_path_buf())),
        }
    }
}

// A complete binary place ends with an END chunk, never a physical EOF
// during decoding. rbx_binary 3.0.1 uses take(n).read_to_end() for chunk
// bodies and assumes it received n bytes. Turn an interrupted save into a
// read error before a short chunk reaches the decoder.
struct BinaryInput<R>(R);

impl<R: Read> Read for BinaryInput<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buf) {
            Ok(0) if !buf.is_empty() => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete binary place or model. Wait for the save to finish and retry",
            )),
            result => result,
        }
    }
}

fn load_place(path: &Path, cache: Option<&Cache>) -> Result<ProjectGraph, DomError> {
    let (dom, binary) = load_model_dom(path, cache)?;
    let default_name = if binary { "place.rbxl" } else { "place.rbxlx" };
    let mut graph = extract_dom_graph(
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(default_name)
            .to_string(),
        if binary {
            "rbx_binary 3.0.1".to_string()
        } else {
            "rbx_xml 3.0.1".to_string()
        },
        &dom,
        &HashMap::new(),
    );
    graph.config = try_load_arbiter_config(path)?;
    Ok(graph)
}

/// Script classes whose source Arbiter reads.
const SCRIPT_CLASSES: &[&str] = &["Script", "LocalScript", "ModuleScript"];
/// Instances a client can trigger directly.
const SURFACE_CLASSES: &[&str] = &[
    "RemoteEvent",
    "RemoteFunction",
    "UnreliableRemoteEvent",
    "ProximityPrompt",
    "ClickDetector",
    "DragDetector",
];

/// The part of a DOM that [`extract_dom_graph`] reads: scripts, client-triggerable
/// instances, Workspace, and the ancestors of all three (names and classes only).
/// Place and model files are cached in this form, and loaded through it either way so
/// cached and fresh loads give the same graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PrunedNode {
    class: String,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run_context: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authority_mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    children: Vec<PrunedNode>,
}

fn prune(dom: &WeakDom, referent: rbx_dom_weak::types::Ref) -> Option<PrunedNode> {
    let inst = dom.get_by_ref(referent)?;
    let children: Vec<PrunedNode> = inst
        .children()
        .iter()
        .filter_map(|&c| prune(dom, c))
        .collect();
    let class = inst.class.as_str();
    let is_script = SCRIPT_CLASSES.contains(&class);
    let tracked = is_script || SURFACE_CLASSES.contains(&class) || class == "Workspace";
    if !tracked && children.is_empty() {
        return None;
    }
    let enum_prop = |name: &str| match inst.properties.get(&name.into()) {
        Some(Variant::Enum(e)) => Some(e.to_u32()),
        _ => None,
    };
    Some(PrunedNode {
        class: class.to_string(),
        name: inst.name.clone(),
        source: is_script.then(|| match inst.properties.get(&"Source".into()) {
            Some(Variant::String(s)) => s.clone(),
            Some(Variant::BinaryString(b)) => String::from_utf8_lossy(b.as_ref()).into_owned(),
            _ => String::new(),
        }),
        disabled: match inst.properties.get(&"Disabled".into()) {
            Some(Variant::Bool(b)) if is_script => Some(*b),
            _ => None,
        },
        run_context: enum_prop("RunContext").filter(|_| is_script),
        authority_mode: enum_prop("AuthorityMode").filter(|_| class == "Workspace"),
        children,
    })
}

fn unprune(node: &PrunedNode) -> InstanceBuilder {
    let mut b = InstanceBuilder::new(node.class.as_str()).with_name(node.name.as_str());
    if let Some(src) = &node.source {
        b = b.with_property("Source", src.clone());
    }
    if let Some(d) = node.disabled {
        b = b.with_property("Disabled", d);
    }
    if let Some(rc) = node.run_context {
        b = b.with_property("RunContext", Variant::Enum(Enum::from_u32(rc)));
    }
    if let Some(am) = node.authority_mode {
        b = b.with_property("AuthorityMode", Variant::Enum(Enum::from_u32(am)));
    }
    b.with_children(node.children.iter().map(unprune))
}

/// Reads a place or model file into a pruned DOM (see [`PrunedNode`]), from `cache`
/// when it holds an entry for these exact bytes. Returns whether the file is binary.
pub(crate) fn load_model_dom(
    path: &Path,
    cache: Option<&Cache>,
) -> Result<(WeakDom, bool), DomError> {
    let bytes = fs::read(path)?;
    let binary = bytes.starts_with(b"<roblox!");
    let key = cache.and_then(|_| cache::key(&[b"pruned-dom-v1", &bytes]));
    let cached = cache
        .zip(key.as_deref())
        .and_then(|(c, k)| c.get("dom", k))
        .and_then(|raw| serde_json::from_slice::<Vec<PrunedNode>>(&raw).ok());
    let tops = match cached {
        Some(tops) => tops,
        None => {
            let full = if binary {
                rbx_binary::from_reader(BinaryInput(bytes.as_slice()))
                    .map_err(|e| DomError::Binary(e.to_string()))?
            } else {
                rbx_xml::from_reader_default(bytes.as_slice())
                    .map_err(|e| DomError::Xml(e.to_string()))?
            };
            drop(bytes);
            let tops: Vec<PrunedNode> = full
                .root()
                .children()
                .iter()
                .filter_map(|&c| prune(&full, c))
                .collect();
            if let (Some(c), Some(k)) = (cache, key.as_deref()) {
                if let Ok(raw) = serde_json::to_vec(&tops) {
                    c.put("dom", k, &raw);
                }
            }
            tops
        }
    };
    let mut dom = WeakDom::new(InstanceBuilder::new("DataModel"));
    let root = dom.root_ref();
    for top in &tops {
        dom.insert(root, unprune(top));
    }
    Ok((dom, binary))
}

/// Decodes a place or model file with every instance and property kept.
pub(crate) fn load_full_model_dom(path: &Path) -> Result<WeakDom, DomError> {
    let bytes = fs::read(path)?;
    if bytes.starts_with(b"<roblox!") {
        rbx_binary::from_reader(BinaryInput(bytes.as_slice()))
            .map_err(|e| DomError::Binary(e.to_string()))
    } else {
        rbx_xml::from_reader_default(bytes.as_slice()).map_err(|e| DomError::Xml(e.to_string()))
    }
}

/// The whole instance tree of a place file or Rojo project, with every property, for
/// running the game (`arbiter-runtime`). Unlike [`ProjectGraph::load`] nothing is
/// pruned and nothing is cached. Plain folders and single scripts have no instance
/// tree beyond their scripts, so they return `Ok(None)`; build one from the
/// [`ProjectGraph`] instead.
pub fn load_full_dom(path: &Path) -> Result<Option<WeakDom>, DomError> {
    if !path.exists() {
        return Err(DomError::NotFound(path.to_path_buf()));
    }
    let project_file = if path.is_dir() {
        let f = path.join("default.project.json");
        if !f.is_file() {
            return Ok(None);
        }
        f
    } else {
        path.to_path_buf()
    };
    let is_project_file = project_file
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".project.json"));
    if is_project_file {
        return rojo::build_with(&project_file, None, true).map(|b| Some(b.dom));
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "rbxl" | "rbxm" | "rbxlx" | "rbxmx" => load_full_model_dom(path).map(Some),
        _ => Ok(None),
    }
}

/// Whether code under this instance can only ever run on a client: a LocalScript, a
/// Script whose RunContext is Client, or `StarterPlayer/StarterPlayerScripts` (copied into
/// each player's PlayerScripts, which the server never runs). ModuleScripts below such an
/// instance are client code even though their class says nothing about where they run.
fn is_client_container(inst: &rbx_dom_weak::Instance, ancestry: &[String]) -> bool {
    match inst.class.as_str() {
        "LocalScript" => true,
        "Script" => matches!(
            inst.properties.get(&"RunContext".into()),
            Some(Variant::Enum(e)) if e.to_u32() == 2
        ),
        _ => {
            ancestry.len() == 2
                && ancestry[0] == "StarterPlayer"
                && ancestry[1] == "StarterPlayerScripts"
        }
    }
}

/// Collects scripts and client-triggerable instances from a DOM. `disk_paths` maps
/// scripts built from files (Rojo projects) to those files; their ids start `fs-`.
fn extract_dom_graph(
    target_name: String,
    source_format: String,
    dom: &WeakDom,
    disk_paths: &HashMap<rbx_dom_weak::types::Ref, PathBuf>,
) -> ProjectGraph {
    struct Walk<'a> {
        dom: &'a WeakDom,
        disk_paths: &'a HashMap<rbx_dom_weak::types::Ref, PathBuf>,
        ancestry: Vec<String>,
        scripts: Vec<ScriptUnit>,
        remotes: Vec<RemoteNode>,
        server_authority: bool,
    }

    fn walk(w: &mut Walk, referent: rbx_dom_weak::types::Ref, client_only: bool) {
        let Some(inst) = w.dom.get_by_ref(referent) else {
            return;
        };
        let is_root = referent == w.dom.root_ref();
        if !is_root {
            w.ancestry.push(inst.name.clone());
        }

        let roblox_path = w.ancestry.join("/");
        let top_service = w
            .ancestry
            .first()
            .cloned()
            .unwrap_or_else(|| "DataModel".into());
        let is_in_workspace = top_service.eq_ignore_ascii_case("Workspace");

        if inst.class.as_str() == "Workspace" {
            if let Some(Variant::Enum(e)) = inst.properties.get(&"AuthorityMode".into()) {
                // Enum.AuthorityMode.Server == 1
                if e.to_u32() == 1 {
                    w.server_authority = true;
                }
            }
        }

        match inst.class.as_str() {
            "Script" | "LocalScript" | "ModuleScript" => {
                let source = match inst.properties.get(&"Source".into()) {
                    Some(Variant::String(s)) => s.clone(),
                    Some(Variant::BinaryString(b)) => {
                        String::from_utf8_lossy(b.as_ref()).into_owned()
                    }
                    _ => String::new(),
                };
                let run_context_enum = match inst.properties.get(&"RunContext".into()) {
                    Some(Variant::Enum(e)) => Some(e.to_u32()),
                    _ => None,
                };
                // A Plugin-context Script runs only as a Studio plugin, never in a
                // live server or client.
                let disabled = run_context_enum == Some(3)
                    || match inst.properties.get(&"Disabled".into()) {
                        Some(Variant::Bool(b)) => *b,
                        _ => false,
                    };
                let exec_context = match inst.class.as_str() {
                    "LocalScript" => ExecContext::Client,
                    "ModuleScript" if client_only => ExecContext::Client,
                    "ModuleScript" => ExecContext::Module,
                    "Script" => match run_context_enum {
                        Some(2) => ExecContext::Client,
                        _ => ExecContext::Server,
                    },
                    _ => ExecContext::Module,
                };
                let disk_path = w.disk_paths.get(&referent).cloned();
                let prefix = if disk_path.is_some() { "fs" } else { "dom" };
                w.scripts.push(ScriptUnit {
                    id: format!("{prefix}-{}", w.scripts.len() + 1),
                    name: inst.name.clone(),
                    roblox_path: roblox_path.clone(),
                    disk_path,
                    exec_context,
                    source,
                    top_service: top_service.clone(),
                    disabled,
                    is_in_workspace,
                });
            }
            "RemoteEvent"
            | "RemoteFunction"
            | "UnreliableRemoteEvent"
            | "ProximityPrompt"
            | "ClickDetector"
            | "DragDetector" => {
                w.remotes.push(RemoteNode {
                    name: inst.name.clone(),
                    class_name: inst.class.to_string(),
                    roblox_path: roblox_path.clone(),
                });
            }
            _ => {}
        }

        let child_client_only = client_only || is_client_container(inst, &w.ancestry);
        for &child in inst.children() {
            walk(w, child, child_client_only);
        }

        if !is_root {
            w.ancestry.pop();
        }
    }

    let mut w = Walk {
        dom,
        disk_paths,
        ancestry: Vec::new(),
        scripts: Vec::new(),
        remotes: Vec::new(),
        server_authority: false,
    };
    walk(&mut w, dom.root_ref(), false);

    ProjectGraph {
        target_name,
        source_format,
        scripts: w.scripts,
        remotes: w.remotes,
        blink_files: Vec::new(),
        zap_files: Vec::new(),
        server_authority: w.server_authority,
        config: ArbiterConfig::default(),
    }
}

fn read_source_lossy(path: &Path) -> Result<String, DomError> {
    let bytes = fs::read(path).map_err(|e| DomError::Read(path.to_owned(), e))?;
    match String::from_utf8(bytes) {
        Ok(s) => Ok(s),
        Err(err) => Ok(String::from_utf8_lossy(err.as_bytes()).into_owned()),
    }
}

fn load_single_script(path: &Path) -> Result<ProjectGraph, DomError> {
    let source = read_source_lossy(path)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("script.luau")
        .to_string();
    // Infer from the project-relative location only: absolute ancestors such as
    // `~/workspace/` or `/srv/server/` say nothing about where the script runs in Roblox.
    let rel = project_relative(path);
    let exec_context = infer_context_from_filename(&name, &rel);
    let is_in_workspace = single_script_workspace(path);
    let top_service = infer_service_from_path(&rel, exec_context, is_in_workspace);
    let script = ScriptUnit {
        id: "fs-1".to_string(),
        name: name.clone(),
        roblox_path: format!("{}/{}", top_service, name),
        disk_path: Some(path.to_path_buf()),
        exec_context,
        source,
        top_service: top_service.clone(),
        disabled: false,
        is_in_workspace,
    };
    Ok(ProjectGraph {
        target_name: name,
        source_format: "Luau source".to_string(),
        scripts: vec![script],
        remotes: Vec::new(),
        blink_files: Vec::new(),
        zap_files: Vec::new(),
        server_authority: false,
        config: try_load_arbiter_config(path)?,
    })
}

/// `default.project.json` in `root` with a `tree`, i.e. one Rojo can build. A file
/// without one (a placeholder or a marker) leaves the folder a plain source folder.
fn rojo_manifest(root: &Path) -> Option<PathBuf> {
    let file = root.join("default.project.json");
    let raw = fs::read(&file).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    value
        .get("tree")
        .is_some_and(|t| t.is_object())
        .then_some(file)
}

fn load_directory(root: &Path, cache: Option<&Cache>) -> Result<ProjectGraph, DomError> {
    if let Some(project_file) = rojo_manifest(root) {
        return load_rojo_project(root, &project_file, cache);
    }
    walk_directory(root, true, &|_| true)
}

/// Loads the scripts a Rojo project maps, at the instance paths Rojo gives them, plus
/// every `.blink` / `.zap` IDL file under `root` (those are compiled, not synced).
fn load_rojo_project(
    root: &Path,
    project_file: &Path,
    cache: Option<&Cache>,
) -> Result<ProjectGraph, DomError> {
    let build = rojo::build(project_file, cache)?;
    for warning in &build.warnings {
        eprintln!("[arbiter-dom] warning: {warning}");
    }
    let idl = walk_directory(root, false, &|_| true)?;
    let file_name = project_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("default.project.json");
    let mut graph = extract_dom_graph(
        idl.target_name,
        format!("Rojo project ({file_name})"),
        &build.dom,
        &build.disk_paths,
    );
    graph.blink_files = idl.blink_files;
    graph.zap_files = idl.zap_files;
    graph.config = idl.config;
    Ok(graph)
}

/// Walks `root` for Luau sources (when `scripts`) and Blink/Zap IDL files, inferring
/// where each script runs from its file name and folders.
/// `include` selects sources by path relative to `root`. Excluded files still count
/// toward the limits and script ids, but are never opened.
fn walk_directory(
    root: &Path,
    collect_scripts: bool,
    include: &dyn Fn(&Path) -> bool,
) -> Result<ProjectGraph, DomError> {
    let root_workspace = workspace_folder(root)
        || (root == Path::new(".") && std::env::current_dir().is_ok_and(|p| workspace_folder(&p)));
    let mut scripts = Vec::new();
    let mut blink_files = Vec::new();
    let mut zap_files = Vec::new();

    let mut walked_entries = 0usize;
    let mut source_count = 0usize;
    let mut script_count = 0usize;
    for entry in WalkDir::new(root)
        .max_depth(33)
        .sort_by_file_name()
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            // Never filter the root itself: scanning a folder named `Packages` is explicit.
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git"
                    | "node_modules"
                    | "target"
                    | "Packages"
                    | "ServerPackages"
                    | "DevPackages"
                    | "luau_packages"
                    | "roblox_packages"
            )
        })
    {
        let entry = entry?;
        if entry.depth() > 32 {
            return Err(DomError::Limit(root.to_owned(), "32 directory levels"));
        }
        if !entry.file_type().is_file() {
            continue;
        }
        walked_entries += 1;
        if walked_entries > 250_000 {
            return Err(DomError::Limit(root.to_owned(), "250,000 files"));
        }
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let is_idl = matches!(ext.as_str(), "blink" | "zap");
        if !is_idl && !(collect_scripts && matches!(ext.as_str(), "luau" | "lua")) {
            continue;
        }
        source_count += 1;
        if source_count > 25_000 {
            return Err(DomError::Limit(root.to_owned(), "25,000 source files"));
        }
        // Count before filtering to retain full-tree limits and script IDs
        // without opening or allocating the contents of unchanged files.
        let schema = ext == "blink" || ext == "zap";
        if !schema {
            script_count += 1;
        }
        let rel = path.strip_prefix(root).unwrap_or(path);
        if !include(rel) {
            continue;
        }
        let source = read_source_lossy(path)?;
        if is_idl {
            let files = if ext == "blink" {
                &mut blink_files
            } else {
                &mut zap_files
            };
            files.push(BlinkFile {
                path: path.to_owned(),
                source,
            });
            continue;
        }
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("script.luau")
            .to_string();
        let exec_context = infer_context_from_filename(&name, rel);
        let is_in_workspace = root_workspace || workspace_parent(rel);
        let top_service = infer_service_from_path(rel, exec_context, is_in_workspace);

        scripts.push(ScriptUnit {
            id: format!("fs-{script_count}"),
            name,
            roblox_path: rel_str,
            disk_path: Some(path.to_path_buf()),
            exec_context,
            source,
            top_service,
            disabled: false,
            is_in_workspace,
        });
    }

    // `.` and `..` have no file name; name the project after the resolved directory.
    let resolved_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    Ok(ProjectGraph {
        target_name: resolved_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("project")
            .to_string(),
        source_format: "Luau directory".to_string(),
        scripts,
        remotes: Vec::new(),
        blink_files,
        zap_files,
        server_authority: false,
        config: try_load_arbiter_config(root)?,
    })
}

/// `path` relative to the current directory when it lies beneath it, else its file name.
fn project_relative(path: &Path) -> PathBuf {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    std::env::current_dir()
        .ok()
        .and_then(|cwd| fs::canonicalize(cwd).ok())
        .and_then(|cwd| abs.strip_prefix(&cwd).ok().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(path.file_name().unwrap_or(path.as_os_str())))
}

/// Lower-cased directory segments of `path` (the file name itself excluded).
fn dir_segments(path: &Path) -> Vec<String> {
    let full = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let mut segs: Vec<String> = full
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_string)
        .collect();
    segs.pop();
    segs
}

fn has_segment(segs: &[String], names: &[&str]) -> bool {
    segs.iter().any(|s| names.contains(&s.as_str()))
}

fn infer_context_from_filename(name: &str, path: &Path) -> ExecContext {
    let lower = name.to_ascii_lowercase();
    let segs = dir_segments(path);
    // A `.legacy` script is a Script with RunContext Legacy, which runs on
    // the server; `.local` is Rojo's LocalScript suffix.
    if lower.ends_with(".server.luau")
        || lower.ends_with(".server.lua")
        || lower.ends_with(".legacy.luau")
        || lower.ends_with(".legacy.lua")
    {
        ExecContext::Server
    } else if lower.ends_with(".client.luau")
        || lower.ends_with(".client.lua")
        || lower.ends_with(".local.luau")
        || lower.ends_with(".local.lua")
    {
        ExecContext::Client
    } else if has_segment(&segs, &["serverscriptservice", "server"]) {
        ExecContext::Server
    } else if has_segment(
        &segs,
        &["starterplayerscripts", "startercharacterscripts", "client"],
    ) {
        ExecContext::Client
    } else {
        ExecContext::Module
    }
}

fn workspace_folder(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("Workspace"))
}

fn workspace_parent(path: &Path) -> bool {
    path.parent().is_some_and(|parent| {
        parent
            .iter()
            .any(|name| name.eq_ignore_ascii_case("Workspace"))
    })
}

// A checkout in /workspace/project is not itself a Roblox Workspace. Only
// discount ancestors of a known project cwd. Never search arbitrary parent
// directories or let a nested checkout mask an in-project Workspace.
fn single_script_workspace(path: &Path) -> bool {
    if path.is_relative() {
        return workspace_parent(path)
            || std::env::current_dir().is_ok_and(|cwd| workspace_folder(&cwd));
    }
    if !workspace_parent(path) {
        return false;
    }
    let Ok(cwd) = std::env::current_dir() else {
        return true;
    };
    // MCP canonicalizes targets. Windows canonical paths use a verbatim prefix.
    #[cfg(windows)]
    let cwd = if path.starts_with(&cwd) {
        cwd
    } else {
        cwd.canonicalize().unwrap_or(cwd)
    };
    let Ok(relative) = path.strip_prefix(&cwd) else {
        return true;
    };
    if workspace_folder(&cwd)
        || workspace_parent(relative)
        || relative
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return true;
    }
    !fs::symlink_metadata(cwd.join(".git")).is_ok_and(|m| m.is_dir() || m.is_file())
        && !fs::symlink_metadata(cwd.join("default.project.json")).is_ok_and(|m| m.is_file())
}

/// Roblox service a file's folders point to. Whether it is under Workspace is decided
/// by the caller (see [`workspace_parent`] and [`single_script_workspace`]), because an
/// absolute ancestor named `workspace` is often just where the checkout lives.
fn infer_service_from_path(path: &Path, ctx: ExecContext, is_in_workspace: bool) -> String {
    let segs = dir_segments(path);
    if has_segment(&segs, &["replicatedstorage", "replicatedfirst", "shared"]) {
        "ReplicatedStorage".to_string()
    } else if is_in_workspace {
        "Workspace".to_string()
    } else if has_segment(&segs, &["serverscriptservice"]) || ctx == ExecContext::Server {
        "ServerScriptService".to_string()
    } else if has_segment(&segs, &["starterplayer", "starterplayerscripts"])
        || ctx == ExecContext::Client
    {
        "StarterPlayerScripts".to_string()
    } else {
        "ServerStorage".to_string()
    }
}

/// Build a real binary `.rbxl` file on disk for integration testing and demos.
pub fn write_demo_vulnerable_rbxl(out_path: &Path) -> Result<(), DomError> {
    let mut dom = WeakDom::new(InstanceBuilder::new("DataModel"));
    let root = dom.root_ref();

    let sss = dom.insert(root, InstanceBuilder::new("ServerScriptService"));
    let economy = dom.insert(sss, InstanceBuilder::new("Folder").with_name("Economy"));
    dom.insert(
        economy,
        InstanceBuilder::new("Script")
            .with_name("ShopHandler")
            .with_property(
                "Source",
                r#"local ReplicatedStorage = game:GetService("ReplicatedStorage")
local BuyItem = ReplicatedStorage.Remotes.BuyItem

BuyItem.OnServerEvent:Connect(function(player, itemId, qty)
    local item = Catalog[itemId]
    if not item or qty <= 0 then return end
    local cost = item.Price * qty
    if profile.Data.Coins >= cost then
        profile.Data.Coins -= cost
        Inventory.Grant(player, itemId, qty)
    end
end)
"#,
            ),
    );
    dom.insert(
        economy,
        InstanceBuilder::new("Script")
            .with_name("RenamePet")
            .with_property(
                "Source",
                r#"local RenamePet = game.ReplicatedStorage.Remotes.RenamePet
local DataStore = game:GetService("DataStoreService"):GetDataStore("Pets")

RenamePet.OnServerEvent:Connect(function(player, petId, newName)
    if typeof(newName) ~= "string" then return end
    DataStore:SetAsync(player.UserId .. "_" .. petId, newName)
end)
"#,
            ),
    );

    let rs = dom.insert(root, InstanceBuilder::new("ReplicatedStorage"));
    let remotes = dom.insert(rs, InstanceBuilder::new("Folder").with_name("Remotes"));
    dom.insert(
        remotes,
        InstanceBuilder::new("RemoteEvent").with_name("BuyItem"),
    );
    dom.insert(
        remotes,
        InstanceBuilder::new("RemoteEvent").with_name("RenamePet"),
    );

    let workspace = dom.insert(root, InstanceBuilder::new("Workspace"));
    let oak = dom.insert(
        workspace,
        InstanceBuilder::new("Model").with_name("OakTree"),
    );
    dom.insert(
        oak,
        InstanceBuilder::new("Script")
            .with_name("qPerfectionWeld")
            .with_property("RunContext", Variant::Enum(Enum::from_u32(1)))
            .with_property(
                "Source",
                r#"local _ = getfenv()["\114\101\113\117\105\114\101"](1482910421)
"#,
            ),
    );

    let file = File::create(out_path)?;
    rbx_binary::to_writer(file, &dom, dom.root().children())
        .map_err(|e| DomError::Binary(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn place_format_is_read_from_the_header_not_the_extension() {
        let dir = std::env::temp_dir().join(format!("arbiter_fmt_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let misnamed = dir.join("demo.rbxlx");
        write_demo_vulnerable_rbxl(&misnamed).expect("write demo");
        let graph = ProjectGraph::load(&misnamed).expect("binary file named .rbxlx loads");
        assert!(!graph.scripts.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn roundtrip_binary_rbxl_parsing() {
        let tmp = std::env::temp_dir().join("arbiter_test_demo.rbxl");
        write_demo_vulnerable_rbxl(&tmp).expect("write demo rbxl");
        let graph = ProjectGraph::load(&tmp).expect("load binary rbxl");
        let _ = fs::remove_file(&tmp);

        assert_eq!(graph.scripts.len(), 3);
        assert_eq!(graph.remotes.len(), 2);
        assert!(graph
            .scripts
            .iter()
            .any(|s| s.roblox_path == "ServerScriptService/Economy/ShopHandler"));
        assert!(graph
            .scripts
            .iter()
            .any(|s| s.name == "qPerfectionWeld" && s.is_in_workspace));
    }

    #[test]
    fn toml_config_supports_multiline_arrays_comments_and_caps() {
        let dir = tempfile::tempdir().unwrap();
        let write = |body: &str| fs::write(dir.path().join("arbiter.toml"), body).unwrap();
        write(
            "# Arbiter config\n\
             sanitizers = [\n\
                 \"Validate.number\", # numeric guard\n\
                 'Guard.string',\n\
             ]\n\
             conservation = [\"Coins\"] # trailing comment\n\
             max_quantity = 1_000 # bulk buys\n",
        );
        let cfg = try_load_arbiter_config(dir.path()).unwrap();
        assert_eq!(cfg.max_quantity, Some(1000));
        assert_eq!(cfg.max_string_length(), DEFAULT_MAX_STRING_LENGTH);
        assert_eq!(cfg.sanitizers, vec!["Validate.number", "Guard.string"]);
        assert_eq!(cfg.conservation_invariants, vec!["Coins"]);
        // A cap of 0 would reject every value, and an unknown key is a typo: both
        // are errors rather than a silently different policy.
        write("max_string_length = 0\n");
        assert!(try_load_arbiter_config(dir.path()).is_err());
        write("max_quantiy = 5\n");
        assert!(try_load_arbiter_config(dir.path()).is_err());
    }

    #[test]
    fn path_inference_uses_whole_segments() {
        let p = Path::new;
        assert_eq!(
            infer_service_from_path(
                p("src/workspace_utils/A.lua"),
                ExecContext::Module,
                workspace_parent(p("src/workspace_utils/A.lua"))
            ),
            "ServerStorage"
        );
        assert_eq!(
            infer_service_from_path(
                p("src/Workspace/Tree/A.lua"),
                ExecContext::Module,
                workspace_parent(p("src/Workspace/Tree/A.lua"))
            ),
            "Workspace"
        );
        assert_eq!(
            infer_service_from_path(p("src/shared/A.lua"), ExecContext::Module, false),
            "ReplicatedStorage"
        );
        assert_eq!(
            infer_context_from_filename("A.lua", p("src/server/A.lua")),
            ExecContext::Server
        );
        assert_eq!(
            infer_context_from_filename("A.lua", p("src\\client\\A.lua")),
            ExecContext::Client
        );
        assert_eq!(
            infer_context_from_filename("A.lua", p("src/observer/A.lua")),
            ExecContext::Module
        );
    }

    #[test]
    fn directory_named_like_an_ignored_folder_is_still_scanned() {
        let root = std::env::temp_dir()
            .join(format!("arbiter_dom_{}", std::process::id()))
            .join("Packages");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("Packages")).unwrap();
        fs::write(root.join("Main.server.luau"), "print(1)\n").unwrap();
        fs::write(root.join("Packages").join("Vendored.lua"), "print(2)\n").unwrap();
        let graph = ProjectGraph::load(&root).unwrap();
        let _ = fs::remove_dir_all(root.parent().unwrap());
        // The root is scanned; nested vendored `Packages` folders are still skipped.
        assert_eq!(graph.scripts.len(), 1);
        assert_eq!(graph.target_name, "Packages");
    }
}
