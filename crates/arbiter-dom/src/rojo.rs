//! Builds the instance tree a Rojo project describes, without running Rojo.
//!
//! Follows Rojo 7's sync rules for the files Arbiter cares about: the project file's
//! `tree` (`$className`, `$path`, `$properties`, nested `*.project.json`),
//! `globIgnorePaths`, script classes from file suffixes (`.server.luau` -> Script,
//! `.client.luau` -> LocalScript, `.local.luau` -> LocalScript, `.legacy.luau` -> Script,
//! `.plugin.luau` -> a Plugin-context Script, other `.luau`/`.lua` -> ModuleScript; with
//! `emitLegacyScripts: false`, `.server`/`.client` become Scripts with RunContext
//! Server/Client, as Rojo 7.5 and Studio Script Sync emit them), `init*` scripts
//! that turn their folder into the script, `*.meta.json` / `init.meta.json`
//! (`className`, `Disabled`, `RunContext`), `.model.json` models and `.rbxm`/`.rbxmx`
//! models. Only paths the project maps are read, so tools, tests and research folders
//! beside `src/` are not scanned. Data files Rojo turns into StringValues, localization
//! tables or JSON/TOML ModuleScripts are skipped: they hold no Luau to analyze.

use crate::{Cache, DomError};
use rbx_dom_weak::types::{Enum, Ref, Variant};
use rbx_dom_weak::{InstanceBuilder, WeakDom};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Limits that keep a hostile or broken project from exhausting the scanner.
const MAX_DEPTH: usize = 64;
const MAX_NESTED_PROJECTS: usize = 16;
const MAX_ENTRIES: usize = 250_000;
const MAX_SCRIPTS: usize = 25_000;

/// Services Rojo infers the class of from the node's name when `$className` is absent.
const SERVICES: &[&str] = &[
    "Workspace",
    "Players",
    "Lighting",
    "MaterialService",
    "ReplicatedFirst",
    "ReplicatedStorage",
    "ServerScriptService",
    "ServerStorage",
    "StarterGui",
    "StarterPack",
    "StarterPlayer",
    "Teams",
    "SoundService",
    "Chat",
    "TextChatService",
    "LocalizationService",
    "TestService",
    "HttpService",
    "VoiceChatService",
];

pub(crate) struct RojoBuild {
    pub dom: WeakDom,
    /// File each script's source came from, for patching and SARIF locations.
    pub disk_paths: HashMap<Ref, PathBuf>,
    pub warnings: Vec<String>,
}

struct Builder<'c> {
    cache: Option<&'c Cache>,
    /// Keep every instance of model files, not just the scanner's pruned view.
    full_models: bool,
    dom: WeakDom,
    disk_paths: HashMap<Ref, PathBuf>,
    warnings: Vec<String>,
    entries: usize,
    scripts: usize,
    projects: usize,
    capped: bool,
    /// The root project's `emitLegacyScripts`.
    legacy_scripts: bool,
    pending_models: Vec<(Ref, PathBuf)>,
}

/// `globIgnorePaths` of the project file that mapped the current path.
struct Scope<'a> {
    dir: &'a Path,
    ignore: &'a [String],
}

pub(crate) fn build(project_file: &Path, cache: Option<&Cache>) -> Result<RojoBuild, DomError> {
    build_with(project_file, cache, false)
}

/// Like [`build`]; with `full_models`, model files keep every instance and property
/// (the runtime needs map parts and their CFrames, not only scripts and remotes).
pub(crate) fn build_with(
    project_file: &Path,
    cache: Option<&Cache>,
    full_models: bool,
) -> Result<RojoBuild, DomError> {
    let project = read_project(project_file)?;
    let project_name = project
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Project")
        .to_string();
    let mut b = Builder {
        cache,
        full_models,
        dom: WeakDom::new(InstanceBuilder::new("DataModel")),
        disk_paths: HashMap::new(),
        warnings: Vec::new(),
        entries: 0,
        scripts: 0,
        projects: 1,
        capped: false,
        pending_models: Vec::new(),
        legacy_scripts: project
            .get("emitLegacyScripts")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    };
    let root = b.dom.root_ref();
    let tree = project.get("tree").cloned().unwrap_or(Value::Null);
    let dir = project_file.parent().unwrap_or(Path::new("."));
    let ignore = ignore_globs(&project);
    let scope = Scope {
        dir,
        ignore: &ignore,
    };
    let is_place = tree.get("$className").and_then(Value::as_str) == Some("DataModel");
    if is_place {
        b.apply_children(&tree, root, true, &scope, 0);
        b.apply_properties(&tree, root);
    } else {
        // A model or library project: its tree becomes one instance under the root.
        b.apply_node(&tree, &project_name, root, false, &scope, 0);
    }
    b.load_models();
    Ok(RojoBuild {
        dom: b.dom,
        disk_paths: b.disk_paths,
        warnings: b.warnings,
    })
}

fn read_project(path: &Path) -> Result<Value, DomError> {
    let raw = fs::read_to_string(path)?;
    serde_json::from_str(&raw).map_err(|e| DomError::Project(format!("{}: {e}", path.display())))
}

fn ignore_globs(project: &Value) -> Vec<String> {
    project
        .get("globIgnorePaths")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim_start_matches("./").to_string())
                .collect()
        })
        .unwrap_or_default()
}

impl Builder<'_> {
    fn warn(&mut self, msg: String) {
        if self.warnings.len() < 50 {
            self.warnings.push(msg);
        }
    }

    fn apply_children(
        &mut self,
        node: &Value,
        parent: Ref,
        parent_is_root: bool,
        scope: &Scope,
        depth: usize,
    ) {
        let Some(obj) = node.as_object() else {
            return;
        };
        for (key, child) in obj {
            if key.starts_with('$') {
                continue;
            }
            self.apply_node(child, key, parent, parent_is_root, scope, depth + 1);
        }
    }

    /// One node of a project tree, named `name`, inserted under `parent`.
    fn apply_node(
        &mut self,
        node: &Value,
        name: &str,
        parent: Ref,
        parent_is_root: bool,
        scope: &Scope,
        depth: usize,
    ) {
        if depth > MAX_DEPTH || self.capped {
            return;
        }
        let class = node.get("$className").and_then(Value::as_str);
        let mut inst = None;
        if let Some(rel) = node.get("$path").and_then(path_value) {
            let full = scope.dir.join(rel);
            inst = self.add_path(&full, Some(name), parent, scope, depth);
            let optional = node.get("$path").is_some_and(Value::is_object);
            if inst.is_none() && !full.exists() && !optional {
                self.warn(format!(
                    "project path {} does not exist; mapped as an empty {}",
                    full.display(),
                    class.unwrap_or("Folder")
                ));
            }
        }
        let inst = inst.unwrap_or_else(|| {
            let class = class.unwrap_or(if parent_is_root && SERVICES.contains(&name) {
                name
            } else {
                "Folder"
            });
            self.dom
                .insert(parent, InstanceBuilder::new(class).with_name(name))
        });
        self.apply_properties(node, inst);
        self.apply_children(node, inst, false, scope, depth);
    }

    /// `$properties` Arbiter reads: script `Disabled` / `RunContext` / `Source` and
    /// Workspace `AuthorityMode`.
    fn apply_properties(&mut self, node: &Value, inst: Ref) {
        if let Some(props) = node.get("$properties") {
            apply_known_properties(&mut self.dom, inst, props);
        }
    }

    /// Maps a file or folder the way Rojo does. `name` overrides the name taken from
    /// the file (a project node's key). Returns the instance it created, if any.
    fn add_path(
        &mut self,
        path: &Path,
        name: Option<&str>,
        parent: Ref,
        scope: &Scope,
        depth: usize,
    ) -> Option<Ref> {
        if depth > MAX_DEPTH || self.capped || is_ignored(path, scope) {
            return None;
        }
        self.entries += 1;
        if self.entries > MAX_ENTRIES {
            self.capped = true;
            self.warn(format!(
                "entry cap ({MAX_ENTRIES}) reached; results may be incomplete"
            ));
            return None;
        }
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() && path.is_dir() {
            self.warn(format!(
                "skipped symlinked folder {} (not followed)",
                path.display()
            ));
            return None;
        }
        if path.is_dir() {
            return self.add_dir(path, name, parent, scope, depth);
        }
        let file_name = path.file_name()?.to_str()?;
        let lower = file_name.to_ascii_lowercase();
        if lower.ends_with(".meta.json") {
            return None;
        }
        if lower.ends_with(".project.json") {
            return self.add_nested_project(path, name, parent, depth);
        }
        if let Some(stem) = strip_suffix_ci(file_name, ".model.json") {
            let raw = fs::read_to_string(path).ok()?;
            let Ok(model) = serde_json::from_str::<Value>(&raw) else {
                self.warn(format!("could not parse model {}", path.display()));
                return None;
            };
            return Some(self.add_json_model(&model, name.unwrap_or(stem), parent, 0));
        }
        if let Some(stem) =
            strip_suffix_ci(file_name, ".rbxmx").or_else(|| strip_suffix_ci(file_name, ".rbxm"))
        {
            return self.add_binary_or_xml_model(path, name.unwrap_or(stem), parent);
        }
        let (class, stem, run_context) = script_class(file_name, self.legacy_scripts)?;
        let source = self.read_script(path)?;
        let mut builder = InstanceBuilder::new(class)
            .with_name(name.unwrap_or(stem))
            .with_property("Source", source);
        if let Some(rc) = run_context {
            builder = builder.with_property("RunContext", Variant::Enum(Enum::from_u32(rc)));
        }
        let inst = self.dom.insert(parent, builder);
        self.disk_paths.insert(inst, path.to_path_buf());
        let meta_path = path.with_file_name(format!("{stem}.meta.json"));
        self.apply_meta(&meta_path, inst);
        Some(inst)
    }

    fn read_script(&mut self, path: &Path) -> Option<String> {
        self.scripts += 1;
        if self.scripts > MAX_SCRIPTS {
            self.capped = true;
            self.warn(format!(
                "script cap ({MAX_SCRIPTS}) reached; results may be incomplete"
            ));
            return None;
        }
        let bytes = fs::read(path).ok()?;
        Some(match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        })
    }

    fn add_dir(
        &mut self,
        dir: &Path,
        name: Option<&str>,
        parent: Ref,
        scope: &Scope,
        depth: usize,
    ) -> Option<Ref> {
        // A folder holding its own project file is that project (a Wally package, a
        // vendored library), exactly as in Rojo.
        let nested = dir.join("default.project.json");
        if nested.is_file() {
            return self.add_nested_project(&nested, name, parent, depth);
        }
        let dir_name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("Folder");
        let name = name.unwrap_or(dir_name);
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        // `init.server.luau` & co. make the folder itself the script.
        let init = [
            "init.server.luau",
            "init.server.lua",
            "init.client.luau",
            "init.client.lua",
            "init.local.luau",
            "init.local.lua",
            "init.legacy.luau",
            "init.legacy.lua",
            "init.plugin.luau",
            "init.plugin.lua",
            "init.luau",
            "init.lua",
        ]
        .iter()
        .map(|f| dir.join(f))
        .find(|p| p.is_file());
        let legacy = self.legacy_scripts;
        let inst = match init.as_ref().and_then(|p| {
            let (class, _, run_context) = script_class(p.file_name()?.to_str()?, legacy)?;
            Some((p, class, run_context))
        }) {
            Some((init_path, class, run_context)) => {
                let source = self.read_script(init_path).unwrap_or_default();
                let mut builder = InstanceBuilder::new(class)
                    .with_name(name)
                    .with_property("Source", source);
                if let Some(rc) = run_context {
                    builder =
                        builder.with_property("RunContext", Variant::Enum(Enum::from_u32(rc)));
                }
                let inst = self.dom.insert(parent, builder);
                self.disk_paths.insert(inst, init_path.clone());
                inst
            }
            None => {
                let class =
                    meta_class(&dir.join("init.meta.json")).unwrap_or_else(|| "Folder".to_string());
                self.dom
                    .insert(parent, InstanceBuilder::new(class).with_name(name))
            }
        };
        self.apply_meta(&dir.join("init.meta.json"), inst);
        for entry in entries {
            let fname = entry
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if entry.is_file() && (fname.starts_with("init.") || fname == "init.meta.json") {
                continue;
            }
            self.add_path(&entry, None, inst, scope, depth + 1);
        }
        Some(inst)
    }

    fn add_nested_project(
        &mut self,
        path: &Path,
        name: Option<&str>,
        parent: Ref,
        depth: usize,
    ) -> Option<Ref> {
        self.projects += 1;
        if self.projects > MAX_NESTED_PROJECTS {
            self.warn(format!(
                "nested project cap ({MAX_NESTED_PROJECTS}) reached at {}",
                path.display()
            ));
            return None;
        }
        let project = match read_project(path) {
            Ok(p) => p,
            Err(e) => {
                self.warn(e.to_string());
                return None;
            }
        };
        let own_name = project
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Project")
            .to_string();
        let tree = project.get("tree").cloned().unwrap_or(Value::Null);
        let ignore = ignore_globs(&project);
        let scope = Scope {
            dir: path.parent().unwrap_or(Path::new(".")),
            ignore: &ignore,
        };
        let before: Vec<Ref> = self.children(parent);
        self.apply_node(
            &tree,
            name.unwrap_or(&own_name),
            parent,
            false,
            &scope,
            depth + 1,
        );
        self.children(parent)
            .into_iter()
            .find(|r| !before.contains(r))
    }

    fn children(&self, parent: Ref) -> Vec<Ref> {
        self.dom
            .get_by_ref(parent)
            .map(|i| i.children().to_vec())
            .unwrap_or_default()
    }

    fn add_json_model(&mut self, model: &Value, name: &str, parent: Ref, depth: usize) -> Ref {
        let class = model
            .get("className")
            .or_else(|| model.get("ClassName"))
            .and_then(Value::as_str)
            .unwrap_or("Folder");
        let name = model.get("name").and_then(Value::as_str).unwrap_or(name);
        let inst = self
            .dom
            .insert(parent, InstanceBuilder::new(class).with_name(name));
        if let Some(props) = model.get("properties").or_else(|| model.get("Properties")) {
            apply_known_properties(&mut self.dom, inst, props);
        }
        if depth < MAX_DEPTH {
            if let Some(children) = model
                .get("children")
                .or_else(|| model.get("Children"))
                .and_then(Value::as_array)
            {
                for child in children {
                    let child_name = child
                        .get("name")
                        .or_else(|| child.get("Name"))
                        .and_then(Value::as_str)
                        .unwrap_or("Instance")
                        .to_string();
                    self.add_json_model(child, &child_name, inst, depth + 1);
                }
            }
        }
        inst
    }

    /// Models are decoded after the tree walk, in parallel (see [`Builder::load_models`]);
    /// until then a placeholder holds the model's place among its siblings.
    fn add_binary_or_xml_model(&mut self, path: &Path, name: &str, parent: Ref) -> Option<Ref> {
        let placeholder = self
            .dom
            .insert(parent, InstanceBuilder::new("Folder").with_name(name));
        self.pending_models.push((placeholder, path.to_path_buf()));
        Some(placeholder)
    }

    /// Decodes every pending model on worker threads, then splices each into its
    /// placeholder: a single top-level instance becomes the placeholder, keeping the
    /// file's name as Rojo does.
    fn load_models(&mut self) {
        let pending = std::mem::take(&mut self.pending_models);
        if pending.is_empty() {
            return;
        }
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 8)
            .min(pending.len());
        let next = std::sync::atomic::AtomicUsize::new(0);
        let cache = self.cache;
        let full = self.full_models;
        let mut loaded: Vec<Option<WeakDom>> = Vec::new();
        loaded.resize_with(pending.len(), || None);
        let results = std::sync::Mutex::new(&mut loaded);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((_, path)) = pending.get(i) else {
                        break;
                    };
                    let dom = if full {
                        crate::load_full_model_dom(path).ok()
                    } else {
                        crate::load_model_dom(path, cache).ok().map(|(d, _)| d)
                    };
                    if let Ok(mut r) = results.lock() {
                        r[i] = dom;
                    }
                });
            }
        });
        for ((placeholder, path), model) in pending.into_iter().zip(loaded) {
            let Some(mut model) = model else {
                self.warn(format!("could not read model {}", path.display()));
                continue;
            };
            let tops: Vec<Ref> = model.root().children().to_vec();
            match tops.as_slice() {
                [top] => {
                    let Some(top_inst) = model.get_by_ref(*top) else {
                        continue;
                    };
                    let class = top_inst.class;
                    let props = top_inst.properties.clone();
                    let children = top_inst.children().to_vec();
                    if let Some(inst) = self.dom.get_by_ref_mut(placeholder) {
                        inst.class = class;
                        inst.properties = props;
                    }
                    for child in children {
                        model.transfer(child, &mut self.dom, placeholder);
                    }
                }
                _ => {
                    // Not one root (Rojo rejects these): keep them all, in a Folder
                    // named after the file.
                    for top in tops {
                        model.transfer(top, &mut self.dom, placeholder);
                    }
                }
            }
        }
    }

    fn apply_meta(&mut self, meta_path: &Path, inst: Ref) {
        let Ok(raw) = fs::read_to_string(meta_path) else {
            return;
        };
        let Ok(meta) = serde_json::from_str::<Value>(&raw) else {
            self.warn(format!("could not parse {}", meta_path.display()));
            return;
        };
        if let Some(props) = meta.get("properties") {
            apply_known_properties(&mut self.dom, inst, props);
        }
    }
}

fn path_value(v: &Value) -> Option<&str> {
    // `$path` is a string, or `{ "optional": "path" }` for paths that may be missing.
    v.as_str()
        .or_else(|| v.get("optional").and_then(Value::as_str))
}

fn meta_class(meta_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(meta_path).ok()?;
    let meta: Value = serde_json::from_str(&raw).ok()?;
    meta.get("className")?.as_str().map(str::to_string)
}

fn strip_suffix_ci<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
    let n = name.len().checked_sub(suffix.len())?;
    (name.is_char_boundary(n) && name[n..].eq_ignore_ascii_case(suffix)).then(|| &name[..n])
}

/// `Enum.RunContext` values.
const RUN_CONTEXT_LEGACY: u32 = 0;
const RUN_CONTEXT_SERVER: u32 = 1;
const RUN_CONTEXT_CLIENT: u32 = 2;
const RUN_CONTEXT_PLUGIN: u32 = 3;

/// Rojo's class for a Luau file, the instance name it gets and the RunContext it sets.
/// `legacy` is the project's `emitLegacyScripts` (default `true`): when it is `false`,
/// `.server` and `.client` files become Scripts with RunContext Server and Client, which
/// is also what Studio's Script Sync writes.
pub(crate) fn script_class(
    file_name: &str,
    legacy: bool,
) -> Option<(&'static str, &str, Option<u32>)> {
    let server = if legacy {
        ("Script", None)
    } else {
        ("Script", Some(RUN_CONTEXT_SERVER))
    };
    let client = if legacy {
        ("LocalScript", None)
    } else {
        ("Script", Some(RUN_CONTEXT_CLIENT))
    };
    let rules: [(&str, (&'static str, Option<u32>)); 12] = [
        (".server.luau", server),
        (".server.lua", server),
        (".client.luau", client),
        (".client.lua", client),
        (".local.luau", ("LocalScript", None)),
        (".local.lua", ("LocalScript", None)),
        (".legacy.luau", ("Script", Some(RUN_CONTEXT_LEGACY))),
        (".legacy.lua", ("Script", Some(RUN_CONTEXT_LEGACY))),
        (".plugin.luau", ("Script", Some(RUN_CONTEXT_PLUGIN))),
        (".plugin.lua", ("Script", Some(RUN_CONTEXT_PLUGIN))),
        (".luau", ("ModuleScript", None)),
        (".lua", ("ModuleScript", None)),
    ];
    rules.iter().find_map(|(suffix, (class, rc))| {
        strip_suffix_ci(file_name, suffix)
            .filter(|stem| !stem.is_empty())
            .map(|stem| (*class, stem, *rc))
    })
}

fn apply_known_properties(dom: &mut WeakDom, inst: Ref, props: &Value) {
    let Some(obj) = props.as_object() else {
        return;
    };
    let Some(instance) = dom.get_by_ref_mut(inst) else {
        return;
    };
    for (key, value) in obj {
        // Explicit form: `{ "Bool": true }`, `{ "Enum": 2 }`, `{ "String": "..." }`.
        let (bool_v, str_v, num_v) = match value {
            Value::Object(o) => (
                o.get("Bool").and_then(Value::as_bool),
                o.get("String").and_then(Value::as_str),
                o.get("Enum").and_then(Value::as_u64),
            ),
            other => (other.as_bool(), other.as_str(), other.as_u64()),
        };
        match key.as_str() {
            "Disabled" | "Enabled" => {
                if let Some(b) = bool_v {
                    let disabled = if key == "Enabled" { !b } else { b };
                    instance
                        .properties
                        .insert("Disabled".into(), Variant::Bool(disabled));
                }
            }
            "RunContext" => {
                let n = num_v.or_else(|| match str_v? {
                    "Legacy" => Some(0),
                    "Server" => Some(1),
                    "Client" => Some(2),
                    "Plugin" => Some(3),
                    _ => None,
                });
                if let Some(n) = n {
                    instance
                        .properties
                        .insert("RunContext".into(), Variant::Enum(Enum::from_u32(n as u32)));
                }
            }
            "AuthorityMode" => {
                let n = num_v.or_else(|| match str_v? {
                    "Automatic" => Some(0),
                    "Server" => Some(1),
                    _ => None,
                });
                if let Some(n) = n {
                    instance.properties.insert(
                        "AuthorityMode".into(),
                        Variant::Enum(Enum::from_u32(n as u32)),
                    );
                }
            }
            "Source" => {
                if let Some(s) = str_v {
                    instance
                        .properties
                        .insert("Source".into(), Variant::String(s.to_string()));
                }
            }
            _ => {}
        }
    }
}

fn is_ignored(path: &Path, scope: &Scope) -> bool {
    if scope.ignore.is_empty() {
        return false;
    }
    let Ok(rel) = path.strip_prefix(scope.dir) else {
        return false;
    };
    let rel = rel.to_string_lossy().replace('\\', "/");
    scope.ignore.iter().any(|g| glob_match(g, &rel))
}

/// Glob match with `**` (any number of path segments), `*` (anything but `/`) and `?`.
pub(crate) fn glob_match(pattern: &str, path: &str) -> bool {
    fn segs(s: &str) -> Vec<&str> {
        s.split('/').filter(|s| !s.is_empty()).collect()
    }
    fn seg_match(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => seg_match(&p[1..], s) || (!s.is_empty() && seg_match(p, &s[1..])),
            (Some(b'?'), Some(_)) => seg_match(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a == b => seg_match(&p[1..], &s[1..]),
            _ => false,
        }
    }
    fn walk(p: &[&str], s: &[&str], budget: &mut u32) -> bool {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        match p.first() {
            None => s.is_empty(),
            Some(&"**") => walk(&p[1..], s, budget) || (!s.is_empty() && walk(p, &s[1..], budget)),
            Some(seg) => {
                !s.is_empty()
                    && seg_match(seg.as_bytes(), s[0].as_bytes())
                    && walk(&p[1..], &s[1..], budget)
            }
        }
    }
    let mut budget = 100_000;
    walk(&segs(pattern), &segs(path), &mut budget)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExecContext, ProjectGraph};

    fn write(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("arbiter_rojo_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    const PROMPT_LISTENER: &str =
        "local p = workspace.Stall.ProximityPrompt\np.Triggered:Connect(function(plr) end)\nreturn {}\n";

    /// A small game laid out like Tow That Car: init scripts, client modules, files
    /// outside the mapped tree, a model file and project-level properties.
    fn sample_project(root: &Path) {
        write(
            root,
            "default.project.json",
            r#"{
  "name": "Sample",
  "globIgnorePaths": ["src/server/**/*.spec.luau"],
  "tree": {
    "$className": "DataModel",
    "ReplicatedStorage": {
      "Shared": { "$path": "src/shared" },
      "Net": { "$path": "src/Net.model.json" }
    },
    "ServerScriptService": {
      "$className": "ServerScriptService",
      "Server": { "$path": "src/server" }
    },
    "StarterPlayer": {
      "$className": "StarterPlayer",
      "StarterPlayerScripts": {
        "$className": "StarterPlayerScripts",
        "Client": { "$path": "src/client" },
        "Loose": { "$path": "src/loose" }
      }
    },
    "Workspace": {
      "$className": "Workspace",
      "$properties": { "AuthorityMode": "Server" },
      "Map": { "$path": "maps" }
    }
  }
}"#,
        );
        write(
            root,
            "src/server/init.server.luau",
            "require(script.Shop)\n",
        );
        write(root, "src/server/Shop.luau", "return {}\n");
        write(root, "src/server/Shop.spec.luau", "return {}\n");
        write(root, "src/server/Legacy.server.luau", "print(1)\n");
        write(
            root,
            "src/server/Legacy.meta.json",
            r#"{"properties":{"Disabled":true}}"#,
        );
        write(root, "src/client/init.client.luau", "print(2)\n");
        write(root, "src/client/core/PromptUi.luau", PROMPT_LISTENER);
        write(root, "src/loose/Helper.luau", PROMPT_LISTENER);
        write(root, "src/shared/Util/init.luau", "return {}\n");
        write(root, "src/shared/Util/Inner.lua", "return {}\n");
        write(
            root,
            "src/Net.model.json",
            r#"{"className":"Folder","children":[{"name":"Buy","className":"RemoteEvent"}]}"#,
        );
        write(root, "tools/probe.luau", "return {}\n");
        write(root, "tests/run.server.luau", "print(3)\n");
        // A map model with a free-model script inside.
        let mut model = WeakDom::new(InstanceBuilder::new("DataModel"));
        let top = model.insert(
            model.root_ref(),
            InstanceBuilder::new("Model").with_name("Exported"),
        );
        model.insert(
            top,
            InstanceBuilder::new("Script")
                .with_name("Weld")
                .with_property("Source", "print(4)\n"),
        );
        fs::create_dir_all(root.join("maps")).unwrap();
        let f = fs::File::create(root.join("maps/Hub.rbxmx")).unwrap();
        rbx_xml::to_writer_default(f, &model, &[top]).unwrap();
    }

    fn summary(g: &ProjectGraph) -> Vec<String> {
        let mut v: Vec<String> = g
            .scripts
            .iter()
            .map(|s| format!("{} {:?} {}", s.roblox_path, s.exec_context, s.disabled))
            .chain(
                g.remotes
                    .iter()
                    .map(|r| format!("{} {}", r.roblox_path, r.class_name)),
            )
            .collect();
        v.sort();
        v
    }

    #[test]
    fn rojo_project_maps_only_project_paths_with_rojo_classes() {
        let root = temp_dir("map");
        sample_project(&root);
        let g = ProjectGraph::load(&root).unwrap();
        assert_eq!(g.source_format, "Rojo project (default.project.json)");
        assert!(g.server_authority);
        assert_eq!(
            summary(&g),
            vec![
                "ReplicatedStorage/Net/Buy RemoteEvent",
                "ReplicatedStorage/Shared/Util Module false",
                "ReplicatedStorage/Shared/Util/Inner Module false",
                "ServerScriptService/Server Server false",
                "ServerScriptService/Server/Legacy Server true",
                "ServerScriptService/Server/Shop Module false",
                "StarterPlayer/StarterPlayerScripts/Client Client false",
                "StarterPlayer/StarterPlayerScripts/Client/core/PromptUi Client false",
                "StarterPlayer/StarterPlayerScripts/Loose/Helper Client false",
                "Workspace/Map/Hub/Weld Server false",
            ]
        );
        let shop = g.scripts.iter().find(|s| s.name == "Shop").unwrap();
        assert_eq!(
            shop.disk_path.as_deref(),
            Some(root.join("src/server/Shop.luau").as_path())
        );
        assert!(shop.id.starts_with("fs-"));
        let server = g.scripts.iter().find(|s| s.name == "Server").unwrap();
        assert!(server
            .disk_path
            .as_ref()
            .unwrap()
            .ends_with("init.server.luau"));
        // Scripts from model files can't be patched on disk.
        let weld = g.scripts.iter().find(|s| s.name == "Weld").unwrap();
        assert!(weld.disk_path.is_none() && weld.is_in_workspace);
        // The project file itself can be passed too.
        let via_file = ProjectGraph::load(&root.join("default.project.json")).unwrap();
        assert_eq!(summary(&via_file), summary(&g));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn folder_and_place_scans_of_the_same_project_agree() {
        let root = temp_dir("agree");
        sample_project(&root);
        let folder = ProjectGraph::load(&root).unwrap();
        // The same tree saved as a place file, as `rojo build` would write it.
        let b = super::build(&root.join("default.project.json"), None).unwrap();
        let place = root.join("Built.rbxl");
        let f = fs::File::create(&place).unwrap();
        rbx_binary::to_writer(f, &b.dom, b.dom.root().children()).unwrap();
        let placed = ProjectGraph::load(&place).unwrap();
        assert_eq!(summary(&placed), summary(&folder));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cached_loads_match_fresh_loads() {
        let root = temp_dir("cache");
        sample_project(&root);
        let cache = Cache::new(root.join(".cache"));
        let fresh = ProjectGraph::load(&root).unwrap();
        let first = ProjectGraph::load_cached(&root, Some(&cache)).unwrap();
        let second = ProjectGraph::load_cached(&root, Some(&cache)).unwrap();
        assert_eq!(summary(&first), summary(&fresh));
        assert_eq!(summary(&second), summary(&fresh));
        let entries: Vec<_> = fs::read_dir(root.join(".cache"))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1, "one entry for the one model file");
        // A damaged entry is ignored, not trusted.
        fs::write(entries[0].path(), b"not json").unwrap();
        let third = ProjectGraph::load_cached(&root, Some(&cache)).unwrap();
        assert_eq!(summary(&third), summary(&fresh));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn modules_under_client_scripts_in_places_are_client_code() {
        let mut dom = WeakDom::new(InstanceBuilder::new("DataModel"));
        let root = dom.root_ref();
        let rs = dom.insert(root, InstanceBuilder::new("ReplicatedStorage"));
        dom.insert(rs, InstanceBuilder::new("ModuleScript").with_name("Shared"));
        let gui = dom.insert(root, InstanceBuilder::new("StarterGui"));
        let ls = dom.insert(gui, InstanceBuilder::new("LocalScript").with_name("Hud"));
        dom.insert(
            ls,
            InstanceBuilder::new("ModuleScript").with_name("HudPart"),
        );
        let ws = dom.insert(root, InstanceBuilder::new("Workspace"));
        let rc = dom.insert(
            ws,
            InstanceBuilder::new("Script")
                .with_name("ClientRun")
                .with_property("RunContext", Variant::Enum(Enum::from_u32(2))),
        );
        dom.insert(rc, InstanceBuilder::new("ModuleScript").with_name("Part"));
        let g = crate::extract_dom_graph("t".into(), "t".into(), &dom, &HashMap::new());
        let ctx = |name: &str| {
            g.scripts
                .iter()
                .find(|s| s.name == name)
                .unwrap()
                .exec_context
        };
        assert_eq!(ctx("Shared"), ExecContext::Module);
        assert_eq!(ctx("HudPart"), ExecContext::Client);
        assert_eq!(ctx("Part"), ExecContext::Client);
        assert_eq!(ctx("ClientRun"), ExecContext::Client);
    }

    #[test]
    fn nested_projects_and_optional_paths() {
        let root = temp_dir("nested");
        write(
            &root,
            "default.project.json",
            r#"{"name":"Outer","tree":{"$className":"DataModel",
                "ReplicatedStorage":{"Lib":{"$path":"lib"},
                "Maybe":{"$path":{"optional":"missing"}}}}}"#,
        );
        write(
            &root,
            "lib/default.project.json",
            r#"{"name":"Lib","tree":{"$path":"src"}}"#,
        );
        write(&root, "lib/src/init.luau", "return {}\n");
        write(&root, "lib/src/Part.luau", "return {}\n");
        let g = ProjectGraph::load(&root).unwrap();
        assert_eq!(
            summary(&g),
            vec![
                "ReplicatedStorage/Lib Module false",
                "ReplicatedStorage/Lib/Part Module false",
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match(
            "src/**/*.spec.luau",
            "src/server/a/Shop.spec.luau"
        ));
        assert!(glob_match("src/**/*.spec.luau", "src/Shop.spec.luau"));
        assert!(!glob_match("src/**/*.spec.luau", "src/Shop.luau"));
        assert!(glob_match("**/tests", "a/b/tests"));
        assert!(glob_match("tools/*", "tools/x.luau"));
        assert!(!glob_match("tools/*", "tools/sub/x.luau"));
        assert!(glob_match("a?c", "abc"));
    }

    #[test]
    fn script_suffixes_and_emit_legacy_scripts_set_class_and_run_context() {
        // With emitLegacyScripts false, `.client.luau` is a Script with RunContext
        // Client: it runs on the client even from ReplicatedStorage, so its code ships
        // to every player. `.local` is a LocalScript, `.legacy` a legacy Script, and a
        // `.plugin` Script never runs in a game.
        for legacy in [true, false] {
            let root = temp_dir(if legacy { "legacy_on" } else { "legacy_off" });
            write(
                &root,
                "default.project.json",
                &format!(
                    r#"{{"name":"G","emitLegacyScripts":{legacy},"tree":{{"$className":"DataModel",
  "ReplicatedStorage":{{"$className":"ReplicatedStorage","Shared":{{"$path":"src/shared"}}}},
  "ServerScriptService":{{"$className":"ServerScriptService","Server":{{"$path":"src/server"}}}}}}}}"#
                ),
            );
            write(&root, "src/shared/Hud.client.luau", "print(1)\n");
            write(&root, "src/shared/Ui.local.luau", "print(2)\n");
            write(&root, "src/server/Main.server.luau", "print(3)\n");
            write(&root, "src/server/Old.legacy.luau", "print(4)\n");
            write(&root, "src/server/Tool.plugin.luau", "print(5)\n");
            write(&root, "src/server/Lib/init.plugin.luau", "print(6)\n");
            let g = ProjectGraph::load(&root).unwrap();
            assert_eq!(
                summary(&g),
                vec![
                    "ReplicatedStorage/Shared/Hud Client false",
                    "ReplicatedStorage/Shared/Ui Client false",
                    "ServerScriptService/Server/Lib Server true",
                    "ServerScriptService/Server/Main Server false",
                    "ServerScriptService/Server/Old Server false",
                    "ServerScriptService/Server/Tool Server true",
                ],
                "emitLegacyScripts = {legacy}"
            );
            let (class, _, rc) = script_class("Hud.client.luau", legacy).unwrap();
            if legacy {
                assert_eq!((class, rc), ("LocalScript", None));
            } else {
                assert_eq!((class, rc), ("Script", Some(RUN_CONTEXT_CLIENT)));
            }
            let _ = fs::remove_dir_all(&root);
        }
    }
}
