//! The game as loaded once from disk: its instance tree (kept in Rust and handed to
//! Luau lazily, one child list at a time) and its scripts, compiled to Luau bytecode.
//! Many worlds are booted from one `Program` while fuzzing.

use std::collections::HashMap;
use std::path::Path;

use rbx_dom_weak::types::{Ref, Variant};
use rbx_dom_weak::WeakDom;

/// One property value, in the tagged form the Luau side decodes.
#[derive(Debug, Clone, PartialEq)]
pub enum Prop {
    Bool(bool),
    Num(f64),
    Str(String),
    Vector3([f64; 3]),
    Vector2([f64; 2]),
    CFrame([f64; 12]),
    Color3([f64; 3]),
    UDim2([f64; 4]),
    UDim([f64; 2]),
    NumberRange([f64; 2]),
    /// Another node of the tree, by static id.
    Ref(u32),
    Enum(String, String),
}

#[derive(Debug, Clone)]
pub struct Node {
    pub class: String,
    pub name: String,
    pub parent: Option<u32>,
    pub children: Vec<u32>,
    pub props: Vec<(String, Prop)>,
    pub attrs: Vec<(String, Prop)>,
    pub tags: Vec<String>,
    /// Index into `Program::scripts` for Script / LocalScript / ModuleScript.
    pub script: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ScriptSource {
    /// `ServerScriptService.Server.PullService`
    pub path: String,
    pub class: String,
    pub source: String,
    /// Luau bytecode, or the compile error.
    pub bytecode: Result<Vec<u8>, String>,
    pub node: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Program {
    pub nodes: Vec<Node>,
    pub scripts: Vec<ScriptSource>,
    /// Server Scripts that start when the server starts, in tree order.
    pub boot_scripts: Vec<u32>,
    pub tags: HashMap<String, Vec<u32>>,
    by_name: HashMap<String, Vec<u32>>,
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("couldn't read the game: {0}")]
    Dom(String),
    #[error("{0} is not a place, model or Rojo project Arbiter can run")]
    Unsupported(String),
}

const SERVER_CONTAINERS: &[&str] = &["Workspace", "ServerScriptService"];
const NOT_RUN_FROM: &[&str] = &[
    "ServerStorage",
    "StarterPlayer",
    "StarterGui",
    "StarterPack",
    "Lighting",
];

impl Program {
    /// Loads a place file (.rbxl/.rbxlx), a model, or a Rojo project folder.
    pub fn load(path: &Path) -> Result<Program, LoadError> {
        let dom = arbiter_dom::load_full_dom(path)
            .map_err(|e| LoadError::Dom(e.to_string()))?
            .ok_or_else(|| LoadError::Unsupported(path.display().to_string()))?;
        Ok(Program::from_dom(&dom))
    }

    pub fn from_dom(dom: &WeakDom) -> Program {
        let reflection = rbx_reflection_database::get().ok();
        let mut ids: HashMap<Ref, u32> = HashMap::new();
        // assign ids in breadth-first order so the root is 0
        let mut order = vec![dom.root_ref()];
        let mut i = 0;
        while i < order.len() {
            let r = order[i];
            ids.insert(r, i as u32);
            if let Some(inst) = dom.get_by_ref(r) {
                order.extend(inst.children().iter().copied());
            }
            i += 1;
        }
        let mut program = Program::default();
        for (idx, r) in order.iter().enumerate() {
            let inst = dom.get_by_ref(*r).expect("ref from walk");
            let class = inst.class.as_str().to_string();
            let parent = if idx == 0 {
                None
            } else {
                ids.get(&inst.parent()).copied()
            };
            let mut node = Node {
                class: if idx == 0 {
                    "DataModel".into()
                } else {
                    class.clone()
                },
                name: if idx == 0 {
                    "Game".into()
                } else {
                    inst.name.clone()
                },
                parent,
                children: inst
                    .children()
                    .iter()
                    .filter_map(|c| ids.get(c).copied())
                    .collect(),
                props: Vec::new(),
                attrs: Vec::new(),
                tags: Vec::new(),
                script: None,
            };
            let mut source: Option<String> = None;
            let mut keys: Vec<_> = inst.properties.keys().collect();
            keys.sort();
            for key in keys {
                let value = &inst.properties[key];
                let key = key.as_str();
                match value {
                    Variant::Tags(t) => node.tags = t.iter().map(String::from).collect(),
                    Variant::Attributes(a) => {
                        for (k, v) in a.iter() {
                            if let Some(p) = convert(v, None, &ids) {
                                node.attrs.push((k.clone(), p));
                            }
                        }
                        node.attrs.sort_by(|a, b| a.0.cmp(&b.0));
                    }
                    Variant::String(s) if key == "Source" => source = Some(s.clone()),
                    Variant::BinaryString(b) if key == "Source" => {
                        source = Some(String::from_utf8_lossy(b.as_ref()).into_owned())
                    }
                    _ => {
                        let enum_name = reflection.and_then(|db| enum_type(db, &class, key));
                        if let Some(p) = convert(value, enum_name.as_deref(), &ids) {
                            node.props.push((key.to_string(), p));
                        }
                    }
                }
            }
            if matches!(class.as_str(), "Script" | "LocalScript" | "ModuleScript") {
                let source = source.unwrap_or_default();
                let sid = program.scripts.len() as u32;
                program.scripts.push(ScriptSource {
                    path: String::new(),
                    class: class.clone(),
                    bytecode: compile(&source),
                    source,
                    node: idx as u32,
                });
                node.script = Some(sid);
            }
            for t in &node.tags {
                program.tags.entry(t.clone()).or_default().push(idx as u32);
            }
            program
                .by_name
                .entry(node.name.clone())
                .or_default()
                .push(idx as u32);
            program.nodes.push(node);
        }
        for s in 0..program.scripts.len() {
            let node = program.scripts[s].node;
            program.scripts[s].path = program.full_name(node);
        }
        program.boot_scripts = program.find_boot_scripts();
        program
    }

    fn find_boot_scripts(&self) -> Vec<u32> {
        let mut out = Vec::new();
        // depth-first, children in order: the order a place's scripts usually start in
        let mut stack = vec![0u32];
        while let Some(id) = stack.pop() {
            let node = &self.nodes[id as usize];
            if node.class == "Script" && self.runs_at_boot(id) {
                out.push(id);
            }
            for c in node.children.iter().rev() {
                stack.push(*c);
            }
        }
        out
    }

    fn runs_at_boot(&self, id: u32) -> bool {
        let node = &self.nodes[id as usize];
        let disabled = node.props.iter().any(|(k, v)| {
            (k == "Disabled" && *v == Prop::Bool(true))
                || (k == "Enabled" && *v == Prop::Bool(false))
        });
        if disabled {
            return false;
        }
        let run_context = node.props.iter().find_map(|(k, v)| match (k.as_str(), v) {
            ("RunContext", Prop::Enum(_, item)) => Some(item.as_str()),
            _ => None,
        });
        let service = self
            .service_of(id)
            .map(|s| self.nodes[s as usize].class.as_str());
        // a script inside another script's model only runs if its ancestors are not scripts
        // that Arbiter treats as modules; Roblox runs it regardless, so do the same
        match run_context {
            Some("Client") => false,
            Some("Server") => !service.is_some_and(|s| NOT_RUN_FROM.contains(&s)),
            _ => service.is_some_and(|s| SERVER_CONTAINERS.contains(&s)),
        }
    }

    /// The top-level service a node sits under.
    pub fn service_of(&self, id: u32) -> Option<u32> {
        let mut cur = id;
        loop {
            let parent = self.nodes[cur as usize].parent?;
            if parent == 0 {
                return Some(cur);
            }
            cur = parent;
        }
    }

    /// Ids from the root down to `id`, root first.
    pub fn path(&self, id: u32) -> Vec<u32> {
        let mut out = vec![id];
        let mut cur = id;
        while let Some(p) = self.nodes.get(cur as usize).and_then(|n| n.parent) {
            out.push(p);
            cur = p;
        }
        out.reverse();
        out
    }

    /// Names from below the root down to `id` (`["Workspace", "TowMap", "Hub"]`).
    pub fn name_path(&self, id: u32) -> Vec<String> {
        self.path(id)
            .into_iter()
            .skip(1)
            .map(|i| self.nodes[i as usize].name.clone())
            .collect()
    }

    pub fn full_name(&self, id: u32) -> String {
        self.name_path(id).join(".")
    }

    pub fn find_by_name(&self, name: &str) -> &[u32] {
        self.by_name.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn is_part(&self, id: u32) -> bool {
        let c = self.nodes[id as usize].class.as_str();
        matches!(
            c,
            "Part"
                | "MeshPart"
                | "WedgePart"
                | "CornerWedgePart"
                | "TrussPart"
                | "SpawnLocation"
                | "Seat"
                | "VehicleSeat"
                | "UnionOperation"
                | "Model"
        )
    }

    pub fn server_sources(&self) -> impl Iterator<Item = &ScriptSource> {
        self.scripts.iter().filter(|s| s.class != "LocalScript")
    }
}

fn compile(source: &str) -> Result<Vec<u8>, String> {
    // Luau reports a syntax error as bytecode starting with 0 followed by the message.
    let compiler = mlua::chunk::Compiler::new()
        .set_optimization_level(1)
        .set_debug_level(1);
    match compiler.compile(source) {
        Ok(bc) if bc.first() == Some(&0) => Err(String::from_utf8_lossy(&bc[1..]).into_owned()),
        Ok(bc) => Ok(bc),
        Err(e) => Err(e.to_string()),
    }
}

fn enum_type(db: &rbx_reflection::ReflectionDatabase, class: &str, prop: &str) -> Option<String> {
    let mut desc = db.classes.get(class);
    while let Some(d) = desc {
        if let Some(p) = d.properties.get(prop) {
            if let rbx_reflection::DataType::Enum(name) = &p.data_type {
                return Some(name.to_string());
            }
            return None;
        }
        desc = d.superclass.as_ref().and_then(|s| db.classes.get(s));
    }
    None
}

fn convert(v: &Variant, enum_name: Option<&str>, ids: &HashMap<Ref, u32>) -> Option<Prop> {
    Some(match v {
        Variant::Bool(b) => Prop::Bool(*b),
        Variant::Float32(f) => Prop::Num(*f as f64),
        Variant::Float64(f) => Prop::Num(*f),
        Variant::Int32(i) => Prop::Num(*i as f64),
        Variant::Int64(i) => Prop::Num(*i as f64),
        Variant::String(s) => Prop::Str(s.clone()),
        Variant::Vector3(p) => Prop::Vector3([p.x as f64, p.y as f64, p.z as f64]),
        Variant::Vector2(p) => Prop::Vector2([p.x as f64, p.y as f64]),
        Variant::CFrame(c) => {
            let (p, o) = (c.position, c.orientation);
            Prop::CFrame([
                p.x as f64,
                p.y as f64,
                p.z as f64,
                o.x.x as f64,
                o.x.y as f64,
                o.x.z as f64,
                o.y.x as f64,
                o.y.y as f64,
                o.y.z as f64,
                o.z.x as f64,
                o.z.y as f64,
                o.z.z as f64,
            ])
        }
        Variant::Color3(c) => Prop::Color3([c.r as f64, c.g as f64, c.b as f64]),
        Variant::Color3uint8(c) => {
            Prop::Color3([c.r as f64 / 255.0, c.g as f64 / 255.0, c.b as f64 / 255.0])
        }
        Variant::UDim(u) => Prop::UDim([u.scale as f64, u.offset as f64]),
        Variant::UDim2(u) => Prop::UDim2([
            u.x.scale as f64,
            u.x.offset as f64,
            u.y.scale as f64,
            u.y.offset as f64,
        ]),
        Variant::NumberRange(r) => Prop::NumberRange([r.min as f64, r.max as f64]),
        Variant::Ref(r) => Prop::Ref(*ids.get(r)?),
        Variant::Enum(e) => {
            let name = enum_name?;
            let db = rbx_reflection_database::get().ok()?;
            let desc = db.enums.get(name)?;
            let item = desc.items.iter().find(|(_, v)| **v == e.to_u32())?.0;
            Prop::Enum(name.to_string(), item.to_string())
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbx_dom_weak::InstanceBuilder;

    #[test]
    fn boot_scripts_are_server_scripts_in_server_containers() {
        let dom = WeakDom::new(
            InstanceBuilder::new("DataModel")
                .with_child(
                    InstanceBuilder::new("ServerScriptService")
                        .with_name("ServerScriptService")
                        .with_child(
                            InstanceBuilder::new("Script")
                                .with_name("Main")
                                .with_property("Source", "print('hi')"),
                        ),
                )
                .with_child(
                    InstanceBuilder::new("ReplicatedStorage")
                        .with_name("ReplicatedStorage")
                        .with_child(
                            InstanceBuilder::new("Script")
                                .with_name("NotRun")
                                .with_property("Source", "print('no')"),
                        ),
                ),
        );
        let p = Program::from_dom(&dom);
        assert_eq!(p.boot_scripts.len(), 1);
        let s = &p.nodes[p.boot_scripts[0] as usize];
        assert_eq!(s.name, "Main");
        assert_eq!(p.full_name(p.boot_scripts[0]), "ServerScriptService.Main");
        assert!(p.scripts.iter().all(|s| s.bytecode.is_ok()));
    }
}
