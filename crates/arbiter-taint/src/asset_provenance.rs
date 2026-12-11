//! Where the asset id passed to `InsertService:LoadAsset` comes from (ARB-005).
//!
//! `LoadAsset` is how free-model backdoors pull in a remote model, but it is also how
//! many games load their own cars, maps and props. The line heuristic cannot tell
//! `InsertService:LoadAsset(AssetIds.Cars.Wrecker)` from
//! `InsertService:LoadAsset(idTheClientSent)`. This module parses the script, plus the
//! ModuleScripts it requires and (for a ModuleScript) the scripts that call into it,
//! and works out every value the id argument can take:
//!
//! - **Game constant**: every value is a literal in the game's own scripts: a number
//!   or string literal, a local bound only to literals, or a field (by name or by any
//!   key) of a table of literals. A table counts when it is frozen with
//!   `table.freeze`, or when no analyzed script writes through a name that holds it.
//!   Function parameters are followed to every call site (in the same script, and
//!   through `Module.fn(...)` calls from the scripts that require it); `for k, v in t`
//!   loop variables to the keys and values of `t`; and `require(...)` to the module's
//!   return value.
//! - **Client supplied**: some value reaches the id from a parameter of a remote
//!   handler (`OnServerEvent:Connect`, `OnServerInvoke =`, a Knit `Client` method).
//! - **Untraced**: anything else (a call that returns an unknown value, an instance
//!   attribute, a function used as a callback, a module required by scripts that were
//!   not analyzed). The caller keeps the original Critical finding for these.
//!
//! Cycles (a parameter passed back into the same function) add no new values, so a
//! value being computed is treated as contributing nothing while it is computed.

use crate::ast_taint::{args_of, ident, instance_path, line_of, string_literal, strip};
use crate::parse_guard::{with_parsed_ast, with_parsed_asts};
use full_moon::ast::{
    Block, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall, Index, LastStmt,
    Parameter, Prefix, Stmt, Suffix, TableConstructor, Var,
};
use std::collections::{BTreeSet, HashMap, HashSet};

/// Most scripts parsed for one loader script (itself, its callers, required modules).
const MAX_UNITS: usize = 24;
/// How many `require` hops are followed from the loader script and its callers.
const MAX_REQUIRE_DEPTH: usize = 3;
/// Deepest chain of names / parameters / calls followed for one id.
const MAX_EVAL_DEPTH: usize = 64;

/// A script handed to the tracer.
#[derive(Debug, Clone)]
pub(crate) struct UnitSrc {
    /// Stable script id (unique even when two scripts share a path).
    pub id: String,
    /// Roblox path (`ServerScriptService/CarPack`) or file path in folder mode.
    pub path: String,
    pub source: String,
}

/// What the tracer needs from the project.
pub(crate) trait Project: Sync {
    /// The ModuleScript a `require(<instance>)` with this instance path resolves to.
    fn module(&self, required_path: &str) -> Option<UnitSrc>;
    /// Scripts other than `own` that may call into `own` when it is a ModuleScript
    /// (every script whose source names it).
    fn callers_of(&self, own: &UnitSrc) -> Vec<UnitSrc>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdSource {
    /// Every value is a literal in the game's own scripts; `from` names the scripts
    /// that hold those literals.
    GameConstant { from: Vec<String> },
    /// Some value comes from a remote handler's arguments.
    ClientSupplied,
    /// Not proven either way.
    Untraced,
}

impl IdSource {
    /// Higher is worse; used to pick one verdict for a line with several calls.
    fn rank(&self) -> u8 {
        match self {
            IdSource::GameConstant { .. } => 0,
            IdSource::Untraced => 1,
            IdSource::ClientSupplied => 2,
        }
    }
}

/// Verdict for each line of `own` that calls `:LoadAsset(...)`. Lines whose calls could
/// not be analyzed (the script does not parse) are absent.
pub(crate) fn trace_load_asset_ids(
    own: &UnitSrc,
    project: &dyn Project,
) -> HashMap<usize, IdSource> {
    if !own.source.contains("LoadAsset") {
        return HashMap::new();
    }
    // Parse the loader script alone first: if it does not parse, there is nothing to do.
    let Some(own_requires) = with_parsed_ast(&own.source, |ast| {
        let u = Unit::build(ast.nodes(), &own.path);
        (
            u.required.clone(),
            !u.loaders.is_empty(),
            u.export.is_some(),
        )
    }) else {
        return HashMap::new();
    };
    let (own_required, has_loaders, is_module) = own_requires;
    if !has_loaders {
        return HashMap::new();
    }

    // Gather the scripts to analyze together.
    let mut srcs: Vec<UnitSrc> = vec![own.clone()];
    // required instance path (as written in some unit) -> script id
    let mut resolved: HashMap<String, String> = HashMap::new();
    let mut frontier: Vec<String> = own_required;
    if is_module {
        for caller in project.callers_of(own) {
            if srcs.len() >= MAX_UNITS / 2 {
                break;
            }
            if srcs.iter().any(|s| s.id == caller.id) {
                continue;
            }
            if let Some(req) = with_parsed_ast(&caller.source, |ast| {
                Unit::build(ast.nodes(), &caller.path).required
            }) {
                frontier.extend(req);
                srcs.push(caller);
            }
        }
    }
    for _ in 0..MAX_REQUIRE_DEPTH {
        let mut next = Vec::new();
        for path in frontier {
            if resolved.contains_key(&path) {
                continue;
            }
            let Some(m) = project.module(&path) else {
                continue;
            };
            resolved.insert(path, m.id.clone());
            if srcs.iter().any(|s| s.id == m.id) || srcs.len() >= MAX_UNITS {
                continue;
            }
            if let Some(req) =
                with_parsed_ast(&m.source, |ast| Unit::build(ast.nodes(), &m.path).required)
            {
                next.extend(req);
                srcs.push(m);
            }
        }
        frontier = next;
    }

    let texts: Vec<&str> = srcs.iter().map(|s| s.source.as_str()).collect();
    with_parsed_asts(&texts, |asts| {
        let mut units: Vec<Unit> = Vec::new();
        let mut unit_ids: Vec<&str> = Vec::new();
        for (src, ast) in srcs.iter().zip(asts) {
            let Some(ast) = ast else {
                continue;
            };
            units.push(Unit::build(ast.nodes(), &src.path));
            unit_ids.push(&src.id);
        }
        if unit_ids.first() != Some(&own.id.as_str()) {
            return HashMap::new();
        }
        let index_of: HashMap<&str, usize> = unit_ids
            .iter()
            .enumerate()
            .map(|(i, id)| (*id, i))
            .collect();
        for u in &mut units {
            u.imports = u
                .import_paths
                .iter()
                .filter_map(|(alias, path)| {
                    let id = resolved.get(path)?;
                    Some((alias.clone(), *index_of.get(id.as_str())?))
                })
                .collect();
        }
        let tracer = Tracer {
            units: &units,
            in_progress: Default::default(),
            depth: Default::default(),
        };
        let mut out: HashMap<usize, IdSource> = HashMap::new();
        for (line, arg) in &units[0].loaders {
            let verdict = match arg {
                Some(arg) => tracer.eval(0, arg).verdict(),
                None => IdSource::Untraced,
            };
            let slot = out
                .entry(*line)
                .or_insert(IdSource::GameConstant { from: Vec::new() });
            if verdict.rank() > slot.rank() {
                *slot = verdict;
            } else if let (IdSource::GameConstant { from }, IdSource::GameConstant { from: more }) =
                (&mut *slot, verdict)
            {
                for f in more {
                    if !from.contains(&f) {
                        from.push(f);
                    }
                }
            }
        }
        out
    })
    .unwrap_or_default()
}

/// One way a name gets its value.
#[derive(Clone, Copy)]
enum Bind<'a> {
    Expr(&'a Expression),
    /// Parameter `index` of the function with this body.
    Param(*const FunctionBody, usize),
    /// Value variable of `for k, v in <expr>`.
    LoopValue(&'a Expression),
    /// Key variable of `for k, v in <expr>`.
    LoopKey(&'a Expression),
    Unknown,
}

/// A call whose callee is a plain name or dotted path: `build(a)`, `CarPack.preload(t)`,
/// `Shop:Buy(x)` (text `Shop:Buy`).
struct CallSite<'a> {
    text: String,
    args: Vec<&'a Expression>,
}

#[derive(Default)]
struct Unit<'a> {
    path: String,
    /// Local name -> Roblox instance path (`Shared` -> `ReplicatedStorage/Shared`).
    instances: HashMap<String, String>,
    /// Local alias -> instance path it requires.
    import_paths: HashMap<String, String>,
    /// Local alias -> analyzed unit (filled in once every unit is parsed).
    imports: HashMap<String, usize>,
    /// Every instance path this script requires.
    required: Vec<String>,
    bindings: HashMap<String, Vec<Bind<'a>>>,
    /// Function key (`build`, `CarPack.preload`, `Shop:Buy`) -> body.
    functions: HashMap<String, &'a FunctionBody>,
    key_of_body: HashMap<*const FunctionBody, String>,
    calls: Vec<CallSite<'a>>,
    /// Dotted paths used as values (not called): a function used this way can be
    /// called from anywhere, so its parameters are untraced.
    escaped: HashSet<String>,
    /// Bodies and function keys registered as remote handlers.
    handler_bodies: HashSet<*const FunctionBody>,
    handler_keys: HashSet<String>,
    /// Root names written through (`T.x = ...`, `T[k] = ...`, `table.insert(T, ...)`).
    write_roots: HashSet<String>,
    /// The script's top-level `return` value.
    export: Option<&'a Expression>,
    /// `:LoadAsset(<arg>)` calls: line and first argument.
    loaders: Vec<(usize, Option<&'a Expression>)>,
}

fn params_of(body: &FunctionBody) -> Vec<Option<String>> {
    body.parameters()
        .iter()
        .map(|p| match p {
            Parameter::Name(n) => Some(ident(n)),
            _ => None,
        })
        .collect()
}

/// Root name of a variable (`T` in `T.a.b` / `T[k]`).
fn var_root(v: &Var) -> Option<String> {
    match v {
        Var::Name(n) => Some(ident(n)),
        Var::Expression(ve) => match ve.prefix() {
            Prefix::Name(n) => Some(ident(n)),
            _ => None,
        },
        _ => None,
    }
}

/// Dotted text of a callee made of a name and `.field` / `:method` segments; `None`
/// when any segment is computed or a call.
fn chain_text(prefix: &Prefix, suffixes: &[&Suffix]) -> Option<String> {
    let Prefix::Name(n) = prefix else {
        return None;
    };
    let mut text = ident(n);
    for s in suffixes {
        match s {
            Suffix::Index(Index::Dot { name, .. }) => {
                text.push('.');
                text.push_str(&ident(name));
            }
            Suffix::Index(Index::Brackets { expression, .. }) => {
                text.push('.');
                text.push_str(&string_literal(expression)?);
            }
            _ => return None,
        }
    }
    Some(text)
}

/// Text of the dotted path a value expression names (`AssetIds.Cars`, `build`).
fn value_path(e: &Expression) -> Option<String> {
    match strip(e) {
        Expression::Var(Var::Name(n)) => Some(ident(n)),
        Expression::Var(Var::Expression(ve)) => {
            let suffixes: Vec<&Suffix> = ve.suffixes().collect();
            chain_text(ve.prefix(), &suffixes)
        }
        _ => None,
    }
}

impl<'a> Unit<'a> {
    fn build(block: &'a Block, path: &str) -> Self {
        let mut u = Unit {
            path: path.to_string(),
            ..Unit::default()
        };
        u.walk_block(block);
        if let Some(LastStmt::Return(r)) = block.last_stmt() {
            u.export = r.returns().iter().next();
        }
        u
    }

    fn bind(&mut self, name: String, b: Bind<'a>) {
        self.bindings.entry(name).or_default().push(b);
    }

    fn bind_params(&mut self, body: &'a FunctionBody) {
        let ptr = body as *const FunctionBody;
        for (i, p) in params_of(body).into_iter().enumerate() {
            if let Some(name) = p {
                self.bind(name, Bind::Param(ptr, i));
            }
        }
    }

    fn add_function(&mut self, key: String, body: &'a FunctionBody) {
        self.key_of_body
            .insert(body as *const FunctionBody, key.clone());
        self.functions.insert(key, body);
        self.bind_params(body);
        self.walk_block(body.block());
    }

    fn walk_block(&mut self, block: &'a Block) {
        for stmt in block.stmts() {
            self.walk_stmt(stmt);
        }
        if let Some(LastStmt::Return(r)) = block.last_stmt() {
            for e in r.returns() {
                self.walk_expr(e);
            }
        }
    }

    fn walk_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::LocalAssignment(la) => {
                let exprs: Vec<&Expression> = la.expressions().iter().collect();
                for (i, name) in la.names().iter().enumerate() {
                    let name = ident(name);
                    match exprs.get(i) {
                        Some(e) => {
                            if let Some(p) = instance_path(e, &self.instances, &self.path) {
                                self.instances.insert(name.clone(), p);
                            }
                            if let Some(p) = self.required_path(e) {
                                self.required.push(p.clone());
                                self.import_paths.insert(name.clone(), p);
                            }
                            if let Expression::Function(f) = strip(e) {
                                self.key_of_body
                                    .insert(f.body() as *const FunctionBody, name.clone());
                                self.functions.insert(name.clone(), f.body());
                            }
                            self.bind(name, Bind::Expr(e));
                        }
                        // `local a, b = f()`: extra names take further return values.
                        None => self.bind(name, Bind::Unknown),
                    }
                }
                for e in exprs {
                    self.walk_expr(e);
                }
            }
            Stmt::Assignment(a) => {
                let exprs: Vec<&Expression> = a.expressions().iter().collect();
                for (i, var) in a.variables().iter().enumerate() {
                    let value = exprs.get(i).copied();
                    match var {
                        Var::Name(n) => {
                            let name = ident(n);
                            match value {
                                Some(e) => {
                                    if let Expression::Function(f) = strip(e) {
                                        self.key_of_body
                                            .insert(f.body() as *const FunctionBody, name.clone());
                                        self.functions.insert(name.clone(), f.body());
                                    }
                                    self.bind(name, Bind::Expr(e));
                                }
                                None => self.bind(name, Bind::Unknown),
                            }
                        }
                        Var::Expression(ve) => {
                            if let Some(root) = var_root(var) {
                                self.write_roots.insert(root);
                            }
                            let suffixes: Vec<&Suffix> = ve.suffixes().collect();
                            let text = chain_text(ve.prefix(), &suffixes);
                            if let (Some(text), Some(e)) = (&text, value) {
                                if let Expression::Function(f) = strip(e) {
                                    self.key_of_body
                                        .insert(f.body() as *const FunctionBody, text.clone());
                                    self.functions.insert(text.clone(), f.body());
                                }
                                if text.ends_with(".OnServerInvoke") {
                                    self.mark_handler(e);
                                }
                            }
                            self.walk_suffixes(&suffixes);
                        }
                        _ => {}
                    }
                }
                for e in exprs {
                    self.walk_expr(e);
                }
            }
            Stmt::CompoundAssignment(c) => {
                match c.lhs() {
                    Var::Name(n) => self.bind(ident(n), Bind::Expr(c.rhs())),
                    other => {
                        if let Some(root) = var_root(other) {
                            self.write_roots.insert(root);
                        }
                    }
                }
                self.walk_expr(c.rhs());
            }
            Stmt::FunctionCall(call) => self.walk_call(call),
            Stmt::LocalFunction(lf) => self.add_function(ident(lf.name()), lf.body()),
            Stmt::FunctionDeclaration(fd) => {
                let mut key = fd
                    .name()
                    .names()
                    .iter()
                    .map(ident)
                    .collect::<Vec<_>>()
                    .join(".");
                if let Some(m) = fd.name().method_name() {
                    key.push(':');
                    key.push_str(&ident(m));
                }
                if key.contains(".Client:") {
                    self.handler_keys.insert(key.clone());
                }
                self.add_function(key, fd.body());
            }
            Stmt::GenericFor(gf) => {
                let iterated = gf.expressions().iter().next();
                for (i, name) in gf.names().iter().enumerate() {
                    let b = match (i, iterated) {
                        (0, Some(e)) => Bind::LoopKey(e),
                        (1, Some(e)) => Bind::LoopValue(e),
                        _ => Bind::Unknown,
                    };
                    self.bind(ident(name), b);
                }
                for e in gf.expressions() {
                    self.walk_expr(e);
                }
                self.walk_block(gf.block());
            }
            Stmt::NumericFor(nf) => {
                let name = ident(nf.index_variable());
                self.bind(name.clone(), Bind::Expr(nf.start()));
                self.bind(name, Bind::Expr(nf.end()));
                self.walk_expr(nf.start());
                self.walk_expr(nf.end());
                if let Some(step) = nf.step() {
                    self.walk_expr(step);
                }
                self.walk_block(nf.block());
            }
            Stmt::If(i) => {
                self.walk_expr(i.condition());
                self.walk_block(i.block());
                for ei in i.else_if().into_iter().flatten() {
                    self.walk_expr(ei.condition());
                    self.walk_block(ei.block());
                }
                if let Some(b) = i.else_block() {
                    self.walk_block(b);
                }
            }
            Stmt::While(w) => {
                self.walk_expr(w.condition());
                self.walk_block(w.block());
            }
            Stmt::Repeat(r) => {
                self.walk_block(r.block());
                self.walk_expr(r.until());
            }
            Stmt::Do(d) => self.walk_block(d.block()),
            _ => {}
        }
    }

    fn required_path(&self, e: &Expression) -> Option<String> {
        let Expression::FunctionCall(call) = strip(e) else {
            return None;
        };
        let suffixes: Vec<&Suffix> = call.suffixes().collect();
        let (last, before) = suffixes.split_last()?;
        if chain_text(call.prefix(), before)? != "require" {
            return None;
        }
        let Suffix::Call(Call::AnonymousCall(args)) = last else {
            return None;
        };
        let args = args_of(args);
        let [arg] = args.as_slice() else {
            return None;
        };
        instance_path(arg, &self.instances, &self.path)
    }

    /// Records a callback registered as a remote handler.
    fn mark_handler(&mut self, cb: &'a Expression) {
        match strip(cb) {
            Expression::Function(f) => {
                self.handler_bodies.insert(f.body() as *const FunctionBody);
            }
            other => {
                if let Some(p) = value_path(other) {
                    self.handler_keys.insert(p);
                }
            }
        }
    }

    fn walk_suffixes(&mut self, suffixes: &[&'a Suffix]) {
        for s in suffixes {
            match s {
                Suffix::Index(Index::Brackets { expression, .. }) => self.walk_expr(expression),
                Suffix::Call(Call::AnonymousCall(args)) => self.walk_args(args),
                Suffix::Call(Call::MethodCall(m)) => self.walk_args(m.args()),
                _ => {}
            }
        }
    }

    fn walk_args(&mut self, args: &'a FunctionArgs) {
        match args {
            FunctionArgs::Parentheses { arguments, .. } => {
                for a in arguments {
                    self.walk_expr(a);
                }
            }
            FunctionArgs::TableConstructor(t) => self.walk_table(t),
            _ => {}
        }
    }

    fn walk_table(&mut self, t: &'a TableConstructor) {
        for field in t.fields() {
            match field {
                Field::NameKey { value, .. } => self.walk_expr(value),
                Field::ExpressionKey { key, value, .. } => {
                    self.walk_expr(key);
                    self.walk_expr(value);
                }
                Field::NoKey(e) => self.walk_expr(e),
                _ => {}
            }
        }
    }

    fn walk_call(&mut self, call: &'a FunctionCall) {
        if let Prefix::Expression(e) = call.prefix() {
            self.walk_expr(e);
        }
        let suffixes: Vec<&Suffix> = call.suffixes().collect();
        // `X.OnServerEvent:Connect(f)` / `:Once(f)` registers a remote handler.
        let text_so_far = |n: usize| {
            let mut t = match call.prefix() {
                Prefix::Name(n) => ident(n),
                _ => String::new(),
            };
            for s in &suffixes[..n] {
                match s {
                    Suffix::Index(Index::Dot { name, .. }) => {
                        t.push('.');
                        t.push_str(&ident(name));
                    }
                    Suffix::Call(Call::MethodCall(m)) => {
                        t.push(':');
                        t.push_str(&ident(m.name()));
                    }
                    _ => t.push_str("()"),
                }
            }
            t
        };
        for (i, s) in suffixes.iter().enumerate() {
            if let Suffix::Call(Call::MethodCall(m)) = s {
                let method = ident(m.name());
                let receiver = text_so_far(i);
                if matches!(method.as_str(), "Connect" | "Once" | "ConnectParallel")
                    && (receiver.ends_with("OnServerEvent") || receiver.ends_with("OnServerInvoke"))
                {
                    if let FunctionArgs::Parentheses { arguments, .. } = m.args() {
                        if let Some(cb) = arguments.iter().next() {
                            self.mark_handler(cb);
                        }
                    }
                }
                if method == "LoadAsset" {
                    let arg = match m.args() {
                        FunctionArgs::Parentheses { arguments, .. } => arguments.iter().next(),
                        _ => None,
                    };
                    self.loaders.push((line_of(m.name()), arg));
                }
            }
        }
        // Record calls whose callee is a plain path.
        if let Some((last, before)) = suffixes.split_last() {
            let callee = match last {
                Suffix::Call(Call::AnonymousCall(args)) => {
                    chain_text(call.prefix(), before).map(|t| (t, &**args))
                }
                Suffix::Call(Call::MethodCall(m)) => chain_text(call.prefix(), before)
                    .map(|t| (format!("{t}:{}", ident(m.name())), m.args())),
                _ => None,
            };
            if let Some((text, FunctionArgs::Parentheses { arguments, .. })) = callee {
                let args: Vec<&Expression> = arguments.iter().collect();
                // `task.spawn(fn, a, b)` calls `fn(a, b)`; `fn` does not escape.
                let skip = match text.as_str() {
                    "task.spawn" | "task.defer" | "spawn" | "pcall" | "coroutine.wrap" => Some(1),
                    "task.delay" | "delay" => Some(2),
                    _ => None,
                };
                if matches!(
                    text.as_str(),
                    "table.insert" | "table.remove" | "table.clear" | "rawset" | "table.move"
                ) {
                    if let Some(root) = args
                        .first()
                        .and_then(|a| value_path(a))
                        .and_then(|p| p.split('.').next().map(str::to_string))
                    {
                        self.write_roots.insert(root);
                    }
                }
                let mut rest = args.as_slice();
                if let Some(n) = skip {
                    let fn_pos = n - 1;
                    if let Some(target) = args.get(fn_pos).and_then(|a| value_path(a)) {
                        self.calls.push(CallSite {
                            text: target,
                            args: args.get(n..).map(<[_]>::to_vec).unwrap_or_default(),
                        });
                        for (i, a) in args.iter().enumerate() {
                            if i != fn_pos {
                                self.walk_expr(a);
                            }
                        }
                        rest = &[];
                    }
                }
                self.calls.push(CallSite {
                    text,
                    args: args.clone(),
                });
                for a in rest {
                    self.walk_expr(a);
                }
                for s in before {
                    if let Suffix::Index(Index::Brackets { expression, .. }) = s {
                        self.walk_expr(expression);
                    }
                }
                return;
            }
        }
        self.walk_suffixes(&suffixes);
    }

    fn walk_expr(&mut self, e: &'a Expression) {
        match e {
            Expression::Var(Var::Name(n)) => {
                self.escaped.insert(ident(n));
            }
            Expression::Var(Var::Expression(ve)) => {
                let suffixes: Vec<&Suffix> = ve.suffixes().collect();
                if let Some(p) = chain_text(ve.prefix(), &suffixes) {
                    self.escaped.insert(p);
                }
                if let Prefix::Name(n) = ve.prefix() {
                    self.escaped.insert(ident(n));
                } else if let Prefix::Expression(inner) = ve.prefix() {
                    self.walk_expr(inner);
                }
                self.walk_suffixes(&suffixes);
            }
            Expression::FunctionCall(call) => self.walk_call(call),
            Expression::Function(f) => {
                self.bind_params(f.body());
                self.walk_block(f.body().block());
            }
            Expression::Parentheses { expression, .. } => self.walk_expr(expression),
            Expression::TypeAssertion { expression, .. } => self.walk_expr(expression),
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.walk_expr(lhs);
                self.walk_expr(rhs);
            }
            Expression::UnaryOperator { expression, .. } => self.walk_expr(expression),
            Expression::IfExpression(ie) => {
                self.walk_expr(ie.condition());
                self.walk_expr(ie.if_expression());
                for ei in ie.else_if_expressions().into_iter().flatten() {
                    self.walk_expr(ei.condition());
                    self.walk_expr(ei.expression());
                }
                self.walk_expr(ie.else_expression());
            }
            Expression::InterpolatedString(s) => {
                for x in s.expressions() {
                    self.walk_expr(x);
                }
            }
            Expression::TableConstructor(t) => self.walk_table(t),
            _ => {}
        }
    }

    /// The field name under which this module exports the function `key`, if any.
    fn exported_as(&self, key: &str) -> Option<String> {
        match self.export.map(strip)? {
            Expression::Var(Var::Name(n)) => {
                let name = ident(n);
                let rest = key.strip_prefix(&name)?;
                let field = rest.strip_prefix(['.', ':'])?;
                (!field.contains(['.', ':'])).then(|| field.to_string())
            }
            Expression::TableConstructor(t) => t.fields().iter().find_map(|f| match f {
                Field::NameKey { key: k, value, .. } => {
                    let bound = match strip(value) {
                        Expression::Function(fun) => self
                            .key_of_body
                            .get(&(fun.body() as *const FunctionBody))
                            .cloned(),
                        other => value_path(other),
                    };
                    (bound.as_deref() == Some(key)).then(|| ident(k))
                }
                _ => None,
            }),
            _ => None,
        }
    }
}

/// Every value an expression can take, as far as the tracer can tell.
#[derive(Default, Clone)]
struct Vals<'a> {
    /// Some value is a literal from the game's scripts.
    constant: bool,
    tables: Vec<Tbl<'a>>,
    client: bool,
    untraced: bool,
    from: BTreeSet<String>,
}

#[derive(Clone, Copy)]
struct Tbl<'a> {
    unit: usize,
    table: &'a TableConstructor,
    frozen: bool,
}

impl<'a> Vals<'a> {
    fn untraced() -> Self {
        Vals {
            untraced: true,
            ..Vals::default()
        }
    }

    fn client() -> Self {
        Vals {
            client: true,
            ..Vals::default()
        }
    }

    fn join(&mut self, other: Vals<'a>) {
        self.constant |= other.constant;
        self.client |= other.client;
        self.untraced |= other.untraced;
        self.from.extend(other.from);
        for t in other.tables {
            match self
                .tables
                .iter_mut()
                .find(|x| std::ptr::eq(x.table, t.table))
            {
                Some(x) => x.frozen &= t.frozen,
                None => self.tables.push(t),
            }
        }
    }

    fn verdict(self) -> IdSource {
        if self.client {
            IdSource::ClientSupplied
        } else if self.untraced || !self.constant {
            IdSource::Untraced
        } else {
            IdSource::GameConstant {
                from: self.from.into_iter().collect(),
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Name(usize, *const String),
    Param(usize, *const FunctionBody, usize),
    Returns(usize, *const FunctionBody),
}

struct Tracer<'u, 'a> {
    units: &'u [Unit<'a>],
    in_progress: std::cell::RefCell<HashSet<Key>>,
    depth: std::cell::Cell<usize>,
}

impl<'u, 'a> Tracer<'u, 'a> {
    /// Runs `f` unless `key` is already being computed (a cycle adds no values) or the
    /// chain is too deep (untraced).
    fn guarded(&self, key: Key, f: impl FnOnce() -> Vals<'a>) -> Vals<'a> {
        if self.depth.get() >= MAX_EVAL_DEPTH {
            return Vals::untraced();
        }
        if !self.in_progress.borrow_mut().insert(key) {
            return Vals::default();
        }
        self.depth.set(self.depth.get() + 1);
        let out = f();
        self.depth.set(self.depth.get() - 1);
        self.in_progress.borrow_mut().remove(&key);
        out
    }

    fn constant(&self, unit: usize) -> Vals<'a> {
        let mut v = Vals {
            constant: true,
            ..Vals::default()
        };
        v.from.insert(self.units[unit].path.clone());
        v
    }

    fn eval(&self, unit: usize, e: &'a Expression) -> Vals<'a> {
        match strip(e) {
            Expression::Number(_) | Expression::String(_) | Expression::Symbol(_) => {
                self.constant(unit)
            }
            Expression::InterpolatedString(s) => {
                let mut v = self.constant(unit);
                for x in s.expressions() {
                    v.join(self.eval(unit, x));
                }
                v
            }
            Expression::TableConstructor(t) => Vals {
                tables: vec![Tbl {
                    unit,
                    table: t,
                    frozen: false,
                }],
                ..Vals::default()
            },
            Expression::BinaryOperator { lhs, rhs, .. } => {
                let mut v = self.eval(unit, lhs);
                v.join(self.eval(unit, rhs));
                v
            }
            Expression::UnaryOperator { expression, .. } => self.eval(unit, expression),
            Expression::IfExpression(ie) => {
                let mut v = self.eval(unit, ie.if_expression());
                for ei in ie.else_if_expressions().into_iter().flatten() {
                    v.join(self.eval(unit, ei.expression()));
                }
                v.join(self.eval(unit, ie.else_expression()));
                v
            }
            Expression::Var(Var::Name(n)) => self.eval_name(unit, ident(n)),
            Expression::Var(Var::Expression(ve)) => {
                let suffixes: Vec<&Suffix> = ve.suffixes().collect();
                self.eval_chain(unit, ve.prefix(), &suffixes)
            }
            Expression::FunctionCall(call) => {
                let suffixes: Vec<&Suffix> = call.suffixes().collect();
                self.eval_chain(unit, call.prefix(), &suffixes)
            }
            _ => Vals::untraced(),
        }
    }

    fn eval_name(&self, unit: usize, name: String) -> Vals<'a> {
        let u = &self.units[unit];
        let Some((key_name, binds)) = u.bindings.get_key_value(&name) else {
            // A global, `game`, `script`, or a function name used as a value.
            return Vals::untraced();
        };
        self.guarded(Key::Name(unit, key_name as *const String), || {
            let mut out = Vals::default();
            for b in binds {
                let v = match *b {
                    Bind::Expr(e) => self.eval(unit, e),
                    Bind::LoopValue(e) => self.iterate(unit, e, false),
                    Bind::LoopKey(e) => self.iterate(unit, e, true),
                    Bind::Param(body, i) => self.eval_param(unit, body, i),
                    Bind::Unknown => Vals::untraced(),
                };
                out.join(v);
            }
            out
        })
    }

    /// Values (or keys) produced by `for k, v in <e>`.
    fn iterate(&self, unit: usize, e: &'a Expression, keys: bool) -> Vals<'a> {
        let t = self.eval(unit, e);
        let mut out = Vals {
            client: t.client,
            untraced: t.untraced,
            ..Vals::default()
        };
        for tbl in &t.tables {
            if self.mutable(*tbl) {
                out.untraced = true;
                continue;
            }
            for field in tbl.table.fields() {
                let v = match (field, keys) {
                    (Field::NameKey { .. } | Field::NoKey(_), true) => self.constant(tbl.unit),
                    (Field::ExpressionKey { key, .. }, true) => self.eval(tbl.unit, key),
                    (Field::NameKey { value, .. } | Field::ExpressionKey { value, .. }, false) => {
                        self.eval(tbl.unit, value)
                    }
                    (Field::NoKey(value), false) => self.eval(tbl.unit, value),
                    _ => Vals::untraced(),
                };
                out.join(v);
            }
        }
        out
    }

    /// A table that some analyzed script may change at runtime.
    fn mutable(&self, tbl: Tbl<'a>) -> bool {
        if tbl.frozen {
            return false;
        }
        let owner = &self.units[tbl.unit];
        // Names in the owning script that hold a table constructor, plus its export.
        let holds_table = |name: &str| {
            owner.bindings.get(name).is_some_and(|bs| {
                bs.iter().any(|b| {
                    matches!(b, Bind::Expr(e) if matches!(strip(e), Expression::TableConstructor(_)))
                })
            })
        };
        let export_name = match owner.export.map(strip) {
            Some(Expression::Var(Var::Name(n))) => Some(ident(n)),
            _ => None,
        };
        if owner
            .write_roots
            .iter()
            .any(|r| holds_table(r) || export_name.as_deref() == Some(r.as_str()))
        {
            return true;
        }
        // Another script writes through its alias for the owning module.
        self.units.iter().any(|u| {
            u.imports
                .iter()
                .any(|(alias, &target)| target == tbl.unit && u.write_roots.contains(alias))
        })
    }

    fn field(&self, base: Vals<'a>, key: Option<String>) -> Vals<'a> {
        let mut out = Vals {
            client: base.client,
            untraced: base.untraced,
            constant: base.constant,
            from: base.from.clone(),
            ..Vals::default()
        };
        for tbl in &base.tables {
            if self.mutable(*tbl) {
                out.untraced = true;
                continue;
            }
            let mut found = false;
            for f in tbl.table.fields() {
                let (k, value) = match f {
                    Field::NameKey { key, value, .. } => (Some(ident(key)), &**value),
                    Field::ExpressionKey { key, value, .. } => (string_literal(key), &**value),
                    Field::NoKey(value) => (None, value),
                    _ => continue,
                };
                if key.is_none() || k == key {
                    out.join(self.eval(tbl.unit, value));
                    found = true;
                }
            }
            if !found {
                // `T.Missing` is nil: not an id anyone supplied.
                out.join(self.constant(tbl.unit));
            }
        }
        out
    }

    /// Evaluates `prefix` followed by `suffixes`, handling calls along the way.
    fn eval_chain(&self, unit: usize, prefix: &'a Prefix, suffixes: &[&'a Suffix]) -> Vals<'a> {
        // Find the first call; everything before it is a plain path.
        let first_call = suffixes.iter().position(|s| matches!(s, Suffix::Call(_)));
        let (mut cur, rest) = match first_call {
            Some(i) => {
                let text = chain_text(prefix, &suffixes[..i]);
                let v = match (&suffixes[i], text) {
                    (Suffix::Call(Call::AnonymousCall(args)), Some(text)) => {
                        self.eval_call(unit, &text, args)
                    }
                    (Suffix::Call(Call::MethodCall(m)), Some(text)) => {
                        let text = format!("{text}:{}", ident(m.name()));
                        self.eval_resolved_call(unit, &text)
                    }
                    _ => Vals::untraced(),
                };
                (v, &suffixes[i + 1..])
            }
            None => {
                let base = match prefix {
                    Prefix::Name(n) => self.eval_name(unit, ident(n)),
                    Prefix::Expression(e) => self.eval(unit, e),
                    _ => Vals::untraced(),
                };
                (base, suffixes)
            }
        };
        for s in rest {
            cur = match s {
                Suffix::Index(Index::Dot { name, .. }) => self.field(cur, Some(ident(name))),
                Suffix::Index(Index::Brackets { expression, .. }) => {
                    self.field(cur, string_literal(expression))
                }
                // A call on a computed value (`a.b():c()`).
                _ => Vals::untraced(),
            };
        }
        cur
    }

    fn eval_call(&self, unit: usize, text: &str, args: &'a FunctionArgs) -> Vals<'a> {
        let args: Vec<&Expression> = match args {
            FunctionArgs::Parentheses { arguments, .. } => arguments.iter().collect(),
            _ => Vec::new(),
        };
        match text {
            "require" => {
                let u = &self.units[unit];
                let target = args
                    .first()
                    .and_then(|a| instance_path(a, &u.instances, &u.path))
                    .and_then(|p| {
                        u.import_paths
                            .iter()
                            .find(|(_, ip)| **ip == p)
                            .and_then(|(alias, _)| u.imports.get(alias))
                    });
                match target {
                    Some(&t) => self.module_export(t),
                    None => Vals::untraced(),
                }
            }
            "table.freeze" => {
                let mut v = args
                    .first()
                    .map(|a| self.eval(unit, a))
                    .unwrap_or_else(Vals::untraced);
                for t in &mut v.tables {
                    t.frozen = true;
                }
                v
            }
            "tonumber" | "tostring" | "string.format" | "math.floor" | "math.ceil" | "math.abs"
            | "math.round" | "math.clamp" | "math.min" | "math.max" | "pairs" | "ipairs" => {
                let mut v = Vals::default();
                for a in &args {
                    v.join(self.eval(unit, a));
                }
                if args.is_empty() {
                    v.untraced = true;
                }
                v
            }
            "rawget" => match args.as_slice() {
                [t, k, ..] => {
                    let base = self.eval(unit, t);
                    self.field(base, string_literal(k))
                }
                _ => Vals::untraced(),
            },
            _ => self.eval_resolved_call(unit, text),
        }
    }

    /// Return values of a function the callee text resolves to.
    fn eval_resolved_call(&self, unit: usize, text: &str) -> Vals<'a> {
        let Some((target, body)) = self.resolve(unit, text) else {
            return Vals::untraced();
        };
        self.guarded(Key::Returns(target, body as *const FunctionBody), || {
            let mut returns = Vec::new();
            collect_returns(body.block(), &mut returns);
            let mut v = Vals::default();
            if returns.is_empty() {
                // Returns nothing: nil.
                return self.constant(target);
            }
            for r in returns {
                match r {
                    Some(e) => v.join(self.eval(target, e)),
                    None => v.join(self.constant(target)),
                }
            }
            v
        })
    }

    /// The module's `return` value.
    fn module_export(&self, target: usize) -> Vals<'a> {
        match self.units[target].export {
            Some(e) => self.eval(target, e),
            None => Vals::untraced(),
        }
    }

    /// The function a callee text names from `unit`: one of its own, or one a required
    /// module exports.
    fn resolve(&self, unit: usize, text: &str) -> Option<(usize, &'a FunctionBody)> {
        let u = &self.units[unit];
        if let Some(body) = u.functions.get(text) {
            return Some((unit, *body));
        }
        let pos = text.find(['.', ':'])?;
        let (alias, rest) = text.split_at(pos);
        let target = *u.imports.get(alias)?;
        let m = &self.units[target];
        let field = &rest[1..];
        m.functions
            .iter()
            .find(|(key, _)| m.exported_as(key).as_deref() == Some(field))
            .map(|(_, b)| (target, *b))
    }

    /// Values of parameter `index` of the function with `body` in `unit`.
    fn eval_param(&self, unit: usize, body: *const FunctionBody, index: usize) -> Vals<'a> {
        self.guarded(Key::Param(unit, body, index), || {
            let u = &self.units[unit];
            if u.handler_bodies.contains(&body) {
                return Vals::client();
            }
            let Some(key) = u.key_of_body.get(&body) else {
                // An anonymous function used as a callback.
                return Vals::untraced();
            };
            if u.handler_keys.contains(key) {
                return Vals::client();
            }
            if u.escaped.contains(key) {
                return Vals::untraced();
            }
            let mut sites: Vec<(usize, &CallSite<'a>)> = u
                .calls
                .iter()
                .filter(|c| c.text == *key)
                .map(|c| (unit, c))
                .collect();
            if let Some(field) = u.exported_as(key) {
                // Only the loader script was searched for every caller; for any other
                // module, callers outside the analyzed scripts may exist.
                if unit != 0 {
                    return Vals::untraced();
                }
                for (ui, other) in self.units.iter().enumerate() {
                    for (alias, &t) in &other.imports {
                        if t != unit {
                            continue;
                        }
                        let dotted = format!("{alias}.{field}");
                        let method = format!("{alias}:{field}");
                        if other.escaped.contains(&dotted) || other.handler_keys.contains(&dotted) {
                            return Vals::untraced();
                        }
                        let wanted = if key.contains(':') { &method } else { &dotted };
                        sites.extend(
                            other
                                .calls
                                .iter()
                                .filter(|c| c.text == *wanted)
                                .map(|c| (ui, c)),
                        );
                    }
                }
            }
            if sites.is_empty() {
                return Vals::untraced();
            }
            let mut out = Vals::default();
            for (ui, site) in sites {
                match site.args.get(index) {
                    Some(a) => out.join(self.eval(ui, a)),
                    None => {
                        // Fewer arguments: nil, unless the last one may expand.
                        let expands = site.args.last().is_some_and(|a| {
                            matches!(
                                strip(a),
                                Expression::FunctionCall(_) | Expression::Symbol(_)
                            )
                        });
                        if expands {
                            out.untraced = true;
                        } else {
                            out.join(self.constant(ui));
                        }
                    }
                }
            }
            out
        })
    }
}

/// First values of the `return` statements in `block`, not counting nested functions.
/// `None` for a bare `return`.
fn collect_returns<'a>(block: &'a Block, out: &mut Vec<Option<&'a Expression>>) {
    for stmt in block.stmts() {
        match stmt {
            Stmt::If(i) => {
                collect_returns(i.block(), out);
                for ei in i.else_if().into_iter().flatten() {
                    collect_returns(ei.block(), out);
                }
                if let Some(b) = i.else_block() {
                    collect_returns(b, out);
                }
            }
            Stmt::Do(d) => collect_returns(d.block(), out),
            Stmt::While(w) => collect_returns(w.block(), out),
            Stmt::Repeat(r) => collect_returns(r.block(), out),
            Stmt::GenericFor(g) => collect_returns(g.block(), out),
            Stmt::NumericFor(n) => collect_returns(n.block(), out),
            _ => {}
        }
    }
    if let Some(LastStmt::Return(r)) = block.last_stmt() {
        out.push(r.returns().iter().next());
    }
}
