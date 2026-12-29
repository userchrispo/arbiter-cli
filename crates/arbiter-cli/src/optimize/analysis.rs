use super::{rules::*, Site};
use full_moon::{
    ast::{
        luau::{IfConditionBinding, TypeInfo},
        *,
    },
    tokenizer::{Lexer, LexerResult, Symbol, TokenReference, TokenType},
    visitors::Visitor,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ptr::from_ref,
};

type Groups = BTreeMap<&'static str, (usize, Site)>;

// Delimiter groups are sibling subtrees. An operator outside a group can
// enclose it on either side, but a recursive descent into one child cannot
// also descend into its sibling. Keep the most expensive child, including
// its descendants, until every operator in the parent has been charged.
#[derive(Default)]
struct Budget {
    operators: usize,
    child_operators: usize,
    span: usize,
    child_span: usize,
}

impl Budget {
    fn include(&mut self, child: Self) {
        self.child_operators = self
            .child_operators
            .max(child.operators + child.child_operators);
        self.child_span = self.child_span.max(1 + child.span + child.child_span);
    }
}

pub(super) fn inspect(source: &str) -> Result<Groups, String> {
    // full_moon has no depth limit. Screen tokens before recursive parsing,
    // counting even flat chains of operators that can form a deep tree.
    if source.len() > 1024 * 1024 {
        return Err(" (candidate exceeds 1 MiB)".into());
    }
    let mut lexer = Lexer::new(source, LuaVersion::new());
    let mut tokens = 0;
    let mut budget = Budget::default();
    let mut closers = Vec::new();
    let mut blocks = 0_usize;
    let mut max_depth = 0;
    let mut condition = false;
    while let Some(token) = lexer.consume() {
        let LexerResult::Ok(t) = token else {
            return Err(" (invalid Luau token)".into());
        };
        tokens += 1;
        match t.token_type() {
            TokenType::Symbol { symbol } => {
                use Symbol::*;
                match symbol {
                    LeftParen | LeftBracket | LeftBrace => {
                        let expected = match symbol {
                            LeftParen => RightParen,
                            LeftBracket => RightBracket,
                            _ => RightBrace,
                        };
                        closers.push((expected, std::mem::take(&mut budget)));
                    }
                    RightParen | RightBracket | RightBrace => {
                        let Some((_, mut parent)) = closers.pop().filter(|(s, _)| s == symbol)
                        else {
                            return Err(format!(
                                ":{} (unmatched Luau delimiter)",
                                t.token().start_position().line()
                            ));
                        };
                        parent.include(budget);
                        budget = parent;
                    }
                    Do | Function | Repeat | If => {
                        blocks += 1;
                        budget.span += 1;
                    }
                    End | Until => {
                        blocks = blocks.saturating_sub(1);
                    }
                    // Preserve the dense-syntax check between declarations.
                    // Exclude grouped locals and Luau's if/elseif bindings.
                    // Only the statement span resets here. Keep the operator
                    // charge of the root group and the peak nesting depth.
                    Local if closers.is_empty() && !condition => {
                        budget.span = 0;
                        budget.child_span = 0;
                    }
                    Comma | Dot | Colon | Equal | Local | Semicolon | True | False | Nil => (),
                    Then | Else | Return | For | While | In | Break => budget.span += 1,
                    _ => {
                        budget.operators += 1;
                        budget.span += 1;
                    }
                }
            }
            TokenType::InterpolatedString { .. } => {
                budget.operators += 1;
                budget.span += 1;
            }
            _ => (),
        }
        condition = t.is_symbol(Symbol::If) || t.is_symbol(Symbol::ElseIf);
        max_depth = max_depth.max(blocks + closers.len());
        if tokens > 65_536
            || max_depth > 128
            || budget.operators + budget.child_operators + max_depth > 1_024
            || budget.span + budget.child_span + closers.len() > 1_024
        {
            return Err(format!(
                ":{} (candidate exceeds parser complexity limit)",
                t.token().start_position().line()
            ));
        }
    }

    if !closers.is_empty() {
        return Err(format!(
            ":{} (unmatched Luau delimiter)",
            source.lines().count()
        ));
    }

    let ast = full_moon::parse(source).map_err(|errors| {
        let pos = errors[0].range().0;
        format!(
            ":{}:{} (invalid or unsupported Luau)",
            pos.line(),
            pos.character()
        )
    })?;
    let mut walk = Walk::default();
    walk.bindings.visit_ast(&ast);
    walk.visit_ast(&ast);
    Ok(walk.groups)
}

fn name(token: &TokenReference) -> &str {
    match token.token_type() {
        TokenType::Identifier { identifier } => identifier.as_str(),
        _ => "",
    }
}

// Conservative resolution. Use only unique bindings from top-level locals.
// A reassignment or shadow anywhere in the script disqualifies that name.
#[derive(Default)]
struct Bindings(HashMap<String, usize>);

impl Bindings {
    fn add(&mut self, token: &TokenReference) {
        *self.0.entry(name(token).into()).or_default() += 1;
    }
    fn write(&mut self, var: &Var) {
        if let Var::Name(n) = var {
            self.add(n);
        }
    }
}

impl Visitor for Bindings {
    fn visit_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::LocalAssignment(a) => a.names().iter().for_each(|n| self.add(n)),
            Stmt::ConstAssignment(a) => a.names().iter().for_each(|n| self.add(n)),
            Stmt::Assignment(a) => a.variables().iter().for_each(|v| self.write(v)),
            Stmt::CompoundAssignment(a) => self.write(a.lhs()),
            Stmt::GenericFor(f) => f.names().iter().for_each(|n| self.add(n)),
            Stmt::NumericFor(f) => self.add(f.index_variable()),
            Stmt::LocalFunction(f) => self.add(f.name()),
            Stmt::ConstFunction(f) => self.add(f.name()),
            Stmt::FunctionDeclaration(f)
                if f.name().names().len() == 1 && f.name().method_name().is_none() =>
            {
                self.add(f.name().names().iter().next().unwrap());
            }
            _ => (),
        }
    }
    fn visit_parameter(&mut self, p: &Parameter) {
        if let Parameter::Name(n) = p {
            self.add(n);
        }
    }
    fn visit_if_condition_binding(&mut self, b: &IfConditionBinding) {
        self.add(b.name());
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Root {
    Game,
    Protected,
    Run,
    Signal(&'static str),
    Workspace,
    DataStores,
    Store,
    Instance,
    Create,
    Task,
    Spawn(&'static str),
    Other,
}

fn service(s: &str) -> Root {
    match s {
        "RunService" => Root::Run,
        "DataStoreService" => Root::DataStores,
        "Workspace" => Root::Workspace,
        _ => Root::Other,
    }
}

fn next_root(root: Root, suffix: &Suffix) -> Root {
    match suffix {
        Suffix::Index(Index::Dot { name: n, .. }) => match (root, name(n)) {
            (Root::Game, s) => service(s),
            (Root::Instance, "new") => Root::Create,
            (Root::Task, "spawn") => Root::Spawn("task.spawn"),
            (Root::Task, "defer") => Root::Spawn("task.defer"),
            (Root::Run, s) => [
                "Heartbeat",
                "PreRender",
                "PreSimulation",
                "PostSimulation",
                "PreAnimation",
                "Stepped",
                "RenderStepped",
            ]
            .into_iter()
            .find(|&v| v == s)
            .map_or(Root::Other, Root::Signal),
            _ => Root::Other,
        },
        Suffix::Call(Call::MethodCall(m)) => match (root, name(m.name()), m.args()) {
            (Root::Game, "GetService", FunctionArgs::Parentheses { arguments, .. })
                if arguments.len() == 1 =>
            {
                if let Some(Expression::String(t)) = arguments.iter().next() {
                    if let TokenType::StringLiteral { literal, .. } = t.token_type() {
                        return service(literal);
                    }
                }
                Root::Other
            }
            (Root::DataStores, "GetDataStore" | "GetOrderedDataStore", _) => Root::Store,
            _ => Root::Other,
        },
        _ => Root::Other,
    }
}

#[derive(Default)]
struct Walk {
    bindings: Bindings,
    aliases: HashMap<String, Root>,
    // Index the exact callback and loop body nodes before entering them. A
    // nested closure has its own execution context, as does a nested callback.
    // Use addresses only as identities in this immutable AST, never dereference.
    // Node::start_position can recursively traverse entire nested subtrees.
    registrations: HashMap<*const FunctionBody, (&'static str, usize)>,
    functions: Vec<Option<(&'static str, usize)>>,
    loop_bodies: HashSet<*const Block>,
    branches: HashMap<*const Block, bool>,
    guarded: HashMap<*const Expression, bool>,
    conditional: usize,
    unreachable: usize,
    loops: usize,
    blocks: usize,
    types: usize,
    groups: Groups,
}

impl Walk {
    fn root(&self, prefix: &Prefix) -> Root {
        let Prefix::Name(n) = prefix else {
            return Root::Other;
        };
        let id = name(n);
        if self.bindings.0.contains_key(id) {
            return self.aliases.get(id).copied().unwrap_or(Root::Other);
        }
        match id {
            "game" => Root::Game,
            "pcall" | "xpcall" => Root::Protected,
            "workspace" => Root::Workspace,
            "Instance" => Root::Instance,
            "task" => Root::Task,
            _ => Root::Other,
        }
    }

    fn register(&mut self, root: Root, call: &MethodCall) {
        let (event, index) = match (root, name(call.name())) {
            (Root::Signal(s), "Connect" | "ConnectParallel") => (s, 0),
            (Root::Run, "BindToRenderStep") => ("BindToRenderStep", 2),
            _ => return,
        };
        self.callback(call.args(), index, (event, self.loops));
    }

    fn callback(&mut self, args: &FunctionArgs, index: usize, context: (&'static str, usize)) {
        let FunctionArgs::Parentheses { arguments, .. } = args else {
            return;
        };
        if let Some(Expression::Function(f)) = arguments.iter().nth(index) {
            self.registrations.insert(from_ref(f.body()), context);
        }
    }

    fn record(
        &mut self,
        rule: &'static Rule,
        operation: &str,
        token: &TokenReference,
        known: bool,
    ) {
        let Some(Some((callback, outer))) = self.functions.last().copied() else {
            return;
        };
        let in_loop = self.loops > outer;
        if self.unreachable > 0 || (!in_loop && rule.loop_only) {
            return;
        }
        let rendering = matches!(callback, "PreRender" | "RenderStepped" | "BindToRenderStep");
        let conditional = self.conditional > 0;
        let pos = token.token().start_position();
        let site = Site {
            rule,
            callback,
            in_loop,
            conditional,
            kind: if known && !conditional {
                "high_confidence_static"
            } else {
                "potential"
            },
            operation: operation.into(),
            priority: rule.weight + u8::from(in_loop) + u8::from(rendering) + u8::from(known)
                - 2 * u8::from(conditional),
            confidence: if known { "high" } else { "medium" },
            line: pos.line(),
            column: pos.character(),
        };
        let group = self.groups.entry(rule.id);
        if let std::collections::btree_map::Entry::Occupied(mut e) = group {
            let (count, leader) = e.get_mut();
            *count += 1;
            if site.priority > leader.priority {
                *leader = site;
            }
        } else {
            group.or_insert((1, site));
        }
    }

    fn chain<'a>(&mut self, prefix: &Prefix, suffixes: impl Iterator<Item = &'a Suffix>) {
        if self.types > 0 {
            return;
        }
        let mut root = self.root(prefix);
        let mut prev: Option<&Suffix> = None;
        for suffix in suffixes {
            // Protected calls invoke their first argument immediately. Other
            // nested functions are separate unless registered on RunService.
            if let (Root::Protected, Suffix::Call(Call::AnonymousCall(args)), Some(Some(ctx))) =
                (root, suffix, self.functions.last().copied())
            {
                self.callback(args, 0, ctx);
            }
            if let Suffix::Call(Call::MethodCall(m)) = suffix {
                self.register(root, m);
                let method = name(m.name());
                match (root, method) {
                    (
                        Root::Store,
                        "UpdateAsync" | "SetAsync" | "IncrementAsync" | "RemoveAsync",
                    ) => self.record(&STORE, method, m.name(), true),
                    (Root::Store, "GetAsync") => self.record(&READ, method, m.name(), true),
                    (_, "FireServer" | "FireClient" | "FireAllClients") => {
                        self.record(&REMOTE, method, m.name(), false)
                    }
                    (_, "GetDescendants") => {
                        self.record(&DESCENDANTS, method, m.name(), root == Root::Workspace)
                    }
                    (
                        Root::Workspace,
                        "Raycast"
                        | "GetPartBoundsInBox"
                        | "GetPartBoundsInRadius"
                        | "GetPartsInPart",
                    ) => self.record(&PHYSICS, method, m.name(), true),
                    _ => (),
                }
            }
            if let (
                Some(Suffix::Index(Index::Dot { name: n, .. })),
                Suffix::Call(Call::AnonymousCall(_)),
            ) = (prev, suffix)
            {
                match root {
                    Root::Create => self.record(&INSTANCE, "Instance.new", n, true),
                    Root::Spawn(s) => self.record(&TASK, s, n, true),
                    _ => (),
                }
            }
            prev = Some(suffix);
            root = next_root(root, suffix);
        }
    }
}

// Avoid claiming a direct frame path for the unselected side of a literal
// conditional. For unknown conditions retain the lead with reduced priority.
fn truth(expr: &Expression) -> Option<bool> {
    match expr {
        Expression::Symbol(t) if t.is_symbol(Symbol::False) || t.is_symbol(Symbol::Nil) => {
            Some(false)
        }
        Expression::Symbol(t) if t.is_symbol(Symbol::True) => Some(true),
        Expression::Parentheses { expression, .. } => truth(expression),
        _ => None,
    }
}

impl Visitor for Walk {
    fn visit_expression(&mut self, expr: &Expression) {
        if let Some(&never) = self.guarded.get(&from_ref(expr)) {
            self.conditional += 1;
            self.unreachable += usize::from(never);
        }
        match expr {
            Expression::BinaryOperator { lhs, binop, rhs } => {
                let skip_on = match binop {
                    BinOp::And(_) => false,
                    BinOp::Or(_) => true,
                    _ => return,
                };
                self.guarded
                    .insert(from_ref(rhs.as_ref()), truth(lhs) == Some(skip_on));
            }
            Expression::IfExpression(i) => {
                let condition = truth(i.condition());
                self.guarded
                    .insert(from_ref(i.if_expression()), condition == Some(false));
                let mut taken = condition == Some(true);
                for branch in i.else_if_expressions().into_iter().flatten() {
                    self.guarded.insert(from_ref(branch.condition()), taken);
                    let condition = truth(branch.condition());
                    self.guarded.insert(
                        from_ref(branch.expression()),
                        taken || condition == Some(false),
                    );
                    taken |= condition == Some(true);
                }
                self.guarded.insert(from_ref(i.else_expression()), taken);
            }
            _ => (),
        }
    }

    fn visit_expression_end(&mut self, expr: &Expression) {
        if let Some(never) = self.guarded.remove(&from_ref(expr)) {
            self.conditional -= 1;
            self.unreachable -= usize::from(never);
        }
    }

    fn visit_local_assignment_end(&mut self, a: &LocalAssignment) {
        if self.blocks != 1 || a.names().len() != 1 || a.expressions().len() != 1 {
            return;
        }
        let id = name(a.names().iter().next().unwrap());
        if self.bindings.0.get(id) != Some(&1) {
            return;
        }
        let root = match a.expressions().iter().next().unwrap() {
            Expression::FunctionCall(c) => c.suffixes().fold(self.root(c.prefix()), next_root),
            Expression::Var(Var::Expression(v)) => {
                v.suffixes().fold(self.root(v.prefix()), next_root)
            }
            _ => Root::Other,
        };
        if matches!(
            root,
            Root::Run | Root::DataStores | Root::Store | Root::Workspace
        ) {
            self.aliases.insert(id.to_owned(), root);
        }
    }

    fn visit_function_call(&mut self, c: &FunctionCall) {
        self.chain(c.prefix(), c.suffixes());
    }
    fn visit_var_expression(&mut self, v: &VarExpression) {
        self.chain(v.prefix(), v.suffixes());
    }
    fn visit_function_body(&mut self, body: &FunctionBody) {
        let event = self.registrations.remove(&from_ref(body));
        self.functions.push(event);
    }
    fn visit_function_body_end(&mut self, _: &FunctionBody) {
        self.functions.pop();
    }

    fn visit_stmt(&mut self, stmt: &Stmt) {
        let block = match stmt {
            Stmt::If(i) => {
                let condition = truth(i.condition());
                self.branches
                    .insert(from_ref(i.block()), condition == Some(false));
                let mut taken = condition == Some(true);
                for branch in i.else_if().into_iter().flatten() {
                    self.guarded.insert(from_ref(branch.condition()), taken);
                    let condition = truth(branch.condition());
                    self.branches
                        .insert(from_ref(branch.block()), taken || condition == Some(false));
                    taken |= condition == Some(true);
                }
                if let Some(b) = i.else_block() {
                    self.branches.insert(from_ref(b), taken);
                }
                return;
            }
            Stmt::NumericFor(f) => f.block(),
            Stmt::GenericFor(f) => f.block(),
            Stmt::While(f) => {
                if truth(f.condition()) == Some(false) {
                    self.branches.insert(from_ref(f.block()), true);
                }
                f.block()
            }
            Stmt::Repeat(f) => f.block(),
            Stmt::FunctionCall(c) => {
                // A standalone call discards its handle. An assignment may
                // intentionally retain the connection for later cleanup.
                if let Some(Suffix::Call(Call::MethodCall(m))) = c.suffixes().last() {
                    if matches!(name(m.name()), "Connect" | "ConnectParallel") && self.types == 0 {
                        self.record(&CONNECT, name(m.name()), m.name(), false);
                    }
                }
                return;
            }
            _ => return,
        };
        self.loop_bodies.insert(from_ref(block));
    }
    fn visit_block(&mut self, b: &Block) {
        self.blocks += 1;
        if let Some(&never) = self.branches.get(&from_ref(b)) {
            self.conditional += 1;
            self.unreachable += usize::from(never);
        }
        if self.loop_bodies.contains(&from_ref(b)) {
            self.loops += 1;
        }
    }
    fn visit_block_end(&mut self, b: &Block) {
        self.blocks -= 1;
        if let Some(never) = self.branches.remove(&from_ref(b)) {
            self.conditional -= 1;
            self.unreachable -= usize::from(never);
        }
        if self.loop_bodies.remove(&from_ref(b)) {
            self.loops -= 1;
        }
    }
    fn visit_type_info(&mut self, _: &TypeInfo) {
        self.types += 1;
    }
    fn visit_type_info_end(&mut self, _: &TypeInfo) {
        self.types -= 1;
    }
}
