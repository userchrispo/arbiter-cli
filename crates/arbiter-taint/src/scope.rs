//! Handler discovery: finds the functions that receive client-controlled
//! arguments and the exact line range of each body, so a guard in one
//! handler never vouches for a sink in another.
use full_moon::ast::{
    self, Call, Expression, FunctionArgs, FunctionBody, Index, Parameter, Suffix, Var,
};
use full_moon::visitors::Visitor;
use std::collections::HashMap;

/// Events whose first callback argument is the sending `Player`. Prompt hold
/// and ClickDetector events get no server-side distance checks at all.
const PLAYER_FIRST_EVENTS: &[&str] = &[
    "OnServerEvent",
    "Triggered",
    "TriggerEnded",
    "PromptButtonHoldBegan",
    "PromptButtonHoldEnded",
    "MouseClick",
    "RightMouseClick",
];

/// Networking-library callbacks. ByteNet passes `(data, player)` and Zap
/// passes `(player, data)`, so the player is recognised by name.
const LIBRARY_CALLBACKS: &[&str] = &["listen", "SetCallback"];

const PLAYER_NAMES: &[&str] = &["player", "plr", "client", "sender", "caller", "p"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Handler {
    /// 1-based line holding the parameter list.
    pub start_line: usize,
    /// Character offset of the parameter list on `start_line`, so the
    /// connecting expression (`Admin.OnServerEvent:Connect(`) is not body.
    pub start_col: usize,
    /// 1-based line holding the closing `end`.
    pub end_line: usize,
    /// Parameters a client controls (the sending player excluded).
    pub params: Vec<String>,
    /// Name the handler gives the sending player, when known.
    pub player: Option<String>,
}

impl Handler {
    /// Zero-based line indices covered by the body, clamped to `len`.
    pub fn range(&self, len: usize) -> std::ops::Range<usize> {
        let start = self.start_line.saturating_sub(1).min(len);
        let end = self.end_line.min(len).max(start);
        start..end
    }

    pub fn contains(&self, idx0: usize) -> bool {
        let line = idx0 + 1;
        line >= self.start_line && line <= self.end_line
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    PlayerFirst,
    Library,
}

struct Body {
    start_line: usize,
    start_col: usize,
    end_line: usize,
    params: Vec<String>,
}

fn body_of(body: &FunctionBody) -> Body {
    let params = body
        .parameters()
        .iter()
        .filter_map(|p| match p {
            Parameter::Name(tok) => Some(tok.token().to_string()),
            _ => None,
        })
        .collect();
    let open = body
        .parameters_parentheses()
        .tokens()
        .0
        .token()
        .start_position();
    Body {
        start_line: open.line(),
        // full_moon counts characters from 1.
        start_col: open.character().saturating_sub(1),
        end_line: body.end_token().token().start_position().line(),
        params,
    }
}

fn to_handler(body: Body, shape: Shape) -> Handler {
    match shape {
        Shape::PlayerFirst => {
            let mut params = body.params.into_iter();
            let player = params.next();
            Handler {
                start_line: body.start_line,
                start_col: body.start_col,
                end_line: body.end_line,
                params: params.collect(),
                player,
            }
        }
        Shape::Library => {
            let (players, params): (Vec<_>, Vec<_>) = body
                .params
                .into_iter()
                .partition(|p| PLAYER_NAMES.contains(&p.to_ascii_lowercase().as_str()));
            Handler {
                start_line: body.start_line,
                start_col: body.start_col,
                end_line: body.end_line,
                params,
                player: players.into_iter().next(),
            }
        }
    }
}

#[derive(Default)]
struct Collector {
    handlers: Vec<Handler>,
    named: HashMap<String, Vec<Body>>,
    pending: Vec<(String, Shape)>,
}

impl Collector {
    fn callback(&mut self, expr: &Expression, shape: Shape) {
        match expr {
            Expression::Function(anon) => {
                self.handlers.push(to_handler(body_of(anon.body()), shape));
            }
            Expression::Var(Var::Name(tok)) => {
                self.pending.push((tok.token().to_string(), shape));
            }
            _ => {}
        }
    }

    fn first_arg(args: &FunctionArgs) -> Option<&Expression> {
        match args {
            FunctionArgs::Parentheses { arguments, .. } => arguments.iter().next(),
            _ => None,
        }
    }
}

fn dot_name(suffix: &Suffix) -> Option<String> {
    match suffix {
        Suffix::Index(Index::Dot { name, .. }) => Some(name.token().to_string()),
        _ => None,
    }
}

impl Visitor for Collector {
    fn visit_function_call(&mut self, call: &ast::FunctionCall) {
        let suffixes: Vec<&Suffix> = call.suffixes().collect();
        for (i, suffix) in suffixes.iter().enumerate() {
            let Suffix::Call(c) = suffix else { continue };
            let prev = i.checked_sub(1).and_then(|j| dot_name(suffixes[j]));
            match c {
                // Remote.OnServerEvent:Connect(fn), Prompt.Triggered:Once(fn)
                Call::MethodCall(m) => {
                    let method = m.name().token().to_string();
                    let connects =
                        matches!(method.as_str(), "Connect" | "Once" | "ConnectParallel");
                    if connects
                        && prev
                            .as_deref()
                            .is_some_and(|p| PLAYER_FIRST_EVENTS.contains(&p))
                    {
                        if let Some(arg) = Collector::first_arg(m.args()) {
                            self.callback(arg, Shape::PlayerFirst);
                        }
                    } else if LIBRARY_CALLBACKS.contains(&method.as_str()) {
                        if let Some(arg) = Collector::first_arg(m.args()) {
                            self.callback(arg, Shape::Library);
                        }
                    }
                }
                // Packet.listen(fn), Zap.Event.SetCallback(fn)
                Call::AnonymousCall(args)
                    if prev
                        .as_deref()
                        .is_some_and(|p| LIBRARY_CALLBACKS.contains(&p)) =>
                {
                    if let Some(arg) = Collector::first_arg(args) {
                        self.callback(arg, Shape::Library);
                    }
                }
                _ => {}
            }
        }
    }

    fn visit_assignment(&mut self, assignment: &ast::Assignment) {
        for (var, expr) in assignment
            .variables()
            .iter()
            .zip(assignment.expressions().iter())
        {
            let Var::Expression(var) = var else { continue };
            if var.suffixes().last().and_then(dot_name).as_deref() == Some("OnServerInvoke") {
                self.callback(expr, Shape::PlayerFirst);
            }
        }
    }

    fn visit_function_declaration(&mut self, decl: &ast::FunctionDeclaration) {
        let name = decl.name();
        let parts: Vec<String> = name.names().iter().map(|t| t.token().to_string()).collect();
        // Knit: function Service.Client:Method(player, ...)
        if name.method_name().is_some() && parts.last().map(String::as_str) == Some("Client") {
            self.handlers
                .push(to_handler(body_of(decl.body()), Shape::PlayerFirst));
            return;
        }
        if parts.len() == 1 && name.method_name().is_none() {
            self.named
                .entry(parts[0].clone())
                .or_default()
                .push(body_of(decl.body()));
        }
    }

    fn visit_local_function(&mut self, func: &ast::LocalFunction) {
        self.named
            .entry(func.name().token().to_string())
            .or_default()
            .push(body_of(func.body()));
    }

    fn visit_local_assignment(&mut self, local: &ast::LocalAssignment) {
        for (name, expr) in local.names().iter().zip(local.expressions().iter()) {
            if let Expression::Function(anon) = expr {
                self.named
                    .entry(name.token().to_string())
                    .or_default()
                    .push(body_of(anon.body()));
            }
        }
    }
}

/// Finds every client-reachable handler in a parsed script.
pub(crate) fn discover(ast: &ast::Ast) -> Vec<Handler> {
    let mut c = Collector::default();
    c.visit_ast(ast);
    let pending = std::mem::take(&mut c.pending);
    for (name, shape) in pending {
        if let Some(bodies) = c.named.get(&name) {
            for b in bodies {
                c.handlers.push(to_handler(
                    Body {
                        start_line: b.start_line,
                        start_col: b.start_col,
                        end_line: b.end_line,
                        params: b.params.clone(),
                    },
                    shape,
                ));
            }
        }
    }
    c.handlers.sort_by_key(|h| (h.start_line, h.end_line));
    c.handlers.dedup();
    c.handlers
}

fn is_entry_line(l: &str) -> bool {
    PLAYER_FIRST_EVENTS
        .iter()
        .any(|e| l.contains(&format!(".{e}")))
        || l.contains(".OnServerInvoke")
        || l.contains(".Client:")
        || l.contains(".listen(")
        || l.contains(".SetCallback(")
}

/// Cheap pre-check that lets a scan skip parsing: true only when every entry
/// point is an inline `function(...)` whose one-line parameter list holds no
/// client-controlled name. Named callbacks and multi-line headers return false.
pub(crate) fn entries_take_no_client_args(lines: &[&str]) -> bool {
    lines.iter().filter(|l| is_entry_line(l)).all(|l| {
        let Some(f) = l.find("function") else {
            return false;
        };
        let rest = &l[f..];
        let Some(open) = rest.find('(') else {
            return false;
        };
        let Some(close) = rest[open..].find(')') else {
            return false;
        };
        let idents: Vec<&str> = rest[open + 1..open + close]
            .split(',')
            .filter_map(|p| {
                let n = p.split(':').next()?.trim();
                (!n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                    .then_some(n)
            })
            .collect();
        let library = l.contains(".listen(") || l.contains(".SetCallback(");
        match idents.as_slice() {
            [] => true,
            [one] => !library || PLAYER_NAMES.contains(&one.to_ascii_lowercase().as_str()),
            _ => false,
        }
    })
}

/// Text fallback for sources full_moon cannot parse: each handler runs from
/// its connecting line to the line before the next one.
pub(crate) fn discover_textual(lines: &[&str]) -> Vec<Handler> {
    let starts: Vec<usize> = (0..lines.len())
        .filter(|&i| is_entry_line(lines[i]))
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(n, &s)| {
            let end = starts.get(n + 1).copied().unwrap_or(lines.len());
            let header = lines[s];
            let start_col = header
                .find("function")
                .map_or(0, |b| header[..b].chars().count());
            let params: Vec<String> = header
                .find("function")
                .and_then(|p| {
                    let rest = &header[p..];
                    let open = rest.find('(')?;
                    let close = rest[open..].find(')')? + open;
                    Some(
                        rest[open + 1..close]
                            .split(',')
                            .filter_map(|p| {
                                let n = p.split(':').next()?.trim();
                                (!n.is_empty()
                                    && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                                .then(|| n.to_string())
                            })
                            .collect(),
                    )
                })
                .unwrap_or_default();
            let mut it = params.into_iter();
            let player = it.next();
            Handler {
                start_line: s + 1,
                start_col,
                end_line: end.max(s + 1),
                params: it.collect(),
                player,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(src: &str) -> Vec<Handler> {
        discover(&full_moon::parse(src).expect("parse"))
    }

    #[test]
    fn discovers_anonymous_named_invoke_knit_and_library_handlers() {
        let src = r#"
local function onBuy(player, itemId, qty)
    print(qty)
end
Buy.OnServerEvent:Connect(onBuy)
Rename.OnServerEvent:Connect(function(plr, newName)
end)
Fetch.OnServerInvoke = function(player, key)
    return key
end
function Shop.Client:Purchase(player, sku: string)
end
Packet.listen(function(data, player)
end)
Prompt.PromptButtonHoldBegan:Connect(function(player) end)
Other.Changed:Connect(function(value) end)
"#;
        let hs = find(src);
        let params: Vec<Vec<String>> = hs.iter().map(|h| h.params.clone()).collect();
        assert_eq!(
            params,
            vec![
                vec!["itemId".to_string(), "qty".into()],
                vec!["newName".into()],
                vec!["key".into()],
                vec!["sku".into()],
                vec!["data".into()],
                vec![],
            ]
        );
        assert_eq!((hs[0].start_line, hs[0].end_line), (2, 4));
        assert_eq!(
            &src.lines().nth(5).unwrap()[hs[1].start_col..],
            "(plr, newName)"
        );
        assert_eq!(hs[4].player.as_deref(), Some("player"));
        let lines: Vec<&str> = src.lines().collect();
        assert!(!entries_take_no_client_args(&lines));
        assert!(entries_take_no_client_args(&[
            "X.OnServerEvent:Connect(function(_player: Player, ...: any)",
            "Part.ClickDetector.MouseClick:Connect(function(player)",
        ]));
    }
}
