//! A small, non-recursive Luau tokenizer plus a function index.
//!
//! The fuzzer only needs shallow facts about a game's source (remote names, action
//! allow-lists, which payload fields a handler reads), so it works on tokens rather
//! than a full AST. The lexer never recurses, so deeply nested free models cannot
//! overflow the stack, and malformed input simply produces fewer facts.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tk {
    Ident,
    Number,
    Str,
    Sym,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Token {
    pub kind: Tk,
    pub text: String,
    pub line: usize,
}

impl Token {
    pub fn is(&self, kind: Tk, text: &str) -> bool {
        self.kind == kind && self.text == text
    }
    pub fn sym(&self, text: &str) -> bool {
        self.is(Tk::Sym, text)
    }
    pub fn kw(&self, text: &str) -> bool {
        self.is(Tk::Ident, text)
    }
}

const MULTI_SYMS: [&str; 18] = [
    "...", "..=", "//=", "..", "==", "~=", "<=", ">=", "//", "+=", "-=", "*=", "/=", "%=", "^=",
    "::", "->", "|>",
];

/// Splits Luau source into tokens. Comments and whitespace are dropped; string
/// tokens hold their raw contents (escapes are kept as written, which is fine for
/// the identifier-like literals the fuzzer looks for).
pub(crate) fn tokenize(src: &str) -> Vec<Token> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comments
        if c == b'-' && b.get(i + 1) == Some(&b'-') {
            i += 2;
            if let Some((level, start)) = long_bracket_open(b, i) {
                let (end, lines) = long_bracket_close(b, start, level);
                line += lines;
                i = end;
            } else {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            continue;
        }
        // Long strings
        if c == b'[' {
            if let Some((level, start)) = long_bracket_open(b, i) {
                let tok_line = line;
                let (end, lines) = long_bracket_close(b, start, level);
                let content_end = end.saturating_sub(level + 2).max(start);
                out.push(Token {
                    kind: Tk::Str,
                    text: String::from_utf8_lossy(&b[start..content_end]).into_owned(),
                    line: tok_line,
                });
                line += lines;
                i = end;
                continue;
            }
        }
        if c == b'"' || c == b'\'' || c == b'`' {
            let tok_line = line;
            let quote = c;
            let start = i + 1;
            let mut j = start;
            let mut brace = 0usize;
            while j < b.len() {
                let d = b[j];
                if d == b'\\' {
                    if b.get(j + 1) == Some(&b'\n') {
                        line += 1;
                    }
                    j += 2;
                    continue;
                }
                if d == b'\n' {
                    line += 1;
                    if quote != b'`' {
                        break; // unterminated string: stop at the line end
                    }
                }
                if quote == b'`' {
                    if d == b'{' {
                        brace += 1;
                    } else if d == b'}' && brace > 0 {
                        brace -= 1;
                    }
                }
                if d == quote && brace == 0 {
                    break;
                }
                j += 1;
            }
            let end = j.min(b.len());
            out.push(Token {
                kind: Tk::Str,
                text: String::from_utf8_lossy(&b[start..end]).into_owned(),
                line: tok_line,
            });
            i = (j + 1).min(b.len().max(j + 1));
            continue;
        }
        if c.is_ascii_digit() || (c == b'.' && b.get(i + 1).is_some_and(|d| d.is_ascii_digit())) {
            let start = i;
            let hex = c == b'0' && matches!(b.get(i + 1), Some(b'x') | Some(b'X'));
            i += 1;
            while i < b.len() {
                let d = b[i];
                if d == b'.' && b.get(i + 1) == Some(&b'.') {
                    break;
                }
                let exp_sign = (d == b'+' || d == b'-') && !hex && matches!(b[i - 1], b'e' | b'E');
                if d.is_ascii_alphanumeric() || d == b'_' || d == b'.' || exp_sign {
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(Token {
                kind: Tk::Number,
                text: String::from_utf8_lossy(&b[start..i]).into_owned(),
                line,
            });
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(Token {
                kind: Tk::Ident,
                text: String::from_utf8_lossy(&b[start..i]).into_owned(),
                line,
            });
            continue;
        }
        if !c.is_ascii() {
            // Skip a whole UTF-8 sequence outside strings (invalid Luau anyway).
            i += 1;
            while i < b.len() && (b[i] & 0xC0) == 0x80 {
                i += 1;
            }
            continue;
        }
        let rest = &b[i..];
        let sym = MULTI_SYMS
            .iter()
            .find(|s| rest.starts_with(s.as_bytes()))
            .map(|s| s.to_string())
            .unwrap_or_else(|| (c as char).to_string());
        i += sym.len();
        out.push(Token {
            kind: Tk::Sym,
            text: sym,
            line,
        });
    }
    out
}

/// `[`, any number of `=`, `[` starting at `i`: returns (level, content start).
fn long_bracket_open(b: &[u8], i: usize) -> Option<(usize, usize)> {
    if b.get(i) != Some(&b'[') {
        return None;
    }
    let mut j = i + 1;
    while b.get(j) == Some(&b'=') {
        j += 1;
    }
    (b.get(j) == Some(&b'[')).then_some((j - i - 1, j + 1))
}

/// Finds `]`, `level` × `=`, `]` from `start`: returns (index after it, newlines skipped).
fn long_bracket_close(b: &[u8], start: usize, level: usize) -> (usize, usize) {
    let mut j = start;
    let mut lines = 0;
    while j < b.len() {
        if b[j] == b'\n' {
            lines += 1;
        }
        if b[j] == b']' {
            let mut k = j + 1;
            let mut eq = 0;
            while b.get(k) == Some(&b'=') {
                eq += 1;
                k += 1;
            }
            if eq == level && b.get(k) == Some(&b']') {
                return (k + 1, lines);
            }
        }
        j += 1;
    }
    (b.len(), lines)
}

/// Tokens after which `if` starts an if-expression (which has no `end`).
fn starts_expression_context(prev: &Token) -> bool {
    match prev.kind {
        Tk::Sym => !matches!(prev.text.as_str(), ")" | "]" | "}" | ";"),
        Tk::Ident => matches!(prev.text.as_str(), "return" | "and" | "or" | "not" | "in"),
        _ => false,
    }
}

/// Index of the `end` (or `until`) that closes the block opened at `open`
/// (`function`, `if`, `do`, `repeat`). Returns `tokens.len()` when unterminated.
pub(crate) fn block_end(tokens: &[Token], open: usize) -> usize {
    let mut depth = 0usize;
    let mut i = open;
    while i < tokens.len() {
        let t = &tokens[i];
        if t.kind == Tk::Ident && !is_field_name(tokens, i) {
            match t.text.as_str() {
                "function" | "do" | "repeat" => depth += 1,
                "if" => {
                    let expr = i > 0 && starts_expression_context(&tokens[i - 1]);
                    if !expr {
                        depth += 1;
                    }
                }
                "end" | "until" => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return i;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    tokens.len()
}

/// True when the identifier at `i` is a field or method name (`a.end`, `a:do`).
fn is_field_name(tokens: &[Token], i: usize) -> bool {
    i > 0 && (tokens[i - 1].sym(".") || tokens[i - 1].sym(":"))
}

/// Index of the bracket that closes the one at `open` (`(`, `{` or `[`).
pub(crate) fn matching_close(tokens: &[Token], open: usize) -> usize {
    let (o, c) = match tokens.get(open).map(|t| t.text.as_str()) {
        Some("(") => ("(", ")"),
        Some("{") => ("{", "}"),
        Some("[") => ("[", "]"),
        _ => return open,
    };
    let mut depth = 0usize;
    for (i, t) in tokens.iter().enumerate().skip(open) {
        if t.sym(o) {
            depth += 1;
        } else if t.sym(c) {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i;
            }
        }
    }
    tokens.len()
}

/// A function literal or declaration found in a script.
#[derive(Debug, Clone)]
pub(crate) struct FuncDef {
    /// Dotted name (`PlayerService.onIntent`, `pickUp`); `None` for anonymous functions.
    pub name: Option<String>,
    pub params: Vec<String>,
    /// Index of the `function` keyword.
    pub kw: usize,
    /// First token of the body (after the parameter list).
    pub body_start: usize,
    /// Index of the closing `end` (exclusive bound of the body).
    pub body_end: usize,
}

impl FuncDef {
    pub fn last_name(&self) -> Option<&str> {
        self.name.as_deref().map(last_segment)
    }
}

pub(crate) fn last_segment(name: &str) -> &str {
    name.rsplit(['.', ':']).next().unwrap_or(name)
}

/// Every `function` in the token stream, with its name when it has one.
pub(crate) fn index_functions(tokens: &[Token]) -> Vec<FuncDef> {
    let mut out = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        if !t.kw("function") || is_field_name(tokens, i) {
            continue;
        }
        let mut j = i + 1;
        let mut name: Option<String> = None;
        let mut is_method = false;
        // `function A.b:c(` / `local function f(`
        if tokens.get(j).is_some_and(|t| t.kind == Tk::Ident) {
            let mut n = tokens[j].text.clone();
            j += 1;
            while j + 1 < tokens.len()
                && (tokens[j].sym(".") || tokens[j].sym(":"))
                && tokens[j + 1].kind == Tk::Ident
            {
                if tokens[j].sym(":") {
                    is_method = true;
                }
                n.push('.');
                n.push_str(&tokens[j + 1].text);
                j += 2;
            }
            name = Some(n);
        } else if i >= 2 && tokens[i - 1].sym("=") {
            name = dotted_chain_before(tokens, i - 1);
        }
        // Generic parameters `<T>` before `(`
        if tokens.get(j).is_some_and(|t| t.sym("<")) {
            while j < tokens.len() && !tokens[j].sym(">") {
                j += 1;
            }
            j += 1;
        }
        if !tokens.get(j).is_some_and(|t| t.sym("(")) {
            continue;
        }
        let close = matching_close(tokens, j);
        let mut params = Vec::new();
        if is_method {
            params.push("self".to_string());
        }
        let mut depth = 0usize;
        let mut expect_name = true;
        for t in tokens.iter().take(close).skip(j + 1) {
            match t.text.as_str() {
                "(" | "{" | "[" | "<" if t.kind == Tk::Sym => depth += 1,
                ")" | "}" | "]" | ">" if t.kind == Tk::Sym => depth = depth.saturating_sub(1),
                "," if t.kind == Tk::Sym && depth == 0 => expect_name = true,
                _ => {
                    if expect_name && depth == 0 {
                        if t.kind == Tk::Ident || t.sym("...") {
                            params.push(t.text.clone());
                        }
                        expect_name = false;
                    }
                }
            }
        }
        let body_end = block_end(tokens, i);
        out.push(FuncDef {
            name,
            params,
            kw: i,
            body_start: (close + 1).min(tokens.len()),
            body_end,
        });
    }
    out
}

/// Dotted identifier chain ending just before `end_exclusive` (`A.b.c` in `A.b.c =`).
pub(crate) fn dotted_chain_before(tokens: &[Token], end_exclusive: usize) -> Option<String> {
    let mut k = end_exclusive;
    let mut parts: Vec<&str> = Vec::new();
    loop {
        if k == 0 || tokens[k - 1].kind != Tk::Ident {
            break;
        }
        parts.push(&tokens[k - 1].text);
        k -= 1;
        if k >= 2 && (tokens[k - 1].sym(".") || tokens[k - 1].sym(":")) {
            k -= 1;
            continue;
        }
        break;
    }
    if parts.is_empty() {
        return None;
    }
    parts.reverse();
    Some(parts.join("."))
}

/// Dotted identifier chain starting at `start` (`a.b.c`); returns (name, index after).
pub(crate) fn dotted_chain_at(tokens: &[Token], start: usize) -> Option<(String, usize)> {
    let first = tokens.get(start)?;
    if first.kind != Tk::Ident {
        return None;
    }
    let mut n = first.text.clone();
    let mut j = start + 1;
    while j + 1 < tokens.len()
        && (tokens[j].sym(".") || tokens[j].sym(":"))
        && tokens[j + 1].kind == Tk::Ident
    {
        n.push('.');
        n.push_str(&tokens[j + 1].text);
        j += 2;
    }
    Some((n, j))
}

/// Splits the argument list of the call whose `(` is at `open` into token ranges.
pub(crate) fn call_args(tokens: &[Token], open: usize) -> Vec<(usize, usize)> {
    let close = matching_close(tokens, open);
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut i = open + 1;
    let mut start = i;
    while i < close {
        let t = &tokens[i];
        // Commas inside a function literal argument are not bracketed: skip its body.
        if t.kw("function") && !is_field_name(tokens, i) {
            i = block_end(tokens, i) + 1;
            continue;
        }
        if t.kind == Tk::Sym {
            match t.text.as_str() {
                "(" | "{" | "[" => depth += 1,
                ")" | "}" | "]" => depth = depth.saturating_sub(1),
                "," if depth == 0 => {
                    args.push((start, i));
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if start < close.min(tokens.len()) {
        args.push((start, close.min(tokens.len())));
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexes_strings_comments_and_long_brackets() {
        let src = "local a = \"x\\\"y\" -- c\n--[==[ long\n]==] local b = [[s\nt]] `i{a}`\nx = 0x1F + 1e-3";
        let toks = tokenize(src);
        let strs: Vec<_> = toks
            .iter()
            .filter(|t| t.kind == Tk::Str)
            .map(|t| t.text.as_str())
            .collect();
        assert_eq!(strs, vec!["x\\\"y", "s\nt", "i{a}"]);
        let x = toks.iter().find(|t| t.kw("x")).unwrap();
        assert_eq!(x.line, 5);
        assert!(toks.iter().any(|t| t.is(Tk::Number, "1e-3")));
    }

    #[test]
    fn block_end_ignores_if_expressions() {
        let src = "local function f(a, b: number): number\n  local t = if a then 1 else 2\n  if b then\n    for i = 1, 2 do end\n  end\n  return t\nend\nlocal z = 1";
        let toks = tokenize(src);
        let defs = index_functions(&toks);
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].name.as_deref(), Some("f"));
        assert_eq!(defs[0].params, vec!["a", "b"]);
        assert_eq!(toks[defs[0].body_end].line, 7);
    }

    #[test]
    fn names_methods_and_assigned_functions() {
        let src = "function M.a(x) end\nfunction M:b(y) end\nM.c = function(z) end\nlocal d = function() end";
        let defs = index_functions(&tokenize(src));
        let names: Vec<_> = defs.iter().map(|d| d.name.clone().unwrap()).collect();
        assert_eq!(names, vec!["M.a", "M.b", "M.c", "d"]);
        assert_eq!(defs[1].params, vec!["self", "y"]);
    }
}
