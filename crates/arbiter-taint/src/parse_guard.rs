//! Stack-safe wrapper around `full_moon::parse`.
//!
//! `full_moon` is a recursive-descent parser. Measured on an 8 MB stack, a release
//! build overflows at ~436 nested `if` blocks and a debug build at ~79, which aborts
//! the whole process. Arbiter routinely scans untrusted free models, so a crafted
//! script must never be able to crash the scanner.
//!
//! Two layers of defence:
//! 1. A cheap lexical pass over-approximates the parser's recursion depth. Sources
//!    beyond [`MAX_PARSE_NESTING`] are reported as unparseable without calling
//!    `full_moon` at all. Roblox's own Luau parser rejects code nested deeper than
//!    ~1000 levels, so no script that can actually run in Roblox is affected.
//! 2. Anything that is not trivially shallow is parsed on a dedicated thread with
//!    a large stack, sized for the worst per-level cost observed in debug builds
//!    (~110 KB per nested `if`).

/// Maximum estimated nesting depth that will be handed to `full_moon`.
pub const MAX_PARSE_NESTING: usize = 1000;

/// Depth at or below which parsing runs inline on the caller's stack.
const INLINE_PARSE_NESTING: usize = 8;

/// Stack reserved for the dedicated parser thread (virtual; committed lazily).
const PARSER_THREAD_STACK: usize = 256 * 1024 * 1024;

/// Returns `true` when `src` is syntactically valid Luau according to `full_moon`.
///
/// Never overflows the stack: over-deep sources return `false`.
pub fn luau_parses(src: &str) -> bool {
    with_parsed_ast(src, |_| ()).is_some()
}

/// Parses `src` and runs `analyze` on the AST, both on a stack large enough for the
/// estimated nesting depth. Returns `None` when the source does not parse (or is too
/// deep to parse safely).
///
/// `analyze` may recurse over the tree freely: its depth is bounded by the same
/// estimate, and the AST is dropped (which is recursive too) on the same thread.
pub(crate) fn with_parsed_ast<R: Send>(
    src: &str,
    analyze: impl FnOnce(&full_moon::ast::Ast) -> R + Send,
) -> Option<R> {
    let depth = estimate_nesting_depth(src);
    if depth > MAX_PARSE_NESTING {
        return None;
    }
    let run = move || full_moon::parse(src).ok().map(|ast| analyze(&ast));
    if depth <= INLINE_PARSE_NESTING {
        return run();
    }
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("arbiter-luau-parse".into())
            .stack_size(PARSER_THREAD_STACK)
            .spawn_scoped(scope, run)
            .ok()
            .and_then(|handle| handle.join().ok())
            .flatten()
    })
}

/// Like [`with_parsed_ast`] for several sources analyzed together (a script and the
/// ModuleScripts it requires). A source that nests too deeply or does not parse is
/// passed as `None`; the rest are parsed on the large-stack thread when any of them
/// needs it.
pub(crate) fn with_parsed_asts<R: Send>(
    srcs: &[&str],
    analyze: impl FnOnce(&[Option<full_moon::ast::Ast>]) -> R + Send,
) -> Option<R> {
    let depths: Vec<usize> = srcs.iter().map(|s| estimate_nesting_depth(s)).collect();
    let deepest = depths
        .iter()
        .copied()
        .filter(|&d| d <= MAX_PARSE_NESTING)
        .max()
        .unwrap_or(0);
    let run = move || {
        let asts: Vec<Option<full_moon::ast::Ast>> = srcs
            .iter()
            .zip(&depths)
            .map(|(src, &d)| {
                if d > MAX_PARSE_NESTING {
                    None
                } else {
                    full_moon::parse(src).ok()
                }
            })
            .collect();
        analyze(&asts)
    };
    if deepest <= INLINE_PARSE_NESTING {
        return Some(run());
    }
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("arbiter-luau-parse".into())
            .stack_size(PARSER_THREAD_STACK)
            .spawn_scoped(scope, run)
            .ok()
            .and_then(|handle| handle.join().ok())
    })
}

/// Lexically over-approximates how deeply `full_moon` will recurse on `src`.
///
/// Counts, at every point in the token stream, the sum of:
/// - open brackets `(`, `{`, `[`
/// - open blocks (`function`, `do`, statement `if`, `repeat`)
/// - operators (unary and binary) in the expression currently being parsed at
///   each open bracket level, since operator chains recurse as well
///
/// and returns the maximum. Strings, long strings and comments are skipped.
pub fn estimate_nesting_depth(src: &str) -> usize {
    let b = src.as_bytes();
    let len = b.len();
    let mut i = 0usize;

    // One entry per open bracket: number of operators counted inside it so far.
    let mut frames: Vec<usize> = vec![0];
    let mut blocks = 0usize;
    let mut ops_total = 0usize;
    let mut max_depth = 0usize;
    // Whether the previous significant token leaves us expecting an expression,
    // used to tell `if`-expressions (no `end`) from `if` statements.
    let mut expect_expr = false;

    macro_rules! reset_ops {
        () => {{
            let top = frames.last_mut().expect("frame stack never empty");
            ops_total -= *top;
            *top = 0;
        }};
    }
    macro_rules! bump_op {
        () => {{
            *frames.last_mut().expect("frame stack never empty") += 1;
            ops_total += 1;
        }};
    }

    while i < len {
        let c = b[i];
        // Long bracket string or comment body: `[[`, `[==[`.
        let long_bracket = |pos: usize| -> Option<(usize, usize)> {
            if pos >= len || b[pos] != b'[' {
                return None;
            }
            let mut j = pos + 1;
            while j < len && b[j] == b'=' {
                j += 1;
            }
            (j < len && b[j] == b'[').then_some((j - pos - 1, j + 1))
        };
        let skip_long = |start: usize, eqs: usize| -> usize {
            let mut k = start;
            while k < len {
                if b[k] == b']' {
                    let mut j = k + 1;
                    let mut n = 0;
                    while j < len && b[j] == b'=' && n < eqs {
                        j += 1;
                        n += 1;
                    }
                    if n == eqs && j < len && b[j] == b']' {
                        return j + 1;
                    }
                }
                k += 1;
            }
            len
        };

        match c {
            b'-' if i + 1 < len && b[i + 1] == b'-' => {
                if let Some((eqs, body)) = long_bracket(i + 2) {
                    i = skip_long(body, eqs);
                } else {
                    while i < len && b[i] != b'\n' {
                        i += 1;
                    }
                }
                continue;
            }
            b'"' | b'\'' | b'`' => {
                let quote = c;
                i += 1;
                while i < len && b[i] != quote && b[i] != b'\n' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                expect_expr = false;
                continue;
            }
            b'[' => {
                if let Some((eqs, body)) = long_bracket(i) {
                    i = skip_long(body, eqs);
                    expect_expr = false;
                    continue;
                }
                frames.push(0);
                expect_expr = true;
            }
            b'(' | b'{' => {
                frames.push(0);
                expect_expr = true;
            }
            b')' | b']' | b'}' => {
                if frames.len() > 1 {
                    let top = frames.pop().unwrap_or(0);
                    ops_total -= top;
                }
                expect_expr = false;
            }
            b',' | b';' => {
                reset_ops!();
                expect_expr = c == b',';
            }
            b'=' => {
                if i + 1 < len && b[i + 1] == b'=' {
                    bump_op!();
                    i += 1;
                } else {
                    reset_ops!();
                }
                expect_expr = true;
            }
            b'+' | b'-' | b'*' | b'/' | b'%' | b'^' | b'#' | b'<' | b'>' | b'~' => {
                bump_op!();
                // Consume the second char of `//`, `<=`, `>=`, `~=`, `+=` etc.
                if i + 1 < len && matches!(b[i + 1], b'=' | b'/') {
                    i += 1;
                }
                expect_expr = true;
            }
            b'.' if i + 1 < len && b[i + 1] == b'.' => {
                bump_op!();
                i += 2;
                while i < len && b[i] == b'.' {
                    i += 1;
                }
                expect_expr = true;
                continue;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < len && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                match &src[start..i] {
                    "and" | "or" | "not" => {
                        bump_op!();
                        expect_expr = true;
                    }
                    "function" | "do" | "repeat" => {
                        reset_ops!();
                        blocks += 1;
                        expect_expr = false;
                    }
                    "if" => {
                        // `if` in expression position is a Luau if-expression and has no `end`.
                        if expect_expr {
                            bump_op!();
                        } else {
                            reset_ops!();
                            blocks += 1;
                        }
                        expect_expr = true;
                    }
                    "end" | "until" => {
                        reset_ops!();
                        blocks = blocks.saturating_sub(1);
                        expect_expr = false;
                    }
                    "then" | "else" | "elseif" | "return" | "in" | "while" | "for" | "local" => {
                        reset_ops!();
                        // Statements follow `then`/`else`; expressions follow the others.
                        expect_expr = !matches!(&src[start..i], "then" | "else");
                    }
                    _ => expect_expr = false,
                }
                let depth = (frames.len() - 1) + blocks + ops_total;
                max_depth = max_depth.max(depth);
                continue;
            }
            _ => {
                if !c.is_ascii_whitespace() {
                    expect_expr = false;
                }
            }
        }
        let depth = (frames.len() - 1) + blocks + ops_total;
        max_depth = max_depth.max(depth);
        i += 1;
    }
    max_depth
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(open: &str, mid: &str, close: &str, n: usize) -> String {
        format!("{}{}{}", open.repeat(n), mid, close.repeat(n))
    }

    #[test]
    fn deeply_nested_sources_are_rejected_without_overflowing() {
        // Each of these aborted the process via stack overflow before the guard.
        let bombs = [
            format!("local x = {}", nested("(", "1", ")", 50_000)),
            nested("if a then ", "", "end ", 20_000),
            nested("do ", "", "end ", 20_000),
            format!(
                "local f = {}",
                nested("function() return ", "1", " end", 20_000)
            ),
            format!("local x = {}", nested("{", "", "}", 50_000)),
            format!("local x = {}1", "- ".repeat(50_000)),
            format!("local x = {}1", "not ".repeat(50_000)),
            format!("local x = a{}", "..a".repeat(200_000)),
            format!("local x = a{}", "+a".repeat(400_000)),
        ];
        for src in &bombs {
            assert!(estimate_nesting_depth(src) > MAX_PARSE_NESTING);
            assert!(!luau_parses(src));
        }
    }

    #[test]
    fn moderately_deep_valid_code_still_parses() {
        // Deep enough to overflow a debug build's default stack, shallow enough for Roblox.
        let src = nested("if a then ", "print(1) ", "end ", 400);
        assert!(estimate_nesting_depth(&src) <= MAX_PARSE_NESTING);
        assert!(luau_parses(&src));
    }

    #[test]
    fn ordinary_code_is_shallow_and_if_expressions_do_not_leak() {
        let mut src = String::from("local Players = game:GetService(\"Players\")\n");
        for i in 0..2000 {
            src.push_str(&format!(
                "local v{i} = if x then a else b -- comment with ((((\nlocal s{i} = \"((((\" .. [[ {{{{ ]]\n"
            ));
        }
        src.push_str(
            "for i = 1, 10 do\n  if i > 5 then print(i) elseif i < 2 then print(0) else end\nend\n",
        );
        let depth = estimate_nesting_depth(&src);
        assert!(depth < 10, "unexpected depth {depth}");
        assert!(luau_parses(&src));
        assert!(!luau_parses("local = = ="));
    }
}
