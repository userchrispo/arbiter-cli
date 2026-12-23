//! Waivers are Luau line comments, never string contents or block comments.
use full_moon::tokenizer::{Lexer, LexerResult, TokenType};
use std::collections::HashMap;

/// A `-- arbiter-ignore ...` line comment: the text after `arbiter-ignore`, and whether
/// the comment stands alone on its line (only a standalone comment covers the line
/// below it).
pub(super) struct Directive {
    pub text: String,
    pub standalone: bool,
}

/// Every `arbiter-ignore` line comment in `source`, by 1-based line. Empty when the
/// source does not tokenize, since a broken string can move where a comment begins.
pub(super) fn directives(source: &str) -> HashMap<usize, Directive> {
    let mut found = HashMap::new();
    if !source.contains("arbiter-ignore") {
        return found;
    }
    let mut lexer = Lexer::new(source, full_moon::ast::LuaVersion::luau());
    while let Some(next) = lexer.consume() {
        let LexerResult::Ok(token) = next else {
            return HashMap::new();
        };
        for trivia in token.leading_trivia().chain(token.trailing_trivia()) {
            if let TokenType::SingleLineComment { comment } = trivia.token_type() {
                if let Some(rest) = comment.trim_start().strip_prefix("arbiter-ignore") {
                    if rest.starts_with(char::is_whitespace) {
                        let pos = trivia.start_position();
                        let standalone = source[..pos.bytes()]
                            .rsplit('\n')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .is_empty();
                        found.insert(
                            pos.line(),
                            Directive {
                                text: rest.trim().to_owned(),
                                standalone,
                            },
                        );
                    }
                }
            }
        }
    }
    found
}
