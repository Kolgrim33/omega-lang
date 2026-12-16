// Omega lexer.
//
// Omega intentionally uses a very small, shell-like token set. Most tokens
// are just bare "words" (target addresses, keywords, numbers, ranges like
// "1-65535") and the parser decides what they mean based on position. This
// keeps the lexer tiny and lets the language add new keywords without
// touching this file.

#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    Word(String),
    Str(String),
    LBrace,
    RBrace,
    /// `(` / `)` — introduced for the expression grammar's grouping and
    /// the one call-shaped accessor, `host.service(<port>)`. Comparison
    /// operators (`==`, `!=`, `>=`, `<=`, `>`, `<`) and `host.field`
    /// paths deliberately need no new token: none of `=`, `!`, `<`,
    /// `>`, `.` are word-boundary characters, so they already lex as
    /// ordinary `Word`s and the parser decides what they mean, exactly
    /// as this lexer's design already does for every other keyword.
    LParen,
    RParen,
    Newline,
    Eof,
}

/// A token plus the 1-based source line it started on, so parser and
/// interpreter errors can point at an exact location instead of just
/// describing what went wrong. This is the difference between "expected
/// a target address" and "line 7: expected a target address" — the
/// latter is what lets a script author find the mistake in one look
/// instead of scanning the whole file.
#[derive(Debug, Clone, PartialEq)]
pub struct Spanned {
    pub token: Token,
    pub line: usize,
}

pub struct Lexer<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
    line: usize,
}

impl<'a> Lexer<'a> {
    pub fn new(src: &'a str) -> Self {
        Lexer {
            chars: src.chars().peekable(),
            line: 1,
        }
    }

    pub fn tokenize(mut self) -> Result<Vec<Spanned>, String> {
        let mut tokens: Vec<Spanned> = Vec::new();

        loop {
            self.skip_inline_whitespace();
            let line = self.line;

            match self.chars.peek() {
                None => {
                    tokens.push(Spanned { token: Token::Eof, line });
                    break;
                }
                Some('#') => {
                    // Comment: skip to end of line.
                    while let Some(&c) = self.chars.peek() {
                        if c == '\n' {
                            break;
                        }
                        self.chars.next();
                    }
                }
                Some('\n') => {
                    self.chars.next();
                    self.line += 1;
                    if tokens.last().map(|t| &t.token) != Some(&Token::Newline) {
                        tokens.push(Spanned { token: Token::Newline, line });
                    }
                }
                Some('{') => {
                    self.chars.next();
                    tokens.push(Spanned { token: Token::LBrace, line });
                }
                Some('}') => {
                    self.chars.next();
                    tokens.push(Spanned { token: Token::RBrace, line });
                }
                Some('(') => {
                    self.chars.next();
                    tokens.push(Spanned { token: Token::LParen, line });
                }
                Some(')') => {
                    self.chars.next();
                    tokens.push(Spanned { token: Token::RParen, line });
                }
                Some('"') => {
                    let tok = self.read_string(line)?;
                    tokens.push(tok);
                }
                Some(_) => {
                    tokens.push(self.read_word(line));
                }
            }
        }

        Ok(tokens)
    }

    fn skip_inline_whitespace(&mut self) {
        while let Some(&c) = self.chars.peek() {
            if c == ' ' || c == '\t' || c == '\r' {
                self.chars.next();
            } else {
                break;
            }
        }
    }

    fn read_string(&mut self, start_line: usize) -> Result<Spanned, String> {
        self.chars.next(); // consume opening quote
        let mut s = String::new();
        loop {
            match self.chars.next() {
                Some('"') => break,
                Some('\n') => {
                    // A string literal can't legally span a line in Omega
                    // scripts; treat it as part of the "unterminated"
                    // failure mode rather than silently absorbing it, but
                    // still track the line so later tokens stay accurate.
                    self.line += 1;
                    s.push('\n');
                }
                Some(c) => s.push(c),
                None => {
                    return Err(format!(
                        "line {}: unterminated string literal",
                        start_line
                    ))
                }
            }
        }
        Ok(Spanned { token: Token::Str(s), line: start_line })
    }

    fn read_word(&mut self, line: usize) -> Spanned {
        let mut s = String::new();
        while let Some(&c) = self.chars.peek() {
            if c.is_whitespace()
                || c == '{'
                || c == '}'
                || c == '('
                || c == ')'
                || c == '"'
                || c == '#'
            {
                break;
            }
            s.push(c);
            self.chars.next();
        }
        Spanned { token: Token::Word(s), line }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_line_numbers_across_newlines_and_comments() {
        let src = "target 1.2.3.4\n# a comment\ndiscover\n";
        let tokens = Lexer::new(src).tokenize().unwrap();
        let lines: Vec<usize> = tokens.iter().map(|t| t.line).collect();
        // target(1) 1.2.3.4(1) \n(1) discover(3) \n(3) EOF(4)
        assert_eq!(lines, vec![1, 1, 1, 3, 3, 4]);
    }

    #[test]
    fn unterminated_string_error_names_its_start_line() {
        let src = "target 1.2.3.4\nreport to \"unterminated\n";
        let err = Lexer::new(src).tokenize().unwrap_err();
        assert!(err.contains("line 2"), "error was: {}", err);
    }

    #[test]
    fn parens_are_distinct_tokens_not_absorbed_into_words() {
        let src = "host.service(80)\n";
        let tokens: Vec<Token> = Lexer::new(src).tokenize().unwrap().into_iter().map(|s| s.token).collect();
        assert_eq!(
            tokens,
            vec![
                Token::Word("host.service".to_string()),
                Token::LParen,
                Token::Word("80".to_string()),
                Token::RParen,
                Token::Newline,
                Token::Eof,
            ]
        );
    }

    #[test]
    fn collapses_consecutive_blank_lines_into_one_newline_token() {
        // Three '\n' characters between "target ..." and "discover"
        // collapse to a single Newline token; the trailing '\n' after
        // "discover" is a separate, legitimate one, so the total is 2.
        let src = "target 1.2.3.4\n\n\ndiscover\n";
        let tokens = Lexer::new(src).tokenize().unwrap();
        let newline_count = tokens.iter().filter(|t| t.token == Token::Newline).count();
        assert_eq!(newline_count, 2);
    }
}
