use crate::ast::{CmpOp, DnsScanOptions, ExploitOptions, ExportDestination, ExportFormat, Expr, HostField, Literal, Operand, Program, ReportDestination, ReportFormat, ScanOptions, Stmt, TlsScanOptions, WebScanOptions};
use crate::lexer::{Spanned, Token};

pub struct Parser {
    tokens: Vec<Spanned>,
    pos: usize,
}

impl Parser {
    pub fn new(tokens: Vec<Spanned>) -> Self {
        Parser { tokens, pos: 0 }
    }

    pub fn parse_program(&mut self) -> Result<Program, String> {
        let mut stmts = Vec::new();
        self.skip_newlines();
        while !self.at_eof() {
            stmts.push(self.parse_stmt()?);
            self.skip_newlines();
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        let line = self.current_line();
        let keyword = self.expect_word("a statement keyword (target, discover, scan, identify, report, authorized_scope, assessment)")?;

        match keyword.as_str() {
            "target" => {
                let addr = self.expect_word("a target address or CIDR (e.g. 192.168.1.0/24)")?;
                Ok(Stmt::Target(addr))
            }
            "authorized_scope" => {
                let addr = self.expect_word("an authorized scope address or CIDR")?;
                Ok(Stmt::AuthorizedScope(addr))
            }
            "discover" => {
                // "hosts" is optional, purely readable sugar: "discover"
                // and "discover hosts" parse to the same statement.
                let _ = self.match_word("hosts");
                Ok(Stmt::Discover)
            }
            "scan" => {
                let kind = self.expect_word("'ports' or 'web'")?;
                match kind.as_str() {
                    "ports" => {
                        let options = if self.check(&Token::LBrace) {
                            self.parse_scan_block()?
                        } else {
                            ScanOptions::default()
                        };
                        Ok(Stmt::ScanPorts { options })
                    }
                    "web" => {
                        let options = if self.check(&Token::LBrace) {
                            self.parse_web_block()?
                        } else {
                            WebScanOptions::default()
                        };
                        Ok(Stmt::ScanWeb { options })
                    }
                    "dns" => {
                        let domain = self.expect_string("a domain name in quotes, e.g. \"example.com\"")?;
                        let options = if self.check(&Token::LBrace) {
                            self.parse_dns_block()?
                        } else {
                            DnsScanOptions::default()
                        };
                        Ok(Stmt::ScanDns { domain, options })
                    }
                    "network" => Ok(Stmt::ScanNetwork),
                    "ptr" => Ok(Stmt::ScanPtr),
                    "creds" => Ok(Stmt::ScanCreds),
                    "databases" => Ok(Stmt::ScanDatabases),
                    "tls" => {
                        let options = if self.check(&Token::LBrace) {
                            self.parse_tls_block()?
                        } else {
                            TlsScanOptions::default()
                        };
                        Ok(Stmt::ScanTls { options })
                    }
                    other => Err(self.err_at(line, format!("expected 'ports', 'web', 'dns', 'network', 'creds', 'databases', or 'tls' after 'scan', found '{}'", other))),
                }
            }
            "audit_log" => {
                let path = self.expect_string("an audit log file path in quotes, e.g. \"audit.jsonl\"")?;
                Ok(Stmt::AuditLog(path))
            }
            "timing" => {
                let profile = self.expect_word("a timing profile (aggressive, normal, slow)")?;
                Ok(Stmt::Timing(profile))
            }
            "for" => {
                self.expect_exact_word("each")?;
                self.expect_exact_word("host")?;
                let body = self.parse_block()?;
                Ok(Stmt::ForEachHost { body })
            }
            "if" => {
                let condition = self.parse_expr()?;
                let body = self.parse_block()?;
                self.skip_newlines();
                let else_body = if self.match_word("else") {
                    Some(self.parse_block()?)
                } else {
                    None
                };
                Ok(Stmt::If { condition, body, else_body, line })
            }
            "export" => {
                self.expect_exact_word("hosts")?;
                self.expect_exact_word("to")?;
                let path = self.expect_string("an export file path in quotes, e.g. \"targets.txt\"")?;
                let format = if path.ends_with(".txt") {
                    ExportFormat::Txt
                } else if path.ends_with(".csv") {
                    ExportFormat::Csv
                } else {
                    return Err(self.err_at(line, format!("unsupported export format for '{}': expected .txt or .csv", path)));
                };
                Ok(Stmt::ExportHosts { destination: ExportDestination { path, format } })
            }
            "try" => {
                let body = self.parse_block()?;
                self.skip_newlines();
                let rescue = if self.match_word("rescue") {
                    Some(self.parse_block()?)
                } else {
                    None
                };
                Ok(Stmt::Try { body, rescue })
            }
            "verify" => {
                let module = self.expect_string("an exploit module id or CVE in quotes, e.g. \"CVE-2021-41773\"")?;
                self.expect_exact_word("on")?;
                self.expect_exact_word("hosts")?;
                Ok(Stmt::Verify { module })
            }
            "exploit" => {
                let module = self.expect_string("an exploit module id or CVE in quotes, e.g. \"CVE-2021-41773\"")?;
                self.expect_exact_word("on")?;
                self.expect_exact_word("hosts")?;
                let options = self.parse_exploit_block()?;
                Ok(Stmt::Exploit { module, options })
            }
            "identify" => {
                self.expect_exact_word("services")?;
                Ok(Stmt::IdentifyServices)
            }
            "report" => {
                if self.match_word("to") {
                    let path = self.expect_string("a report file path in quotes")?;
                    let format = if path.ends_with(".json") {
                        ReportFormat::Json
                    } else if path.ends_with(".html") || path.ends_with(".htm") {
                        ReportFormat::Html
                    } else {
                        return Err(self.err_at(line, format!("unsupported report format for '{}': expected .json or .html", path)));
                    };
                    Ok(Stmt::Report { destination: Some(ReportDestination { path, format }) })
                } else {
                    Ok(Stmt::Report { destination: None })
                }
            }
            "assessment" => {
                let name = self.expect_string("an assessment name in quotes")?;
                self.expect(&Token::LBrace)?;
                self.skip_newlines();
                let mut body = Vec::new();
                while !self.check(&Token::RBrace) {
                    body.push(self.parse_stmt()?);
                    self.skip_newlines();
                }
                self.expect(&Token::RBrace)?;
                Ok(Stmt::Assessment { name, body })
            }
            other => Err(self.err_at(line, format!("unknown statement '{}'", other))),
        }
    }

    fn parse_scan_block(&mut self) -> Result<ScanOptions, String> {
        self.expect(&Token::LBrace)?;
        self.skip_newlines();
        let mut opts = ScanOptions::default();

        while !self.check(&Token::RBrace) {
            let line = self.current_line();
            let key = self.expect_word("a scan option (ports, services, timeout, os_detect, nse_scripts, cve_lookup)")?;
            match key.as_str() {
                "ports" => {
                    let range = self.expect_word("a port range (e.g. 1-65535)")?;
                    opts.ports = Some(range);
                }
                "services" => {
                    opts.services = true;
                }
                "os_detect" => {
                    opts.os_detect = true;
                }
                "nse_scripts" => {
                    let category = self.expect_string("an NSE script category, e.g. vuln")?;
                    opts.nse_scripts = Some(category);
                }
                // Previously missing from the parser entirely, even
                // though `ScanOptions::cve_lookup` existed and the
                // interpreter checked it (interpreter.rs) and the
                // README documented it as a `scan ports { }` flag —
                // any script that actually wrote `cve_lookup` failed
                // to parse with "unknown scan option 'cve_lookup'".
                "cve_lookup" => {
                    opts.cve_lookup = true;
                }
                "timeout" => {
                    let raw = self.expect_word("a timeout, e.g. 3s")?;
                    let secs = raw.trim_end_matches('s').parse::<u64>().map_err(|_| {
                        self.err_at(line, format!("invalid timeout '{}': expected something like '3s'", raw))
                    })?;
                    opts.timeout_secs = Some(secs);
                }
                other => return Err(self.err_at(line, format!("unknown scan option '{}'", other))),
            }
            self.skip_newlines();
        }
        self.expect(&Token::RBrace)?;
        Ok(opts)
    }

    fn parse_web_block(&mut self) -> Result<WebScanOptions, String> {
        self.expect(&Token::LBrace)?;
        self.skip_newlines();
        let mut opts = WebScanOptions::default();
        while !self.check(&Token::RBrace) {
            let line = self.current_line();
            let key = self.expect_word("a web scan option (paths, headers, waf, port)")?;
            match key.as_str() {
                "paths" => opts.paths = true,
                "headers" => opts.headers = true,
                "waf" => opts.waf = true,
                "port" => {
                    let raw = self.expect_word("a port number")?;
                    let port: u16 = raw
                        .parse()
                        .map_err(|_| self.err_at(line, format!("invalid port '{}'", raw)))?;
                    opts.port = Some(port);
                }
                other => return Err(self.err_at(line, format!("unknown web scan option '{}'", other))),
            }
            self.skip_newlines();
        }
        self.expect(&Token::RBrace)?;
        Ok(opts)
    }
    fn parse_tls_block(&mut self) -> Result<TlsScanOptions, String> {
        self.expect(&Token::LBrace)?;
        self.skip_newlines();
        let mut opts = TlsScanOptions::default();
        while !self.check(&Token::RBrace) {
            let line = self.current_line();
            let key = self.expect_word("a tls scan option (port)")?;
            match key.as_str() {
                "port" => {
                    let raw = self.expect_word("a port number")?;
                    let port: u16 = raw
                        .parse()
                        .map_err(|_| self.err_at(line, format!("invalid port '{}'", raw)))?;
                    opts.port = Some(port);
                }
                other => return Err(self.err_at(line, format!("unknown tls scan option '{}'", other))),
            }
            self.skip_newlines();
        }
        self.expect(&Token::RBrace)?;
        Ok(opts)
    }
    fn parse_dns_block(&mut self) -> Result<DnsScanOptions, String> {
        self.expect(&Token::LBrace)?;
        self.skip_newlines();
        let mut opts = DnsScanOptions::default();
        while !self.check(&Token::RBrace) {
            let line = self.current_line();
            let key = self.expect_word("a dns scan option (spf, dmarc, subdomains)")?;
            match key.as_str() {
                "spf" => opts.spf = true,
                "dmarc" => opts.dmarc = true,
                "subdomains" => opts.subdomains = true,
                other => return Err(self.err_at(line, format!("unknown dns scan option '{}'", other))),
            }
            self.skip_newlines();
        }
        self.expect(&Token::RBrace)?;
        Ok(opts)
    }
    fn parse_exploit_block(&mut self) -> Result<ExploitOptions, String> {
        self.expect(&Token::LBrace)?;
        self.skip_newlines();
        let mut opts = ExploitOptions::default();
        while !self.check(&Token::RBrace) {
            let line = self.current_line();
            let key = self.expect_word("an exploit option (safety, proof, cleanup)")?;
            match key.as_str() {
                "safety" => {
                    let profile = self.expect_word("a safety profile (verified_only)")?;
                    opts.safety = Some(profile);
                }
                "proof" => {
                    self.expect_exact_word("read")?;
                    let path = self.expect_string("a marker file path in quotes, e.g. \"/etc/hostname\"")?;
                    opts.proof_read = Some(path);
                }
                "cleanup" => opts.cleanup = true,
                other => return Err(self.err_at(line, format!("unknown exploit option '{}'", other))),
            }
            self.skip_newlines();
        }
        self.expect(&Token::RBrace)?;
        Ok(opts)
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect(&Token::LBrace)?;
        self.skip_newlines();
        let mut body = Vec::new();
        while !self.check(&Token::RBrace) {
            body.push(self.parse_stmt()?);
            self.skip_newlines();
        }
        self.expect(&Token::RBrace)?;
        Ok(body)
    }
    // --- expression grammar for `if` ---
    // See docs/design/expression-language.md. Precedence, loosest to
    // tightest: or, and, not, comparison. Grouping with "(" expr ")" is
    // handled one level below `not` (in `parse_primary_or_group`)
    // rather than inside `parse_operand`, because `Operand` in ast.rs
    // only holds leaf values (a field or a literal) — a parenthesized
    // group is a full `Expr` (which may itself be an `And`/`Or`), not a
    // leaf, so it can't be represented as one of `Compare`'s two sides.

    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        while self.match_word("or") {
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_not()?;
        while self.match_word("and") {
            let right = self.parse_not()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, String> {
        if self.match_word("not") {
            let inner = self.parse_not()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_primary_or_group()
    }

    fn parse_primary_or_group(&mut self) -> Result<Expr, String> {
        if self.check(&Token::LParen) {
            self.advance();
            let inner = self.parse_expr()?;
            self.expect(&Token::RParen)?;
            return Ok(inner);
        }
        self.parse_comparison()
    }

    fn parse_comparison(&mut self) -> Result<Expr, String> {
        let line = self.current_line();

        // Legacy sugar, kept so every existing script still parses
        // unmodified: "port <n> open" and "os contains \"<text>\""
        // desugar straight into the same Expr the new grammar produces
        // (see docs/design/expression-language.md, "Backward
        // compatibility"), so the interpreter only ever evaluates one
        // shape of AST.
        if let Token::Word(w) = self.peek().clone() {
            if w == "port" {
                self.advance();
                let raw = self.expect_word("a port number")?;
                let port: u16 = raw
                    .parse()
                    .map_err(|_| self.err_at(line, format!("invalid port '{}'", raw)))?;
                self.expect_exact_word("open")?;
                return Ok(Expr::Compare(
                    Operand::Field(HostField::Ports),
                    CmpOp::Contains,
                    Operand::Lit(Literal::Int(port as i64)),
                ));
            }
            if w == "os" {
                self.advance();
                self.expect_exact_word("contains")?;
                let text = self.expect_string("text to match in the OS string")?;
                return Ok(Expr::Compare(
                    Operand::Field(HostField::Os),
                    CmpOp::Contains,
                    Operand::Lit(Literal::Str(text)),
                ));
            }
        }

        let left = self.parse_operand()?;
        let op = self.parse_cmp_op()?;
        let right = self.parse_operand()?;
        Ok(Expr::Compare(left, op, right))
    }

    fn parse_cmp_op(&mut self) -> Result<CmpOp, String> {
        let line = self.current_line();
        let w = self.expect_word("a comparison operator (==, !=, >, <, >=, <=, contains)")?;
        match w.as_str() {
            "==" => Ok(CmpOp::Eq),
            "!=" => Ok(CmpOp::Ne),
            ">" => Ok(CmpOp::Gt),
            "<" => Ok(CmpOp::Lt),
            ">=" => Ok(CmpOp::Ge),
            "<=" => Ok(CmpOp::Le),
            "contains" => Ok(CmpOp::Contains),
            other => Err(self.err_at(line, format!("unknown comparison operator '{}' (expected ==, !=, >, <, >=, <=, or contains)", other))),
        }
    }

    fn parse_operand(&mut self) -> Result<Operand, String> {
        let line = self.current_line();
        match self.peek().clone() {
            Token::Word(w) => {
                if let Some(field) = w.strip_prefix("host.") {
                    self.advance();
                    return self.parse_host_field(field, line);
                }
                if let Ok(n) = w.parse::<i64>() {
                    self.advance();
                    return Ok(Operand::Lit(Literal::Int(n)));
                }
                Err(self.err_at(line, format!("expected 'host.<field>' or a number, found '{}'", w)))
            }
            Token::Str(s) => {
                self.advance();
                Ok(Operand::Lit(Literal::Str(s)))
            }
            other => Err(self.err_at(line, format!("expected an operand (host.<field>, a number, or a string), found {:?}", other))),
        }
    }

    /// `field` is everything after the "host." prefix `parse_operand`
    /// already stripped, e.g. "os" or "service". The closed match here
    /// is the one place a `host.<field>` expression gets accepted or
    /// rejected — see ast.rs's `HostField` doc comment for why this is
    /// a closed enum rather than a generic property-path lookup.
    fn parse_host_field(&mut self, field: &str, line: usize) -> Result<Operand, String> {
        match field {
            "ip" => Ok(Operand::Field(HostField::Ip)),
            "os" => Ok(Operand::Field(HostField::Os)),
            "hostname" => Ok(Operand::Field(HostField::Hostname)),
            "mac" => Ok(Operand::Field(HostField::Mac)),
            "vendor" => Ok(Operand::Field(HostField::Vendor)),
            "ports" => Ok(Operand::Field(HostField::Ports)),
            "findings" => Ok(Operand::Field(HostField::Findings)),
            "service" => {
                self.expect(&Token::LParen)?;
                let raw = self.expect_word("a port number")?;
                let port: u16 = raw.parse().map_err(|_| {
                    self.err_at(line, format!("invalid port '{}' in host.service(...)", raw))
                })?;
                self.expect(&Token::RParen)?;
                Ok(Operand::ServiceOnPort(port))
            }
            other => Err(self.err_at(
                line,
                format!(
                    "unknown host field 'host.{}' (expected ip, os, hostname, mac, vendor, ports, findings, or service(<port>))",
                    other
                ),
            )),
        }
    }
    // --- token helpers ---

    /// The 1-based source line of the token at the current position,
    /// used to prefix every parse error with "line N: " so a script
    /// author can jump straight to the mistake instead of re-reading
    /// the whole file.
    fn current_line(&self) -> usize {
        self.tokens
            .get(self.pos)
            .or_else(|| self.tokens.last())
            .map(|s| s.line)
            .unwrap_or(1)
    }

    fn err_at(&self, line: usize, msg: String) -> String {
        format!("line {}: {}", line, msg)
    }

    fn at_eof(&self) -> bool {
        matches!(self.tokens.get(self.pos).map(|s| &s.token), Some(Token::Eof) | None)
    }

    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).map(|s| &s.token).unwrap_or(&Token::Eof)
    }

    fn advance(&mut self) -> Token {
        let t = self.tokens.get(self.pos).map(|s| s.token.clone()).unwrap_or(Token::Eof);
        if !matches!(t, Token::Eof) {
            self.pos += 1;
        }
        t
    }

    fn check(&self, t: &Token) -> bool {
        self.peek() == t
    }

    fn skip_newlines(&mut self) {
        while self.check(&Token::Newline) {
            self.advance();
        }
    }

    fn expect(&mut self, t: &Token) -> Result<(), String> {
        let line = self.current_line();
        if self.check(t) {
            self.advance();
            Ok(())
        } else {
            Err(self.err_at(line, format!("expected {:?}, found {:?}", t, self.peek())))
        }
    }

    fn expect_word(&mut self, what: &str) -> Result<String, String> {
        let line = self.current_line();
        match self.advance() {
            Token::Word(w) => Ok(w),
            other => Err(self.err_at(line, format!("expected {}, found {:?}", what, other))),
        }
    }

    fn expect_exact_word(&mut self, expected: &str) -> Result<(), String> {
        let line = self.current_line();
        let w = self.expect_word(&format!("'{}'", expected))?;
        if w == expected {
            Ok(())
        } else {
            Err(self.err_at(line, format!("expected '{}', found '{}'", expected, w)))
        }
    }

    fn expect_string(&mut self, what: &str) -> Result<String, String> {
        let line = self.current_line();
        match self.advance() {
            Token::Str(s) => Ok(s),
            other => Err(self.err_at(line, format!("expected {}, found {:?}", what, other))),
        }
    }

    /// Consumes the next token only if it's the given bare word; returns
    /// whether it matched. Used for optional trailing words like
    /// "discover hosts" vs bare "discover".
    fn match_word(&mut self, word: &str) -> bool {
        if let Token::Word(w) = self.peek() {
            if w == word {
                self.advance();
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::Lexer;

    #[test]
    fn error_messages_are_prefixed_with_the_failing_line() {
        let src = "target 1.2.3.4\nscan ports {\n    bogus_option\n}\n";
        let tokens = Lexer::new(src).tokenize().unwrap();
        let err = Parser::new(tokens).parse_program().unwrap_err();
        assert!(err.starts_with("line 3:"), "error was: {}", err);
    }

    #[test]
    fn cve_lookup_flag_parses_inside_scan_ports_block() {
        // Regression test: cve_lookup existed in ScanOptions and the
        // interpreter, was documented in the README, but the parser
        // never accepted the word, so this previously failed with
        // "unknown scan option 'cve_lookup'".
        let src = "target 1.2.3.4\nscan ports {\n    services\n    cve_lookup\n}\n";
        let tokens = Lexer::new(src).tokenize().unwrap();
        let program = Parser::new(tokens).parse_program().unwrap();
        match &program[1] {
            Stmt::ScanPorts { options } => assert!(options.cve_lookup),
            other => panic!("expected ScanPorts, got {:?}", other),
        }
    }

    fn parse_if_condition(src: &str) -> Expr {
        let tokens = Lexer::new(src).tokenize().unwrap();
        let program = Parser::new(tokens).parse_program().unwrap();
        match program.into_iter().next().unwrap() {
            Stmt::If { condition, .. } => condition,
            other => panic!("expected If, got {:?}", other),
        }
    }

    #[test]
    fn legacy_port_open_desugars_to_host_ports_contains() {
        let legacy = parse_if_condition("if port 22 open {\n    report\n}\n");
        let modern = parse_if_condition("if host.ports contains 22 {\n    report\n}\n");
        assert_eq!(format!("{:?}", legacy), format!("{:?}", modern));
        match legacy {
            Expr::Compare(Operand::Field(HostField::Ports), CmpOp::Contains, Operand::Lit(Literal::Int(22))) => {}
            other => panic!("unexpected desugaring: {:?}", other),
        }
    }

    #[test]
    fn legacy_os_contains_desugars_to_host_os_contains() {
        let legacy = parse_if_condition("if os contains \"linux\" {\n    report\n}\n");
        let modern = parse_if_condition("if host.os contains \"linux\" {\n    report\n}\n");
        assert_eq!(format!("{:?}", legacy), format!("{:?}", modern));
    }

    #[test]
    fn and_or_not_parse_with_expected_precedence() {
        // "a or b and c" should group as "a or (b and c)", i.e. the
        // top-level node is Or, not And.
        let expr = parse_if_condition(
            "if host.ports contains 22 or host.ports contains 80 and host.os contains \"linux\" {\n    report\n}\n",
        );
        match expr {
            Expr::Or(_, right) => match *right {
                Expr::And(_, _) => {}
                other => panic!("expected And on the right of Or, got {:?}", other),
            },
            other => panic!("expected top-level Or, got {:?}", other),
        }
    }

    #[test]
    fn not_binds_tighter_than_and() {
        let expr = parse_if_condition("if not host.ports contains 22 and host.ports contains 80 {\n    report\n}\n");
        match expr {
            Expr::And(left, _) => match *left {
                Expr::Not(_) => {}
                other => panic!("expected Not on the left of And, got {:?}", other),
            },
            other => panic!("expected top-level And, got {:?}", other),
        }
    }

    #[test]
    fn parentheses_override_default_precedence() {
        // "(a or b) and c" must stay grouped as written, not
        // re-flattened into "a or (b and c)".
        let expr = parse_if_condition(
            "if (host.ports contains 22 or host.ports contains 80) and host.os contains \"linux\" {\n    report\n}\n",
        );
        match expr {
            Expr::And(left, _) => match *left {
                Expr::Or(_, _) => {}
                other => panic!("expected Or on the left of And, got {:?}", other),
            },
            other => panic!("expected top-level And, got {:?}", other),
        }
    }

    #[test]
    fn host_service_call_form_parses_port_argument() {
        let expr = parse_if_condition("if host.service(80) == \"nginx\" {\n    report\n}\n");
        match expr {
            Expr::Compare(Operand::ServiceOnPort(80), CmpOp::Eq, Operand::Lit(Literal::Str(s))) => {
                assert_eq!(s, "nginx");
            }
            other => panic!("unexpected parse: {:?}", other),
        }
    }

    #[test]
    fn else_block_is_optional_and_parses_when_present() {
        let src = "target 1.2.3.4\nif port 22 open {\n    report\n} else {\n    report to \"no-ssh.json\"\n}\n";
        let tokens = Lexer::new(src).tokenize().unwrap();
        let program = Parser::new(tokens).parse_program().unwrap();
        match &program[1] {
            Stmt::If { else_body: Some(body), .. } => assert_eq!(body.len(), 1),
            other => panic!("expected If with an else_body, got {:?}", other),
        }
    }

    #[test]
    fn if_without_else_has_no_else_body() {
        let expr_stmt = "target 1.2.3.4\nif port 22 open {\n    report\n}\n";
        let tokens = Lexer::new(expr_stmt).tokenize().unwrap();
        let program = Parser::new(tokens).parse_program().unwrap();
        match &program[1] {
            Stmt::If { else_body: None, .. } => {}
            other => panic!("expected If with no else_body, got {:?}", other),
        }
    }

    #[test]
    fn unknown_host_field_is_a_line_prefixed_error() {
        let src = "target 1.2.3.4\nif host.bogus == \"x\" {\n    report\n}\n";
        let tokens = Lexer::new(src).tokenize().unwrap();
        let err = Parser::new(tokens).parse_program().unwrap_err();
        assert!(err.starts_with("line 2:"), "error was: {}", err);
        assert!(err.contains("host.bogus"), "error was: {}", err);
    }

    #[test]
    fn unknown_comparison_operator_is_a_clear_error() {
        let src = "target 1.2.3.4\nif host.os ~~ \"linux\" {\n    report\n}\n";
        let tokens = Lexer::new(src).tokenize().unwrap();
        let err = Parser::new(tokens).parse_program().unwrap_err();
        assert!(err.contains("unknown comparison operator"), "error was: {}", err);
    }
}
