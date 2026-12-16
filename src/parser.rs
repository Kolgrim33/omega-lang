use crate::ast::{Condition, DnsScanOptions, ExploitOptions, ExportDestination, ExportFormat, Program, ReportDestination, ReportFormat, ScanOptions, Stmt, TlsScanOptions, WebScanOptions};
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
                let condition = self.parse_condition()?;
                let body = self.parse_block()?;
                Ok(Stmt::If { condition, body })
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
    fn parse_condition(&mut self) -> Result<Condition, String> {
        let line = self.current_line();
        let key = self.expect_word("a condition (port, os)")?;
        match key.as_str() {
            "port" => {
                let raw = self.expect_word("a port number")?;
                let port: u16 = raw
                    .parse()
                    .map_err(|_| self.err_at(line, format!("invalid port '{}'", raw)))?;
                self.expect_exact_word("open")?;
                Ok(Condition::PortOpen(port))
            }
            "os" => {
                self.expect_exact_word("contains")?;
                let text = self.expect_string("text to match in the OS string")?;
                Ok(Condition::OsContains(text))
            }
            other => Err(self.err_at(line, format!("unknown condition '{}'", other))),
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
}
