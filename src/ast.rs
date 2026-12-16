// Omega AST.
#[derive(Debug, Clone)]
pub enum Stmt {
    Target(String),
    AuthorizedScope(String),
    Discover,
    ScanPorts { options: ScanOptions },
    ScanWeb { options: WebScanOptions },
    ScanDns { domain: String, options: DnsScanOptions },
    ScanNetwork,
    ScanPtr,
    ScanDatabases,
    ScanCreds,
    ScanTls { options: TlsScanOptions },
    IdentifyServices,
    Report { destination: Option<ReportDestination> },
    ExportHosts { destination: ExportDestination },
    Assessment { name: String, body: Vec<Stmt> },
    AuditLog(String),
    Timing(String),
    ForEachHost { body: Vec<Stmt> },
    If {
        condition: Expr,
        body: Vec<Stmt>,
        else_body: Option<Vec<Stmt>>,
        /// Captured at parse time (same `self.current_line()` every
        /// other statement uses) so a runtime type error from
        /// evaluating `condition` — e.g. `>` on two strings — can still
        /// be reported with a line number, even though `Expr` itself
        /// carries no span. See docs/design/expression-language.md.
        line: usize,
    },
    Verify { module: String },
    Try { body: Vec<Stmt>, rescue: Option<Vec<Stmt>> },
    Exploit { module: String, options: ExploitOptions },
}

/// Guardrails for `exploit`. `safety verified_only` is currently the
/// only profile: exploit refuses to touch any host that didn't pass
/// `verify`. `proof read "<path>"` declares the marker file the exploit
/// will read as proof; the interpreter refuses to run without it.
/// `cleanup` requests the module's cleanup step and is audited.
#[derive(Debug, Clone, Default)]
pub struct ExploitOptions {
    pub safety: Option<String>,
    pub proof_read: Option<String>,
    pub cleanup: bool,
}
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub ports: Option<String>,
    pub services: bool,
    pub timeout_secs: Option<u64>,
    pub os_detect: bool,
    pub nse_scripts: Option<String>,
    pub cve_lookup: bool,
}
#[derive(Debug, Clone, Default)]
pub struct WebScanOptions {
    pub paths: bool,
    pub headers: bool,
    pub waf: bool,
    pub port: Option<u16>,
}
#[derive(Debug, Clone, Default)]
pub struct TlsScanOptions {
    pub port: Option<u16>,
}
#[derive(Debug, Clone, Default)]
pub struct DnsScanOptions {
    pub spf: bool,
    pub dmarc: bool,
    pub subdomains: bool,
}
#[derive(Debug, Clone)]
pub enum ReportFormat {
    Json,
    Html,
}
#[derive(Debug, Clone)]
pub struct ReportDestination {
    pub path: String,
    pub format: ReportFormat,
}
#[derive(Debug, Clone)]
pub enum ExportFormat {
    Txt,
    Csv,
}
#[derive(Debug, Clone)]
pub struct ExportDestination {
    pub path: String,
    pub format: ExportFormat,
}
/// The expression grammar for `if`. See
/// docs/design/expression-language.md for the full design — in short,
/// this replaces what used to be two hardcoded `Condition` variants
/// with a small, closed grammar: `and`/`or`/`not` plus comparisons
/// over a closed set of host fields. "Closed" is deliberate, the same
/// posture `exploits.rs`'s `SafeAction` takes: every expression shape
/// the interpreter can ever be asked to evaluate is enumerable here,
/// in the source, ahead of time — no field-name strings, no general
/// function calls.
#[derive(Debug, Clone)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Compare(Operand, CmpOp, Operand),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
    Contains,
}

#[derive(Debug, Clone)]
pub enum Operand {
    Field(HostField),
    /// The one call-shaped accessor: `host.service(<port>)`. Not a
    /// general function call — this is the only form that takes an
    /// argument, and the argument can only ever be a port number.
    ServiceOnPort(u16),
    Lit(Literal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostField {
    Ip,
    Os,
    Hostname,
    Mac,
    Vendor,
    Ports,
    Findings,
}

#[derive(Debug, Clone)]
pub enum Literal {
    Int(i64),
    Str(String),
}

pub type Program = Vec<Stmt>;
