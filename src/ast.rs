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
    If { condition: Condition, body: Vec<Stmt> },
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
#[derive(Debug, Clone)]
pub enum Condition {
    PortOpen(u16),
    OsContains(String),
}
pub type Program = Vec<Stmt>;
