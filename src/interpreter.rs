use crate::arp;
use crate::ast::{
    CmpOp, DnsScanOptions, ExportDestination, ExportFormat, Expr, HostField, Literal, Operand,
    Program, ReportDestination, ReportFormat, ScanOptions, Stmt, TlsScanOptions, WebScanOptions,
};
use crate::audit;
use crate::backend::ProbeBackend;
use crate::credcheck;
use crate::cve;
use crate::dbcheck;
use crate::dnschecks;
use crate::export;
use crate::exploits;
use crate::ip::{format_ipv4, Cidr};
use crate::parallel::parallel_map;
use crate::report;
use crate::scan;
use crate::tlscheck;
use crate::webchecks;

#[derive(Debug, Clone)]
pub struct Host {
    pub ip: String,
    pub open_ports: Vec<u16>,
    pub services: Vec<(u16, String)>,
    pub os: Option<String>,
    pub findings: Vec<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
}

/// A runtime value produced while evaluating an `if` expression (see
/// ast.rs's `Expr`/`Operand`). Deliberately not part of the AST: this
/// is purely an evaluation-time concept, so nothing constructs one
/// outside `eval_expr` and its helpers below.
#[derive(Debug, Clone)]
enum Value {
    Int(i64),
    Str(String),
    /// An `Option<_>` host field (e.g. `host.os`) that wasn't set —
    /// `os_detect` never ran, ARP never populated `mac`, etc. Every
    /// comparison against `None` is `false`, including `None == None`,
    /// since Omega has no "is set" operator in v1; the only observable
    /// effect is that a comparison quietly doesn't match, matching the
    /// pre-existing `OsContains` behavior against a host with no
    /// detected OS.
    None,
}

fn value_kind(v: &Value) -> &'static str {
    match v {
        Value::Int(_) => "a number",
        Value::Str(_) => "a string",
        Value::None => "unset",
    }
}

/// Comparison over two already-evaluated `Value`s. Kept as a free
/// function (not a method) since it needs no interpreter state — it's
/// pure data-in, bool-or-error-out, which is also what makes it cheap
/// to unit test directly without constructing an `Interpreter`.
fn eval_value_compare(left: &Value, op: CmpOp, right: &Value) -> Result<bool, String> {
    use Value::*;
    if matches!(left, None) || matches!(right, None) {
        // See `Value::None`'s doc comment: unset always compares false,
        // not an error — a missing OS/MAC/hostname shouldn't abort an
        // `if` that also checks other fields with `and`/`or`.
        return Ok(false);
    }
    match (left, op, right) {
        (Int(a), CmpOp::Eq, Int(b)) => Ok(a == b),
        (Int(a), CmpOp::Ne, Int(b)) => Ok(a != b),
        (Int(a), CmpOp::Gt, Int(b)) => Ok(a > b),
        (Int(a), CmpOp::Lt, Int(b)) => Ok(a < b),
        (Int(a), CmpOp::Ge, Int(b)) => Ok(a >= b),
        (Int(a), CmpOp::Le, Int(b)) => Ok(a <= b),
        (Str(a), CmpOp::Eq, Str(b)) => Ok(a == b),
        (Str(a), CmpOp::Ne, Str(b)) => Ok(a != b),
        // Case-insensitive substring match — matches the pre-existing
        // `OsContains` behavior exactly (see
        // docs/design/expression-language.md, "Evaluation model").
        (Str(a), CmpOp::Contains, Str(b)) => Ok(a.to_lowercase().contains(&b.to_lowercase())),
        (Str(_), CmpOp::Gt | CmpOp::Lt | CmpOp::Ge | CmpOp::Le, Str(_)) => Err(
            "'>'/'<'/'>='/'<=' aren't supported on strings — lexicographic ordering would silently misorder version-looking strings like \"10\" before \"9\"; use '==' or 'contains' instead".to_string(),
        ),
        (a, op, b) => Err(format!(
            "type mismatch: cannot compare {} {:?} {}",
            value_kind(a),
            op,
            value_kind(b)
        )),
    }
}

pub struct Interpreter {
    authorized_scope: Option<Cidr>,
    target: Option<Cidr>,
    hosts: Vec<Host>,
    domain_findings: Vec<(String, Vec<String>)>,
    audit: Option<audit::AuditLog>,
    /// Hosts confirmed vulnerable per module id, populated by `verify`
    /// and consumed by `exploit` (which refuses unverified hosts).
    verified: std::collections::HashMap<String, Vec<String>>,
    /// The probe backend every scan-related `exec_*` method goes
    /// through (nmap or the TCP-connect fallback in production — see
    /// `scan::select_backend`). Stored here, rather than each
    /// `exec_*` method calling `scan::select_backend()` fresh, so
    /// `#[cfg(test)]` code in this module can swap in a mock
    /// `ProbeBackend` and exercise the interpreter's actual scan
    /// control flow (what gets recorded on which `Host`, error
    /// propagation, scope checks before a probe even runs) without
    /// touching a real network, process, or nmap installation.
    backend: Box<dyn ProbeBackend + Send + Sync>,
}

const DEFAULT_WEB_PORTS: &[u16] = &[80, 8080, 8000, 8888, 443, 8443];
const TLS_PORTS: &[u16] = &[443, 8443, 993, 995, 465, 636];

impl Interpreter {
    pub fn new() -> Self {
        Interpreter {
            authorized_scope: None,
            target: None,
            hosts: Vec::new(),
            domain_findings: Vec::new(),
            audit: None,
            verified: std::collections::HashMap::new(),
            backend: scan::select_backend(),
        }
    }

    /// Test-only: build an Interpreter with a specific backend (real or
    /// mocked) instead of `scan::select_backend()`'s normal
    /// nmap-or-TCP-connect choice. Not used by production code — `new()`
    /// above is the only constructor `main.rs` ever calls.
    #[cfg(test)]
    fn with_backend(backend: Box<dyn ProbeBackend + Send + Sync>) -> Self {
        let mut i = Self::new();
        i.backend = backend;
        i
    }
    pub fn run(&mut self, program: &Program) -> Result<(), String> {
        for stmt in program {
            self.exec(stmt)?;
        }
        Ok(())
    }

    /// A short (action, detail) description of a statement, used for
    /// audit log entries. Kept separate from execution so the audit
    /// record can be written regardless of which branch below actually
    /// ran.
    fn describe(stmt: &Stmt) -> (String, String) {
        match stmt {
            Stmt::Target(addr) => ("target".to_string(), addr.clone()),
            Stmt::AuthorizedScope(addr) => ("authorized_scope".to_string(), addr.clone()),
            Stmt::Discover => ("discover".to_string(), String::new()),
            Stmt::ScanPorts { options } => ("scan_ports".to_string(), format!("{:?}", options)),
            Stmt::ScanWeb { options } => ("scan_web".to_string(), format!("{:?}", options)),
            Stmt::ScanDns { domain, options } => {
                ("scan_dns".to_string(), format!("{} {:?}", domain, options))
            }
            Stmt::ScanNetwork => ("scan_network".to_string(), String::new()),
            Stmt::ScanCreds => ("scan_creds".to_string(), String::new()),
            Stmt::ScanTls { options } => ("scan_tls".to_string(), format!("{:?}", options)),
            Stmt::IdentifyServices => ("identify_services".to_string(), String::new()),
            Stmt::Report { destination } => (
                "report".to_string(),
                destination
                    .as_ref()
                    .map(|d| d.path.clone())
                    .unwrap_or_else(|| "stdout".to_string()),
            ),
            Stmt::ExportHosts { destination } => {
                ("export_hosts".to_string(), destination.path.clone())
            }
            Stmt::Assessment { name, .. } => ("assessment".to_string(), name.clone()),
            Stmt::AuditLog(path) => ("audit_log".to_string(), path.clone()),
            Stmt::Timing(profile) => ("timing".to_string(), profile.clone()),
            Stmt::ScanPtr => ("scan_ptr".to_string(), String::new()),
            Stmt::ScanDatabases => ("scan_databases".to_string(), String::new()),
            Stmt::ForEachHost { .. } => ("for_each_host".to_string(), String::new()),
            Stmt::If { condition, .. } => ("if".to_string(), format!("{:?}", condition)),
            Stmt::Verify { module } => ("verify".to_string(), module.clone()),
            Stmt::Try { .. } => ("try".to_string(), String::new()),
            Stmt::Exploit { module, options } => {
                ("exploit".to_string(), format!("{} {:?}", module, options))
            }
        }
    }

    fn exec(&mut self, stmt: &Stmt) -> Result<(), String> {
        let (action, detail) = Self::describe(stmt);

        let result = match stmt {
            Stmt::Target(addr) => {
                let cidr = Cidr::parse(addr)?;
                if self.authorized_scope.is_none() {
                    self.authorized_scope = Some(cidr);
                }
                self.target = Some(cidr);
                Ok(())
            }
            Stmt::AuthorizedScope(addr) => {
                self.authorized_scope = Some(Cidr::parse(addr)?);
                Ok(())
            }
            Stmt::Discover => self.exec_discover(),
            Stmt::ScanPorts { options } => self.exec_scan_ports(options),
            Stmt::ScanWeb { options } => self.exec_scan_web(options),
            Stmt::ScanDns { domain, options } => self.exec_scan_dns(domain, options),
            Stmt::ScanNetwork => self.exec_scan_network(),
            Stmt::ScanCreds => self.exec_scan_creds(),
            Stmt::ScanPtr => self.exec_scan_ptr(),
            Stmt::ScanDatabases => self.exec_scan_databases(),
            Stmt::ScanTls { options } => self.exec_scan_tls(options),
            Stmt::IdentifyServices => self.exec_identify_services(),
            Stmt::Report { destination } => match destination {
                None => {
                    self.print_report();
                    Ok(())
                }
                Some(dest) => self.write_report(dest),
            },
            Stmt::ExportHosts { destination } => self.export_hosts(destination),
            Stmt::Assessment { name: _, body } => {
                println!("== assessment: {} ==", Self::describe(stmt).1);
                let mut inner_result = Ok(());
                for inner in body {
                    inner_result = self.exec(inner);
                    if inner_result.is_err() {
                        break;
                    }
                }
                inner_result
            }
            Stmt::AuditLog(path) => match audit::AuditLog::open(path) {
                Ok(log) => {
                    self.audit = Some(log);
                    Ok(())
                }
                Err(e) => Err(e),
            },
            Stmt::Timing(profile) => crate::parallel::set_timing(profile),
            Stmt::ForEachHost { body } => self.exec_for_each_host(body),
            Stmt::If { condition, body, else_body, line } => {
                self.exec_if(condition, body, else_body.as_deref(), *line)
            }
            Stmt::Verify { module } => self.exec_verify(module),
            Stmt::Try { body, rescue } => self.exec_try(body, rescue.as_deref()),
            Stmt::Exploit { module, options } => self.exec_exploit(module, options),
        };

        if let Some(log) = &mut self.audit {
            let outcome = match &result {
                Ok(()) => "ok".to_string(),
                Err(e) => format!("error: {}", e),
            };
            log.write_entry(&action, &detail, &outcome);
        }

        result
    }

    /// Narrows self.hosts to one host per iteration (so every existing
    /// scan_* method automatically operates on just that host, with zero
    /// changes needed to any of them), runs the loop body, then merges
    /// results back into a full host list afterward. Not intended for
    /// use with `discover`/`scan network` inside the loop, since those
    /// operate at the whole-target level, not per-host.
    fn exec_for_each_host(&mut self, body: &[Stmt]) -> Result<(), String> {
        let all_hosts = self.hosts.clone();
        if all_hosts.is_empty() {
            println!("for each host: no discovered hosts to iterate (run 'discover hosts' first)");
            return Ok(());
        }
        let mut updated_hosts = Vec::new();
        let mut final_result = Ok(());
        for host in all_hosts {
            println!("== for host: {} ==", host.ip);
            self.hosts = vec![host];
            for stmt in body {
                if let Err(e) = self.exec(stmt) {
                    final_result = Err(e);
                    break;
                }
            }
            updated_hosts.append(&mut self.hosts);
            if final_result.is_err() {
                break;
            }
        }
        self.hosts = updated_hosts;
        final_result
    }

    /// A runtime value produced by evaluating an `Operand`. Not part of
    /// the AST (see ast.rs's `Expr` doc comment) — this only exists
    /// during evaluation, inside this function and its helpers.
    fn operand_value(&self, operand: &Operand) -> Value {
        match operand {
            Operand::Lit(Literal::Int(n)) => Value::Int(*n),
            Operand::Lit(Literal::Str(s)) => Value::Str(s.clone()),
            Operand::Field(field) => self.field_values(*field),
            Operand::ServiceOnPort(port) => {
                // "any current host's service on this port" — same
                // any-host-in-scope convention eval_expr uses
                // everywhere else, so this composes correctly both at
                // the top level and inside `for each host`.
                let found = self.hosts.iter().find_map(|h| {
                    h.services
                        .iter()
                        .find(|(p, _)| p == port)
                        .map(|(_, s)| s.clone())
                });
                match found {
                    Some(s) => Value::Str(s),
                    None => Value::None,
                }
            }
        }
    }

    /// For single-valued fields (not `ports`/`findings`), returns the
    /// first current host's value; `eval_compare` handles those two
    /// list-shaped fields itself, before this is ever called, so the
    /// only fields reaching here are genuinely single strings —
    /// "first host" matches today's existing one-host-in-scope
    /// convention inside `for each host`, and is a reasonable choice
    /// at the top level too (comparing a mixed set of hosts' OS
    /// strings with `==` in one expression isn't something any
    /// existing script does, or a shape v1 needs to get right).
    fn field_values(&self, field: HostField) -> Value {
        let host = match self.hosts.first() {
            Some(h) => h,
            None => return Value::None,
        };
        match field {
            HostField::Ip => Value::Str(host.ip.clone()),
            HostField::Os => host.os.clone().map(Value::Str).unwrap_or(Value::None),
            HostField::Hostname => host.hostname.clone().map(Value::Str).unwrap_or(Value::None),
            HostField::Mac => host.mac.clone().map(Value::Str).unwrap_or(Value::None),
            HostField::Vendor => host.vendor.clone().map(Value::Str).unwrap_or(Value::None),
            HostField::Ports | HostField::Findings => unreachable!(
                "eval_compare intercepts host.ports/host.findings as list-shaped \
                 fields before any Operand is turned into a single Value; \
                 field_values should never be called with either"
            ),
        }
    }

    fn eval_compare(&self, left: &Operand, op: CmpOp, right: &Operand) -> Result<bool, String> {
        // `ports`/`findings` are list-shaped fields: unlike every other
        // operand, "does this match" has to be asked per-host (a port
        // open on host A and a different port open on host B shouldn't
        // combine into one flattened list), so they're handled here,
        // ahead of the generic single-Value path below, exactly the
        // way the old `Condition::PortOpen` checked
        // `self.hosts.iter().any(...)` directly instead of building an
        // intermediate value first.
        if let Operand::Field(HostField::Ports) = left {
            if op != CmpOp::Contains {
                return Err(format!(
                    "host.ports only supports 'contains' (got {:?})",
                    op
                ));
            }
            let needle = match right {
                Operand::Lit(Literal::Int(n)) => *n,
                other => {
                    return Err(format!(
                        "host.ports contains expects a port number, found {:?}",
                        other
                    ))
                }
            };
            return Ok(self
                .hosts
                .iter()
                .any(|h| h.open_ports.iter().any(|p| *p as i64 == needle)));
        }
        if let Operand::Field(HostField::Findings) = left {
            if op != CmpOp::Contains {
                return Err(format!(
                    "host.findings only supports 'contains' (got {:?})",
                    op
                ));
            }
            let needle = match right {
                Operand::Lit(Literal::Str(s)) => s.to_lowercase(),
                other => {
                    return Err(format!(
                        "host.findings contains expects a string, found {:?}",
                        other
                    ))
                }
            };
            return Ok(self
                .hosts
                .iter()
                .any(|h| h.findings.iter().any(|f| f.to_lowercase().contains(&needle))));
        }

        let lv = self.operand_value(left);
        let rv = self.operand_value(right);
        eval_value_compare(&lv, op, &rv)
    }

    fn eval_expr(&self, expr: &Expr) -> Result<bool, String> {
        match expr {
            Expr::And(a, b) => Ok(self.eval_expr(a)? && self.eval_expr(b)?),
            Expr::Or(a, b) => Ok(self.eval_expr(a)? || self.eval_expr(b)?),
            Expr::Not(inner) => Ok(!self.eval_expr(inner)?),
            Expr::Compare(left, op, right) => self.eval_compare(left, *op, right),
        }
    }

    fn exec_if(
        &mut self,
        condition: &Expr,
        body: &[Stmt],
        else_body: Option<&[Stmt]>,
        line: usize,
    ) -> Result<(), String> {
        let matched = self
            .eval_expr(condition)
            .map_err(|e| format!("line {}: {}", line, e))?;
        if matched {
            for stmt in body {
                self.exec(stmt)?;
            }
        } else if let Some(else_body) = else_body {
            for stmt in else_body {
                self.exec(stmt)?;
            }
        }
        Ok(())
    }

    fn exec_discover(&mut self) -> Result<(), String> {
        let target = self
            .target
            .ok_or_else(|| "discover: no target set (use 'target <cidr>' first)".to_string())?;
        println!("discovering hosts in target range...");
        let mut in_scope_ips = Vec::new();
        for ip in target.hosts() {
            let ip_str = format_ipv4(ip);
            if self.in_scope(ip) {
                in_scope_ips.push(ip_str);
            } else {
                eprintln!("ERROR: target {} is outside authorized scope.", ip_str);
            }
        }

        let alive = scan::discover_hosts_with(self.backend.as_ref(), &in_scope_ips);
        for ip_str in &alive {
            println!("  host up: {}", ip_str);
            self.hosts.push(Host {
                ip: ip_str.clone(),
                open_ports: Vec::new(),
                services: Vec::new(),
                os: None,
                findings: Vec::new(),
                mac: None,
                vendor: None,
                hostname: None,
            });
        }
        if alive.is_empty() {
            println!("  no hosts responded");
        }
        Ok(())
    }

    fn exec_scan_ports(&mut self, options: &ScanOptions) -> Result<(), String> {
        if self.hosts.is_empty() {
            return Err(
                "scan ports: no discovered hosts to scan (run 'discover hosts' first)"
                    .to_string(),
            );
        }
        println!("scanning ports...");

        let scope = self.authorized_scope;
        let port_range = options.ports.as_deref();
        let backend = self.backend.as_ref();

        let results: Vec<Result<(String, Vec<u16>), String>> =
            parallel_map(&self.hosts, |host| -> Result<(String, Vec<u16>), String> {
                let ip_num = crate::ip::parse_ipv4(&host.ip)?;
                if !in_scope(scope, ip_num) {
                    eprintln!("ERROR: target {} is outside authorized scope.", host.ip);
                    return Ok((host.ip.clone(), Vec::new()));
                }
                let ports = backend.scan_ports(&host.ip, port_range)?;
                Ok((host.ip.clone(), ports))
            });

        for r in results {
            let (ip, ports) = r?;
            println!("  {}: {} open port(s)", ip, ports.len());
            if let Some(host) = self.hosts.iter_mut().find(|h| h.ip == ip) {
                host.open_ports = ports;
            }
        }

        if options.services {
            self.exec_identify_services()?;
        }
        if options.os_detect {
            self.exec_os_detect()?;
        }
        if let Some(category) = &options.nse_scripts {
            self.exec_nse_scripts(category)?;
        }
        if options.cve_lookup {
            self.exec_cve_lookup()?;
        }
        Ok(())
    }

    fn exec_scan_web(&mut self, options: &WebScanOptions) -> Result<(), String> {
        if self.hosts.is_empty() {
            return Err("scan web: no discovered hosts (run 'discover hosts' first)".to_string());
        }
        println!("running web checks...");

        let scope = self.authorized_scope;
        let explicit_port = options.port;
        let check_paths = options.paths;
        let check_headers = options.headers;
        let check_waf = options.waf;

        let jobs: Vec<(String, u16)> = self
            .hosts
            .iter()
            .flat_map(|h| {
                let ports: Vec<u16> = match explicit_port {
                    Some(p) => vec![p],
                    None => h
                        .open_ports
                        .iter()
                        .copied()
                        .filter(|p| DEFAULT_WEB_PORTS.contains(p))
                        .collect(),
                };
                let ip = h.ip.clone();
                ports.into_iter().map(move |p| (ip.clone(), p))
            })
            .collect();

        if jobs.is_empty() {
            println!("  no web ports to check (run 'scan ports' first, or specify 'port <n>' explicitly)");
            return Ok(());
        }

        let results: Vec<(String, u16, Vec<String>)> = parallel_map(&jobs, |(ip, port)| {
            let ip_num = crate::ip::parse_ipv4(ip).unwrap_or(0);
            if !in_scope(scope, ip_num) {
                eprintln!("ERROR: target {} is outside authorized scope.", ip);
                return (ip.clone(), *port, Vec::new());
            }
            let mut findings = webchecks::run_checks(ip, *port, check_paths, check_headers, check_waf);
            if (*port == 443 || *port == 8443) && findings.iter().any(|f| f.contains("failed")) {
                findings.push(
                    "note: HTTPS/TLS web checks are not yet supported by Omega — this port was probed as plain HTTP"
                        .to_string(),
                );
            }
            (ip.clone(), *port, findings)
        });

        for (ip, port, findings) in results {
            if findings.is_empty() {
                println!("  {}:{}: no findings", ip, port);
            } else {
                println!("  {}:{}: {} finding(s)", ip, port, findings.len());
            }
            if let Some(host) = self.hosts.iter_mut().find(|h| h.ip == ip) {
                host.findings.extend(findings);
            }
        }

        Ok(())
    }

    fn exec_scan_dns(&mut self, domain: &str, options: &DnsScanOptions) -> Result<(), String> {
        if self.authorized_scope.is_none() {
            return Err(
                "scan dns: no authorized_scope declared — set one before running DNS checks, even though DNS lookups aren't IP-scoped".to_string(),
            );
        }
        println!("running DNS checks on {}...", domain);
        let mut findings = Vec::new();
        if options.spf {
            findings.extend(dnschecks::check_spf(domain));
        }
        if options.dmarc {
            findings.extend(dnschecks::check_dmarc(domain));
        }
        if options.subdomains {
            findings.extend(dnschecks::enumerate_subdomains(domain));
        }

        if findings.is_empty() {
            println!("  no findings");
        } else {
            for f in &findings {
                println!("  {}", f);
            }
        }
        self.domain_findings.push((domain.to_string(), findings));
        Ok(())
    }

    fn exec_scan_network(&mut self) -> Result<(), String> {
        let target = self
            .target
            .ok_or_else(|| "scan network: no target set (use 'target <cidr>' first)".to_string())?;
        println!("mapping local network (ARP)...");
        println!(
            "  note: ARP only sees devices on this local network segment; it cannot see across a router."
        );

        let mut in_scope_ips = Vec::new();
        for ip in target.hosts() {
            let ip_str = format_ipv4(ip);
            if self.in_scope(ip) {
                in_scope_ips.push(ip_str);
            }
        }
        let _ = scan::discover_hosts_with(self.backend.as_ref(), &in_scope_ips);

        let arp_entries = arp::read_table();
        let mut enriched = 0;
        let mut found_new = 0;

        for entry in arp_entries {
            let ip_num = match crate::ip::parse_ipv4(&entry.ip) {
                Ok(n) => n,
                Err(_) => continue,
            };
            if !self.in_scope(ip_num) {
                continue;
            }
            let vendor = arp::vendor_lookup(&entry.mac).map(|v| v.to_string());

            if let Some(host) = self.hosts.iter_mut().find(|h| h.ip == entry.ip) {
                host.mac = Some(entry.mac.clone());
                host.vendor = vendor.clone();
                enriched += 1;
            } else {
                println!(
                    "  found via ARP only (no port scan response): {} ({})",
                    entry.ip,
                    vendor.clone().unwrap_or_else(|| "unknown vendor".to_string())
                );
                self.hosts.push(Host {
                    ip: entry.ip.clone(),
                    open_ports: Vec::new(),
                    services: Vec::new(),
                    os: None,
                    findings: Vec::new(),
                    mac: Some(entry.mac.clone()),
                    vendor,
                    hostname: None,
                });
                found_new += 1;
            }
        }

        println!(
            "  {} host(s) enriched with MAC/vendor, {} new host(s) found via ARP alone",
            enriched, found_new
        );
        Ok(())
    }

    fn exec_scan_creds(&mut self) -> Result<(), String> {
        if self.hosts.is_empty() {
            return Err(
                "scan creds: no discovered hosts (run 'discover hosts' first)".to_string(),
            );
        }
        println!("checking default credentials (small curated list, stops at first hit per service)...");

        let scope = self.authorized_scope;
        let results: Vec<(String, Vec<String>)> = parallel_map(&self.hosts, |host| {
            let ip = host.ip.clone();
            let ip_num = crate::ip::parse_ipv4(&ip).unwrap_or(0);
            if !in_scope(scope, ip_num) {
                eprintln!("ERROR: target {} is outside authorized scope.", ip);
                return (ip, Vec::new());
            }
            let mut findings = Vec::new();
            if host.open_ports.contains(&21) {
                findings.extend(credcheck::check_ftp(&ip, 21));
            }
            if host.open_ports.contains(&23) {
                findings.extend(credcheck::check_telnet(&ip, 23));
            }
            for &port in &host.open_ports {
                if DEFAULT_WEB_PORTS.contains(&port) {
                    findings.extend(credcheck::check_http_basic_auth(&ip, port));
                }
            }
            (ip, findings)
        });

        for (ip, findings) in results {
            if findings.is_empty() {
                println!("  {}: no default credentials found", ip);
            } else {
                println!("  {}: {} finding(s)", ip, findings.len());
            }
            if let Some(host) = self.hosts.iter_mut().find(|h| h.ip == ip) {
                host.findings.extend(findings);
            }
        }
        Ok(())
    }

    fn exec_scan_tls(&mut self, options: &TlsScanOptions) -> Result<(), String> {
        if self.hosts.is_empty() {
            return Err("scan tls: no discovered hosts (run 'discover hosts' first)".to_string());
        }
        println!("checking TLS certificates and protocol support...");

        let scope = self.authorized_scope;
        let explicit_port = options.port;

        let jobs: Vec<(String, u16)> = self
            .hosts
            .iter()
            .flat_map(|h| {
                let ports: Vec<u16> = match explicit_port {
                    Some(p) => vec![p],
                    None => h
                        .open_ports
                        .iter()
                        .copied()
                        .filter(|p| TLS_PORTS.contains(p))
                        .collect(),
                };
                let ip = h.ip.clone();
                ports.into_iter().map(move |p| (ip.clone(), p))
            })
            .collect();

        if jobs.is_empty() {
            println!("  no TLS ports to check (run 'scan ports' first, or specify 'port <n>' explicitly)");
            return Ok(());
        }

        let results: Vec<(String, u16, Vec<String>)> = parallel_map(&jobs, |(ip, port)| {
            let ip_num = crate::ip::parse_ipv4(ip).unwrap_or(0);
            if !in_scope(scope, ip_num) {
                eprintln!("ERROR: target {} is outside authorized scope.", ip);
                return (ip.clone(), *port, Vec::new());
            }
            (ip.clone(), *port, tlscheck::check_tls(ip, *port))
        });

        for (ip, port, findings) in results {
            if findings.is_empty() {
                println!("  {}:{}: no findings", ip, port);
            } else {
                println!("  {}:{}: {} finding(s)", ip, port, findings.len());
            }
            if let Some(host) = self.hosts.iter_mut().find(|h| h.ip == ip) {
                host.findings.extend(findings);
            }
        }
        Ok(())
    }

    /// Looks up known CVEs for each open port's identified service
    /// version. Runs sequentially (not in parallel like most other
    /// checks) as a courtesy toward NVD's public rate limits — this is
    /// the slowest scan type in Omega by design, not by accident.
    fn exec_cve_lookup(&mut self) -> Result<(), String> {
        println!("looking up known CVEs for identified services (sequential, respects API rate limits — this is slow)...");
        let jobs: Vec<(String, u16)> = self
            .hosts
            .iter()
            .flat_map(|h| {
                let ip = h.ip.clone();
                h.open_ports
                    .iter()
                    .map(move |&p| (ip.clone(), p))
                    .collect::<Vec<_>>()
            })
            .collect();

        for (ip, port) in jobs {
            if let Some(banner) = cve::get_service_banner(&ip, port) {
                if let Some((product, version)) = cve::extract_product_version(&banner) {
                    match cve::lookup_cves(&product, &version) {
                        Ok(findings) if !findings.is_empty() => {
                            println!("  {}:{}: {} possible CVE(s)", ip, port, findings.len());
                            if let Some(host) = self.hosts.iter_mut().find(|h| h.ip == ip) {
                                host.findings.extend(findings);
                            }
                        }
                        Ok(_) => {
                            println!("  {}:{}: no known CVEs found for {} {}", ip, port, product, version);
                        }
                        Err(e) => {
                            println!("  {}:{}: CVE lookup failed: {}", ip, port, e);
                        }
                    }
                    cve::rate_limit_pause();
                }
            }
        }
        Ok(())
    }

    /// Reverse DNS (PTR) lookups for every discovered host, populating
    /// Host.hostname where one exists.
    fn exec_scan_ptr(&mut self) -> Result<(), String> {
        if self.hosts.is_empty() {
            return Err("scan ptr: no discovered hosts (run 'discover hosts' first)".to_string());
        }
        println!("looking up reverse DNS (PTR) records...");
        let ips: Vec<String> = self.hosts.iter().map(|h| h.ip.clone()).collect();
        let results: Vec<(String, Option<String>)> =
            parallel_map(&ips, |ip| (ip.clone(), crate::dns::reverse_lookup(ip)));

        for (ip, hostname) in results {
            match &hostname {
                Some(name) => println!("  {}: {}", ip, name),
                None => println!("  {}: no PTR record", ip),
            }
            if let Some(host) = self.hosts.iter_mut().find(|h| h.ip == ip) {
                host.hostname = hostname;
            }
        }
        Ok(())
    }

    /// Checks four fixed, well-known database ports directly on every
    /// discovered host (not filtered by open_ports, since these ports
    /// are all above 1024 and outside most typical port-range scans).
    fn exec_scan_databases(&mut self) -> Result<(), String> {
        if self.hosts.is_empty() {
            return Err(
                "scan databases: no discovered hosts (run 'discover hosts' first)".to_string(),
            );
        }
        println!("checking for exposed databases (Redis, MongoDB, Elasticsearch, Memcached)...");

        let scope = self.authorized_scope;
        type Checker = fn(&str, u16) -> Option<String>;
        let checks: Vec<(u16, Checker)> = vec![
            (6379, dbcheck::check_redis as Checker),
            (27017, dbcheck::check_mongodb as Checker),
            (9200, dbcheck::check_elasticsearch as Checker),
            (11211, dbcheck::check_memcached as Checker),
        ];

        let jobs: Vec<(String, u16, Checker)> = self
            .hosts
            .iter()
            .flat_map(|h| {
                let ip = h.ip.clone();
                checks
                    .iter()
                    .map(move |&(port, checker)| (ip.clone(), port, checker))
                    .collect::<Vec<_>>()
            })
            .collect();

        let results: Vec<(String, Option<String>)> = parallel_map(&jobs, |(ip, port, checker)| {
            let ip_num = crate::ip::parse_ipv4(ip).unwrap_or(0);
            if !in_scope(scope, ip_num) {
                eprintln!("ERROR: target {} is outside authorized scope.", ip);
                return (ip.clone(), None);
            }
            (ip.clone(), checker(ip, *port))
        });

        for (ip, finding) in results {
            if let Some(f) = finding {
                println!("  {}: {}", ip, f);
                if let Some(host) = self.hosts.iter_mut().find(|h| h.ip == ip) {
                    host.findings.push(f);
                }
            }
        }
        Ok(())
    }

    /// Non-destructive verification: for each host with an affected
    /// port, run the module's harmless probe. Hosts that pass are
    /// remembered per module; `exploit` refuses to touch any host that
    /// didn't pass here. Every per-host result goes to the audit log.
    fn exec_verify(&mut self, module_id: &str) -> Result<(), String> {
        let module = exploits::find(module_id)
            .ok_or_else(|| format!("verify: unknown exploit module '{}'", module_id))?;
        if self.hosts.is_empty() {
            return Err("verify: no discovered hosts (run 'discover hosts' first)".to_string());
        }
        println!(
            "verifying {} ({}) — {}...",
            module.id, module.cve, module.verify.description
        );

        let mut confirmed: Vec<String> = Vec::new();
        for host in &self.hosts {
            let ip_num = crate::ip::parse_ipv4(&host.ip).unwrap_or(0);
            if !self.in_scope(ip_num) {
                eprintln!("ERROR: target {} is outside authorized scope.", host.ip);
                continue;
            }
            let ports: Vec<u16> = host
                .open_ports
                .iter()
                .copied()
                .filter(|p| module.affected_ports.contains(p))
                .collect();
            if ports.is_empty() {
                println!("  {}: no affected port open — skipped", host.ip);
                continue;
            }
            let banner = host
                .services
                .iter()
                .find(|(p, _)| module.affected_ports.contains(p))
                .map(|(_, b)| b.clone());
            let result = exploits::verify_host(module, &host.ip, ports[0], banner.as_deref());
            match result {
                Ok(true) => {
                    println!("  {}:{}: VULNERABLE (verified)", host.ip, ports[0]);
                    if let Some(log) = &mut self.audit {
                        log.write_host_entry("verify", &host.ip, module.id, "vulnerable (verified)");
                    }
                    confirmed.push(host.ip.clone());
                }
                Ok(false) => println!("  {}:{}: not vulnerable", host.ip, ports[0]),
                Err(e) => println!("  {}: verify error: {}", host.ip, e),
            }
        }

        println!("  {} host(s) verified vulnerable", confirmed.len());
        self.verified.insert(module.id.to_string(), confirmed);
        Ok(())
    }

    /// Active exploitation, constrained to the module's SafeAction
    /// (currently proof-only file reads — no payloads exist in this
    /// language). Enforced here, not in modules: explicit authorized
    /// scope, `safety verified_only`, a declared proof, and a prior
    /// passing `verify` for every host touched. Per-host audit entries
    /// record proof and cleanup outcomes.
    fn exec_exploit(&mut self, module_id: &str, options: &crate::ast::ExploitOptions) -> Result<(), String> {
        let module = exploits::find(module_id)
            .ok_or_else(|| format!("exploit: unknown exploit module '{}'", module_id))?;
        if self.authorized_scope.is_none() {
            return Err(
                "exploit: authorized_scope must be declared before exploitation".to_string(),
            );
        }
        match options.safety.as_deref() {
            Some("verified_only") => {}
            Some(other) => {
                return Err(format!(
                    "exploit: unsupported safety profile '{}' — Omega only implements 'verified_only'",
                    other
                ))
            }
            None => {
                return Err(
                    "exploit: missing 'safety verified_only' in the exploit block — refusing to run"
                        .to_string(),
                )
            }
        }
        let marker = match options.proof_read.as_deref() {
            Some(path) => path,
            None => {
                return Err(
                    "exploit: missing 'proof read \"<path>\"' — every exploit must declare its proof"
                        .to_string(),
                )
            }
        };
        let verified: Vec<String> = self.verified.get(module.id).cloned().unwrap_or_default();
        if verified.is_empty() {
            return Err(format!(
                "exploit: no hosts passed 'verify \"{}\" on hosts' — refusing to exploit unverified hosts",
                module.id
            ));
        }
        if self.hosts.is_empty() {
            return Err("exploit: no discovered hosts (run 'discover hosts' first)".to_string());
        }

        println!(
            "exploiting {} ({}) — proof-only action, {} verified host(s)...",
            module.id,
            module.cve,
            verified.len()
        );
        let scope = self.authorized_scope;
        let mut exploited = 0usize;
        for idx in 0..self.hosts.len() {
            if !verified.contains(&self.hosts[idx].ip) {
                continue;
            }
            let ip = self.hosts[idx].ip.clone();
            let ip_num = crate::ip::parse_ipv4(&ip).unwrap_or(0);
            if !in_scope(scope, ip_num) {
                eprintln!("ERROR: target {} is outside authorized scope.", ip);
                continue;
            }
            let port = match self.hosts[idx]
                .open_ports
                .iter()
                .copied()
                .find(|p| module.affected_ports.contains(p))
            {
                Some(p) => p,
                None => continue,
            };

            let outcome = exploits::exploit_host(module, &ip, port, marker);
            match &outcome {
                Ok(proof) => {
                    println!("  {}:{}: proof: {}", ip, port, proof);
                    self.hosts[idx].findings.push(format!(
                        "{} ({}) exploited with proof-only action: {}",
                        module.id, module.cve, proof
                    ));
                    if let Some(log) = &mut self.audit {
                        log.write_host_entry("exploit", &ip, module.id, &format!("proof: {}", proof));
                    }
                }
                Err(e) => {
                    println!("  {}:{}: exploit failed: {}", ip, port, e);
                    if let Some(log) = &mut self.audit {
                        log.write_host_entry("exploit", &ip, module.id, &format!("error: {}", e));
                    }
                }
            }

            if options.cleanup {
                let cleanup_outcome = exploits::cleanup_host(module, &ip, port);
                match &cleanup_outcome {
                    Ok(note) => println!("  {}: cleanup: {}", ip, note),
                    Err(e) => eprintln!("  {}: cleanup FAILED: {}", ip, e),
                }
                if let Some(log) = &mut self.audit {
                    let result = match &cleanup_outcome {
                        Ok(note) => note.clone(),
                        Err(e) => format!("error: {}", e),
                    };
                    log.write_host_entry("exploit_cleanup", &ip, module.id, &result);
                }
            } else if module.cleanup_required {
                eprintln!(
                    "  {}: WARNING: {} changes target state and 'cleanup' was not requested",
                    ip, module.id
                );
            }

            if outcome.is_ok() {
                exploited += 1;
            }
        }
        println!(
            "  {} host(s) exploited with proof-only action (no payload delivered)",
            exploited
        );
        Ok(())
    }

    /// Exception handling: run the body; if any statement errors, print
    /// and audit the error, then run the rescue block (if present)
    /// instead of aborting the whole script. Deliberately no error
    /// variable binding — same narrow-conditions philosophy as `if`.
    fn exec_try(&mut self, body: &[Stmt], rescue: Option<&[Stmt]>) -> Result<(), String> {
        for stmt in body {
            if let Err(e) = self.exec(stmt) {
                eprintln!("caught error in try block: {} — continuing", e);
                if let Some(log) = &mut self.audit {
                    log.write_entry("try", "catch", &format!("caught error: {}", e));
                }
                if let Some(handler) = rescue {
                    for inner in handler {
                        self.exec(inner)?;
                    }
                }
                return Ok(());
            }
        }
        Ok(())
    }

    fn exec_identify_services(&mut self) -> Result<(), String> {
        println!("identifying services...");
        let scannable: Vec<&Host> = self.hosts.iter().filter(|h| !h.open_ports.is_empty()).collect();
        let backend = self.backend.as_ref();
        let results: Vec<(String, Vec<(u16, String)>)> = parallel_map(&scannable, |h| {
            (h.ip.clone(), backend.identify_services(&h.ip, &h.open_ports))
        });

        for (ip, services) in results {
            if let Some(host) = self.hosts.iter_mut().find(|h| h.ip == ip) {
                host.services = services;
            }
        }
        Ok(())
    }

    fn exec_os_detect(&mut self) -> Result<(), String> {
        println!("detecting OS...");
        let ips: Vec<String> = self.hosts.iter().map(|h| h.ip.clone()).collect();
        let backend = self.backend.as_ref();
        let results: Vec<(String, Result<String, String>)> =
            parallel_map(&ips, |ip| (ip.clone(), backend.detect_os(ip)));

        for (ip, result) in results {
            match result {
                Ok(os) => {
                    println!("  {}: {}", ip, os);
                    if let Some(host) = self.hosts.iter_mut().find(|h| h.ip == ip) {
                        host.os = Some(os);
                    }
                }
                Err(e) => {
                    eprintln!("  {}: OS detection failed ({})", ip, e);
                }
            }
        }
        Ok(())
    }

    fn exec_nse_scripts(&mut self, category: &str) -> Result<(), String> {
        println!("running NSE scripts ({})...", category);
        let ips: Vec<String> = self.hosts.iter().map(|h| h.ip.clone()).collect();
        let backend = self.backend.as_ref();
        let results: Vec<(String, Result<Vec<String>, String>)> = parallel_map(&ips, |ip| {
            (ip.clone(), backend.run_nse_scripts(ip, category))
        });

        for (ip, result) in results {
            match result {
                Ok(findings) => {
                    if findings.is_empty() {
                        println!("  {}: no findings", ip);
                    } else {
                        println!("  {}: {} finding(s)", ip, findings.len());
                    }
                    if let Some(host) = self.hosts.iter_mut().find(|h| h.ip == ip) {
                        host.findings.extend(findings);
                    }
                }
                Err(e) => {
                    eprintln!("  {}: NSE scripts failed ({})", ip, e);
                }
            }
        }
        Ok(())
    }

    fn write_report(&self, dest: &ReportDestination) -> Result<(), String> {
        match dest.format {
            ReportFormat::Json => report::write_json(
                &dest.path,
                self.target,
                self.authorized_scope,
                &self.hosts,
                &self.domain_findings,
            )?,
            ReportFormat::Html => report::write_html(
                &dest.path,
                self.target,
                self.authorized_scope,
                &self.hosts,
                &self.domain_findings,
            )?,
        }
        println!("report written to {}", dest.path);
        Ok(())
    }

    fn export_hosts(&self, dest: &ExportDestination) -> Result<(), String> {
        if self.hosts.is_empty() {
            return Err(
                "export hosts: no discovered hosts to export (run 'discover hosts' first)"
                    .to_string(),
            );
        }
        match dest.format {
            ExportFormat::Txt => export::write_txt(&dest.path, &self.hosts)?,
            ExportFormat::Csv => export::write_csv(&dest.path, &self.hosts)?,
        }
        println!("exported {} host(s) to {}", self.hosts.len(), dest.path);
        Ok(())
    }

    fn in_scope(&self, ip: u32) -> bool {
        in_scope(self.authorized_scope, ip)
    }
    fn print_report(&self) {
        println!();
        println!("=================== omega report ===================");
        if let Some(t) = self.target {
            println!("target: {}", cidr_display(t));
        }
        if let Some(s) = self.authorized_scope {
            println!("authorized scope: {}", cidr_display(s));
        }
        println!("hosts discovered: {}", self.hosts.len());
        println!();
        for host in &self.hosts {
            println!("host: {}", host.ip);
            if host.open_ports.is_empty() {
                println!("  ports: none scanned / none open");
            } else if host.services.is_empty() {
                for p in &host.open_ports {
                    println!("  port {}: open", p);
                }
            } else {
                for (p, svc) in &host.services {
                    println!("  port {}: open ({})", p, svc);
                }
            }
            if let Some(os) = &host.os {
                println!("  os: {}", os);
            }
            if let Some(hostname) = &host.hostname {
                println!("  hostname: {}", hostname);
            }
            if let Some(mac) = &host.mac {
                let vendor_str = host.vendor.as_deref().unwrap_or("unknown vendor");
                println!("  mac: {} ({})", mac, vendor_str);
            }
            if !host.findings.is_empty() {
                println!("  findings:");
                for line in &host.findings {
                    println!("    {}", line);
                }
            }
            println!();
        }
        if !self.domain_findings.is_empty() {
            println!("domains checked:");
            for (domain, findings) in &self.domain_findings {
                println!("  {}", domain);
                for f in findings {
                    println!("    {}", f);
                }
            }
            println!();
        }
        println!("======================================================");
    }
}
fn cidr_display(c: Cidr) -> String {
    format!("{}/{}", format_ipv4(c.base), c.prefix)
}
fn in_scope(scope: Option<Cidr>, ip: u32) -> bool {
    match scope {
        Some(s) => s.contains(ip),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(ip: &str) -> Host {
        Host {
            ip: ip.to_string(),
            open_ports: vec![],
            services: vec![],
            os: None,
            findings: vec![],
            mac: None,
            vendor: None,
            hostname: None,
        }
    }

    fn interp_with(hosts: Vec<Host>) -> Interpreter {
        let mut i = Interpreter::new();
        i.hosts = hosts;
        i
    }

    fn cmp(field: HostField, op: CmpOp, lit: Literal) -> Expr {
        Expr::Compare(Operand::Field(field), op, Operand::Lit(lit))
    }

    // --- a mocked ProbeBackend, so the tests below exercise the
    // interpreter's actual exec_* control flow (which IP got asked
    // which question, what got written onto which Host, how an error
    // or an out-of-scope host propagates) without a real network,
    // process, or nmap installation. Every answer is keyed by IP and
    // looked up from a map built with the builder methods; anything
    // not in a map falls back to the same "nothing found" default the
    // real backends use (down / no ports / no services / unsupported).
    //
    // Call counts are tracked with AtomicUsize (not a plain counter)
    // because ProbeBackend's methods all take `&self`, and
    // interpreter.rs's exec_* methods run probes through parallel_map,
    // which spawns real OS threads — a mock that is genuinely exercised
    // the same way a real backend is has to be Sync, the same bound
    // `self.backend: Box<dyn ProbeBackend + Send + Sync>` requires.
    #[derive(Default)]
    struct MockBackend {
        up: std::collections::HashSet<String>,
        ports: std::collections::HashMap<String, Result<Vec<u16>, String>>,
        services: std::collections::HashMap<String, Vec<(u16, String)>>,
        os: std::collections::HashMap<String, Result<String, String>>,
        nse: std::collections::HashMap<String, Result<Vec<String>, String>>,
        /// Shared with the test via `scan_ports_calls.clone()` *before*
        /// the backend is boxed and moved into the Interpreter — a
        /// trait object can't be downcast back to `MockBackend`
        /// afterward, so this is how a test observes what the
        /// interpreter actually called, not just the end result.
        scan_ports_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl MockBackend {
        fn up_hosts(ips: &[&str]) -> Self {
            MockBackend {
                up: ips.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            }
        }
    }

    impl ProbeBackend for MockBackend {
        fn name(&self) -> &'static str {
            "mock"
        }
        fn discover_host(&self, ip: &str) -> bool {
            self.up.contains(ip)
        }
        fn scan_ports(&self, ip: &str, _port_range: Option<&str>) -> Result<Vec<u16>, String> {
            self.scan_ports_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.ports.get(ip).cloned().unwrap_or(Ok(Vec::new()))
        }
        fn identify_services(&self, ip: &str, _ports: &[u16]) -> Vec<(u16, String)> {
            self.services.get(ip).cloned().unwrap_or_default()
        }
        fn detect_os(&self, ip: &str) -> Result<String, String> {
            self.os
                .get(ip)
                .cloned()
                .unwrap_or_else(|| Err(format!("{}: no OS mocked", ip)))
        }
        fn run_nse_scripts(&self, ip: &str, _category: &str) -> Result<Vec<String>, String> {
            self.nse
                .get(ip)
                .cloned()
                .unwrap_or_else(|| Err(format!("{}: no NSE result mocked", ip)))
        }
    }

    fn interp_with_backend(backend: MockBackend) -> Interpreter {
        Interpreter::with_backend(Box::new(backend))
    }

    // --- exec_discover ---

    #[test]
    fn discover_only_adds_hosts_the_backend_reports_up() {
        let mut i = interp_with_backend(MockBackend::up_hosts(&["10.0.0.1"]));
        i.target = Some(Cidr::parse("10.0.0.0/30").unwrap());
        i.exec_discover().unwrap();
        let ips: Vec<&str> = i.hosts.iter().map(|h| h.ip.as_str()).collect();
        assert_eq!(ips, vec!["10.0.0.1"]);
    }

    #[test]
    fn discover_never_asks_the_backend_about_an_out_of_scope_host() {
        // The backend would happily report 8.8.8.8 as "up" — the point
        // of this test is that exec_discover must never even ask,
        // because 8.8.8.8 is outside authorized_scope.
        let mut i = interp_with_backend(MockBackend::up_hosts(&["10.0.0.1", "8.8.8.8"]));
        i.target = Some(Cidr::parse("10.0.0.0/30").unwrap());
        i.authorized_scope = Some(Cidr::parse("10.0.0.0/30").unwrap());
        i.exec_discover().unwrap();
        assert!(!i.hosts.iter().any(|h| h.ip == "8.8.8.8"));
    }

    // --- exec_scan_ports ---

    #[test]
    fn scan_ports_records_the_mocked_ports_on_the_right_host() {
        let mut backend = MockBackend::default();
        backend.ports.insert("10.0.0.1".to_string(), Ok(vec![22, 80]));
        backend.ports.insert("10.0.0.2".to_string(), Ok(vec![]));
        let mut i = interp_with_backend(backend);
        i.hosts = vec![host("10.0.0.1"), host("10.0.0.2")];
        i.exec_scan_ports(&ScanOptions::default()).unwrap();
        let h1 = i.hosts.iter().find(|h| h.ip == "10.0.0.1").unwrap();
        let h2 = i.hosts.iter().find(|h| h.ip == "10.0.0.2").unwrap();
        assert_eq!(h1.open_ports, vec![22, 80]);
        assert_eq!(h2.open_ports, Vec::<u16>::new());
    }

    #[test]
    fn scan_ports_propagates_a_backend_error() {
        let mut backend = MockBackend::default();
        backend.ports.insert("10.0.0.1".to_string(), Err("probe timed out".to_string()));
        let mut i = interp_with_backend(backend);
        i.hosts = vec![host("10.0.0.1")];
        let err = i.exec_scan_ports(&ScanOptions::default()).unwrap_err();
        assert!(err.contains("probe timed out"), "error was: {}", err);
    }

    #[test]
    fn scan_ports_never_calls_the_backend_for_an_out_of_scope_host() {
        let backend = MockBackend::default();
        let calls = backend.scan_ports_calls.clone();
        let mut i = interp_with_backend(backend);
        i.hosts = vec![host("8.8.8.8")];
        i.authorized_scope = Some(Cidr::parse("10.0.0.0/24").unwrap());
        i.exec_scan_ports(&ScanOptions::default()).unwrap();
        // The scope check must short-circuit before backend.scan_ports
        // is ever invoked, not just discard its result afterward.
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(i.hosts[0].open_ports, Vec::<u16>::new());
    }

    // --- exec_identify_services ---

    #[test]
    fn identify_services_only_probes_hosts_with_open_ports() {
        let mut backend = MockBackend::default();
        backend.services.insert("10.0.0.1".to_string(), vec![(22, "ssh".to_string())]);
        // Mocked even for the host with no open ports, to prove it's
        // the *interpreter* (not the mock) that skips it.
        backend.services.insert("10.0.0.2".to_string(), vec![(9999, "should-not-appear".to_string())]);
        let mut i = interp_with_backend(backend);
        let mut h1 = host("10.0.0.1");
        h1.open_ports = vec![22];
        let h2 = host("10.0.0.2"); // no open ports
        i.hosts = vec![h1, h2];
        i.exec_identify_services().unwrap();
        let h1 = i.hosts.iter().find(|h| h.ip == "10.0.0.1").unwrap();
        let h2 = i.hosts.iter().find(|h| h.ip == "10.0.0.2").unwrap();
        assert_eq!(h1.services, vec![(22, "ssh".to_string())]);
        assert!(h2.services.is_empty());
    }

    // --- exec_os_detect ---

    #[test]
    fn os_detect_sets_host_os_on_success() {
        let mut backend = MockBackend::default();
        backend.os.insert("10.0.0.1".to_string(), Ok("Linux 5.15".to_string()));
        let mut i = interp_with_backend(backend);
        i.hosts = vec![host("10.0.0.1")];
        i.exec_os_detect().unwrap();
        assert_eq!(i.hosts[0].os.as_deref(), Some("Linux 5.15"));
    }

    #[test]
    fn os_detect_failure_leaves_host_os_none_without_failing_the_statement() {
        let mut backend = MockBackend::default();
        backend.os.insert("10.0.0.1".to_string(), Err("unsupported".to_string()));
        let mut i = interp_with_backend(backend);
        i.hosts = vec![host("10.0.0.1")];
        // A per-host OS-detection failure is logged (eprintln), not
        // propagated as a statement-level error — one host's failure
        // shouldn't abort a scan of the rest.
        assert!(i.exec_os_detect().is_ok());
        assert_eq!(i.hosts[0].os, None);
    }

    // --- exec_nse_scripts ---

    #[test]
    fn nse_scripts_appends_findings_to_the_right_host() {
        let mut backend = MockBackend::default();
        backend.nse.insert("10.0.0.1".to_string(), Ok(vec!["VULNERABLE: CVE-2021-41773".to_string()]));
        let mut i = interp_with_backend(backend);
        let mut h = host("10.0.0.1");
        h.findings.push("pre-existing finding".to_string());
        i.hosts = vec![h];
        i.exec_nse_scripts("vuln").unwrap();
        assert_eq!(
            i.hosts[0].findings,
            vec!["pre-existing finding".to_string(), "VULNERABLE: CVE-2021-41773".to_string()]
        );
    }

    #[test]
    fn nse_scripts_failure_is_logged_not_propagated() {
        let mut backend = MockBackend::default();
        backend.nse.insert("10.0.0.1".to_string(), Err("requires nmap".to_string()));
        let mut i = interp_with_backend(backend);
        i.hosts = vec![host("10.0.0.1")];
        assert!(i.exec_nse_scripts("vuln").is_ok());
        assert!(i.hosts[0].findings.is_empty());
    }

    // --- each HostField, present and absent ---

    #[test]
    fn os_field_present_matches_contains_case_insensitively() {
        let mut h = host("10.0.0.1");
        h.os = Some("Linux 5.15".to_string());
        let i = interp_with(vec![h]);
        assert!(i
            .eval_expr(&cmp(HostField::Os, CmpOp::Contains, Literal::Str("linux".to_string())))
            .unwrap());
    }

    #[test]
    fn os_field_absent_never_matches() {
        let i = interp_with(vec![host("10.0.0.1")]); // os: None
        assert!(!i
            .eval_expr(&cmp(HostField::Os, CmpOp::Contains, Literal::Str("linux".to_string())))
            .unwrap());
    }

    #[test]
    fn hostname_mac_vendor_fields_round_trip_through_eq() {
        let mut h = host("10.0.0.1");
        h.hostname = Some("printer.lan".to_string());
        h.mac = Some("AA:BB:CC:DD:EE:FF".to_string());
        h.vendor = Some("Acme Corp".to_string());
        let i = interp_with(vec![h]);
        assert!(i
            .eval_expr(&cmp(HostField::Hostname, CmpOp::Eq, Literal::Str("printer.lan".to_string())))
            .unwrap());
        assert!(i
            .eval_expr(&cmp(HostField::Mac, CmpOp::Eq, Literal::Str("AA:BB:CC:DD:EE:FF".to_string())))
            .unwrap());
        assert!(i
            .eval_expr(&cmp(HostField::Vendor, CmpOp::Eq, Literal::Str("Acme Corp".to_string())))
            .unwrap());
    }

    #[test]
    fn ip_field_is_always_present_since_it_is_not_optional() {
        let i = interp_with(vec![host("10.0.0.1")]);
        assert!(i
            .eval_expr(&cmp(HostField::Ip, CmpOp::Eq, Literal::Str("10.0.0.1".to_string())))
            .unwrap());
    }

    // --- `contains`, all three shapes ---

    #[test]
    fn ports_contains_list_of_int_shape() {
        let mut h = host("10.0.0.1");
        h.open_ports = vec![22, 80, 443];
        let i = interp_with(vec![h]);
        assert!(i
            .eval_expr(&cmp(HostField::Ports, CmpOp::Contains, Literal::Int(22)))
            .unwrap());
        assert!(!i
            .eval_expr(&cmp(HostField::Ports, CmpOp::Contains, Literal::Int(21)))
            .unwrap());
    }

    #[test]
    fn os_contains_string_shape() {
        let mut h = host("10.0.0.1");
        h.os = Some("Ubuntu Linux".to_string());
        let i = interp_with(vec![h]);
        assert!(i
            .eval_expr(&cmp(HostField::Os, CmpOp::Contains, Literal::Str("UBUNTU".to_string())))
            .unwrap());
    }

    #[test]
    fn findings_contains_list_of_string_shape() {
        let mut h = host("10.0.0.1");
        h.findings = vec!["exposed .git/config".to_string(), "missing CSP header".to_string()];
        let i = interp_with(vec![h]);
        assert!(i
            .eval_expr(&cmp(HostField::Findings, CmpOp::Contains, Literal::Str("CSP".to_string())))
            .unwrap());
        assert!(!i
            .eval_expr(&cmp(HostField::Findings, CmpOp::Contains, Literal::Str("sql injection".to_string())))
            .unwrap());
    }

    // --- any-host (top level) vs per-host (inside for-each) scoping ---

    #[test]
    fn top_level_any_host_semantics_match_if_at_least_one_host_qualifies() {
        let mut a = host("10.0.0.1");
        a.open_ports = vec![22];
        let b = host("10.0.0.2"); // no open ports
        let i = interp_with(vec![a, b]);
        // Neither host alone has *only* this shape, but "any host" means
        // this is true because host a has port 22 open.
        assert!(i
            .eval_expr(&cmp(HostField::Ports, CmpOp::Contains, Literal::Int(22)))
            .unwrap());
    }

    #[test]
    fn narrowed_to_one_host_only_that_host_is_checked() {
        // Mirrors what exec_for_each_host does: self.hosts narrowed to
        // exactly one host per iteration, so the same eval_expr call
        // now means "this host" instead of "any host".
        let mut only = host("10.0.0.2");
        only.open_ports = vec![80]; // not 22
        let i = interp_with(vec![only]);
        assert!(!i
            .eval_expr(&cmp(HostField::Ports, CmpOp::Contains, Literal::Int(22)))
            .unwrap());
    }

    // --- and/or/not composition ---

    #[test]
    fn and_or_not_evaluate_correctly() {
        let mut h = host("10.0.0.1");
        h.open_ports = vec![22, 80];
        h.os = Some("Linux".to_string());
        let i = interp_with(vec![h]);

        let ssh = cmp(HostField::Ports, CmpOp::Contains, Literal::Int(22));
        let http = cmp(HostField::Ports, CmpOp::Contains, Literal::Int(80));
        let windows = cmp(HostField::Os, CmpOp::Contains, Literal::Str("windows".to_string()));

        assert!(i.eval_expr(&Expr::And(Box::new(ssh.clone()), Box::new(http.clone()))).unwrap());
        assert!(i.eval_expr(&Expr::Or(Box::new(http.clone()), Box::new(windows.clone()))).unwrap());
        assert!(i.eval_expr(&Expr::Not(Box::new(windows))).unwrap());
        assert!(!i.eval_expr(&Expr::And(Box::new(ssh), Box::new(Expr::Not(Box::new(http)))).clone()).unwrap());
    }

    // --- host.service(<port>) ---

    #[test]
    fn service_on_port_resolves_to_the_services_vec_entry() {
        let mut h = host("10.0.0.1");
        h.services = vec![(80, "nginx".to_string())];
        let i = interp_with(vec![h]);
        assert!(i
            .eval_expr(&Expr::Compare(
                Operand::ServiceOnPort(80),
                CmpOp::Eq,
                Operand::Lit(Literal::Str("nginx".to_string()))
            ))
            .unwrap());
    }

    #[test]
    fn service_on_unscanned_port_is_none_and_never_matches() {
        let i = interp_with(vec![host("10.0.0.1")]); // no services at all
        assert!(!i
            .eval_expr(&Expr::Compare(
                Operand::ServiceOnPort(80),
                CmpOp::Eq,
                Operand::Lit(Literal::Str("nginx".to_string()))
            ))
            .unwrap());
    }

    // --- runtime type errors, with line prefix via exec_if ---

    #[test]
    fn comparing_two_strings_with_greater_than_is_a_runtime_type_error() {
        let i = interp_with(vec![]);
        let err = i
            .eval_expr(&Expr::Compare(
                Operand::Lit(Literal::Str("10".to_string())),
                CmpOp::Gt,
                Operand::Lit(Literal::Str("9".to_string())),
            ))
            .unwrap_err();
        assert!(err.contains("strings"), "error was: {}", err);
    }

    #[test]
    fn exec_if_prefixes_a_runtime_type_error_with_its_line() {
        let mut i = interp_with(vec![]);
        let bad_condition = Expr::Compare(
            Operand::Lit(Literal::Str("10".to_string())),
            CmpOp::Gt,
            Operand::Lit(Literal::Str("9".to_string())),
        );
        let err = i.exec_if(&bad_condition, &[], None, 42).unwrap_err();
        assert!(err.starts_with("line 42:"), "error was: {}", err);
    }

    #[test]
    fn exec_if_runs_else_body_when_condition_is_false() {
        let mut i = interp_with(vec![host("10.0.0.1")]); // no open ports
        let condition = cmp(HostField::Ports, CmpOp::Contains, Literal::Int(22));
        // AuthorizedScope only ever mutates in-memory interpreter
        // state (no file/network I/O, no global/static state), which
        // is what makes it a safe, deterministic way to prove the else
        // branch — not the if branch — actually ran: it starts `None`
        // and we assert it became `Some` after exec_if.
        assert!(i.authorized_scope.is_none());
        let else_body = vec![Stmt::AuthorizedScope("10.0.0.0/8".to_string())];
        assert!(i.exec_if(&condition, &[], Some(&else_body), 1).is_ok());
        assert!(i.authorized_scope.is_some());
    }
}
