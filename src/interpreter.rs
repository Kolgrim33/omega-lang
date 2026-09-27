use crate::arp;
use crate::ast::{
    Condition, DnsScanOptions, ExportDestination, ExportFormat, Program, ReportDestination,
    ReportFormat, ScanOptions, Stmt, TlsScanOptions, WebScanOptions,
};
use crate::audit;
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

pub struct Interpreter {
    authorized_scope: Option<Cidr>,
    target: Option<Cidr>,
    hosts: Vec<Host>,
    domain_findings: Vec<(String, Vec<String>)>,
    audit: Option<audit::AuditLog>,
    /// Hosts confirmed vulnerable per module id, populated by `verify`
    /// and consumed by `exploit` (which refuses unverified hosts).
    verified: std::collections::HashMap<String, Vec<String>>,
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
        }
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
            Stmt::If { condition, body } => self.exec_if(condition, body),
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

    fn eval_condition(&self, condition: &Condition) -> bool {
        match condition {
            Condition::PortOpen(port) => self.hosts.iter().any(|h| h.open_ports.contains(port)),
            Condition::OsContains(text) => self.hosts.iter().any(|h| {
                h.os
                    .as_deref()
                    .map(|os| os.to_lowercase().contains(&text.to_lowercase()))
                    .unwrap_or(false)
            }),
        }
    }

    fn exec_if(&mut self, condition: &Condition, body: &[Stmt]) -> Result<(), String> {
        if self.eval_condition(condition) {
            for stmt in body {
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

        let alive = scan::discover_hosts(&in_scope_ips);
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

        let results: Vec<Result<(String, Vec<u16>), String>> =
            parallel_map(&self.hosts, |host| -> Result<(String, Vec<u16>), String> {
                let ip_num = crate::ip::parse_ipv4(&host.ip)?;
                if !in_scope(scope, ip_num) {
                    eprintln!("ERROR: target {} is outside authorized scope.", host.ip);
                    return Ok((host.ip.clone(), Vec::new()));
                }
                let ports = scan::scan_ports(&host.ip, port_range)?;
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
        let _ = scan::discover_hosts(&in_scope_ips);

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
        let results: Vec<(String, Vec<(u16, String)>)> = parallel_map(&scannable, |h| {
            (h.ip.clone(), scan::identify_services(&h.ip, &h.open_ports))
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
        let results: Vec<(String, Result<String, String>)> =
            parallel_map(&ips, |ip| (ip.clone(), scan::detect_os(ip)));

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
        let results: Vec<(String, Result<Vec<String>, String>)> = parallel_map(&ips, |ip| {
            (ip.clone(), scan::run_nse_scripts(ip, category))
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
