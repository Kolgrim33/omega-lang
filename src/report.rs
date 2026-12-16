// Structured report output (JSON / HTML) for `report to "..."`.
//
// Hand-rolled rather than pulling in serde_json or a templating crate,
// matching the project's zero-dependency design goal.

use crate::interpreter::Host;
use crate::ip::{format_ipv4, Cidr};
use std::fs;

pub struct Finding {
    pub severity: &'static str,
    pub text: String,
}

pub fn classify_finding(text: &str) -> Finding {
    let upper = text.to_uppercase();
    let severity = if upper.contains("VULNERABLE")
        || upper.contains("CREDENTIALS")
        || upper.contains("PRIVATE KEY")
        || upper.contains(".ENV")
        || upper.contains(".GIT")
        || upper.contains(".HTPASSWD")
        || upper.contains("BACKUP")
        || upper.contains("DATABASE")
    {
        "high"
    } else if upper.contains("CVE-")
        || upper.contains("ADMIN")
        || upper.contains("PANEL")
        || upper.contains("MISSING SPF")
        || upper.contains("MISSING DMARC")
    {
        "medium"
    } else {
        "info"
    };
    Finding {
        severity,
        text: text.to_string(),
    }
}

pub fn write_json(
    path: &str,
    target: Option<Cidr>,
    scope: Option<Cidr>,
    hosts: &[Host],
    domain_findings: &[(String, Vec<String>)],
) -> Result<(), String> {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"target\": {},\n", opt_cidr_json(target)));
    out.push_str(&format!("  \"authorized_scope\": {},\n", opt_cidr_json(scope)));
    out.push_str(&format!("  \"hosts_discovered\": {},\n", hosts.len()));
    out.push_str("  \"hosts\": [\n");
    for (i, host) in hosts.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str(&format!("      \"ip\": \"{}\",\n", json_escape(&host.ip)));
        out.push_str("      \"open_ports\": [\n");
        for (j, port) in host.open_ports.iter().enumerate() {
            let service = host
                .services
                .iter()
                .find(|(p, _)| p == port)
                .map(|(_, s)| s.as_str())
                .unwrap_or("unknown");
            out.push_str(&format!(
                "        {{ \"port\": {}, \"service\": \"{}\" }}{}\n",
                port,
                json_escape(service),
                if j + 1 < host.open_ports.len() { "," } else { "" }
            ));
        }
        out.push_str("      ],\n");
        match &host.os {
            Some(os) => out.push_str(&format!("      \"os\": \"{}\",\n", json_escape(os))),
            None => out.push_str("      \"os\": null,\n"),
        }
        match &host.mac {
            Some(mac) => out.push_str(&format!("      \"mac\": \"{}\",\n", json_escape(mac))),
            None => out.push_str("      \"mac\": null,\n"),
        }
        match &host.vendor {
            Some(vendor) => out.push_str(&format!("      \"vendor\": \"{}\",\n", json_escape(vendor))),
            None => out.push_str("      \"vendor\": null,\n"),
        }
        match &host.hostname {
            Some(hostname) => out.push_str(&format!("      \"hostname\": \"{}\",\n", json_escape(hostname))),
            None => out.push_str("      \"hostname\": null,\n"),
        }
        out.push_str("      \"findings\": [\n");
        for (j, line) in host.findings.iter().enumerate() {
            let f = classify_finding(line);
            out.push_str(&format!(
                "        {{ \"severity\": \"{}\", \"text\": \"{}\" }}{}\n",
                f.severity,
                json_escape(&f.text),
                if j + 1 < host.findings.len() { "," } else { "" }
            ));
        }
        out.push_str("      ]\n");
        out.push_str(&format!(
            "    }}{}\n",
            if i + 1 < hosts.len() { "," } else { "" }
        ));
    }
    out.push_str("  ],\n");
    out.push_str("  \"domains\": [\n");
    for (i, (domain, findings)) in domain_findings.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str(&format!("      \"domain\": \"{}\",\n", json_escape(domain)));
        out.push_str("      \"findings\": [\n");
        for (j, line) in findings.iter().enumerate() {
            let f = classify_finding(line);
            out.push_str(&format!(
                "        {{ \"severity\": \"{}\", \"text\": \"{}\" }}{}\n",
                f.severity,
                json_escape(&f.text),
                if j + 1 < findings.len() { "," } else { "" }
            ));
        }
        out.push_str("      ]\n");
        out.push_str(&format!(
            "    }}{}\n",
            if i + 1 < domain_findings.len() { "," } else { "" }
        ));
    }
    out.push_str("  ]\n");
    out.push_str("}\n");

    fs::write(path, out).map_err(|e| format!("failed to write report to '{}': {}", path, e))
}

//Function to write webpage

pub fn write_html(
    path: &str,
    target: Option<Cidr>,
    scope: Option<Cidr>,
    hosts: &[Host],
    domain_findings: &[(String, Vec<String>)],
) -> Result<(), String> {
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Omega Report</title>\n");
    out.push_str("<style>\nbody{font-family:monospace;background:#0d1117;color:#c9d1d9;padding:2rem;}\n");
    out.push_str("h1{color:#58a6ff;} h2{color:#79c0ff;border-bottom:1px solid #30363d;padding-bottom:4px;}\n");
    out.push_str(".finding{padding:4px 8px;margin:2px 0;border-radius:4px;}\n");
    out.push_str(".high{background:#3d1418;border-left:4px solid #f85149;}\n");
    out.push_str(".medium{background:#3d2e14;border-left:4px solid #d29922;}\n");
    out.push_str(".info{background:#161b22;border-left:4px solid #30363d;}\n");
    out.push_str("table{border-collapse:collapse;} td,th{padding:4px 12px;text-align:left;border-bottom:1px solid #30363d;}\n");
    out.push_str("</style></head><body>\n");
    out.push_str("<h1>Omega Security Report</h1>\n");
    out.push_str(&format!("<p><b>Target:</b> {}</p>\n", opt_cidr_html(target)));
    out.push_str(&format!("<p><b>Authorized scope:</b> {}</p>\n", opt_cidr_html(scope)));
    out.push_str(&format!("<p><b>Hosts discovered:</b> {}</p>\n", hosts.len()));

    for host in hosts {
        out.push_str(&format!("<h2>Host: {}</h2>\n", html_escape(&host.ip)));
        if !host.open_ports.is_empty() {
            out.push_str("<table><tr><th>Port</th><th>Service</th></tr>\n");
            for port in &host.open_ports {
                let service = host
                    .services
                    .iter()
                    .find(|(p, _)| p == port)
                    .map(|(_, s)| s.as_str())
                    .unwrap_or("unknown");
                out.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td></tr>\n",
                    port,
                    html_escape(service)
                ));
            }
            out.push_str("</table>\n");
        }
        if let Some(os) = &host.os {
            out.push_str(&format!("<p><b>OS:</b> {}</p>\n", html_escape(os)));
        }
        if let Some(hostname) = &host.hostname {
            out.push_str(&format!("<p><b>Hostname:</b> {}</p>\n", html_escape(hostname)));
        }
        if let Some(mac) = &host.mac {
            let vendor_str = host.vendor.as_deref().unwrap_or("unknown vendor");
            out.push_str(&format!(
                "<p><b>MAC:</b> {} ({})</p>\n",
                html_escape(mac),
                html_escape(vendor_str)
            ));
        }
        if !host.findings.is_empty() {
            out.push_str("<div>\n");
            for line in &host.findings {
                let f = classify_finding(line);
                out.push_str(&format!(
                    "<div class=\"finding {}\">{}</div>\n",
                    f.severity,
                    html_escape(&f.text)
                ));
            }
            out.push_str("</div>\n");
        }
    }

    if !domain_findings.is_empty() {
        out.push_str("<h1>Domains</h1>\n");
        for (domain, findings) in domain_findings {
            out.push_str(&format!("<h2>{}</h2>\n", html_escape(domain)));
            out.push_str("<div>\n");
            for line in findings {
                let f = classify_finding(line);
                out.push_str(&format!(
                    "<div class=\"finding {}\">{}</div>\n",
                    f.severity,
                    html_escape(&f.text)
                ));
            }
            out.push_str("</div>\n");
        }
    }

    out.push_str("</body></html>\n");
    fs::write(path, out).map_err(|e| format!("failed to write report to '{}': {}", path, e))
}

fn opt_cidr_json(c: Option<Cidr>) -> String {
    match c {
        Some(c) => format!(
            "\"{}\"",
            json_escape(&format!("{}/{}", format_ipv4(c.base), c.prefix))
        ),
        None => "null".to_string(),
    }
}

fn opt_cidr_html(c: Option<Cidr>) -> String {
    match c {
        Some(c) => html_escape(&format!("{}/{}", format_ipv4(c.base), c.prefix)),
        None => "(none)".to_string(),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_host() -> Host {
        Host {
            ip: "192.168.1.5".to_string(),
            open_ports: vec![],
            services: vec![],
            os: None,
            findings: vec![],
            mac: None,
            vendor: None,
            hostname: Some("printer.lan".to_string()),
        }
    }

    // Regression test: `scan ptr` populated Host.hostname, and the
    // stdout report printed it, but write_json/write_html silently
    // dropped it — the README listed this as a known gap. Both
    // formats must now carry it through.
    #[test]
    fn json_report_includes_ptr_hostname() {
        let dir = std::env::temp_dir().join(format!("omega_report_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("findings.json");
        let path_str = path.to_str().unwrap().to_string();
        write_json(&path_str, None, None, &[sample_host()], &[]).unwrap();
        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(contents.contains("\"hostname\": \"printer.lan\""), "json was: {}", contents);
    }

    #[test]
    fn html_report_includes_ptr_hostname() {
        let dir = std::env::temp_dir().join(format!("omega_report_test_html_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("findings.html");
        let path_str = path.to_str().unwrap().to_string();
        write_html(&path_str, None, None, &[sample_host()], &[]).unwrap();
        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(contents.contains("Hostname:</b> printer.lan"), "html was: {}", contents);
    }
}
