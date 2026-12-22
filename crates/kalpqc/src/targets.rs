//! Parse host, host:port, bracketed IPv6, and path targets.
//! CSV target files keep the declared ports and kind.

use crate::model::Target;
use std::net::IpAddr;

/// Parse one CLI or CSV host token.
pub fn parse_token(token: &str) -> Target {
    let token = token.trim();
    if token.starts_with('/') || token.starts_with('.') || std::path::Path::new(token).exists() {
        return Target { host: token.to_string(), ports: Vec::new(), kind: "path".into() };
    }
    // A bare IP literal is a host. Do not treat the last IPv6 group as a port.
    if token.parse::<IpAddr>().is_ok() {
        return Target { host: token.to_string(), ports: Vec::new(), kind: "auto".into() };
    }
    if let Some(target) = bracketed_ipv6(token) {
        return target;
    }
    if let Some((host, port)) = token.rsplit_once(':') {
        // A second colon means this is not host:port. Leave IPv6 alone.
        if !host.contains(':') {
            if let Ok(port) = port.parse::<u16>() {
                return Target { host: host.to_string(), ports: vec![port], kind: kind_for_port(port).into() };
            }
        }
    }
    Target { host: token.to_string(), ports: Vec::new(), kind: "auto".into() }
}

/// Load a CSV target file. Quoted commas stay inside one field.
pub fn load_file(path: &str) -> Result<Vec<Target>, String> {
    let text = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
    let mut targets = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.eq_ignore_ascii_case("host") || line.to_ascii_lowercase().starts_with("host,") {
            continue;
        }
        let fields = split_csv(line);
        let host = fields.first().map(String::as_str).unwrap_or("").trim();
        if host.is_empty() {
            continue;
        }
        let mut target = parse_token(host);
        if target.kind == "path" {
            targets.push(target);
            continue;
        }
        if let Some(ports) = fields.get(1).map(String::as_str).filter(|item| !item.is_empty()) {
            target.ports = parse_ports(ports)?;
        }
        if let Some(kind) = fields.get(2).map(String::as_str).filter(|item| !item.is_empty()) {
            target.kind = kind.to_string();
        }
        targets.push(target);
    }
    Ok(targets)
}

/// Serialize targets so a rescan keeps protocol and ports.
pub fn encode_targets(targets: &[Target]) -> String {
    let rows: Vec<serde_json::Value> = targets.iter().map(|target| {
        serde_json::json!({"host": target.host, "ports": target.ports, "kind": target.kind})
    }).collect();
    serde_json::Value::Array(rows).to_string()
}

/// One scheduled path: where to open it, and the spelling used for display.
#[derive(Debug, Clone)]
pub struct PathEntry {
    pub open: String,
    pub spelling: String,
}

/// Store scan paths as a JSON array so commas in filenames survive a rescan.
pub fn encode_paths(paths: &[String]) -> String {
    serde_json::to_string(paths).unwrap_or_else(|_| "[]".into())
}

/// Store open paths together with the original spellings.
pub fn encode_path_entries(entries: &[PathEntry]) -> String {
    let rows: Vec<serde_json::Value> = entries.iter().map(|entry| {
        serde_json::json!({"open": entry.open, "spelling": entry.spelling})
    }).collect();
    serde_json::Value::Array(rows).to_string()
}

/// Read paths saved by `encode_paths`. Older comma lists still load.
pub fn decode_paths(text: &str) -> Vec<String> {
    decode_path_entries(text).into_iter().map(|entry| entry.open).collect()
}

/// Read scheduled paths. Older string arrays use the stored path as the spelling.
pub fn decode_path_entries(text: &str) -> Vec<PathEntry> {
    if let Ok(rows) = serde_json::from_str::<Vec<serde_json::Value>>(text) {
        return rows.into_iter().filter_map(|row| {
            if let Some(path) = row.as_str() {
                return Some(PathEntry { open: path.to_string(), spelling: path.to_string() });
            }
            let open = row.get("open").and_then(|item| item.as_str())?.to_string();
            let spelling = row.get("spelling").and_then(|item| item.as_str()).unwrap_or(&open).to_string();
            Some(PathEntry { open, spelling })
        }).collect();
    }
    text.split(',').filter(|item| !item.is_empty()).map(|item| PathEntry { open: item.to_string(), spelling: item.to_string() }).collect()
}

/// Read targets saved by `encode_targets`. Older comma lists still load.
pub fn decode_targets(text: &str) -> Vec<Target> {
    if let Ok(rows) = serde_json::from_str::<Vec<serde_json::Value>>(text) {
        return rows.into_iter().filter_map(|row| {
            let host = row.get("host").and_then(|item| item.as_str())?.to_string();
            let ports = row.get("ports").and_then(|item| item.as_array()).map(|items| {
                items.iter().filter_map(|item| item.as_u64().map(|port| port as u16)).collect()
            }).unwrap_or_default();
            let kind = row.get("kind").and_then(|item| item.as_str()).unwrap_or("auto").to_string();
            Some(Target { host, ports, kind })
        }).collect();
    }
    text.split(',').filter(|item| !item.is_empty()).map(parse_token).collect()
}

fn bracketed_ipv6(token: &str) -> Option<Target> {
    let rest = token.strip_prefix('[')?;
    let (host, tail) = rest.split_once(']')?;
    host.parse::<std::net::Ipv6Addr>().ok()?;
    if tail.is_empty() {
        return Some(Target { host: host.to_string(), ports: Vec::new(), kind: "auto".into() });
    }
    let port = tail.strip_prefix(':')?.parse::<u16>().ok()?;
    Some(Target { host: host.to_string(), ports: vec![port], kind: kind_for_port(port).into() })
}

/// The protocol a port implies when no kind is declared: SSH on 22, plain HTTP on 80,
/// and TLS on every other port.
fn kind_for_port(port: u16) -> &'static str {
    match port {
        22 => "ssh",
        80 => "http",
        _ => "tls",
    }
}

fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        ports.push(part.parse::<u16>().map_err(|_| format!("invalid port {part}"))?);
    }
    Ok(ports)
}

fn split_csv(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for ch in line.chars() {
        match ch {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                fields.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    fields.push(current.trim().to_string());
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_21_bare_ipv6_is_not_split_into_a_port() {
        let target = parse_token("2001:db8::1");
        assert_eq!(target.host, "2001:db8::1");
        assert!(target.ports.is_empty());
        let bracketed = parse_token("[2001:db8::1]:8443");
        assert_eq!(bracketed.host, "2001:db8::1");
        assert_eq!(bracketed.ports, vec![8443]);
    }

    #[test]
    fn a_port_implies_its_protocol() {
        assert_eq!(parse_token("www.example.com:80").kind, "http");
        assert_eq!(parse_token("www.example.com:80").ports, vec![80]);
        assert_eq!(parse_token("[2001:db8::1]:80").kind, "http");
        assert_eq!(parse_token("git.example.com:22").kind, "ssh");
        assert_eq!(parse_token("www.example.com:443").kind, "tls");
        assert_eq!(parse_token("www.example.com:8443").kind, "tls");
        assert_eq!(parse_token("www.example.com").kind, "auto");
    }

    #[test]
    fn a_declared_kind_wins_over_the_port() {
        // Port 80 can also serve a redirect over TLS on another port, and a CSV can say so.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("targets.csv");
        std::fs::write(&path, "host,ports,kind\nwww.example.com,8080,http\nwww.example.com,80,tls\n").unwrap();
        let rows = load_file(path.to_str().unwrap()).unwrap();
        assert_eq!(rows[0].kind, "http");
        assert_eq!(rows[1].kind, "tls");
    }

    #[test]
    fn review_03_csv_keeps_ports_and_kind() {
        let dir = std::env::temp_dir().join("kalpqc-targets-csv");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("targets.csv");
        std::fs::write(&path, "host,ports,kind,label\nwww.example,443,tls,one\ngithub.example,\"443,22\",auto,two\n").unwrap();
        let rows = load_file(path.to_str().unwrap()).unwrap();
        assert_eq!(rows[0].ports, vec![443]);
        assert_eq!(rows[0].kind, "tls");
        assert_eq!(rows[1].ports, vec![443, 22]);
        assert_eq!(rows[1].kind, "auto");
    }
}
