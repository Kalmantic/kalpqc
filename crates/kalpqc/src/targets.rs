//! Parse host, host:port, and path targets.

use crate::model::Target;

pub fn parse_token(token: &str) -> Target {
    if token.starts_with('/') || token.starts_with('.') || std::path::Path::new(token).exists() {
        return Target { host: token.to_string(), ports: Vec::new(), kind: "path".into() };
    }
    if let Some((host, port)) = token.rsplit_once(':') {
        if let Ok(port) = port.parse::<u16>() {
            let kind = if port == 22 { "ssh" } else { "tls" };
            return Target { host: host.to_string(), ports: vec![port], kind: kind.into() };
        }
    }
    Target { host: token.to_string(), ports: Vec::new(), kind: "auto".into() }
}

pub fn load_file(path: &str) -> Result<Vec<Target>, String> {
    let text = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
    let mut targets = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.eq_ignore_ascii_case("host") || line.starts_with("host,") {
            continue;
        }
        let host = line.split(',').next().unwrap_or(line).trim();
        targets.push(parse_token(host));
    }
    Ok(targets)
}
