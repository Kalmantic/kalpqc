//! Optional local MCP server. Standard I/O only. No listening socket.
//! Off unless an operator runs `kalpqc mcp`. Not part of the bank deployment.
//! Network scans are refused unless the caller passes an allowlist.

use crate::engine::{run_scan, ScanOptions};
use crate::export::findings;
use crate::targets::parse_token;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub fn serve() -> i32 {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut reader = stdin.lock();
    loop {
        let Some((message, framing)) = read_message(&mut reader) else { return 0 };
        if let Some(reply) = dispatch(&message) {
            let body = reply.to_string();
            // MCP 2024-11-05 stdio is one JSON message per line. Content-Length stays as a fallback.
            if framing == Framing::Headers {
                let _ = write!(stdout, "Content-Length: {}\r\n\r\n{body}", body.len());
            } else {
                let _ = writeln!(stdout, "{body}");
            }
            let _ = stdout.flush();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Framing {
    Line,
    Headers,
}

fn dispatch(message: &Value) -> Option<Value> {
    let method = message.get("method").and_then(Value::as_str).unwrap_or("");
    let id = message.get("id").cloned();
    if method == "notifications/initialized" || id.is_none() {
        return None;
    }
    let id = id.unwrap();
    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "kalpqc", "version": crate::VERSION}
        }),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => {
            let params = message.get("params").cloned().unwrap_or(json!({}));
            match call(params.get("name").and_then(Value::as_str).unwrap_or(""), params.get("arguments").cloned().unwrap_or(json!({}))) {
                Ok(text) => json!({"content": [{"type": "text", "text": text}]}),
                Err(error) => json!({"content": [{"type": "text", "text": error}], "isError": true}),
            }
        }
        _ => return Some(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": format!("unknown method {method}")}})),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn call(name: &str, args: Value) -> Result<String, String> {
    match name {
        "scan_code" | "scan_files" => {
            let path = args.get("path").and_then(Value::as_str).ok_or("path is required")?;
            let report = run_scan(&[], &ScanOptions { profile: "bank-baseline".into(), paths: vec![path.into()], timeout: 4.0, dns: false, sites: None, geoip: None, history_recorded: false, today: None, path_spellings: Vec::new(), path_map: Vec::new(), skip_checks: Vec::new(), ca_bundle: None, sarif: false })?;
            Ok(findings(&report).to_string())
        }
        "read_report" => {
            let path = args.get("path").and_then(Value::as_str).ok_or("path is required")?;
            std::fs::read_to_string(path).map_err(|err| err.to_string())
        }
        "explain_finding" => {
            let check_id = args.get("check_id").and_then(Value::as_str).ok_or("check_id is required")?;
            let check = crate::catalog::load_checks(None).into_iter().find(|check| check.id == check_id).ok_or("unknown check")?;
            Ok(json!({
                "check_id": check.id,
                "title": check.title,
                "severity": check.severity,
                "plain": check.plain,
                "fix_hint": check.remediation,
                "references": crate::catalog::references_for(&check.id),
            }).to_string())
        }
        "scan_network" => {
            let allow = args.get("allowlist").and_then(Value::as_array).cloned().unwrap_or_default();
            if allow.is_empty() {
                return Err("network scans are refused unless an allowlist is passed".into());
            }
            let targets: Vec<_> = allow.iter().filter_map(Value::as_str).map(parse_token).collect();
            let report = run_scan(&targets, &ScanOptions { profile: "bank-baseline".into(), paths: Vec::new(), timeout: 4.0, dns: false, sites: None, geoip: None, history_recorded: false, today: None, path_spellings: Vec::new(), path_map: Vec::new(), skip_checks: Vec::new(), ca_bundle: None, sarif: false })?;
            Ok(findings(&report).to_string())
        }
        _ => Err(format!("unknown tool {name}")),
    }
}

fn tools() -> Vec<Value> {
    let path = json!({"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]});
    vec![
        json!({"name": "scan_code", "description": "Scan source code for weak or quantum-vulnerable crypto.", "inputSchema": path}),
        json!({"name": "scan_files", "description": "Scan certificate and key files.", "inputSchema": path}),
        json!({"name": "read_report", "description": "Read a local KalPQC report file.", "inputSchema": path}),
        json!({"name": "explain_finding", "description": "Explain one stable check ID and its fix hint.", "inputSchema": {"type": "object", "properties": {"check_id": {"type": "string"}}, "required": ["check_id"]}}),
        json!({"name": "scan_network", "description": "Scan hosts only when an allowlist is passed.", "inputSchema": {"type": "object", "properties": {"allowlist": {"type": "array", "items": {"type": "string"}}}}}),
    ]
}

fn read_message(reader: &mut impl BufRead) -> Option<(Value, Framing)> {
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Newline-delimited JSON-RPC is the standard stdio transport.
        if trimmed.starts_with('{') {
            return serde_json::from_str(trimmed).ok().map(|value| (value, Framing::Line));
        }
        if trimmed.to_ascii_lowercase().starts_with("content-length:") {
            return read_headers(reader, trimmed).map(|value| (value, Framing::Headers));
        }
    }
}

fn read_headers(reader: &mut impl BufRead, first: &str) -> Option<Value> {
    let mut length = first.split_once(':').and_then(|(_, value)| value.trim().parse().ok()).unwrap_or(0usize);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().ok()?;
        }
    }
    if length == 0 {
        return None;
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}
