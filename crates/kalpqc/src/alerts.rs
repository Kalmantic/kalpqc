//! Local monitoring alerts. Nothing is sent unless the bank sets a local webhook.
//! A webhook host must resolve only to loopback or private addresses.

use serde_json::Value;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

/// Result of the optional local webhook. Local file alerts are separate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookResult {
    Skipped,
    Ok,
    Failed(String),
}

impl WebhookResult {
    /// Terminal status stored on the run row.
    pub fn status(&self) -> String {
        match self {
            Self::Skipped => "skipped".into(),
            Self::Ok => "ok".into(),
            Self::Failed(reason) => format!("failed: {reason}"),
        }
    }
}

/// Print the diff, append a local alert file, and post to a local webhook if one is set.
/// The webhook result comes from the HTTP outcome. A failed webhook does not undo the local alert file.
pub fn deliver(out: &Path, diff: &Value, webhook_url: Option<&str>) -> Result<WebhookResult, String> {
    let line = summary(diff);
    // Console alert. This stays on the operator's terminal.
    println!("{line}");
    write_file(out, &line).map_err(|err| err.to_string())?;
    let Some(url) = webhook_url.filter(|item| !item.is_empty()) else {
        return Ok(WebhookResult::Skipped);
    };
    match post_local(url, diff) {
        Ok(()) => {
            println!("local webhook notified");
            Ok(WebhookResult::Ok)
        }
        Err(error) => {
            eprintln!("webhook not sent: {error}");
            Ok(WebhookResult::Failed(error))
        }
    }
}

/// One line an operator can read on the console.
pub fn summary(diff: &Value) -> String {
    format!(
        "monitoring: {} new weak crypto, {} fixed, {} certificates nearing expiry, {} newly hit by a deadline",
        count(diff, "new_weak_crypto"),
        count(diff, "fixed"),
        count(diff, "certs_nearing_expiry"),
        count(diff, "newly_hit_deadlines"),
    )
}

fn count(diff: &Value, key: &str) -> usize {
    diff.get(key).and_then(Value::as_array).map(Vec::len).unwrap_or(0)
}

fn write_file(out: &Path, line: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(out)?;
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(out.join("alerts.jsonl"))?;
    writeln!(file, "{}", serde_json::json!({"message": line, "local_only": true}))
}

/// Host name from an http webhook URL, used by the egress allowlist.
pub fn webhook_host(url: &str) -> Option<String> {
    split_http(url).ok().map(|(host, _, _)| host)
}

/// True when every resolved address is loopback, private, or link-local.
pub fn webhook_is_local(url: &str) -> Result<(), String> {
    let (host, port, _) = split_http(url)?;
    let addrs: Vec<_> = (host.as_str(), port).to_socket_addrs().map_err(|err| err.to_string())?.collect();
    if addrs.is_empty() {
        return Err("webhook host did not resolve".into());
    }
    if addrs.iter().all(|addr| local_ip(addr.ip())) {
        Ok(())
    } else {
        Err("webhook must resolve only to a loopback or private address".into())
    }
}

fn post_local(url: &str, diff: &Value) -> Result<(), String> {
    webhook_is_local(url)?;
    let (host, port, path) = split_http(url)?;
    let addr = (host.as_str(), port).to_socket_addrs().map_err(|err| err.to_string())?.next().ok_or("webhook host did not resolve")?;
    // Record the connection so the egress proof includes the bank's local webhook.
    crate::tls::note_connect(&addr.ip().to_string(), port);
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|err| err.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let body = diff.to_string();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).map_err(|err| err.to_string())?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).map_err(|err| err.to_string())?;
    let text = String::from_utf8_lossy(&response);
    let status = text.split_whitespace().nth(1).and_then(|item| item.parse::<u16>().ok()).ok_or("webhook response had no HTTP status")?;
    // Only a 2xx reply counts as notified.
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("webhook returned HTTP {status}"))
    }
}

fn split_http(url: &str) -> Result<(String, u16, String), String> {
    let rest = url.strip_prefix("http://").ok_or("the local webhook must be an http URL")?;
    let (authority, path) = rest.split_once('/').map(|(host, path)| (host, format!("/{path}"))).unwrap_or((rest, "/".into()));
    if authority.is_empty() || authority.contains('@') {
        return Err("webhook URL is not valid".into());
    }
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        (host.to_string(), port.parse().map_err(|_| "webhook port is not valid")?)
    } else {
        (authority.to_string(), 80)
    };
    Ok((host, port, path))
}

fn local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || (ip.segments()[0] & 0xffc0) == 0xfe80,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_webhook_is_refused_and_loopback_is_allowed() {
        assert!(webhook_is_local("http://127.0.0.1:9/kalpqc").is_ok());
        assert!(webhook_is_local("http://8.8.8.8/kalpqc").is_err());
        assert!(webhook_is_local("https://127.0.0.1/kalpqc").is_err());
    }

    #[test]
    fn review_26_webhook_requires_success_and_a_timely_reply() {
        use std::net::TcpListener;
        use std::thread;
        let _guard = crate::tls::CONNECT_TEST_LOCK.lock().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        let error = post_local(&format!("http://127.0.0.1:{port}/kalpqc"), &serde_json::json!({})).unwrap_err();
        assert!(error.contains("500"), "{error}");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(std::time::Duration::from_secs(5));
        });
        let error = post_local(&format!("http://127.0.0.1:{port}/kalpqc"), &serde_json::json!({})).unwrap_err();
        assert!(!error.is_empty());
    }
}
