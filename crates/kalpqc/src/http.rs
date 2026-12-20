//! Read HTTP security headers and a short list of common paths.
//! Only GET requests are sent. KalPQC does not log in or submit forms.

use crate::model::Asset;
use crate::tls::note_connect;
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

/// Short list. This is a review, not a directory brute force.
const PATHS: &[&str] = &[
    "/admin", "/administrator", "/login", "/wp-login.php", "/manager/html",
    "/phpmyadmin", "/console", "/.git/HEAD", "/server-status",
];

const HEADERS: &[&str] = &[
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
];

/// Collect one HTTP asset for a host and port.
pub fn collect_http(host: &str, port: u16, timeout: Duration, use_tls: bool) -> Asset {
    let mut asset = Asset::new(format!("http:{host}:{port}"), "http", format!("{host}:{port}"));
    asset.set("http.host", host);
    asset.set("http.port", port as i64);
    asset.set("http.reachable", false);
    asset.set("http.tls", use_tls);
    let Some((status, headers, _)) = get(host, port, "/", timeout, use_tls) else {
        asset.error = Some("no HTTP response".into());
        return asset;
    };
    asset.set("http.reachable", true);
    asset.set("http.status", status as i64);
    for header in HEADERS {
        asset.set(&format!("http.header.{header}"), headers.iter().any(|name| name == header));
    }
    let mut exposed = Vec::new();
    for path in PATHS {
        let Some((path_status, _, body)) = get(host, port, path, timeout, use_tls) else { continue };
        if !matches!(path_status, 200 | 401 | 403) {
            continue;
        }
        // A git HEAD is interesting only when the body looks like a ref.
        if *path == "/.git/HEAD" && path_status == 200 && !body.contains("ref:") && body.len() > 80 {
            continue;
        }
        exposed.push((*path).to_string());
    }
    let git = exposed.iter().any(|path| path == "/.git/HEAD");
    asset.set("http.exposed_paths", json!(exposed));
    asset.set("http.git_exposed", git);
    asset
}

fn get(host: &str, port: u16, path: &str, timeout: Duration, use_tls: bool) -> Option<(u16, Vec<String>, String)> {
    let addr = (host, port).to_socket_addrs().ok()?.next()?;
    crate::tls::note_resolved(host, &addr.ip().to_string());
    note_connect(&addr.ip().to_string(), port);
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: kalpqc\r\nAccept: */*\r\n\r\n");
    let raw = if use_tls {
        tls_exchange(host, stream, request.as_bytes())?
    } else {
        stream.write_all(request.as_bytes()).ok()?;
        let mut data = Vec::new();
        let _ = stream.read_to_end(&mut data);
        data
    };
    parse_response(&raw)
}

fn tls_exchange(host: &str, mut stream: TcpStream, request: &[u8]) -> Option<Vec<u8>> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).ok()?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).ok()?;
    let mut tls = rustls::Stream::new(&mut conn, &mut stream);
    tls.write_all(request).ok()?;
    let mut data = Vec::new();
    let _ = tls.read_to_end(&mut data);
    Some(data)
}

fn parse_response(raw: &[u8]) -> Option<(u16, Vec<String>, String)> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_ref(), ""));
    let mut lines = head.lines();
    let status = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let headers = lines.filter_map(|line| line.split_once(':').map(|(name, _)| name.trim().to_ascii_lowercase())).collect();
    Some((status, headers, body.chars().take(200).collect()))
}

#[derive(Debug)]
struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(&self, _: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}
