//! Observe one TLS endpoint: protocols, certificate, trust, and key exchange.
//! Every probe is a normal handshake or a ClientHello. Nothing is exploited.

use crate::cert;
use crate::model::Asset;
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use rustls::pki_types::CertificateDer;
use x509_parser::prelude::FromDer;

/// Connections opened by this process during the current scan.
static CONNECTS: Mutex<Vec<(String, u16)>> = Mutex::new(Vec::new());
/// Serializes tests that read or record process-wide connections.
#[cfg(test)]
pub static CONNECT_TEST_LOCK: Mutex<()> = Mutex::new(());
/// Host to IP pairs already resolved by a scan connection. Locate reuses these and does no new lookup.
static RESOLVED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

pub fn note_connect(ip: &str, port: u16) {
    if let Ok(mut rows) = CONNECTS.lock() {
        rows.push((ip.to_string(), port));
    }
}

/// Remember an address the scan already resolved. This does not open a socket.
pub fn note_resolved(host: &str, ip: &str) {
    if let Ok(mut rows) = RESOLVED.lock() {
        rows.push((host.to_string(), ip.to_string()));
    }
}

/// IP recorded for a host during this scan, if the scan already resolved it.
pub fn resolved_ip(host: &str) -> Option<String> {
    RESOLVED.lock().ok()?.iter().rev().find(|(name, _)| name == host).map(|(_, ip)| ip.clone())
}

pub fn take_connects() -> Vec<(String, u16)> {
    CONNECTS.lock().map(|mut rows| std::mem::take(&mut *rows)).unwrap_or_default()
}

/// Copy the connections recorded so far. A later proof rewrite must still see them.
pub fn snapshot_connects() -> Vec<(String, u16)> {
    CONNECTS.lock().map(|rows| rows.clone()).unwrap_or_default()
}

/// Drop connection records from an earlier scan in this process.
pub fn clear_connects() {
    if let Ok(mut rows) = CONNECTS.lock() {
        rows.clear();
    }
}

pub fn collect_tls(host: &str, port: u16, timeout: Duration) -> Asset {
    collect_tls_trusting(host, port, timeout, &[])
}

/// Collect one listener. `extra` holds trust anchors from an operator's CA bundle, which count
/// for the trust decision next to the public roots.
pub fn collect_tls_trusting(host: &str, port: u16, timeout: Duration, extra: &[CertificateDer<'static>]) -> Asset {
    let mut asset = Asset::new(format!("tls:{host}:{port}"), "tls", format!("{host}:{port}"));
    asset.set("tls.trust_store", if extra.is_empty() { "public" } else { "public+bundle" });
    asset.set("tls.host", host);
    asset.set("tls.port", port as i64);
    asset.set("tls.reachable", false);
    let sni = if host.parse::<std::net::IpAddr>().is_ok() { None } else { Some(host) };

    let mut versions = Vec::new();
    for (label, version) in [("TLSv1", 0x0301u16), ("TLSv1.1", 0x0302), ("TLSv1.2", 0x0303)] {
        if speaks_legacy(host, port, version, timeout, sni) {
            versions.push(label.to_string());
        }
    }
    if speaks_tls13(host, port, timeout, sni) {
        versions.push("TLSv1.3".into());
    }
    // A later handshake can still prove the endpoint even if a one-shot lab listener missed a probe.
    asset.set("tls.versions", json!(versions.clone()));
    asset.set("tls.reachable", !versions.is_empty());

    if let Some(selected) = probe_selected_cipher(host, port, timeout, sni) {
        if versions.is_empty() {
            asset.set("tls.reachable", true);
            asset.set("tls.versions", json!([selected.0.clone()]));
        }
        asset.set("tls.negotiated_version", selected.0);
        asset.set("tls.negotiated_cipher", selected.1.clone());
        if selected.2 {
            asset.set("tls.weak_ciphers", json!([selected.1]));
        }
    }

    if let Some(handshake) = rustls_handshake(host, port, timeout, sni, false, &[]) {
        asset.set("tls.reachable", true);
        if !versions.iter().any(|item| item == &handshake.version) {
            versions.push(handshake.version.clone());
            asset.set("tls.versions", json!(versions.clone()));
        }
        if asset.facts.get("tls.negotiated_version").is_none() {
            asset.set("tls.negotiated_version", handshake.version);
            asset.set("tls.negotiated_cipher", handshake.cipher);
        }
        apply_chain(&mut asset, &handshake.chain, host);
    }
    let trusted = rustls_handshake(host, port, timeout, sni, true, extra).is_some();
    asset.set("tls.trusted", trusted);

    let mut groups = Vec::new();
    let mut status = serde_json::Map::new();
    let mut pq_checked = false;
    for (id, name, pq) in [
        (29u16, "x25519", false),
        (24, "secp384r1", false),
        (4588, "X25519MLKEM768", true),
        (4587, "SecP256r1MLKEM768", true),
        (4589, "SecP384r1MLKEM1024", true),
    ] {
        let result = probe_group(host, port, id, timeout, sni);
        if pq && result != "unknown" {
            pq_checked = true;
        }
        if result == "supported" {
            groups.push(name.to_string());
        }
        status.insert(name.into(), json!(result));
    }
    // A group that answered proves a TLS 1.3 listener, also when it takes only a group that the
    // full handshake above does not offer.
    if !groups.is_empty() {
        asset.set("tls.reachable", true);
        if !versions.iter().any(|item| item == "TLSv1.3") {
            versions.push("TLSv1.3".into());
            asset.set("tls.versions", json!(versions.clone()));
        }
    }
    let pq_hybrid = groups.iter().any(|name| name.contains("MLKEM"));
    asset.set("tls.groups", json!(groups.clone()));
    asset.set("tls.group_status", status);
    asset.set("tls.pq_probe", if pq_checked { "checked" } else { "unavailable" });
    asset.set("tls.pq_hybrid", pq_hybrid);
    let families = kex_families(&groups);
    asset.set("tls.single_algorithm", families.len() <= 1);
    asset.set("tls.kex_families", json!(families));

    let mut weak = asset
        .facts
        .get("tls.weak_ciphers")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    for (id, name) in [(0x0005u16, "RC4-SHA"), (0x0004, "RC4-MD5"), (0x000a, "DES-CBC3-SHA")] {
        if accepts_cipher(host, port, id, timeout, sni) && !weak.iter().any(|item| item.as_str() == Some(name)) {
            weak.push(json!(name));
        }
    }
    if asset.facts.get("tls.weak_ciphers").is_none() || !weak.is_empty() {
        asset.set("tls.weak_ciphers", json!(weak));
    }
    if asset.facts.get("tls.reachable").and_then(|value| value.as_bool()) == Some(true) {
        if let Some(hsts) = read_hsts(host, port, timeout, sni) {
            asset.set("tls.hsts", hsts);
        }
    }
    asset
}

struct Handshake {
    version: String,
    cipher: String,
    chain: Vec<Vec<u8>>,
}

fn rustls_handshake(host: &str, port: u16, timeout: Duration, sni: Option<&str>, verify: bool, extra: &[CertificateDer<'static>]) -> Option<Handshake> {
    let mut stream = connect(host, port, timeout).or_else(|| connect(host, port, timeout))?;
    let config = if verify { verified_config(extra)? } else { accepting_config()? };
    let name = server_name(sni.unwrap_or(host))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).ok()?;
    let mut tls = rustls::Stream::new(&mut conn, &mut stream);
    tls.write_all(b"").ok()?;
    // Drive the handshake by flushing. A read of zero is enough to finish it.
    let mut buf = [0u8; 1];
    let _ = tls.read(&mut buf);
    if conn.is_handshaking() {
        return None;
    }
    let chain = conn.peer_certificates()?.iter().map(|cert| cert.to_vec()).collect();
    let version = format!("{:?}", conn.protocol_version()?);
    let cipher = conn.negotiated_cipher_suite().map(|suite| format!("{:?}", suite.suite())).unwrap_or_default();
    Some(Handshake { version: normalize_version(&version), cipher, chain })
}

fn client_builder() -> Option<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>> {
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .ok()
}

/// The public roots, plus any anchors from the operator's CA bundle.
fn verified_config(extra: &[CertificateDer<'static>]) -> Option<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // A malformed or duplicate anchor is skipped. The ones that parse are trusted.
    roots.add_parsable_certificates(extra.iter().cloned());
    Some(client_builder()?.with_root_certificates(roots).with_no_client_auth())
}

/// Trust anchors from a PEM file of CA certificates, for a listener whose chain ends in a
/// private CA. A file that cannot be read, or that holds no certificate, is an error.
pub fn load_roots(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let data = std::fs::read(path).map_err(|err| format!("cannot read CA bundle {path}: {err}"))?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut data.as_slice())
        .collect::<Result<_, _>>()
        .map_err(|err| format!("CA bundle {path} is not a PEM certificate file: {err}"))?;
    if certs.is_empty() {
        return Err(format!("CA bundle {path} holds no certificate"));
    }
    Ok(certs)
}

fn accepting_config() -> Option<rustls::ClientConfig> {
    let config = client_builder()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    Some(config)
}

#[derive(Debug)]
struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

fn apply_chain(asset: &mut Asset, chain: &[Vec<u8>], host: &str) {
    if chain.is_empty() {
        asset.set("chain.complete", false);
        return;
    }
    if let Ok((_, parsed)) = x509_parser::prelude::X509Certificate::from_der(&chain[0]) {
        for (key, value) in cert::cert_facts(&parsed) {
            asset.facts.insert(key, value);
        }
        let matches = host.parse::<std::net::IpAddr>().is_ok() || cert::hostname_matches(&parsed, host);
        asset.set("cert.hostname_match", matches);
    }
    for (key, value) in cert::chain_facts(chain) {
        asset.facts.insert(key, value);
    }
}

fn speaks_legacy(host: &str, port: u16, version: u16, timeout: Duration, sni: Option<&str>) -> bool {
    let hello = legacy_hello(version, sni.unwrap_or(host), &[0x002f, 0x0035, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f]);
    for _ in 0..2 {
        if let Some((22, payload)) = exchange(host, port, timeout, &hello) {
            // Count the version only when the ServerHello names that version.
            if server_version(&payload) == Some(version) {
                return true;
            }
            return false;
        }
    }
    false
}

fn server_version(payload: &[u8]) -> Option<u16> {
    if payload.first() != Some(&2) || payload.len() < 6 {
        return None;
    }
    Some(u16::from_be_bytes([payload[4], payload[5]]))
}

fn speaks_tls13(host: &str, port: u16, timeout: Duration, sni: Option<&str>) -> bool {
    probe_group(host, port, 29, timeout, sni) == "supported" || rustls_handshake(host, port, timeout, sni, false, &[]).is_some_and(|item| item.version.contains("1.3") || item.version.contains("TLSv1_3"))
}

fn accepts_cipher(host: &str, port: u16, cipher: u16, timeout: Duration, sni: Option<&str>) -> bool {
    let hello = legacy_hello(0x0303, sni.unwrap_or(host), &[cipher]);
    match exchange(host, port, timeout, &hello) {
        Some((22, payload)) => server_cipher(&payload) == Some(cipher),
        _ => false,
    }
}

fn probe_selected_cipher(host: &str, port: u16, timeout: Duration, sni: Option<&str>) -> Option<(String, String, bool)> {
    let hello = legacy_hello(0x0303, sni.unwrap_or(host), &[0x0005, 0x0004, 0x000a, 0x002f, 0x0035, 0xc013, 0xc014]);
    let (kind, payload) = exchange(host, port, timeout, &hello)?;
    if kind != 22 {
        return None;
    }
    let cipher = server_cipher(&payload)?;
    let name = match cipher {
        0x0005 => "RC4-SHA",
        0x0004 => "RC4-MD5",
        0x000a => "DES-CBC3-SHA",
        0x002f => "AES128-SHA",
        0x0035 => "AES256-SHA",
        0xc013 => "ECDHE-RSA-AES128-SHA",
        0xc014 => "ECDHE-RSA-AES256-SHA",
        _ => "other",
    };
    let version = payload.get(4..6).map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]])).unwrap_or(0x0303);
    let label = match version {
        0x0301 => "TLSv1",
        0x0302 => "TLSv1.1",
        _ => "TLSv1.2",
    };
    Some((label.into(), name.into(), matches!(name, "RC4-SHA" | "RC4-MD5" | "DES-CBC3-SHA")))
}

fn probe_group(host: &str, port: u16, group: u16, timeout: Duration, sni: Option<&str>) -> &'static str {
    let Some(share) = client_share(group) else { return "unknown" };
    let hello = tls13_hello(sni.unwrap_or(host), group, &share);
    match exchange(host, port, timeout, &hello) {
        Some((22, payload)) if selected_group(&payload) == Some(group) => "supported",
        Some((21, _)) | Some((22, _)) => "unsupported",
        _ => "unknown",
    }
}

fn client_share(group: u16) -> Option<Vec<u8>> {
    match group {
        29 => Some(x25519_public()),
        24 => Some(ec_public_p384()),
        23 => Some(ec_public_p256()),
        // draft-ietf-tls-ecdhe-mlkem section 4.1: X25519MLKEM768 puts the ML-KEM key first. The two
        // NIST-curve groups put the elliptic-curve share first.
        4588 => {
            let mut share = mlkem_public(false)?;
            share.extend(x25519_public());
            Some(share)
        }
        4587 => {
            let mut share = ec_public_p256();
            share.extend(mlkem_public(false)?);
            Some(share)
        }
        4589 => {
            let mut share = ec_public_p384();
            share.extend(mlkem_public(true)?);
            Some(share)
        }
        _ => None,
    }
}

fn x25519_public() -> Vec<u8> {
    let secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    x25519_dalek::PublicKey::from(&secret).as_bytes().to_vec()
}

fn ec_public_p256() -> Vec<u8> {
    let secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
    secret.public_key().to_sec1_bytes().to_vec()
}

fn ec_public_p384() -> Vec<u8> {
    let secret = p384::SecretKey::random(&mut rand::rngs::OsRng);
    secret.public_key().to_sec1_bytes().to_vec()
}

fn mlkem_public(level1024: bool) -> Option<Vec<u8>> {
    use ml_kem::{EncodedSizeUser, KemCore};
    // Encapsulation key bytes. A dummy share can be rejected even when the group works.
    if level1024 {
        let (_dk, ek) = ml_kem::MlKem1024::generate(&mut rand::rngs::OsRng);
        Some(ek.as_bytes().to_vec())
    } else {
        let (_dk, ek) = ml_kem::MlKem768::generate(&mut rand::rngs::OsRng);
        Some(ek.as_bytes().to_vec())
    }
}

fn read_hsts(host: &str, port: u16, timeout: Duration, sni: Option<&str>) -> Option<bool> {
    let mut stream = connect(host, port, timeout)?;
    let config = accepting_config()?;
    let name = server_name(sni.unwrap_or(host))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).ok()?;
    let mut tls = rustls::Stream::new(&mut conn, &mut stream);
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: kalpqc\r\n\r\n");
    tls.write_all(request.as_bytes()).ok()?;
    let mut data = Vec::new();
    let _ = tls.read_to_end(&mut data);
    let text = String::from_utf8_lossy(&data);
    if !text.starts_with("HTTP/") {
        return None;
    }
    Some(text.to_lowercase().contains("strict-transport-security:"))
}

fn connect(host: &str, port: u16, timeout: Duration) -> Option<TcpStream> {
    let addr = (host, port).to_socket_addrs().ok()?.next()?;
    note_resolved(host, &addr.ip().to_string());
    note_connect(&addr.ip().to_string(), port);
    let stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    Some(stream)
}

fn exchange(host: &str, port: u16, timeout: Duration, hello: &[u8]) -> Option<(u8, Vec<u8>)> {
    // Lab listeners restart between clients. One retry covers that gap.
    for _ in 0..2 {
        let Some(mut stream) = connect(host, port, timeout) else { continue };
        if stream.write_all(hello).is_err() {
            continue;
        }
        let mut header = [0u8; 5];
        if stream.read_exact(&mut header).is_err() {
            continue;
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut payload = vec![0u8; len];
        if stream.read_exact(&mut payload).is_err() {
            continue;
        }
        return Some((header[0], payload));
    }
    None
}

fn legacy_hello(version: u16, host: &str, ciphers: &[u16]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(version.to_be_bytes());
    body.extend([0u8; 32]);
    body.push(0);
    body.extend(((ciphers.len() * 2) as u16).to_be_bytes());
    for cipher in ciphers {
        body.extend(cipher.to_be_bytes());
    }
    body.extend([1, 0]);
    let sni = host.as_bytes();
    let mut ext = Vec::new();
    ext.extend(0u16.to_be_bytes());
    let mut sni_body = Vec::new();
    sni_body.extend(((sni.len() + 3) as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend((sni.len() as u16).to_be_bytes());
    sni_body.extend(sni);
    ext.extend((sni_body.len() as u16).to_be_bytes());
    ext.extend(sni_body);
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    wrap_hello(&body, version)
}

/// Signature schemes the group probe offers. A server whose certificate key matches none of them
/// refuses the handshake, and the refusal reads as "group unsupported". The list therefore covers
/// every common certificate key: ECDSA on P-256, P-384, and P-521, Ed25519, and RSA.
const PROBE_SIGNATURE_SCHEMES: [u16; 10] = [
    0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
];

fn tls13_hello(host: &str, group: u16, share: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(0x0303u16.to_be_bytes());
    body.extend([1u8; 32]);
    body.push(32);
    body.extend([2u8; 32]);
    body.extend(6u16.to_be_bytes());
    for cipher in [0x1301u16, 0x1302, 0x1303] {
        body.extend(cipher.to_be_bytes());
    }
    body.extend([1, 0]);
    let mut ext = Vec::new();
    // SNI
    let sni = host.as_bytes();
    let mut sni_body = Vec::new();
    sni_body.extend(((sni.len() + 3) as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend((sni.len() as u16).to_be_bytes());
    sni_body.extend(sni);
    push_ext(&mut ext, 0, &sni_body);
    // supported groups: only the group under test
    let mut groups = Vec::new();
    groups.extend(2u16.to_be_bytes());
    groups.extend(group.to_be_bytes());
    push_ext(&mut ext, 10, &groups);
    // signature algorithms
    let mut sig = Vec::new();
    sig.extend(((PROBE_SIGNATURE_SCHEMES.len() * 2) as u16).to_be_bytes());
    for alg in PROBE_SIGNATURE_SCHEMES {
        sig.extend(alg.to_be_bytes());
    }
    push_ext(&mut ext, 13, &sig);
    // supported versions TLS 1.3
    push_ext(&mut ext, 43, &[2, 0x03, 0x04]);
    // key share
    let mut ks = Vec::new();
    let mut entry = Vec::new();
    entry.extend(group.to_be_bytes());
    entry.extend((share.len() as u16).to_be_bytes());
    entry.extend(share);
    ks.extend((entry.len() as u16).to_be_bytes());
    ks.extend(entry);
    push_ext(&mut ext, 51, &ks);
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    wrap_hello(&body, 0x0301)
}

fn push_ext(ext: &mut Vec<u8>, kind: u16, body: &[u8]) {
    ext.extend(kind.to_be_bytes());
    ext.extend((body.len() as u16).to_be_bytes());
    ext.extend(body);
}

fn wrap_hello(body: &[u8], record_version: u16) -> Vec<u8> {
    let mut handshake = vec![1];
    handshake.extend(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend(body);
    let mut record = vec![22];
    record.extend(record_version.to_be_bytes());
    record.extend((handshake.len() as u16).to_be_bytes());
    record.extend(handshake);
    record
}

fn server_cipher(payload: &[u8]) -> Option<u16> {
    if payload.first() != Some(&2) || payload.len() < 40 {
        return None;
    }
    let body = &payload[4..];
    let sid_len = *body.get(34)? as usize;
    let at = 35 + sid_len;
    Some(u16::from_be_bytes([*body.get(at)?, *body.get(at + 1)?]))
}

fn selected_group(handshake: &[u8]) -> Option<u16> {
    if handshake.len() < 40 {
        return None;
    }
    let mut body = &handshake[4..];
    body = body.get(2 + 32..)?;
    let sid_len = *body.first()? as usize;
    body = body.get(1 + sid_len + 3..)?;
    let ext_len = u16::from_be_bytes([*body.first()?, *body.get(1)?]) as usize;
    let mut ext = body.get(2..2 + ext_len)?;
    while ext.len() >= 4 {
        let kind = u16::from_be_bytes([ext[0], ext[1]]);
        let size = u16::from_be_bytes([ext[2], ext[3]]) as usize;
        let data = ext.get(4..4 + size)?;
        ext = &ext[4 + size..];
        if kind == 51 && data.len() >= 2 {
            return Some(u16::from_be_bytes([data[0], data[1]]));
        }
    }
    None
}

fn kex_families(groups: &[String]) -> Vec<String> {
    let mut families = Vec::new();
    for name in groups {
        let family = if name.to_uppercase().contains("MLKEM") {
            "hybrid-mlkem"
        } else if name.contains("25519") {
            "x25519"
        } else if name.starts_with("secp") {
            "nist-ecdh"
        } else {
            name.as_str()
        };
        if !families.iter().any(|item| item == family) {
            families.push(family.to_string());
        }
    }
    families.sort();
    families
}

fn normalize_version(debug: &str) -> String {
    if debug.contains("1_3") || debug.contains("1.3") {
        "TLSv1.3".into()
    } else if debug.contains("1_2") || debug.contains("1.2") {
        "TLSv1.2".into()
    } else {
        debug.to_string()
    }
}

fn server_name(host: &str) -> Option<rustls::pki_types::ServerName<'static>> {
    rustls::pki_types::ServerName::try_from(host.to_string()).ok()
}

#[cfg(test)]
mod probe_tests {
    use super::*;

    #[test]
    fn nist_hybrid_shares_put_the_elliptic_curve_share_first() {
        // (group, elliptic-curve share length, ML-KEM encapsulation key length)
        for (group, ec_len, kem_len) in [(4587u16, 65usize, 1184usize), (4589, 97, 1568)] {
            let share = client_share(group).unwrap();
            assert_eq!(share.len(), ec_len + kem_len);
            let point = &share[..ec_len];
            let valid = if group == 4587 {
                p256::PublicKey::from_sec1_bytes(point).is_ok()
            } else {
                p384::PublicKey::from_sec1_bytes(point).is_ok()
            };
            assert!(valid, "group {group} does not start with an elliptic-curve point");
        }
    }

    #[test]
    fn x25519_hybrid_share_puts_the_mlkem_key_first() {
        use ml_kem::{EncodedSizeUser, KemCore};
        type Ek = <ml_kem::MlKem768 as KemCore>::EncapsulationKey;
        let share = client_share(4588).unwrap();
        assert_eq!(share.len(), 1184 + 32);
        // A valid key survives a decode and encode. Bytes shifted by the X25519 share do not.
        let encoded = ml_kem::Encoded::<Ek>::try_from(&share[..1184]).unwrap();
        assert_eq!(Ek::from_bytes(&encoded).as_bytes().as_slice(), &share[..1184]);
    }

    #[test]
    fn group_probe_offers_a_scheme_for_every_common_certificate_key() {
        let hello = tls13_hello("localhost", 29, &x25519_public());
        let mut list = vec![0u8, 13];
        let size = (PROBE_SIGNATURE_SCHEMES.len() * 2) as u16;
        list.extend((size + 2).to_be_bytes());
        list.extend(size.to_be_bytes());
        for scheme in PROBE_SIGNATURE_SCHEMES {
            list.extend(scheme.to_be_bytes());
        }
        assert!(hello.windows(list.len()).any(|part| part == list), "signature_algorithms is not in the hello");
        // P-256, P-384, P-521, Ed25519, RSA-PSS.
        for scheme in [0x0403u16, 0x0503, 0x0603, 0x0807, 0x0804] {
            assert!(PROBE_SIGNATURE_SCHEMES.contains(&scheme), "{scheme:#06x} is not offered");
        }
    }
}
