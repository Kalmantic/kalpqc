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
        (23, "secp256r1", false),
        (24, "secp384r1", false),
        (4588, "X25519MLKEM768", true),
        (4587, "SecP256r1MLKEM768", true),
        (4589, "SecP384r1MLKEM1024", true),
        (0x0200, "MLKEM512", true),
        (0x0201, "MLKEM768", true),
        (0x0202, "MLKEM1024", true),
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
    let pq_hybrid = groups.iter().any(|name| name.contains("MLKEM"));
    asset.set("tls.groups", json!(groups.clone()));
    asset.set("tls.group_status", status.clone());
    asset.set("tls.pq_probe", if pq_checked { "checked" } else { "unavailable" });
    asset.set("tls.pq_hybrid", pq_hybrid);
    let families = kex_families(&groups);
    asset.set("tls.single_algorithm", families.len() <= 1);
    asset.set("tls.kex_families", json!(families));
    if asset.facts.get("tls.reachable").and_then(|value| value.as_bool()) == Some(true) {
        if let Some(hrr) = probe_hrr_to_hybrid(host, port, timeout, sni) {
            asset.set("tls.hrr_to_hybrid", hrr);
        }
        let observed_versions: Vec<String> = asset
            .facts
            .get("tls.versions")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        asset.set("tls.classical_client_ok", classical_client_supported(&observed_versions, &status));
    }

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

const LEGACY_CIPHERS: &[u16] = &[
    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    0xc023, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
    0xc024, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
    0xc027, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
    0xc028, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
    0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
    0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
];

fn speaks_legacy(host: &str, port: u16, version: u16, timeout: Duration, sni: Option<&str>) -> bool {
    let hello = legacy_hello(version, sni.unwrap_or(host), LEGACY_CIPHERS);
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

/// RFC 8446 §4.1.3 fixed ServerHello.random value identifying a HelloRetryRequest.
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
    0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
    0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn probe_group(host: &str, port: u16, group: u16, timeout: Duration, sni: Option<&str>) -> &'static str {
    let Some(share) = client_share(group) else { return "unknown" };
    let hello = tls13_hello(sni.unwrap_or(host), group, &share);
    match exchange(host, port, timeout, &hello) {
        Some((22, payload)) if !is_hrr(&payload) && selected_group(&payload) == Some(group) => "supported",
        Some((21, _)) | Some((22, _)) => "unsupported",
        _ => "unknown",
    }
}

/// Probe whether a client advertising X25519MLKEM768 alongside x25519, but sending only an
/// x25519 key share, receives a HelloRetryRequest switching to X25519MLKEM768.
fn probe_hrr_to_hybrid(host: &str, port: u16, timeout: Duration, sni: Option<&str>) -> Option<bool> {
    let share = x25519_public();
    let hello = tls13_hello_groups(sni.unwrap_or(host), &[29, 4588], 29, &share);
    match exchange(host, port, timeout, &hello) {
        Some((22, payload)) => Some(is_hrr(&payload) && selected_group(&payload) == Some(4588)),
        Some((21, _)) => Some(false),
        _ => None,
    }
}

fn classical_client_supported(versions: &[String], status: &serde_json::Map<String, serde_json::Value>) -> bool {
    let classical_tls13 = ["x25519", "secp256r1", "secp384r1"]
        .iter()
        .any(|name| status.get(*name).and_then(|v| v.as_str()) == Some("supported"));
    let legacy_tls = versions.iter().any(|v| matches!(v.as_str(), "TLSv1.2" | "TLSv1.1" | "TLSv1"));
    classical_tls13 || legacy_tls
}

fn is_hrr(handshake: &[u8]) -> bool {
    handshake.first() == Some(&2) && handshake.get(6..38) == Some(HRR_RANDOM.as_slice())
}

fn client_share(group: u16) -> Option<Vec<u8>> {
    match group {
        29 => Some(x25519_public()),
        24 => Some(ec_public_p384()),
        23 => Some(ec_public_p256()),
        // RFC 10024 / draft-ietf-tls-ecdhe-mlkem: X25519MLKEM768 is ML-KEM || X25519.
        4588 => {
            let mut share = mlkem_public(768)?;
            share.extend(x25519_public());
            Some(share)
        }
        // RFC 10024 / draft-ietf-tls-ecdhe-mlkem: NIST-curve hybrids are ECDH || ML-KEM.
        4587 => {
            let mut share = ec_public_p256();
            share.extend(mlkem_public(768)?);
            Some(share)
        }
        4589 => {
            let mut share = ec_public_p384();
            share.extend(mlkem_public(1024)?);
            Some(share)
        }
        // draft-ietf-tls-mlkem: pure ML-KEM groups (0x0200, 0x0201, 0x0202).
        0x0200 => mlkem_public(512),
        0x0201 => mlkem_public(768),
        0x0202 => mlkem_public(1024),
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

fn mlkem_public(level: u16) -> Option<Vec<u8>> {
    use ml_kem::{EncodedSizeUser, KemCore};
    // Encapsulation key bytes. A dummy share can be rejected even when the group works.
    match level {
        512 => {
            let (_dk, ek) = ml_kem::MlKem512::generate(&mut rand::rngs::OsRng);
            Some(ek.as_bytes().to_vec())
        }
        768 => {
            let (_dk, ek) = ml_kem::MlKem768::generate(&mut rand::rngs::OsRng);
            Some(ek.as_bytes().to_vec())
        }
        1024 => {
            let (_dk, ek) = ml_kem::MlKem1024::generate(&mut rand::rngs::OsRng);
            Some(ek.as_bytes().to_vec())
        }
        _ => None,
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

const LEGACY_GROUPS: &[u16] = &[29, 23, 24, 25]; // x25519, secp256r1, secp384r1, secp521r1

const TLS12_SIG_ALGS: &[u16] = &[
    0x0403, // ecdsa_secp256r1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0603, // ecdsa_secp521r1_sha512
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0401, // rsa_pkcs1_sha256
    0x0501, // rsa_pkcs1_sha384
    0x0601, // rsa_pkcs1_sha512
    0x0807, // ed25519
    0x0201, // rsa_pkcs1_sha1
    0x0203, // ecdsa_sha1
];

const TLS13_SIG_ALGS: &[u16] = &[
    0x0403, // ecdsa_secp256r1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0603, // ecdsa_secp521r1_sha512
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0809, // rsa_pss_pss_sha256
    0x080a, // rsa_pss_pss_sha384
    0x080b, // rsa_pss_pss_sha512
    0x0401, // rsa_pkcs1_sha256
    0x0501, // rsa_pkcs1_sha384
    0x0601, // rsa_pkcs1_sha512
    0x0807, // ed25519
    0x0808, // ed448
    0x0904, // mldsa44
    0x0905, // mldsa65
    0x0906, // mldsa87
];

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
    // SNI
    let mut sni_body = Vec::new();
    sni_body.extend(((sni.len() + 3) as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend((sni.len() as u16).to_be_bytes());
    sni_body.extend(sni);
    push_ext(&mut ext, 0, &sni_body);
    // supported_groups (ext 10) for ECDHE negotiation
    let mut groups = Vec::new();
    groups.extend(((LEGACY_GROUPS.len() * 2) as u16).to_be_bytes());
    for g in LEGACY_GROUPS {
        groups.extend(g.to_be_bytes());
    }
    push_ext(&mut ext, 10, &groups);
    // ec_point_formats (ext 11): uncompressed (0)
    push_ext(&mut ext, 11, &[1, 0]);
    // signature_algorithms (ext 13) for TLS 1.2+
    if version >= 0x0303 {
        let mut sig = Vec::new();
        sig.extend(((TLS12_SIG_ALGS.len() * 2) as u16).to_be_bytes());
        for alg in TLS12_SIG_ALGS {
            sig.extend(alg.to_be_bytes());
        }
        push_ext(&mut ext, 13, &sig);
    }
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    wrap_hello(&body, version)
}

fn tls13_hello(host: &str, group: u16, share: &[u8]) -> Vec<u8> {
    tls13_hello_groups(host, &[group], group, share)
}

fn tls13_hello_groups(host: &str, supported_groups: &[u16], share_group: u16, share: &[u8]) -> Vec<u8> {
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
    // supported_groups
    let mut groups = Vec::new();
    groups.extend(((supported_groups.len() * 2) as u16).to_be_bytes());
    for g in supported_groups {
        groups.extend(g.to_be_bytes());
    }
    push_ext(&mut ext, 10, &groups);
    // signature_algorithms
    let mut sig = Vec::new();
    sig.extend(((TLS13_SIG_ALGS.len() * 2) as u16).to_be_bytes());
    for alg in TLS13_SIG_ALGS {
        sig.extend(alg.to_be_bytes());
    }
    push_ext(&mut ext, 13, &sig);
    // supported_versions TLS 1.3
    push_ext(&mut ext, 43, &[2, 0x03, 0x04]);
    // key_share
    let mut ks = Vec::new();
    let mut entry = Vec::new();
    entry.extend(share_group.to_be_bytes());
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
        let family = if name.to_uppercase().starts_with("MLKEM") {
            "mlkem"
        } else if name.to_uppercase().contains("MLKEM") {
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
mod tests {
    use super::*;

    /// Parse a TLS ClientHello record into (cipher_suites, extensions[(kind, data)]).
    fn parse_client_hello(record: &[u8]) -> (Vec<u16>, Vec<(u16, Vec<u8>)>) {
        assert_eq!(record[0], 22, "expected handshake record");
        let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let hs = &record[5..5 + rec_len];
        assert_eq!(hs[0], 1, "expected ClientHello");
        let body = &hs[4..];
        let mut i = 2 + 32; // version + random
        let sid_len = body[i] as usize;
        i += 1 + sid_len;
        let cs_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
        i += 2;
        let mut ciphers = Vec::new();
        for chunk in body[i..i + cs_len].chunks_exact(2) {
            ciphers.push(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        i += cs_len;
        let comp_len = body[i] as usize;
        i += 1 + comp_len;
        let ext_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
        i += 2;
        let mut ext = &body[i..i + ext_len];
        let mut exts = Vec::new();
        while ext.len() >= 4 {
            let kind = u16::from_be_bytes([ext[0], ext[1]]);
            let size = u16::from_be_bytes([ext[2], ext[3]]) as usize;
            exts.push((kind, ext[4..4 + size].to_vec()));
            ext = &ext[4 + size..];
        }
        assert!(ext.is_empty(), "trailing extension bytes");
        (ciphers, exts)
    }

    fn u16_list(data: &[u8]) -> Vec<u16> {
        let len = u16::from_be_bytes([data[0], data[1]]) as usize;
        assert_eq!(data.len(), 2 + len);
        data[2..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
    }

    /// Build a synthetic ServerHello (or HRR) handshake payload with a key_share extension.
    fn synthetic_server_hello(random: [u8; 32], group: u16, hrr: bool) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(0x0303u16.to_be_bytes());
        body.extend(random);
        body.push(0); // session id len
        body.extend(0x1302u16.to_be_bytes()); // cipher
        body.push(0); // compression
        let mut ext = Vec::new();
        let mut ks = Vec::new();
        ks.extend(group.to_be_bytes());
        if !hrr {
            ks.extend(32u16.to_be_bytes());
            ks.extend([0xabu8; 32]);
        }
        push_ext(&mut ext, 51, &ks);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut hs = vec![2]; // ServerHello
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(body);
        hs
    }

    #[test]
    fn tls12_probe_offers_ecdhe_gcm_chacha_and_ec_extensions() {
        let rec = legacy_hello(0x0303, "example.test", LEGACY_CIPHERS);
        let (ciphers, exts) = parse_client_hello(&rec);
        for suite in [0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca9, 0xcca8] {
            assert!(ciphers.contains(&suite), "missing suite 0x{suite:04x}");
        }
        let groups = exts.iter().find(|(k, _)| *k == 10).map(|(_, d)| u16_list(d)).expect("supported_groups missing");
        assert!(groups.contains(&29) && groups.contains(&23) && groups.contains(&24));
        let pf = exts.iter().find(|(k, _)| *k == 11).map(|(_, d)| d.clone()).expect("ec_point_formats missing");
        assert_eq!(pf, vec![1, 0]);
        let sigs = exts.iter().find(|(k, _)| *k == 13).map(|(_, d)| u16_list(d)).expect("signature_algorithms missing");
        assert!(sigs.contains(&0x0403) && sigs.contains(&0x0503) && sigs.contains(&0x0804));

        // TLS 1.0/1.1 ClientHello must omit signature_algorithms (RFC 5246: TLS 1.2+ only).
        let rec10 = legacy_hello(0x0301, "example.test", LEGACY_CIPHERS);
        let (_, exts10) = parse_client_hello(&rec10);
        assert!(exts10.iter().all(|(k, _)| *k != 13));
    }

    #[test]
    fn tls13_probe_advertises_mldsa_p384_p521_rsapss_and_ed25519() {
        let share = x25519_public();
        let rec = tls13_hello("example.test", 29, &share);
        let (_, exts) = parse_client_hello(&rec);
        let sigs = exts.iter().find(|(k, _)| *k == 13).map(|(_, d)| u16_list(d)).expect("signature_algorithms missing");
        for expected in [0x0904, 0x0905, 0x0906, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807] {
            assert!(sigs.contains(&expected), "missing sig alg 0x{expected:04x}");
        }
    }

    #[test]
    fn hybrid_key_shares_follow_standard_concatenation_order() {
        // X25519MLKEM768: ML-KEM-768 (1184) || X25519 (32) = 1216
        let x_hyb = client_share(4588).expect("X25519MLKEM768 share");
        assert_eq!(x_hyb.len(), 1184 + 32);

        // SecP256r1MLKEM768: P-256 uncompressed SEC1 (65, leading 0x04) || ML-KEM-768 (1184) = 1249
        let p256_hyb = client_share(4587).expect("SecP256r1MLKEM768 share");
        assert_eq!(p256_hyb.len(), 65 + 1184);
        assert_eq!(p256_hyb[0], 0x04, "SecP256r1MLKEM768 must start with uncompressed P-256 point");

        // SecP384r1MLKEM1024: P-384 uncompressed SEC1 (97, leading 0x04) || ML-KEM-1024 (1568) = 1665
        let p384_hyb = client_share(4589).expect("SecP384r1MLKEM1024 share");
        assert_eq!(p384_hyb.len(), 97 + 1568);
        assert_eq!(p384_hyb[0], 0x04, "SecP384r1MLKEM1024 must start with uncompressed P-384 point");

        // Classical secp256r1 share
        let p256 = client_share(23).expect("secp256r1 share");
        assert_eq!(p256.len(), 65);
        assert_eq!(p256[0], 0x04);
    }

    #[test]
    fn pure_mlkem_shares_and_families_are_supported() {
        assert_eq!(client_share(0x0200).expect("MLKEM512").len(), 800);
        assert_eq!(client_share(0x0201).expect("MLKEM768").len(), 1184);
        assert_eq!(client_share(0x0202).expect("MLKEM1024").len(), 1568);
        assert_eq!(
            kex_families(&["MLKEM1024".into(), "X25519MLKEM768".into(), "secp256r1".into(), "x25519".into()]),
            vec!["hybrid-mlkem", "mlkem", "nist-ecdh", "x25519"]
        );
    }

    #[test]
    fn hrr_probe_and_detection_and_classical_client_helper() {
        let share = x25519_public();
        let rec = tls13_hello_groups("example.test", &[29, 4588], 29, &share);
        let (_, exts) = parse_client_hello(&rec);
        let groups = exts.iter().find(|(k, _)| *k == 10).map(|(_, d)| u16_list(d)).unwrap();
        assert_eq!(groups, vec![29, 4588]);
        let ks = &exts.iter().find(|(k, _)| *k == 51).unwrap().1;
        assert_eq!(u16::from_be_bytes([ks[2], ks[3]]), 29, "key_share should contain only x25519");

        let hrr_hyb = synthetic_server_hello(HRR_RANDOM, 4588, true);
        assert!(is_hrr(&hrr_hyb));
        assert_eq!(selected_group(&hrr_hyb), Some(4588));

        let hrr_other = synthetic_server_hello(HRR_RANDOM, 24, true);
        assert!(is_hrr(&hrr_other));
        assert_ne!(selected_group(&hrr_other), Some(4588));

        let normal = synthetic_server_hello([0x11u8; 32], 29, false);
        assert!(!is_hrr(&normal));
        assert_eq!(selected_group(&normal), Some(29));

        // Classical client compatibility helper
        let mut hybrid_only = serde_json::Map::new();
        hybrid_only.insert("x25519".into(), json!("unsupported"));
        hybrid_only.insert("secp256r1".into(), json!("unsupported"));
        hybrid_only.insert("secp384r1".into(), json!("unsupported"));
        hybrid_only.insert("X25519MLKEM768".into(), json!("supported"));
        assert!(!classical_client_supported(&["TLSv1.3".into()], &hybrid_only));
        assert!(classical_client_supported(&["TLSv1.2".into()], &hybrid_only));

        let mut with_p256 = hybrid_only.clone();
        with_p256.insert("secp256r1".into(), json!("supported"));
        assert!(classical_client_supported(&["TLSv1.3".into()], &with_p256));
    }
}
