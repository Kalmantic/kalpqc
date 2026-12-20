//! Turn an X.509 certificate into the flat facts used by checks and the CBOM.

use ::time::OffsetDateTime;
use serde_json::{json, Map, Value};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

const P256: &[&str] = &["secp256r1", "prime256v1", "1.2.840.10045.3.1.7"];

/// Parse PEM or DER and return certificate facts. None if the bytes are not a certificate.
pub fn facts_from_bytes(data: &[u8]) -> Option<Map<String, Value>> {
    let der = first_cert_der(data)?;
    let (_, cert) = X509Certificate::from_der(&der).ok()?;
    Some(cert_facts(&cert))
}

pub fn first_cert_der(data: &[u8]) -> Option<Vec<u8>> {
    if data.starts_with(b"-----BEGIN") {
        let mut cursor = std::io::Cursor::new(data);
        for item in rustls_pemfile::certs(&mut cursor) {
            if let Ok(cert) = item {
                return Some(cert.to_vec());
            }
        }
        return None;
    }
    if data.first() == Some(&0x30) {
        return Some(data.to_vec());
    }
    None
}

pub fn all_cert_ders(data: &[u8]) -> Vec<Vec<u8>> {
    if data.windows(11).any(|window| window == b"-----BEGIN ") || data.starts_with(b"-----BEGIN") {
        let mut cursor = std::io::Cursor::new(data);
        return rustls_pemfile::certs(&mut cursor).flatten().map(|cert| cert.to_vec()).collect();
    }
    first_cert_der(data).into_iter().collect()
}

pub fn cert_facts(cert: &X509Certificate<'_>) -> Map<String, Value> {
    let now = OffsetDateTime::now_utc();
    let not_before = timestamp(cert.validity().not_before.timestamp());
    let not_after = timestamp(cert.validity().not_after.timestamp());
    let (key_type, key_bits, curve) = public_key_info(cert);
    let sig = cert.signature_algorithm.algorithm.to_id_string();
    let sig_name = signature_name(&sig);
    let mut facts = Map::new();
    facts.insert("cert.subject".into(), json!(cert.subject().to_string()));
    facts.insert("cert.issuer".into(), json!(cert.issuer().to_string()));
    // Subject locality fields are already on the certificate. Locate reads them offline.
    if let Some(value) = cert.subject().iter_locality().next().and_then(|item| item.as_str().ok()) {
        facts.insert("cert.locality".into(), json!(value));
    }
    if let Some(value) = cert.subject().iter_state_or_province().next().and_then(|item| item.as_str().ok()) {
        facts.insert("cert.state".into(), json!(value));
    }
    if let Some(value) = cert.subject().iter_country().next().and_then(|item| item.as_str().ok()) {
        facts.insert("cert.country".into(), json!(value));
    }
    facts.insert("cert.not_before".into(), json!(rfc3339(not_before)));
    facts.insert("cert.not_after".into(), json!(rfc3339(not_after)));
    facts.insert("cert.days_remaining".into(), json!((not_after - now).whole_days()));
    facts.insert("cert.validity_days".into(), json!((not_after - not_before).whole_days()));
    facts.insert("cert.expired".into(), json!(not_after < now));
    facts.insert("cert.not_yet_valid".into(), json!(not_before > now));
    facts.insert("cert.key_type".into(), json!(key_type));
    facts.insert("cert.key_bits".into(), json!(key_bits));
    facts.insert("cert.curve".into(), json!(curve));
    facts.insert("cert.sig_alg".into(), json!(sig_name));
    facts.insert("cert.sig_hash".into(), json!(sig_hash(&sig_name)));
    facts.insert("cert.self_signed".into(), json!(cert.subject() == cert.issuer()));
    facts.insert("cert.sans".into(), json!(sans(cert)));
    facts.insert("cert.serial".into(), json!(cert.raw_serial_as_string()));
    facts.insert("cert.is_ca".into(), json!(cert.is_ca()));
    let p256 = curve.as_deref().is_some_and(|name| P256.contains(&name));
    facts.insert("cert.p256".into(), json!(p256));
    facts
}

pub fn chain_facts(ders: &[Vec<u8>]) -> Map<String, Value> {
    let mut facts = Map::new();
    let mut ca_curves = Vec::new();
    let mut ca_keys = Vec::new();
    let mut any_ca_p256 = false;
    let mut root_p256 = false;
    for (index, der) in ders.iter().enumerate() {
        if index == 0 {
            continue;
        }
        let Ok((_, cert)) = X509Certificate::from_der(der) else {
            continue;
        };
        let (key_type, _, curve) = public_key_info(&cert);
        ca_keys.push(key_type);
        if let Some(curve) = curve.clone() {
            ca_curves.push(curve);
        }
        let p256 = curve.as_deref().is_some_and(|name| P256.contains(&name));
        if p256 {
            any_ca_p256 = true;
            if index == ders.len() - 1 || cert.subject() == cert.issuer() {
                root_p256 = true;
            }
        }
    }
    facts.insert("chain.length".into(), json!(ders.len()));
    facts.insert("chain.ca_curves".into(), json!(ca_curves));
    facts.insert("chain.ca_key_types".into(), json!(ca_keys));
    facts.insert("chain.has_p256_ca".into(), json!(any_ca_p256));
    facts.insert("chain.has_p256_root".into(), json!(root_p256));
    facts.insert("chain.complete".into(), json!(ders.len() > 1));
    facts
}

pub fn hostname_matches(cert: &X509Certificate<'_>, host: &str) -> bool {
    let mut names = sans(cert);
    if let Some(cn) = cert.subject().iter_common_name().next().and_then(|cn| cn.as_str().ok()) {
        if !names.iter().any(|name| name.eq_ignore_ascii_case(cn)) {
            names.push(cn.to_string());
        }
    }
    let host = host.trim_end_matches('.').to_lowercase();
    names.iter().any(|name| match_name(&host, &name.trim_end_matches('.').to_lowercase()))
}

pub fn public_key_info(cert: &X509Certificate<'_>) -> (String, Option<u32>, Option<String>) {
    let key = cert.public_key();
    match key.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let bits = (rsa.modulus.len() * 8) as u32;
            // Drop a leading zero byte that keeps the integer positive.
            let bits = if rsa.modulus.first() == Some(&0) { bits.saturating_sub(8) } else { bits };
            ("RSA".into(), Some(bits), None)
        }
        Ok(PublicKey::EC(point)) => {
            let curve = ec_curve(key.algorithm.parameters.as_ref().map(|p| p.as_bytes()).unwrap_or(&[]));
            let bits = match curve.as_deref() {
                Some("secp384r1") => Some(384),
                Some("secp521r1") => Some(521),
                _ => Some(256),
            };
            let _ = point;
            ("EC".into(), bits, curve)
        }
        Ok(PublicKey::DSA(_)) => ("DSA".into(), None, None),
        _ => {
            let oid = key.algorithm.algorithm.to_id_string();
            if oid == "1.3.101.112" {
                ("Ed25519".into(), Some(256), Some("ed25519".into()))
            } else if oid == "1.3.101.113" {
                ("Ed448".into(), Some(448), Some("ed448".into()))
            } else {
                (oid, None, None)
            }
        }
    }
}

fn ec_curve(params: &[u8]) -> Option<String> {
    // Named curve OID is encoded as an OBJECT IDENTIFIER.
    let oid = oid_from_der(params)?;
    Some(match oid.as_str() {
        "1.2.840.10045.3.1.7" => "secp256r1".into(),
        "1.3.132.0.34" => "secp384r1".into(),
        "1.3.132.0.35" => "secp521r1".into(),
        other => other.to_string(),
    })
}

fn oid_from_der(params: &[u8]) -> Option<String> {
    if params.len() < 2 || params[0] != 0x06 {
        return None;
    }
    let len = params[1] as usize;
    let body = params.get(2..2 + len)?;
    let mut parts = Vec::new();
    let first = *body.first()?;
    parts.push((first / 40).to_string());
    parts.push((first % 40).to_string());
    let mut value = 0u64;
    for byte in &body[1..] {
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            parts.push(value.to_string());
            value = 0;
        }
    }
    Some(parts.join("."))
}

fn sans(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => names.push(dns.to_string()),
                GeneralName::IPAddress(ip) => names.push(format_ip(ip)),
                _ => {}
            }
        }
    }
    names
}

fn format_ip(bytes: &[u8]) -> String {
    if bytes.len() == 4 {
        format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3])
    } else {
        hex::encode(bytes)
    }
}

fn match_name(host: &str, pattern: &str) -> bool {
    if let Some(rest) = pattern.strip_prefix("*.") {
        return host.ends_with(&format!(".{rest}")) && host.matches('.').count() == pattern.matches('.').count();
    }
    host == pattern
}

fn signature_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption".into(),
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption".into(),
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".into(),
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".into(),
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption".into(),
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1".into(),
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".into(),
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".into(),
        other => other.to_string(),
    }
}

fn sig_hash(name: &str) -> String {
    let lowered = name.to_lowercase();
    for hash in ["sha512", "sha384", "sha256", "sha224", "sha1", "md5"] {
        if lowered.contains(hash) {
            return hash.to_string();
        }
    }
    lowered
}

fn timestamp(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap_or_else(|_| OffsetDateTime::now_utc())
}

fn rfc3339(value: OffsetDateTime) -> String {
    value.format(&::time::format_description::well_known::Rfc3339).unwrap_or_default()
}
