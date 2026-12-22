//! Turn an X.509 certificate into the flat facts used by checks and the CBOM.

use ::time::OffsetDateTime;
use serde_json::{json, Map, Value};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;
use x509_parser::asn1_rs::{Any, Tag};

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
        if let Some(cert) = rustls_pemfile::certs(&mut cursor).flatten().next() {
            return Some(cert.to_vec());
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
    let (sig_name, sig_hash) =
        signature_info(&cert.signature_algorithm.algorithm.to_id_string(), cert.signature_algorithm.parameters.as_ref().map(Any::as_bytes));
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
    if let Some((_, param)) = pq_algorithm(&cert.public_key().algorithm.algorithm.to_id_string()) {
        facts.insert("cert.key_param".into(), json!(param));
    }
    facts.insert("cert.sig_alg".into(), json!(sig_name));
    facts.insert("cert.sig_hash".into(), json!(sig_hash));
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
            let curve = key.algorithm.parameters.as_ref().and_then(ec_curve);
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
            } else if let Some((family, _)) = pq_algorithm(&oid) {
                // A parameter set has no bit length to compare with RSA or ECDSA.
                (family.to_string(), None, None)
            } else {
                (oid, None, None)
            }
        }
    }
}

fn ec_curve(params: &Any) -> Option<String> {
    named_curve(params.tag(), params.as_bytes())
}

/// The curve for an algorithm parameter, or None when it does not name one.
fn named_curve(tag: Tag, bytes: &[u8]) -> Option<String> {
    // A named curve arrives as its OID content octets, without tag and length. A curve
    // named inside an explicit [0] arrives as a whole OID. Anything else names no curve.
    let oid = if tag == Tag::Oid {
        let mut tlv = Vec::with_capacity(bytes.len() + 2);
        tlv.extend_from_slice(&[0x06, u8::try_from(bytes.len()).ok()?]);
        tlv.extend_from_slice(bytes);
        oid_from_der(&tlv)
    } else {
        oid_from_der(bytes)
    }?;
    Some(match oid.as_str() {
        "1.2.840.10045.3.1.7" => "secp256r1".into(),
        "1.3.132.0.34" => "secp384r1".into(),
        "1.3.132.0.35" => "secp521r1".into(),
        // The same names a stored key file reports.
        "1.3.132.0.10" => "secp256k1".into(),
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

/// The family and the parameter set of an ML-DSA or SLH-DSA key or signature, from its OID.
/// The two schemes use one OID for a key and for a signature made with it.
pub fn pq_algorithm(oid: &str) -> Option<(&'static str, &'static str)> {
    Some(match oid {
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA", "ML-DSA-44"),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA", "ML-DSA-65"),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA", "ML-DSA-87"),
        "2.16.840.1.101.3.4.3.20" => ("SLH-DSA", "SLH-DSA-SHA2-128s"),
        "2.16.840.1.101.3.4.3.21" => ("SLH-DSA", "SLH-DSA-SHA2-128f"),
        "2.16.840.1.101.3.4.3.22" => ("SLH-DSA", "SLH-DSA-SHA2-192s"),
        "2.16.840.1.101.3.4.3.23" => ("SLH-DSA", "SLH-DSA-SHA2-192f"),
        "2.16.840.1.101.3.4.3.24" => ("SLH-DSA", "SLH-DSA-SHA2-256s"),
        "2.16.840.1.101.3.4.3.25" => ("SLH-DSA", "SLH-DSA-SHA2-256f"),
        "2.16.840.1.101.3.4.3.26" => ("SLH-DSA", "SLH-DSA-SHAKE-128s"),
        "2.16.840.1.101.3.4.3.27" => ("SLH-DSA", "SLH-DSA-SHAKE-128f"),
        "2.16.840.1.101.3.4.3.28" => ("SLH-DSA", "SLH-DSA-SHAKE-192s"),
        "2.16.840.1.101.3.4.3.29" => ("SLH-DSA", "SLH-DSA-SHAKE-192f"),
        "2.16.840.1.101.3.4.3.30" => ("SLH-DSA", "SLH-DSA-SHAKE-256s"),
        "2.16.840.1.101.3.4.3.31" => ("SLH-DSA", "SLH-DSA-SHAKE-256f"),
        _ => return None,
    })
}

/// The name of a signature algorithm this release recognises, from its OID.
fn signature_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        // RSASSA-PKCS1-v1_5
        "1.2.840.113549.1.1.2" => "md2WithRSAEncryption",
        "1.2.840.113549.1.1.3" => "md4WithRSAEncryption",
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.14" => "sha224WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "rsassaPss",
        // ECDSA
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.1" => "ecdsa-with-SHA224",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "2.16.840.1.101.3.4.3.9" => "ecdsa-with-SHA3-224",
        "2.16.840.1.101.3.4.3.10" => "ecdsa-with-SHA3-256",
        "2.16.840.1.101.3.4.3.11" => "ecdsa-with-SHA3-384",
        "2.16.840.1.101.3.4.3.12" => "ecdsa-with-SHA3-512",
        // DSA
        "1.2.840.10040.4.3" => "dsa-with-SHA1",
        "2.16.840.1.101.3.4.3.1" => "dsa-with-SHA224",
        "2.16.840.1.101.3.4.3.2" => "dsa-with-SHA256",
        // EdDSA: a pure scheme, with no separate hash
        "1.3.101.112" => "ed25519",
        "1.3.101.113" => "ed448",
        other => pq_algorithm(other)?.1,
    })
}

/// The name of a certificate signature and the hash it is built on, as `sha256`.
///
/// A pure scheme, such as Ed25519 or ML-DSA, takes no separate hash and is named by its family.
/// RSASSA-PSS names its hash in its parameters, and absent parameters mean SHA-1. Anything else
/// keeps its OID, so that a check can see what was found.
fn signature_info(oid: &str, params: Option<&[u8]>) -> (String, String) {
    let Some(name) = signature_name(oid) else {
        return (oid.to_string(), oid.to_ascii_lowercase());
    };
    let hash = if name == "rsassaPss" {
        pss_hash(params)
    } else if let Some((family, _)) = pq_algorithm(oid) {
        family.to_ascii_lowercase()
    } else {
        hash_in(name).unwrap_or(name).to_string()
    };
    (name.to_string(), hash)
}

/// The hash named inside a signature algorithm name, as `sha256` in `ecdsa-with-SHA256`.
fn hash_in(name: &str) -> Option<&'static str> {
    const HASHES: &[&str] = &[
        "sha3-224", "sha3-256", "sha3-384", "sha3-512", "sha512", "sha384", "sha256", "sha224", "sha1", "md5", "md4", "md2",
    ];
    let lowered = name.to_ascii_lowercase();
    HASHES.iter().copied().find(|hash| lowered.contains(hash))
}

/// The hash of an RSASSA-PSS signature, from its parameters. Absent parameters mean SHA-1.
fn pss_hash(params: Option<&[u8]>) -> String {
    // SEQUENCE { [0] hashAlgorithm AlgorithmIdentifier DEFAULT sha1, mask, salt length }
    let hash = params
        .and_then(|bytes| element(bytes, 0xa0))
        .and_then(|bytes| element(bytes, 0x30))
        .and_then(oid_from_der);
    match hash.as_deref() {
        None | Some("1.3.14.3.2.26") => "sha1",
        Some("2.16.840.1.101.3.4.2.4") => "sha224",
        Some("2.16.840.1.101.3.4.2.1") => "sha256",
        Some("2.16.840.1.101.3.4.2.2") => "sha384",
        Some("2.16.840.1.101.3.4.2.3") => "sha512",
        Some("2.16.840.1.101.3.4.2.5") => "sha512-224",
        Some("2.16.840.1.101.3.4.2.6") => "sha512-256",
        Some(other) => other,
    }
    .to_string()
}

/// The content octets of the element at the start of `bytes` when it carries `tag`.
fn element(bytes: &[u8], tag: u8) -> Option<&[u8]> {
    if bytes.first() != Some(&tag) {
        return None;
    }
    let first = *bytes.get(1)? as usize;
    let (header, length) = match first {
        0..=0x7f => (2, first),
        0x81 => (3, *bytes.get(2)? as usize),
        0x82 => (4, (*bytes.get(2)? as usize) << 8 | *bytes.get(3)? as usize),
        _ => return None,
    };
    bytes.get(header..header + length)
}

fn timestamp(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap_or_else(|_| OffsetDateTime::now_utc())
}

fn rfc3339(value: OffsetDateTime) -> String {
    value.format(&::time::format_description::well_known::Rfc3339).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(path: &str) -> X509Certificate<'static> {
        let pem = match path {
            "p256" => include_str!("../../../tests/fixtures/crypto/curves/p256-ca.crt"),
            "p384" => include_str!("../../../tests/fixtures/crypto/curves/p384-ca.crt"),
            "leaf-p256" => include_str!("../../../tests/fixtures/crypto/curves/leaf-by-p256.crt"),
            "leaf-p384" => include_str!("../../../tests/fixtures/crypto/curves/leaf-by-p384.crt"),
            _ => unreachable!(),
        };
        // The test borrows the parsed certificate, so the bytes live for the process.
        let der: &'static [u8] = Box::leak(first_cert_der(pem.as_bytes()).unwrap().into_boxed_slice());
        X509Certificate::from_der(der).unwrap().1
    }

    fn chain(paths: &[&str]) -> Vec<Vec<u8>> {
        paths.iter().map(|path| first_cert_der(match *path {
            "leaf-p256" => include_str!("../../../tests/fixtures/crypto/curves/leaf-by-p256.crt").as_bytes(),
            "leaf-p384" => include_str!("../../../tests/fixtures/crypto/curves/leaf-by-p384.crt").as_bytes(),
            "p256" => include_str!("../../../tests/fixtures/crypto/curves/p256-ca.crt").as_bytes(),
            "p384" => include_str!("../../../tests/fixtures/crypto/curves/p384-ca.crt").as_bytes(),
            _ => unreachable!(),
        }).unwrap()).collect()
    }

    #[test]
    fn a_p256_certificate_reports_its_curve() {
        let facts = cert_facts(&cert("p256"));
        assert_eq!(facts["cert.key_type"], "EC");
        assert_eq!(facts["cert.key_bits"], 256);
        assert_eq!(facts["cert.curve"], "secp256r1");
        assert_eq!(facts["cert.p256"], true);
    }

    #[test]
    fn other_curves_are_named_and_are_not_p256() {
        let facts = cert_facts(&cert("p384"));
        assert_eq!(facts["cert.curve"], "secp384r1");
        assert_eq!(facts["cert.key_bits"], 384);
        assert_eq!(facts["cert.p256"], false);
        // An RSA leaf has no curve and is never P-256.
        let leaf = cert_facts(&cert("leaf-p256"));
        assert_eq!(leaf["cert.key_type"], "RSA");
        assert_eq!(leaf["cert.curve"], Value::Null);
        assert_eq!(leaf["cert.p256"], false);
    }

    #[test]
    fn a_chain_with_a_p256_ca_is_flagged() {
        let facts = chain_facts(&chain(&["leaf-p256", "p256"]));
        assert_eq!(facts["chain.length"], 2);
        assert_eq!(facts["chain.ca_curves"], json!(["secp256r1"]));
        assert_eq!(facts["chain.ca_key_types"], json!(["EC"]));
        assert_eq!(facts["chain.has_p256_ca"], true);
        assert_eq!(facts["chain.has_p256_root"], true);
    }

    #[test]
    fn other_chains_are_not_flagged() {
        let p384 = chain_facts(&chain(&["leaf-p384", "p384"]));
        assert_eq!(p384["chain.ca_curves"], json!(["secp384r1"]));
        assert_eq!(p384["chain.has_p256_ca"], false);
        assert_eq!(p384["chain.has_p256_root"], false);
        let alone = chain_facts(&chain(&["leaf-p256"]));
        assert_eq!(alone["chain.length"], 1);
        assert_eq!(alone["chain.has_p256_ca"], false);
    }

    #[test]
    fn a_signature_names_its_hash_from_the_oid_and_from_pss_parameters() {
        let info = signature_info;
        // The hash is part of the name.
        assert_eq!(info("1.2.840.113549.1.1.5", None), ("sha1WithRSAEncryption".to_string(), "sha1".to_string()));
        assert_eq!(info("1.2.840.10045.4.3.4", None), ("ecdsa-with-SHA512".to_string(), "sha512".to_string()));
        assert_eq!(info("2.16.840.1.101.3.4.3.10", None).1, "sha3-256");
        assert_eq!(info("2.16.840.1.101.3.4.3.2", None), ("dsa-with-SHA256".to_string(), "sha256".to_string()));
        // A pure scheme is its own hash family.
        assert_eq!(info("1.3.101.112", None), ("ed25519".to_string(), "ed25519".to_string()));
        assert_eq!(info("2.16.840.1.101.3.4.3.18", None), ("ML-DSA-65".to_string(), "ml-dsa".to_string()));
        assert_eq!(info("2.16.840.1.101.3.4.3.20", None), ("SLH-DSA-SHA2-128s".to_string(), "slh-dsa".to_string()));
        assert_eq!(pq_algorithm("2.16.840.1.101.3.4.3.31"), Some(("SLH-DSA", "SLH-DSA-SHAKE-256f")));
        assert_eq!(pq_algorithm("2.16.840.1.101.3.4.3.32"), None);
        // An OID this release does not know stays visible as it is.
        assert_eq!(info("1.3.6.1.4.1.62264.7.1.0.1", None), ("1.3.6.1.4.1.62264.7.1.0.1".to_string(), "1.3.6.1.4.1.62264.7.1.0.1".to_string()));
        // RSASSA-PSS: the content of the parameters SEQUENCE, as OpenSSL 4 writes it for
        // SHA-256, with SHA-256 under the mask generator too. The hash is read from the first
        // field only.
        let sha256 = [
            0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
            0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
            0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09,
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x20,
        ];
        assert_eq!(info("1.2.840.113549.1.1.10", Some(&sha256)).1, "sha256");
        // Empty parameters are the DEFAULT, which is SHA-1, and no parameters is the same.
        assert_eq!(info("1.2.840.113549.1.1.10", Some(&[])).1, "sha1");
        assert_eq!(info("1.2.840.113549.1.1.10", None).1, "sha1");
        assert_eq!(element(&[0x30, 0x81, 0x03, 1, 2, 3, 0], 0x30), Some(&[1u8, 2, 3][..]));
        assert_eq!(element(&[0x30, 0x81, 0x03, 1, 2], 0x30), None);
    }

    #[test]
    fn a_curve_is_read_from_the_oid_or_from_an_explicit_zero() {
        // The content octets of 1.2.840.10045.3.1.7, as the parser returns them.
        assert_eq!(named_curve(Tag::Oid, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]).as_deref(), Some("secp256r1"));
        // The same OID with its tag and length, as inside an explicit [0].
        let wrapped = Tag(0xa0);
        assert_eq!(named_curve(wrapped, &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]).as_deref(), Some("secp384r1"));
        assert_eq!(named_curve(Tag::Oid, &[0x2b, 0x81, 0x04, 0x00, 0x0a]).as_deref(), Some("secp256k1"));
        // A curve with no short name keeps its OID.
        assert_eq!(named_curve(Tag::Oid, &[0x2b, 0x81, 0x04, 0x00, 0x23]).as_deref(), Some("secp521r1"));
        assert_eq!(named_curve(wrapped, &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x6e]).as_deref(), Some("1.3.132.0.110"));
        // An empty parameter, a sequence, and a null name no curve.
        assert_eq!(named_curve(Tag::Oid, &[]), None);
        assert_eq!(named_curve(Tag::Null, &[]), None);
        assert_eq!(named_curve(Tag::Sequence, &[0x02, 0x01, 0x01]), None);
    }
}
