//! Find certificate and key files on disk. Read-only.
//! Private key bytes are not copied into the report. Password-protected stores are inventoried, not opened.

use crate::cert;
use crate::model::Asset;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const SKIP: &[&str] = &[".git", "node_modules", "target", "dist", "build"];
const SUFFIXES: &[&str] = &["pem", "crt", "cer", "cert", "der", "p12", "pfx", "jks", "key"];

pub fn collect_files(root: &str) -> Result<(Vec<Asset>, Vec<String>), String> {
    collect_files_as(root, root)
}

/// Scan `open` and keep `spelling` as the display and catalogue name.
pub fn collect_files_as(open: &str, spelling: &str) -> Result<(Vec<Asset>, Vec<String>), String> {
    collect_files_mapped(open, spelling, &[])
}

/// Scan `open` and record the host spelling after a sandbox path map is applied.
pub fn collect_files_mapped(open: &str, spelling: &str, map: &[(String, String)]) -> Result<(Vec<Asset>, Vec<String>), String> {
    let path = Path::new(open);
    if !path.exists() {
        return Err(format!("scan root does not exist: {spelling}"));
    }
    if path.is_file() {
        // An explicit file that cannot be read is a failed scan, not an empty inventory.
        return match inspect_file(path, spelling, map) {
            Ok(asset) => Ok((asset.into_iter().collect(), Vec::new())),
            Err(error) => Err(error),
        };
    }
    let mut assets = Vec::new();
    let mut errors = Vec::new();
    for entry in WalkDir::new(path).into_iter().filter_entry(|entry| {
        let name = entry.file_name().to_string_lossy();
        !SKIP.iter().any(|skip| name == *skip)
    }) {
        match entry {
            Ok(entry) if is_regular_file(&entry) => {
                let display = crate::identity::display_path(entry.path(), path, spelling);
                let display = crate::identity::apply_map(Path::new(&display), map).to_string_lossy().into_owned();
                match inspect_file(entry.path(), &display, map) {
                    Ok(Some(asset)) => assets.push(asset),
                    Ok(None) => {}
                    Err(error) => errors.push(error),
                }
            }
            Ok(_) => {}
            Err(error) => errors.push(error.to_string()),
        }
    }
    // A root that cannot be read at all is a failed scan, not an empty success.
    if assets.is_empty() && !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok((assets, errors))
}

/// Whether a walked entry is a regular file. A symbolic link to a file counts, because
/// `/etc/nginx/sites-enabled/` and `/etc/ssl/certs/` are trees of links. Linked
/// directories are not followed.
pub(crate) fn is_regular_file(entry: &walkdir::DirEntry) -> bool {
    entry.file_type().is_file()
        || (entry.file_type().is_symlink() && entry.path().metadata().is_ok_and(|meta| meta.is_file()))
}

fn inspect_file(path: &Path, spelling: &str, map: &[(String, String)]) -> Result<Option<Asset>, String> {
    let meta = path.metadata().map_err(|err| format!("cannot read {spelling}: {err}"))?;
    if meta.len() > 2_000_000 {
        return Ok(None);
    }
    let suffix = path.extension().and_then(|ext| ext.to_str()).unwrap_or("").to_lowercase();
    let interesting_suffix = SUFFIXES.contains(&suffix.as_str());
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(error) => {
            // Unreadable certificate and key files are reported. Other unreadable files are ignored.
            if interesting_suffix {
                return Err(format!("cannot read {spelling}: {error}"));
            }
            return Ok(None);
        }
    };
    // Detect certificate and key files by content as well as suffix. DER is binary, not UTF-8.
    let interesting = interesting_suffix
        || data.starts_with(b"-----BEGIN")
        || data.starts_with(&[0xfe, 0xed, 0xfe, 0xed])
        || data.first() == Some(&0x30);
    if !interesting {
        return Ok(None);
    }
    // Identity is the canonical host path. The container still opens the mounted file.
    let host = crate::identity::apply_map(path, map);
    let mut asset = Asset::new(crate::identity::file_id(&host), "file", spelling.to_string());
    asset.set("file.path", spelling.to_string());
    asset.set("file.canonical", crate::identity::canonical(&host));
    asset.set("file.world_readable", world_readable(path, &meta));
    let Some(kind) = classify(path, &data, &mut asset) else { return Ok(None) };
    asset.set("file.kind", kind);
    Ok(Some(asset))
}

fn classify(path: &Path, data: &[u8], asset: &mut Asset) -> Option<String> {
    let suffix = path.extension().and_then(|ext| ext.to_str()).unwrap_or("").to_lowercase();
    if suffix == "jks" || data.starts_with(&[0xfe, 0xed, 0xfe, 0xed]) {
        // v1 records that a Java keystore is present. It does not decrypt JKS entries.
        asset.set("file.encrypted", true);
        asset.set("file.kind_detail", "jks");
        asset.set("file.jks", true);
        return Some("jks".into());
    }
    if suffix == "p12" || suffix == "pfx" {
        return Some(pkcs12(data, asset));
    }
    if contains(data, b"PRIVATE KEY") {
        // A PEM can hold a certificate and its key together, as HAProxy and nginx accept.
        // The key decides the kind, so the key checks apply. The certificate adds its own facts.
        if let Some(facts) = cert::facts_from_bytes(data) {
            for (key, value) in facts {
                asset.facts.insert(key, value);
            }
        }
        return private_key(data, asset);
    }
    // PEM and DER certificates are recognised from the bytes, not from a text decode.
    if contains(data, b"BEGIN CERTIFICATE")
        || data.first() == Some(&0x30)
        || matches!(suffix.as_str(), "crt" | "cer" | "der" | "cert" | "pem")
    {
        if let Some(facts) = cert::facts_from_bytes(data) {
            for (key, value) in facts {
                asset.facts.insert(key, value);
            }
            asset.set("file.encrypted", false);
            return Some("certificate".into());
        }
    }
    // A DER private key has no PEM banner. Parse the bytes when the suffix says it is a key.
    if suffix == "key" || suffix == "der" {
        if let Some((bits, kind)) = der_key_info(data) {
            asset.set("file.encrypted", false);
            asset.set("file.unencrypted_private_key", true);
            asset.set("cert.key_type", kind);
            asset.set("cert.key_bits", bits as i64);
            asset.set("cert.p256", false);
            return Some("private_key".into());
        }
    }
    None
}

fn private_key(data: &[u8], asset: &mut Asset) -> Option<String> {
    let encrypted = contains(data, b"ENCRYPTED") || contains(data, b"Proc-Type: 4,ENCRYPTED");
    asset.set("file.encrypted", encrypted);
    asset.set("file.unencrypted_private_key", !encrypted);
    if encrypted {
        // A certificate in the same file still says what key it holds.
        if asset.facts.get("cert.key_type").is_none() {
            asset.set("cert.key_type", "unknown");
        }
        return Some("private_key".into());
    }
    if let Some(key) = key_info(data) {
        // The stored key is the authority on its own size and curve. A scheme with parameter
        // sets, such as ML-DSA, has no bit length, so a certificate's size does not stand in.
        asset.set("cert.key_type", key.kind);
        asset.set("cert.key_bits", key.bits.map(|bits| serde_json::json!(bits as i64)).unwrap_or(serde_json::Value::Null));
        asset.set("cert.curve", key.curve);
        if let Some(param) = key.param {
            asset.set("cert.key_param", param);
        }
        asset.set("cert.p256", key.curve == Some("secp256r1"));
    }
    Some("private_key".into())
}

fn der_key_info(data: &[u8]) -> Option<(u32, &'static str)> {
    if let Ok(key) = rsa::RsaPrivateKey::from_pkcs8_der(data) {
        return Some((key.n().bits() as u32, "RSA"));
    }
    if let Ok(key) = rsa::RsaPrivateKey::from_pkcs1_der(data) {
        return Some((key.n().bits() as u32, "RSA"));
    }
    None
}

/// What a stored private key says about itself.
#[cfg_attr(test, derive(Debug, PartialEq))]
struct KeyFacts {
    /// Absent for a scheme with parameter sets, such as ML-DSA.
    bits: Option<u32>,
    kind: &'static str,
    curve: Option<&'static str>,
    /// The parameter set of an ML-DSA or SLH-DSA key.
    param: Option<&'static str>,
}

/// Key size, type, and curve of the first private key in a PEM file.
/// Each PEM block is tried on its own, so a certificate before or after the key does not
/// stop the key from being read.
fn key_info(data: &[u8]) -> Option<KeyFacts> {
    for block in pem_blocks(data) {
        if !block.label.contains("PRIVATE KEY") {
            continue;
        }
        if let Ok(key) = rsa::RsaPrivateKey::from_pkcs1_pem(&block.text) {
            return Some(KeyFacts { bits: Some(key.n().bits() as u32), kind: "RSA", curve: None, param: None });
        }
        if let Ok(key) = rsa::RsaPrivateKey::from_pkcs8_pem(&block.text) {
            return Some(KeyFacts { bits: Some(key.n().bits() as u32), kind: "RSA", curve: None, param: None });
        }
        if let Some(found) = named_key(&block.der) {
            return Some(found);
        }
        if block.label.contains("DSA PRIVATE KEY") {
            return Some(KeyFacts { bits: Some(dsa_bits(block.text.as_bytes()).unwrap_or(0)), kind: "DSA", curve: None, param: None });
        }
    }
    None
}

/// A curve or algorithm named by its OID inside the key bytes.
fn named_key(der: &[u8]) -> Option<KeyFacts> {
    // secp256r1, secp384r1, secp521r1, secp256k1: the EC named curves.
    // Ed25519 and Ed448: the PKCS#8 algorithm identifiers.
    const KNOWN: &[(&[u8], u32, &str, &str)] = &[
        (&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], 256, "EC", "secp256r1"),
        (&[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22], 384, "EC", "secp384r1"),
        (&[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23], 521, "EC", "secp521r1"),
        (&[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a], 256, "EC", "secp256k1"),
        (&[0x06, 0x03, 0x2b, 0x65, 0x70], 256, "Ed25519", "ed25519"),
        (&[0x06, 0x03, 0x2b, 0x65, 0x71], 448, "Ed448", "ed448"),
    ];
    if let Some((_, bits, kind, curve)) = KNOWN.iter().find(|(oid, _, _, _)| contains(der, oid)) {
        return Some(KeyFacts { bits: Some(*bits), kind, curve: Some(*curve), param: None });
    }
    // ML-DSA and SLH-DSA: the PKCS#8 algorithm is the signature OID, whose last arc names the
    // parameter set.
    const NIST_SIGNATURES: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
    der.windows(NIST_SIGNATURES.len()).position(|window| window == NIST_SIGNATURES)
        .and_then(|at| der.get(at + NIST_SIGNATURES.len()))
        .and_then(|last| cert::pq_algorithm(&format!("2.16.840.1.101.3.4.3.{last}")))
        .map(|(kind, param)| KeyFacts { bits: None, kind, curve: None, param: Some(param) })
}

struct PemBlock {
    label: String,
    /// The whole block, from BEGIN to END, as the key parsers expect it.
    text: String,
    der: Vec<u8>,
}

/// Every PEM block in a file, in order.
fn pem_blocks(data: &[u8]) -> Vec<PemBlock> {
    let Ok(text) = std::str::from_utf8(data) else { return Vec::new() };
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let Some(label_end) = rest[start..].find("-----
").or_else(|| rest[start..].find("-----
")).map(|at| start + at + 5) else { break };
        let label = rest[start + 11..label_end - 5].trim().to_string();
        // "-----END " is nine bytes. The closing dashes come after the label.
        let Some(end) = rest[label_end..].find("-----END ").map(|at| label_end + at) else { break };
        let Some(close) = rest[end + 9..].find("-----").map(|at| end + 9 + at + 5) else { break };
        let block_text = &rest[start..close];
        let body = &rest[label_end..end];
        let filtered: String = body.chars().filter(|ch| !ch.is_whitespace()).collect();
        let der = decode_b64(&filtered).unwrap_or_default();
        blocks.push(PemBlock { label, text: format!("{block_text}\n"), der });
        rest = &rest[close..];
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(relative: &str) -> Vec<u8> {
        std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/crypto").join(relative)).unwrap()
    }

    #[test]
    fn a_pem_with_two_blocks_is_split_into_two_whole_blocks() {
        let blocks = pem_blocks(&fixture("bundles/good.pem"));
        let labels: Vec<&str> = blocks.iter().map(|block| block.label.as_str()).collect();
        assert_eq!(labels, vec!["CERTIFICATE", "PRIVATE KEY"]);
        for block in &blocks {
            assert!(block.text.starts_with("-----BEGIN "), "{}", block.text);
            assert!(block.text.ends_with("-----\n"), "{}", block.text);
            assert!(block.der.len() > 100, "{}: {} bytes", block.label, block.der.len());
        }
        // Each block parses on its own.
        assert!(x509_parser::parse_x509_certificate(&blocks[0].der).is_ok());
        assert!(rsa::RsaPrivateKey::from_pkcs8_pem(&blocks[1].text).is_ok());
    }

    #[test]
    fn a_pem_with_one_block_is_returned_whole() {
        let blocks = pem_blocks(&fixture("curves/leaf.key"));
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].label, "PRIVATE KEY");
        assert!(rsa::RsaPrivateKey::from_pkcs8_pem(&blocks[0].text).is_ok());
    }

    #[test]
    fn text_that_is_not_pem_has_no_blocks() {
        assert!(pem_blocks(b"ssl_protocols TLSv1.2;\n").is_empty());
        assert!(pem_blocks(b"-----BEGIN CERTIFICATE-----\nabc").is_empty());
    }
}

fn dsa_bits(data: &[u8]) -> Option<u32> {
    // Traditional DSA private keys store p as the first INTEGER after the version.
    let der = pem_body(data)?;
    let ints = der_integers(&der);
    let p = ints.get(1)?;
    Some((p.len() * 8) as u32)
}

fn pkcs12(data: &[u8], asset: &mut Asset) -> String {
    // Passwordless PKCS#12 stores can be read. Protected stores are recorded and left closed.
    if let Some(bits) = pkcs12_rsa_bits(data) {
        asset.set("file.encrypted", false);
        asset.set("file.unencrypted_private_key", true);
        asset.set("cert.key_type", "RSA");
        asset.set("cert.key_bits", bits as i64);
        asset.set("cert.p256", false);
    } else {
        asset.set("file.encrypted", true);
        asset.set("file.kind_detail", "pkcs12-protected");
    }
    "pkcs12".into()
}

fn pkcs12_rsa_bits(data: &[u8]) -> Option<u32> {
    // A passwordless lab store still wraps the key. Look for an RSA modulus only when
    // the file is not encrypted. OpenSSL writes unencrypted bags when asked.
    // If parsing fails, the caller treats the store as protected.
    let text = String::from_utf8_lossy(data);
    let _ = text;
    // Try the p12 layout used by OpenSSL with an empty password via a minimal scan:
    // unencrypted PKCS#8 inside the file is uncommon, so fall back to openssl when present.
    openssl_pkcs12_bits(data)
}

fn openssl_pkcs12_bits(data: &[u8]) -> Option<u32> {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("kalpqc-p12-{}.p12", std::process::id()));
    std::fs::write(&path, data).ok()?;
    let output = std::process::Command::new("openssl")
        .args(["pkcs12", "-in", path.to_str()?, "-nocerts", "-nodes", "-passin", "pass:"])
        .output()
        .ok();
    let _ = std::fs::remove_file(&path);
    let output = output?;
    if !output.status.success() {
        return None;
    }
    let pem = String::from_utf8_lossy(&output.stdout);
    rsa::RsaPrivateKey::from_pkcs8_pem(&pem).ok().map(|key| key.n().bits() as u32)
        .or_else(|| rsa::RsaPrivateKey::from_pkcs1_pem(&pem).ok().map(|key| key.n().bits() as u32))
}

fn pem_body(data: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(data).ok()?;
    let start = text.find("-----BEGIN")?;
    let body_start = text[start..].find('\n')? + start + 1;
    let end = text.find("-----END")?;
    let b64: String = text[body_start..end].chars().filter(|ch| !ch.is_whitespace()).collect();
    decode_b64(&b64)
}

fn decode_b64(text: &str) -> Option<Vec<u8>> {
    fn val(ch: u8) -> Option<u8> {
        match ch {
            b'A'..=b'Z' => Some(ch - b'A'),
            b'a'..=b'z' => Some(ch - b'a' + 26),
            b'0'..=b'9' => Some(ch - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for &ch in bytes {
        if ch == b'=' {
            break;
        }
        buf = (buf << 6) | u32::from(val(ch)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

fn der_integers(data: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let mut i = 0;
    while i + 2 < data.len() {
        if data[i] == 0x02 {
            let (len, header) = der_len(&data[i + 1..]);
            let start = i + 1 + header;
            if start + len <= data.len() {
                found.push(data[start..start + len].to_vec());
                i = start + len;
                continue;
            }
        }
        i += 1;
    }
    found
}

fn der_len(data: &[u8]) -> (usize, usize) {
    if data.is_empty() {
        return (0, 0);
    }
    if data[0] & 0x80 == 0 {
        return (data[0] as usize, 1);
    }
    let count = (data[0] & 0x7f) as usize;
    let mut len = 0usize;
    for byte in data.iter().skip(1).take(count) {
        len = (len << 8) | *byte as usize;
    }
    (len, 1 + count)
}

fn world_readable(path: &Path, meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        let _ = path;
        use std::os::unix::fs::MetadataExt;
        meta.mode() & 0o004 != 0
    }
    #[cfg(windows)]
    {
        let _ = meta;
        windows_world_readable(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, meta);
        false
    }
}

/// On Windows, treat a key as exposed when Everyone or Users can read it.
#[cfg(windows)]
fn windows_world_readable(path: &Path) -> bool {
    let Ok(output) = std::process::Command::new("icacls").arg(path).output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    text.contains("everyone:") || text.contains("builtin\\users:")
}

fn contains(data: &[u8], needle: &[u8]) -> bool {
    data.windows(needle.len()).any(|window| window == needle)
}

#[cfg(test)]
mod key_tests {
    use super::*;

    /// A PKCS#8 private key whose algorithm identifier is the given OID content octets.
    fn pkcs8(algorithm: &[u8]) -> Vec<u8> {
        let mut der = vec![0x30, 0x50, 0x02, 0x01, 0x00, 0x30];
        der.push(u8::try_from(algorithm.len() + 2).unwrap());
        der.extend_from_slice(&[0x06, u8::try_from(algorithm.len()).unwrap()]);
        der.extend_from_slice(algorithm);
        der.extend_from_slice(&[0x04, 0x20]);
        der.extend(std::iter::repeat_n(0, 32));
        der
    }

    #[test]
    fn a_stored_post_quantum_key_is_named_by_its_family() {
        // The content octets of 2.16.840.1.101.3.4.3.<last>, which is nine bytes long.
        const NIST: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x00];
        let mut oid = NIST;
        // The last arc is 17 to 19 for ML-DSA and 20 to 31 for SLH-DSA.
        for (last, family, param) in [
            (0x11, "ML-DSA", "ML-DSA-44"),
            (0x13, "ML-DSA", "ML-DSA-87"),
            (0x14, "SLH-DSA", "SLH-DSA-SHA2-128s"),
            (0x1f, "SLH-DSA", "SLH-DSA-SHAKE-256f"),
        ] {
            oid[8] = last;
            let key = named_key(&pkcs8(&oid)).unwrap();
            assert_eq!((key.bits, key.kind, key.curve, key.param), (None, family, None, Some(param)));
        }
        // Any other arc is not one of the two schemes.
        oid[8] = 0x02;
        assert_eq!(named_key(&pkcs8(&oid)), None);
        let ed = named_key(&pkcs8(&[0x2b, 0x65, 0x70])).unwrap();
        assert_eq!((ed.bits, ed.kind, ed.curve, ed.param), (Some(256), "Ed25519", Some("ed25519"), None));
    }
}

#[allow(dead_code)]
fn _keep_path(_: PathBuf) {}


