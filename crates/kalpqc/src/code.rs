//! Heuristic search for weak or quantum-vulnerable crypto in source and config.
//! This is a text scan, not a full parser. An engineer should review each hit.

use crate::model::Asset;
use regex::Regex;
use serde_json::json;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const SKIP: &[&str] = &[".git", "node_modules", "target", "dist", "build", "samples"];
const SUFFIXES: &[&str] = &[
    "py", "java", "go", "js", "ts", "rb", "php", "cs", "c", "h", "cpp", "conf", "cfg", "ini",
    "yml", "yaml", "json", "xml", "properties", "env", "toml", "cnf",
];

struct Pattern {
    regex: Regex,
    label: &'static str,
}

/// Walk a directory, or scan one file, and return one asset per matching line.
pub fn collect_code(root: &str) -> Result<(Vec<Asset>, Vec<String>), String> {
    collect_code_as(root, root)
}

/// Scan `open` and keep `spelling` as the display and catalogue name.
pub fn collect_code_as(open: &str, spelling: &str) -> Result<(Vec<Asset>, Vec<String>), String> {
    collect_code_mapped(open, spelling, &[])
}

/// Scan `open` and record the host spelling after a sandbox path map is applied.
pub fn collect_code_mapped(open: &str, spelling: &str, map: &[(String, String)]) -> Result<(Vec<Asset>, Vec<String>), String> {
    let path = Path::new(open);
    if !path.exists() {
        return Err(format!("scan root does not exist: {spelling}"));
    }
    let (files, mut warnings) = if path.is_file() {
        (vec![path.to_path_buf()], Vec::new())
    } else {
        walk(path)?
    };
    let patterns = patterns();
    let pins = pin_patterns();
    let mut assets = Vec::new();
    for file in files {
        let display = if path.is_file() {
            spelling.to_string()
        } else {
            crate::identity::display_path(&file, path, spelling)
        };
        let display = crate::identity::apply_map(Path::new(&display), map).to_string_lossy().into_owned();
        let host = crate::identity::apply_map(&file, map);
        match scan_file(&file, &host, &display, &patterns, &pins) {
            Ok(found) => assets.extend(found),
            Err(error) => {
                // An explicit unreadable source file fails the scan. A walk records the error.
                if path.is_file() {
                    return Err(error);
                }
                warnings.push(error);
            }
        }
    }
    Ok((assets, warnings))
}

fn patterns() -> Vec<Pattern> {
    let rows = [
        (r#"(?i)\bMD5\b|hashlib\.md5|MessageDigest\.getInstance\(\s*"MD5""#, "MD5"),
        (r#"(?i)\bSHA-?1\b|hashlib\.sha1|MessageDigest\.getInstance\(\s*"SHA-?1""#, "SHA-1"),
        (r"(?i)\bRC4\b|\bARCFOUR\b", "RC4"),
        (r"(?i)\bDES-CBC3\b|\b3DES\b|DESede", "3DES"),
        (r#"(?i)(?:^|[^3])\bDES\b|Cipher\.getInstance\(\s*"DES"#, "DES"),
        (r"(?i)AES/ECB|MODE_ECB|\bECB\b", "ECB"),
        (r"(?i)TLSv1\.0|TLSv1_0|PROTOCOL_TLSv1\b|sslv3|SSLv3", "legacy-TLS"),
        (r"(?i)RSA\.generate\(\s*1024|key_size\s*=\s*1024|RSAKeyGenParameterSpec\(\s*1024", "RSA-1024"),
        (r#"(?i)KeyPairGenerator\.getInstance\(\s*"RSA"|rsa\.generate_private_key|RSA/ECB"#, "RSA"),
        (r#"(?i)SHA1withRSA|Signature\.getInstance\(\s*"SHA1"#, "SHA1-RSA"),
        (r#"(?i)EC\.generate|secp256r1|prime256v1|ECDSA|KeyPairGenerator\.getInstance\(\s*"EC""#, "ECDSA"),
    ];
    rows.iter()
        .map(|(pattern, label)| Pattern { regex: Regex::new(pattern).expect("code pattern"), label })
        .collect()
}

fn pin_patterns() -> Vec<Regex> {
    vec![Regex::new(r"(?i)pin-sha256|PublicKeyPin|CertificatePinner|ssl[_-]?pinning|NSPinnedDomains").expect("pin")]
}

fn walk(root: &Path) -> Result<(Vec<PathBuf>, Vec<String>), String> {
    let mut found = Vec::new();
    let mut errors = Vec::new();
    for entry in WalkDir::new(root).into_iter().filter_entry(|entry| {
        let name = entry.file_name().to_string_lossy();
        !SKIP.iter().any(|skip| name == *skip)
    }) {
        match entry {
            Ok(entry) if entry.file_type().is_file() => {
                let suffix = entry.path().extension().and_then(|ext| ext.to_str()).unwrap_or("").to_lowercase();
                if SUFFIXES.contains(&suffix.as_str()) {
                    found.push(entry.path().to_path_buf());
                }
            }
            Ok(_) => {}
            Err(error) => errors.push(error.to_string()),
        }
    }
    if found.is_empty() && !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok((found, errors))
}

fn scan_file(path: &Path, host: &Path, spelling: &str, patterns: &[Pattern], pins: &[Regex]) -> Result<Vec<Asset>, String> {
    let meta = path.metadata().map_err(|err| format!("cannot read {spelling}: {err}"))?;
    if meta.len() > 1_000_000 {
        return Ok(Vec::new());
    }
    // Read bytes. A certificate or key named on the command line is not source text.
    let data = std::fs::read(path).map_err(|err| format!("cannot read {spelling}: {err}"))?;
    let Ok(text) = std::str::from_utf8(&data) else {
        // Binary files are not code. Skipping them keeps a DER scan from failing as UTF-8.
        return Ok(Vec::new());
    };
    let mut assets = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') || stripped.starts_with("//") {
            continue;
        }
        let line_no = index + 1;
        let mut matched = false;
        for pattern in patterns {
            if pattern.regex.is_match(line) {
                assets.push(code_asset(host, spelling, line_no, pattern.label, stripped, false));
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        if pins.iter().any(|pin| pin.is_match(line)) {
            assets.push(code_asset(host, spelling, line_no, "certificate-pin", stripped, true));
        }
    }
    Ok(assets)
}

fn code_asset(path: &Path, spelling: &str, line_no: usize, label: &str, snippet: &str, pinned: bool) -> Asset {
    let display = spelling.to_string();
    // Identity uses the canonical path. Display keeps the operator spelling.
    let asset_id = crate::identity::code_id(path, line_no, label, pinned);
    let mut asset = Asset::new(asset_id, "code", format!("{display}:{line_no}"));
    let weak = matches!(label, "MD5" | "SHA-1" | "RC4" | "3DES" | "DES" | "ECB" | "legacy-TLS" | "RSA-1024" | "SHA1-RSA");
    let quantum = matches!(label, "RSA" | "RSA-1024" | "ECDSA" | "SHA1-RSA");
    asset.set("code.path", display);
    asset.set("code.line", line_no as i64);
    asset.set("code.algorithm", label);
    asset.set("code.snippet", snippet.chars().take(180).collect::<String>());
    asset.set("code.weak_today", weak);
    asset.set("code.quantum_vulnerable", quantum);
    // The algorithm name is written in source, so a later change needs a code edit.
    asset.set("code.hardcoded_algorithm", !pinned);
    asset.set("code.pinned_cert", pinned);
    let _ = json!(null);
    asset
}
