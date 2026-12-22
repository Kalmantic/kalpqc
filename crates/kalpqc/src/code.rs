//! Heuristic search for weak or quantum-vulnerable crypto in source and config.
//! This is a text scan, not a full parser. An engineer should review each hit.

use crate::model::Asset;
use regex::Regex;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use walkdir::WalkDir;

const SKIP: &[&str] = &[".git", "node_modules", "target", "dist", "build", "samples"];
const SUFFIXES: &[&str] = &[
    "py", "java", "go", "js", "ts", "rb", "php", "cs", "c", "h", "cpp", "conf", "cfg", "ini",
    "yml", "yaml", "json", "xml", "properties", "env", "toml", "cnf",
    "ps1", "psm1", "sql", "tf", "config", "sh", "bash", "kt", "swift", "m", "mm", "cmake", "gradle",
];
/// Configuration files that have no suffix: a Caddyfile, and the vhost files of an nginx or
/// Apache installation on Debian and Ubuntu.
const NAMED_FILES: &[&str] = &["caddyfile"];
const NAMED_SUFFIX: &str = ".caddyfile";
const CONFIG_PARENTS: &[&str] = &["sites-enabled", "sites-available"];

/// Suffixes whose lines end with a ` #` comment, with a ` //` comment, or with a `-- ` comment.
const HASH_COMMENT: &[&str] = &["conf", "cfg", "ini", "cnf", "yml", "yaml", "toml", "tf", "py", "rb", "sh", "bash", "ps1", "psm1", "cmake"];
const SLASH_COMMENT: &[&str] = &["c", "h", "cpp", "go", "java", "js", "ts", "kt", "swift", "m", "mm", "cs", "gradle", "php"];

/// Identifier parts that say an algorithm is turned off, as in `SSL_OP_NO_SSLv3`.
const NEGATING_PARTS: &[&str] = &[
    "NO", "NOT", "WITHOUT", "DISABLED", "DISALLOWED", "DENIED", "REJECTED", "BLOCKED", "FORBIDDEN", "BLACKLIST", "BLOCKLIST",
];

/// Keys that list algorithms a system refuses, as in `jdk.tls.disabledAlgorithms=SSLv3, TLSv1`.
static REFUSING_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9_.-]*(?i:disabled|disallowed|denied|rejected|blocked|forbidden|excluded|blacklist|blocklist)[A-Za-z0-9_]*\s*[=:]\s*\S").expect("refusing key")
});

/// A token of a command line or of a cipher string that starts with `!` or `-`.
static LEADING_TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[!-][A-Za-z0-9_.+-]*").expect("leading token"));

/// A protocol version or a cipher that Apache and GnuTLS exclude with `-`, as in
/// `SSLProtocol all -SSLv3`. The match is case-sensitive: a lowercase `-tls1` is an option
/// of the openssl command that selects the version, not an exclusion.
static EXCLUDED_BY_DASH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^-SSLv|^-TLSv|^-VERS-|^-RC4|^-DES|^-3DES|^-MD[45]|^-SHA-?1|^-ECDSA").expect("excluded by dash")
});

/// An algorithm that a cipher string excludes with `!`, as in `HIGH:!aNULL:!MD5`.
static EXCLUDED_BY_BANG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^!SSLv|^!TLSv|^!VERS-|^!RC4|^!DES|^!3DES|^!MD[45]|^!SHA-?1|^!ECDSA").expect("excluded by bang")
});

/// ECDSA as one part of a cipher-suite name, such as `ECDHE-ECDSA-AES128-GCM-SHA256`.
static SUITE_ECDSA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:[A-Za-z0-9]+-|(?:ECDHE|ECDH)_)(ECDSA)").expect("suite ecdsa"));

struct Pattern {
    regex: Regex,
    label: &'static str,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(patterns);
static PINS: LazyLock<Vec<Regex>> = LazyLock::new(pin_patterns);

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
    let mut assets = Vec::new();
    for file in files {
        let display = if path.is_file() {
            spelling.to_string()
        } else {
            crate::identity::display_path(&file, path, spelling)
        };
        let display = crate::identity::apply_map(Path::new(&display), map).to_string_lossy().into_owned();
        let host = crate::identity::apply_map(&file, map);
        match scan_file(&file, &host, &display, &PATTERNS, &PINS) {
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

fn compile(pattern: &str, label: &'static str) -> Pattern {
    Pattern { regex: Regex::new(pattern).expect("code pattern"), label }
}

/// The patterns for an RSA key of a given size, in bits.
fn short_rsa(bits: &str) -> String {
    // The number ends at a non-digit or at the end of the line.
    let end = r"(?:[^0-9]|$)";
    format!(r#"(?i)RSA\.generate\(\s*{bits}{end}|RSAKeyGenParameterSpec\(\s*{bits}{end}|generate_private_key\(\s*\d+,\s*{bits}{end}|key_size\s*=\s*{bits}{end}|rsa_keygen_bits:?\s*{bits}{end}|(?:^|[^A-Za-z0-9])rsa:{bits}{end}|openssl\s+genrsa\b(?:[^\n]*\s)?{bits}{end}|(?:^|[^A-Za-z0-9])-keysize\s+{bits}{end}|\bssh-keygen\b[^\n]*\s-b\s+{bits}{end}"#)
}

// A name ends at a character that is not a letter or a digit, or at the end of the line.
const STOP: &str = r"(?:[^A-Za-z0-9]|$)";

fn patterns() -> Vec<Pattern> {
    vec![
        compile(
            &format!(r#"(?i)(?:^|[^A-Za-z0-9])MD[45]{STOP}|hashlib\.md5|MessageDigest\.getInstance\(\s*"MD[45]|MD5withRSA|MD5CryptoServiceProvider"#),
            "MD5",
        ),
        compile(
            &format!(r#"(?i)(?:^|[^A-Za-z0-9])SHA-?1{STOP}|hashlib\.sha1|MessageDigest\.getInstance\(\s*"SHA-?1|SHA1Managed|SHA1CryptoServiceProvider|SHA1Cng"#),
            "SHA-1",
        ),
        compile(
            &format!(r"(?i)(?:^|[^A-Za-z0-9])RC4{STOP}|(?:^|[^A-Za-z0-9])ARCFOUR(?:128|256)?{STOP}"),
            "RC4",
        ),
        compile(
            &format!(r"(?i)(?:^|[^A-Za-z0-9])(?:3DES|DESede|DES-EDE3|DES-CBC3|des-ede3?){STOP}"),
            "3DES",
        ),
        compile(
            &format!(r#"(?:^|[^A-Za-z0-9])DES{STOP}|Cipher\.getInstance\(\s*"DES"|(?i)des-(?:cbc|cfb|ofb|ede){STOP}"#),
            "DES",
        ),
        // `RSA/ECB/OAEP...` is a padding name. ECB is a block-cipher mode, as in `AES/ECB` or
        // `MODE_ECB`, or the word on its own.
        compile(&format!(r"(?i)AES/ECB|MODE_ECB|(?:^|[^A-Za-z0-9/])ECB{STOP}"), "ECB"),
        compile(
            // TLS 1.0 and 1.1 and SSL 2 and 3 in the common spellings: `TLSv1`, `TLSv1.1`,
            // `TLSv1_0`, `tls1.0`, `TLS11`, `VersionTLS10`, `SSLv3`, and the .NET enum values.
            // A version followed by `.2`, `.3`, `_2`, or `_3` is not one of them.
            concat!(
                r"(?i)(?:^|[^A-Za-z0-9])TLS[\s_.-]?v?1[._][01](?:[^0-9]|$)",
                r"|(?i)(?:^|[^A-Za-z0-9])TLS[\s_.-]?v?1(?:[^0-9A-Za-z_.]|$)",
                r"|(?i)(?:^|[^A-Za-z0-9])TLS1[01](?:[^0-9A-Za-z]|$)",
                r"|(?i)SSL[\s_.-]?v[23](?:[^0-9]|$)",
                r"|(?i)SSL[\s_.-]?[23](?:[^0-9A-Za-z_]|$)",
                r"|(?i)VersionTLS1[01](?:[^0-9]|$)|(?i)VersionSSL30(?:[^0-9]|$)",
                r"|(?i)PROTOCOL_SSLv[23]|(?i)PROTOCOL_TLSv1(?:_1)?(?:[^0-9]|$)|(?i)TLSv1(?:_1)?_method",
                r"|(?-i:(?:SslProtocols|SecurityProtocolType)\.(?:Tls|Tls11|Ssl3)(?:[^A-Za-z0-9]|$))",
                r"|(?-i:\bTls11(?:[^A-Za-z0-9]|$))|(?-i:\bSsl3(?:[^A-Za-z0-9]|$))|(?-i:::Tls(?:[^A-Za-z0-9]|$))",
            ),
            "legacy-TLS",
        ),
        compile(&short_rsa("512"), "RSA-512"),
        compile(&short_rsa("1024"), "RSA-1024"),
        compile(r#"(?i)SHA1withRSA|xmldsig#rsa-sha1"#, "SHA1-RSA"),
        compile(
            concat!(
                r#"(?i)KeyPairGenerator\.getInstance\(\s*"RSA"|KeyFactory\.getInstance\(\s*"RSA"|RSA_PKCS1_|RSA/ECB|RSA-OAEP|rsa-oaep|rsa-1_5|xmldsig-more#rsa-|withRSA"#,
                r"|\bR[SP](?:256|384|512)\b|RSACryptoServiceProvider|RSA\.Create\(\)",
                r##"|"crypto/rsa"|rsa\.generate_private_key|rsa\.GenerateKey|\brsa\.[a-z_]|generateKeyPair\(\s*['"]rsa['"]|openssl\s+genrsa\b|openssl\s+rsa\b"##,
                r"|\bssh-keygen\b[^\n]*\s-t\s+rsa(?:[^A-Za-z]|$)",
            ),
            "RSA",
        ),
        compile(
            concat!(
                r#"(?i)(?:^|[^A-Za-z0-9])ECDSA|withECDSA|EC\.generate|EC\.keyFromPrivate|EC\.Curve|KeyPairGenerator\.getInstance\(\s*"EC""#,
                r#"|createECDSA|createECDH\(|generateKeyPair\(\s*['"]ec['"]|elliptic\.|secp256k1|ecparam|\bES(?:256|384|512)\b"#,
            ),
            "ECDSA",
        ),
    ]
}

fn pin_patterns() -> Vec<Regex> {
    vec![Regex::new(r"(?i)pin-sha256|PublicKeyPin|CertificatePinner|ssl[_-]?pinning|NSPinnedDomains").expect("pin")]
}

/// Whether a walk reads this file: by suffix, by name, or by the directory it is in.
fn is_scanned(path: &Path) -> bool {
    let suffix = path.extension().and_then(|ext| ext.to_str()).unwrap_or("").to_lowercase();
    if SUFFIXES.contains(&suffix.as_str()) {
        return true;
    }
    let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("").to_lowercase();
    if NAMED_FILES.contains(&name.as_str()) || name.ends_with(NAMED_SUFFIX) {
        return true;
    }
    in_config_dir(path)
}

/// Where a comment starts at the end of a line, for the comment marker of the file's language.
fn comment_start(line: &str, marker: &str) -> Option<usize> {
    line.match_indices(marker)
        .find(|(at, _)| *at == 0 || line[..*at].ends_with(char::is_whitespace))
        .map(|(at, _)| at)
}

/// The part of a line for the patterns to read, or None when the line says nothing.
///
/// The comment at the end of the line is cut. Tokens that exclude an algorithm are blanked, so
/// that `!MD5` and `-SSLv3` are not read as uses. A line whose key lists algorithms a system
/// refuses, such as `jdk.tls.disabledAlgorithms`, reads as nothing.
fn readable(line: &str, suffix: &str, hash_comment: bool) -> Option<String> {
    let line = if hash_comment {
        comment_start(line, "#").map(|at| &line[..at]).unwrap_or(line)
    } else if SLASH_COMMENT.contains(&suffix) {
        comment_start(line, "//").map(|at| &line[..at]).unwrap_or(line)
    } else if suffix == "sql" {
        comment_start(line, "-- ").map(|at| &line[..at]).unwrap_or(line)
    } else {
        line
    };
    if REFUSING_KEY.is_match(line) {
        return None;
    }
    let mut chars: Vec<char> = line.chars().collect();
    blank_negating_identifiers(&mut chars, line);
    // A cipher-string token that starts with `-` at the start of a token, or with `!`, excludes
    // an algorithm, and that algorithm is blanked. A dash inside a suite name, as in
    // `EXP-RC4-MD5`, joins parts of a name. A `!` before a call, as in `!rsa.VerifyPKCS1v15(...)`,
    // negates a result and is kept.
    for found in LEADING_TOKEN.find_iter(line) {
        let token = found.as_str();
        let starts_token = found.start() == 0 || line[..found.start()].ends_with([' ', '\t', ':', '=', ',', '"', '\'', '(', '[']);
        let after = line[found.end()..].chars().next();
        let excluded = if token.starts_with('-') {
            starts_token && EXCLUDED_BY_DASH.is_match(token)
        } else {
            after != Some('(') && EXCLUDED_BY_BANG.is_match(token)
        };
        if excluded {
            let start = line[..found.start()].chars().count();
            blank(&mut chars, start, start + token.chars().count());
        }
    }
    for captures in SUITE_ECDSA.captures_iter(line) {
        let Some(found) = captures.get(1) else { continue };
        let start = line[..found.start()].chars().count();
        blank(&mut chars, start, start + 5);
    }
    let visible: String = chars.into_iter().collect();
    (!visible.trim().is_empty()).then_some(visible)
}

/// Blank an identifier such as `SSL_OP_NO_SSLv3` or `RC4_DISABLED`, which names an algorithm
/// only to turn it off.
fn blank_negating_identifiers(chars: &mut [char], line: &str) {
    let bytes = line.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if !(bytes[at] as char).is_ascii_alphanumeric() && bytes[at] != b'_' {
            at += 1;
            continue;
        }
        let start = at;
        while at < bytes.len() && ((bytes[at] as char).is_ascii_alphanumeric() || bytes[at] == b'_') {
            at += 1;
        }
        let identifier = &line[start..at];
        if identifier.split('_').any(|part| NEGATING_PARTS.contains(&part)) {
            let offset = line[..start].chars().count();
            let length = identifier.chars().count();
            blank(chars, offset, offset + length);
        }
    }
}

fn blank(chars: &mut [char], start: usize, end: usize) {
    for slot in chars.iter_mut().take(end).skip(start) {
        *slot = ' ';
    }
}

fn walk(root: &Path) -> Result<(Vec<PathBuf>, Vec<String>), String> {
    let mut found = Vec::new();
    let mut errors = Vec::new();
    for entry in WalkDir::new(root).into_iter().filter_entry(|entry| {
        let name = entry.file_name().to_string_lossy();
        !SKIP.iter().any(|skip| name == *skip)
    }) {
        match entry {
            Ok(entry) if crate::files::is_regular_file(&entry) => {
                if is_scanned(entry.path()) {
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
    let suffix = path.extension().and_then(|ext| ext.to_str()).unwrap_or("").to_lowercase();
    let hash_comment = HASH_COMMENT.contains(&suffix.as_str()) || is_named(path) || in_config_dir(path);
    let mut assets = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') || stripped.starts_with("//") {
            continue;
        }
        let line_no = index + 1;
        let Some(visible) = readable(stripped, &suffix, hash_comment) else { continue };
        if let Some(found) = patterns.iter().find(|pattern| pattern.regex.is_match(&visible)) {
            assets.push(code_asset(host, spelling, line_no, found.label, stripped, false));
            continue;
        }
        if pins.iter().any(|pin| pin.is_match(line)) {
            assets.push(code_asset(host, spelling, line_no, "certificate-pin", stripped, true));
        }
    }
    Ok(assets)
}

fn is_named(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("").to_lowercase();
    NAMED_FILES.contains(&name.as_str()) || name.ends_with(NAMED_SUFFIX)
}

fn in_config_dir(path: &Path) -> bool {
    let parent = path.parent().and_then(|dir| dir.file_name()).and_then(|name| name.to_str()).unwrap_or("").to_lowercase();
    CONFIG_PARENTS.contains(&parent.as_str())
}

/// The label a line gets, or None when it names no algorithm. One label per line, the first
/// pattern that matches. `suffix` is the file suffix and decides the comment marker.
#[cfg(test)]
fn label(line: &str, suffix: &str) -> Option<&'static str> {
    let stripped = line.trim();
    if stripped.is_empty() || stripped.starts_with('#') || stripped.starts_with("//") {
        return None;
    }
    let hash_comment = HASH_COMMENT.contains(&suffix) || suffix.is_empty();
    let visible = readable(stripped, suffix, hash_comment)?;
    PATTERNS.iter().find(|pattern| pattern.regex.is_match(&visible)).map(|pattern| pattern.label)
}

fn code_asset(path: &Path, spelling: &str, line_no: usize, label: &str, snippet: &str, pinned: bool) -> Asset {
    let display = spelling.to_string();
    // Identity uses the canonical path. Display keeps the operator spelling.
    let asset_id = crate::identity::code_id(path, line_no, label, pinned);
    let mut asset = Asset::new(asset_id, "code", format!("{display}:{line_no}"));
    let weak = matches!(label, "MD5" | "SHA-1" | "RC4" | "3DES" | "DES" | "ECB" | "legacy-TLS" | "RSA-512" | "RSA-1024" | "SHA1-RSA");
    let quantum = matches!(label, "RSA" | "RSA-512" | "RSA-1024" | "ECDSA" | "SHA1-RSA");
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

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "conf";

    fn labelled(line: &str) -> Option<&'static str> {
        label(line, CONF)
    }

    #[test]
    fn excluded_cipher_tokens_are_not_uses() {
        for line in [
            "ssl_ciphers HIGH:!aNULL:!MD5;",
            "ssl_ciphers HIGH:!aNULL:!3DES;",
            "SSLCipherSuite HIGH:MEDIUM:!SSLv2:!RC4:!MD5",
            "SSLCipherSuite HIGH:MEDIUM:-3DES:-aNULL",
            "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;",
        ] {
            assert_eq!(labelled(line), None, "{line}");
        }
    }

    #[test]
    fn a_curve_list_does_not_name_a_signature_algorithm() {
        for line in [
            "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
            "curves X25519MLKEM768:X25519:secp256r1",
            "curves x25519mlkem768 x25519",
            "ssl_certificate_key /etc/nginx/certs/app.key;",
        ] {
            assert_eq!(labelled(line), None, "{line}");
        }
    }

    #[test]
    fn legacy_tls_is_found_in_every_common_spelling() {
        for line in [
            "ssl_protocols TLSv1 SSLv3;",
            "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;",
            "ssl-min-ver TLSv1.0",
            "ssl-min-ver TLSv1.1",
            "ssl-min-ver TLSv1",
            "bind :443 ssl crt site.pem force-tlsv1.1",
            "tls_minimum_protocol_version: TLSv1_0",
            "tls_minimum_protocol_version: TLSv1_1",
            "protocols tls1.0 tls1.2",
            "MinProtocol = TLSv1",
            "SSLContext.getInstance(\"SSLv3\")",
            "SSLContext.getInstance(\"TLSv1.1\")",
            "SecurityProtocolType.Tls11",
            "[Net.SecurityProtocolType]::Tls",
            "MinVersion: tls.VersionTLS10",
            "secureProtocol: \"TLSv1_method\"",
            "min_version: TLS10",
        ] {
            assert_eq!(labelled(line), Some("legacy-TLS"), "{line}");
        }
    }

    #[test]
    fn current_tls_is_not_flagged() {
        for line in [
            "ssl_protocols TLSv1.2 TLSv1.3;",
            "ssl-min-ver TLSv1.2",
            "tls_minimum_protocol_version: TLSv1_2",
            "protocols tls1.2 tls1.3",
            "MinProtocol = TLSv1.2",
            "SSLContext.getInstance(\"TLSv1.2\")",
            "SecurityProtocolType.Tls12",
            "[Net.SecurityProtocolType]::Tls12",
            "MinVersion: tls.VersionTLS12",
            "SSLProtocol             all",
            "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1",
            "ssl_protocols TLSv1.2 TLSv1.3;  # TLSv1 and TLSv1.1 removed in 2023",
            "secureOptions: constants.SSL_OP_NO_SSLv3",
        ] {
            assert_eq!(labelled(line), None, "{line}");
        }
    }

    #[test]
    fn a_disabled_list_is_not_a_use() {
        for line in [
            "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RC4, DES, MD5withRSA",
            "disabled_ciphers: [\"3DES\", \"RC4\"]",
            "NO_RC4 = true",
            "RC4_DISABLED = 1",
        ] {
            assert_eq!(labelled(line), None, "{line}");
        }
    }

    #[test]
    fn iana_suite_names_are_found() {
        assert_eq!(labelled("- TLS_RSA_WITH_RC4_128_SHA"), Some("RC4"));
        assert_eq!(labelled("cipher_suites: TLS_RSA_WITH_3DES_EDE_CBC_SHA"), Some("3DES"));
        assert_eq!(labelled("cipher_suites: TLS_RSA_WITH_DES_CBC_SHA"), Some("DES"));
        assert_eq!(labelled("ciphers: ECDHE-RC4-SHA"), Some("RC4"));
        assert_eq!(labelled("ciphers: EXP-RC4-SHA"), Some("RC4"));
        // The first pattern that matches names the line, and MD5 comes first.
        assert_eq!(labelled("ciphers: EXP-RC4-MD5"), Some("MD5"));
        assert_eq!(labelled("ciphers: PSK-3DES-EDE-CBC-SHA"), Some("3DES"));
        assert_eq!(labelled("ciphers: DES-CBC3-SHA"), Some("3DES"));
    }

    #[test]
    fn short_rsa_keys_are_found() {
        for line in [
            "openssl genrsa -out key.pem 1024",
            "openssl genrsa -out key.pem 512",
            "RSA.generate(1024)",
            "RSA.generate(512)",
            "key_size=1024",
            "keytool -genkey -keyalg RSA -keysize 1024",
            "keytool -genkey -keyalg RSA -keysize 512",
            "rsa_keygen_bits:1024",
            "generate_private_key(65537, 1024, backend)",
            "ssh-keygen -t rsa -b 1024",
        ] {
            let expected = if line.contains("512") { "RSA-512" } else { "RSA-1024" };
            assert_eq!(labelled(line), Some(expected), "{line}");
        }
    }

    #[test]
    fn rsa_and_ec_uses_in_source_are_found() {
        for line in [
            "KeyPairGenerator.getInstance(\"RSA\");",
            "import \"crypto/rsa\"",
            "rsa.GenerateKey(rand.Reader, 2048)",
            "generateKeyPair('rsa', { modulusLength: 2048 })",
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
            "KeyFactory.getInstance(\"RSA\")",
            "\"alg\": \"RS256\"",
            "openssl genrsa -out key.pem 2048",
            "ssh-keygen -t rsa -b 4096",
            "Signature.getInstance(\"SHA256withRSA\")",
        ] {
            assert_eq!(labelled(line), Some("RSA"), "{line}");
        }
        for line in [
            "KeyPairGenerator.getInstance(\"EC\");",
            "Signature.getInstance(\"SHA256withECDSA\")",
            "ec.generate_private_key(SECP256R1())",
            "generateKeyPair('ec', { namedCurve: 'P-256' })",
            "\"alg\": \"ES256\"",
            "createECDH('secp256k1')",
        ] {
            assert_eq!(labelled(line), Some("ECDSA"), "{line}");
        }
    }

    #[test]
    fn hashes_are_found_in_their_library_spellings() {
        for line in ["MessageDigest.getInstance(\"MD5\");", "MD5withRSA", "new MD5CryptoServiceProvider()", "hashlib.md4()", "MD4_Init(&ctx)"] {
            assert_eq!(labelled(line), Some("MD5"), "{line}");
        }
        for line in ["MessageDigest.getInstance(\"SHA-1\");", "SHA1Managed.Create()", "new SHA1CryptoServiceProvider()"] {
            assert_eq!(labelled(line), Some("SHA-1"), "{line}");
        }
        assert_eq!(labelled("SHA1withRSA"), Some("SHA1-RSA"));
    }

    #[test]
    fn an_ordinary_word_is_not_an_algorithm() {
        for line in [
            "description: Clé des fournisseurs autorisés",
            "md5sum release.tar.gz",
            "sha1sum release.tar.gz",
            "ssl_certificate /etc/nginx/certs/app.crt;",
            "server_name www.example.com;",
            "AES256-GCM-SHA384",
            "ML-DSA-65",
        ] {
            assert_eq!(labelled(line), None, "{line}");
        }
    }

    #[test]
    fn the_comment_marker_follows_the_file() {
        assert_eq!(label("Cipher.getInstance(\"DES\"); // DES-CBC3 is off", "java"), Some("DES"));
        assert_eq!(label("x = md5(data)  # MD5 is legacy", "py"), Some("MD5"));
        assert_eq!(label("SELECT md5(password) FROM users -- md5 is weak", "sql"), Some("MD5"));
        assert_eq!(label("SELECT md5(password) FROM users", "sql"), Some("MD5"));
    }

    #[test]
    fn a_vhost_file_with_no_suffix_reads_hash_comments() {
        assert_eq!(label("ssl_protocols TLSv1.2 TLSv1.3;  # TLSv1 and TLSv1.1 were removed", ""), None);
    }

    #[test]
    fn command_options_are_not_exclusions() {
        // A `-` that introduces an option selects, it does not exclude.
        for line in [
            "java -Djdk.tls.client.protocols=SSLv3",
            "openssl s_client -tls1 example.com",
            "openssl s_client -ssl3 example.com",
            "curl --tlsv1.0 https://example.com",
        ] {
            assert_eq!(labelled(line), Some("legacy-TLS"), "{line}");
        }
        // `!rsa.VerifyPKCS1v15(...)` negates a result. RSA is still used on the line.
        assert_eq!(label("if !rsa.VerifyPKCS1v15(key, hash, sig) {", "go"), Some("RSA"));
    }

    #[test]
    fn files_with_no_suffix_are_read_when_they_are_configuration() {
        assert!(is_scanned(Path::new("/etc/caddy/Caddyfile")));
        assert!(is_scanned(Path::new("/etc/caddy/prod.Caddyfile")));
        assert!(is_scanned(Path::new("/etc/nginx/sites-enabled/site")));
        assert!(is_scanned(Path::new("/etc/nginx/sites-available/default")));
        assert!(is_scanned(Path::new("/srv/app/web.config")));
        assert!(is_scanned(Path::new("/infra/main.tf")));
        assert!(is_scanned(Path::new("/db/schema.sql")));
        assert!(!is_scanned(Path::new("/etc/hosts")));
        assert!(!is_scanned(Path::new("/home/me/notes")));
        assert!(!is_scanned(Path::new("/etc/ssl/certs/site.pem")));
    }
}
