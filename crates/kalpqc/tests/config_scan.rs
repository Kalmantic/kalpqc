//! The config scan: lines of nginx, HAProxy, Caddy, and Envoy configuration that name a weak
//! algorithm are found, and lines that exclude one, or name a curve, or name a current
//! version, are not reported. The fixture tree is in `tests/fixtures/config-scan/`.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kalpqc")
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(name)
}

fn scan(path: &Path, out: &Path) -> Value {
    let scan = Command::new(bin()).args([
        "scan", "--path", path.to_str().unwrap(), "--no-dns", "--no-monitor", "--out", out.to_str().unwrap(),
    ]).output().unwrap();
    assert!(scan.status.success(), "{}", String::from_utf8_lossy(&scan.stderr));
    serde_json::from_str(&std::fs::read_to_string(out.join("report.json")).unwrap()).unwrap()
}

/// Every code asset as (path, line, label).
fn hits(report: &Value) -> Vec<(String, i64, String)> {
    let mut rows: Vec<(String, i64, String)> = report["assets"].as_array().unwrap().iter()
        .filter(|asset| asset["kind"] == "code")
        .map(|asset| (
            asset["facts"]["code.path"].as_str().unwrap().to_string(),
            asset["facts"]["code.line"].as_i64().unwrap(),
            asset["facts"]["code.algorithm"].as_str().unwrap().to_string(),
        ))
        .collect();
    rows.sort();
    rows
}

/// The failed check ids on the code assets whose path holds `file_part`.
fn failed_checks(report: &Value, file_part: &str) -> Vec<String> {
    let mut rows: Vec<String> = report["results"].as_array().unwrap().iter()
        .filter(|row| row["status"] == "failed" && row["asset_id"].as_str().is_some_and(|id| id.starts_with("code:") && id.contains(file_part)))
        .filter_map(|row| row["check_id"].as_str())
        .map(str::to_string)
        .collect();
    rows.sort();
    rows
}

const EXPECTED: &[(&str, i64, &str)] = &[
    ("caddy/Caddyfile", 4, "legacy-TLS"),
    ("db/schema.sql", 3, "MD5"),
    ("envoy/envoy.yaml", 8, "legacy-TLS"),
    ("envoy/envoy.yaml", 10, "RC4"),
    ("haproxy/haproxy.cfg", 3, "legacy-TLS"),
    ("haproxy/haproxy.cfg", 4, "RC4"),
    ("nginx/nginx.conf", 6, "SHA-1"),
    ("nginx/nginx.conf", 8, "legacy-TLS"),
];

#[test]
fn the_proxy_fixture_tree_yields_exactly_the_planted_hits() {
    let dir = tempfile::tempdir().unwrap();
    let root = fixture("config-scan");
    let report = scan(&root, &dir.path().join("out"));
    let prefix = format!("{}/", root.to_str().unwrap());
    let found: Vec<(String, i64, String)> = hits(&report).into_iter()
        .map(|(path, line, label)| (path.strip_prefix(&prefix).unwrap().to_string(), line, label))
        .collect();
    assert_eq!(found, EXPECTED.iter().map(|(path, line, label)| (path.to_string(), *line, label.to_string())).collect::<Vec<_>>());
    assert!(report["scan_errors"].as_array().unwrap().is_empty());

    // Every hit is a broken algorithm in use today, and only the nginx file name is not one
    // that the other checks repeat on a certificate.
    for (path, _, label) in found {
        let asset = report["assets"].as_array().unwrap().iter()
            .find(|asset| asset["facts"]["code.path"] == format!("{prefix}{path}") && asset["facts"]["code.algorithm"] == label)
            .unwrap();
        assert_eq!(asset["facts"]["code.weak_today"], true, "{path}");
        assert_eq!(asset["facts"]["code.quantum_vulnerable"], false, "{path}");
    }
}

#[test]
fn excluded_curves_and_current_versions_leave_no_code_asset() {
    let dir = tempfile::tempdir().unwrap();
    let report = scan(&fixture("config-scan"), &dir.path().join("out"));
    let snippets: Vec<&str> = report["assets"].as_array().unwrap().iter()
        .filter(|asset| asset["kind"] == "code")
        .filter_map(|asset| asset["facts"]["code.snippet"].as_str())
        .collect();
    for clean in [
        "ssl_ciphers HIGH:!aNULL:!MD5;",
        "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
        "ssl_protocols TLSv1.2 TLSv1.3;  # TLSv1 and TLSv1.1 were removed in 2023",
        "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;",
        "curves X25519MLKEM768:X25519:secp256r1",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RC4, DES, MD5withRSA",
        "tls /etc/caddy/certs/site.pem",
    ] {
        assert!(!snippets.iter().any(|snippet| snippet.contains(clean)), "{clean} was reported");
    }
    // So KQ-CODE-001 fails on exactly the planted hits, and KQ-CODE-002 on none of them.
    let weak: Vec<&Value> = report["results"].as_array().unwrap().iter()
        .filter(|row| row["status"] == "failed" && row["check_id"] == "KQ-CODE-001" && row["asset_id"].as_str().is_some_and(|id| id.starts_with("code:")))
        .collect();
    assert_eq!(weak.len(), EXPECTED.len());
    assert!(report["results"].as_array().unwrap().iter().all(|row| !(row["check_id"] == "KQ-CODE-002" && row["status"] == "failed")));
}

#[cfg(unix)]
#[test]
fn a_linked_vhost_and_a_caddyfile_are_read_by_a_walk() {
    let dir = tempfile::tempdir().unwrap();
    // The output goes beside the tree, so that the second scan does not read its own report.
    let tree = dir.path().join("tree");
    let available = tree.join("sites-available");
    let enabled = tree.join("sites-enabled");
    std::fs::create_dir_all(&available).unwrap();
    std::fs::create_dir_all(&enabled).unwrap();
    std::fs::write(available.join("site"), "server {\n    ssl_protocols TLSv1.1;\n}\n").unwrap();
    std::os::unix::fs::symlink("../sites-available/site", enabled.join("site")).unwrap();
    std::fs::write(tree.join("Caddyfile"), "example.com {\n\tprotocols tls1.1 tls1.3\n}\n").unwrap();
    // A file with no suffix outside a configuration directory is not read.
    std::fs::write(tree.join("notes"), "use md5 for the cache key\n").unwrap();

    // The Debian layout: the enabled directory holds links, and only it is scanned.
    let report = scan(&enabled, &dir.path().join("out-enabled"));
    let found = hits(&report);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, enabled.join("site").to_str().unwrap().to_string());
    assert_eq!(found[0].1, 2);
    assert_eq!(found[0].2, "legacy-TLS");
    let asset = &report["assets"].as_array().unwrap()[0];
    // The id is the target of the link, fully resolved.
    let target = std::fs::canonicalize(available.join("site")).unwrap();
    assert_eq!(asset["asset_id"], format!("code:{}:2:legacy-TLS", target.to_str().unwrap()));

    // The whole tree gives one asset for the file, under the link or under its target, never two.
    let report = scan(&tree, &dir.path().join("out"));
    let found = hits(&report);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found.iter().any(|(path, line, label)| path.ends_with("Caddyfile") && *line == 2 && label == "legacy-TLS"));
    assert!(found.iter().any(|(path, line, label)| path.ends_with("/site") && *line == 2 && label == "legacy-TLS"));
    assert!(!found.iter().any(|(path, _, _)| path.ends_with("notes")));
}

#[cfg(unix)]
#[test]
fn a_linked_certificate_file_is_read_by_a_walk() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    std::fs::create_dir_all(&certs).unwrap();
    // The target is outside the scanned directory, as `/etc/ssl/certs/` links into a store.
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::copy(fixture("crypto/trust/site.crt"), store.join("site.crt")).unwrap();
    symlink("../store/site.crt", certs.join("linked.pem")).unwrap();

    let report = scan(&certs, &dir.path().join("out"));
    let files: Vec<&Value> = report["assets"].as_array().unwrap().iter().filter(|asset| asset["kind"] == "file").collect();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["name"], certs.join("linked.pem").to_str().unwrap().to_string());
    let target = std::fs::canonicalize(store.join("site.crt")).unwrap();
    assert_eq!(files[0]["asset_id"], format!("file:{}", target.to_str().unwrap()));
    assert_eq!(files[0]["facts"]["file.kind"], "certificate");
    assert!(files[0]["facts"]["cert.subject"].as_str().unwrap().contains("site.internal.test"));
    assert_eq!(failed_checks(&report, "linked.pem"), Vec::<String>::new());
}

#[test]
fn a_file_named_on_the_command_line_is_read_whatever_its_name() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("deploy-notes"), "openssl genrsa -out key.pem 1024\n").unwrap();
    let report = scan(&dir.path().join("deploy-notes"), &dir.path().join("out"));
    assert_eq!(hits(&report), vec![(dir.path().join("deploy-notes").to_str().unwrap().to_string(), 1, "RSA-1024".to_string())]);
    // The dated deprecation of RSA applies to a stored key as much as to a generated one.
    assert_eq!(
        failed_checks(&report, "deploy-notes"),
        vec!["KQ-AGI-001", "KQ-CODE-001", "KQ-CODE-002", "KQ-DL-nist-ir8547-deprecate", "KQ-DL-nist-ir8547-disallow"]
    );
}
