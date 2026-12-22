//! Compare a Rust scan of the local samples with the committed golden fixtures.
//! The fixtures are plain data. Tests do not need the previous implementation.

use kalpqc::engine::{run_scan, ScanOptions};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn sample_failures_match_golden() {
    let root = repo_root();
    // Copy fixtures so the golden comparison does not depend on the checkout umask.
    let dir = tempfile::tempdir().unwrap();
    let sample = dir.path().join("samples/local");
    copy_dir(&root.join("samples/local"), &sample);
    set_key_modes(&sample);
    let report = run_scan(&[], &ScanOptions {
        profile: "bank-baseline".into(),
        paths: vec![sample.to_string_lossy().into_owned()],
        timeout: 4.0,
        dns: false,
        sites: None,
        geoip: None,
        history_recorded: true,
        today: None,
        path_spellings: Vec::new(),
        path_map: Vec::new(),
        skip_checks: Vec::new(),
        ca_bundle: None,
        sarif: false,
    }).expect("scan");
    let golden: Value = serde_json::from_str(&std::fs::read_to_string(root.join("tests/fixtures/golden-report.json")).unwrap()).unwrap();
    let rust = failed_set(&report, dir.path());
    let expected = failed_set(&golden, &root);
    // Windows key exposure uses ACLs, not the Unix mode bit stored in the golden fixtures.
    #[cfg(windows)]
    let rust: BTreeSet<String> = rust.into_iter().filter(|row| !row.starts_with("KQ-FILE-001|")).collect();
    #[cfg(windows)]
    let expected: BTreeSet<String> = expected.into_iter().filter(|row| !row.starts_with("KQ-FILE-001|")).collect();
    let missing: Vec<_> = expected.difference(&rust).cloned().collect();
    let extra: Vec<_> = rust.difference(&expected).cloned().collect();
    assert!(missing.is_empty() && extra.is_empty(), "missing {missing:?} extra {extra:?}");
}

#[test]
fn golden_cbom_and_csv_are_cyclonedx_and_certin() {
    let root = repo_root();
    let cbom: Value = serde_json::from_str(&std::fs::read_to_string(root.join("tests/fixtures/golden-cbom.json")).unwrap()).unwrap();
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    assert_eq!(cbom["specVersion"], "1.6");
    let csv = std::fs::read_to_string(root.join("tests/fixtures/golden-cbom-certin.csv")).unwrap();
    assert!(csv.lines().next().unwrap().contains("quantum_vulnerability_status"));
    assert!(csv.lines().next().unwrap().contains("pqc_hybrid_compatibility"));
}

fn copy_dir(from: &PathBuf, to: &PathBuf) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn set_key_modes(root: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["certs/rsa1024.key", "certs/rsa2048.key", "certs/sha1.key"] {
            let path = root.join(name);
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            // Golden fixtures expect world-readable sample keys.
            perms.set_mode(0o644);
            std::fs::set_permissions(&path, perms).unwrap();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = root;
    }
}

fn failed_set(report: &Value, root: &std::path::Path) -> BTreeSet<String> {
    let root_text = root.to_string_lossy();
    report["results"].as_array().into_iter().flatten().filter(|row| row["status"] == "failed").map(|row| {
        // Golden fixtures use forward slashes. Windows scans use backslashes.
        let asset = row["asset_name"].as_str().unwrap_or("").replace('\\', "/").replace(&root_text.replace('\\', "/"), "").trim_start_matches('/').to_string();
        format!("{}|{}", row["check_id"].as_str().unwrap_or(""), asset)
    }).collect()
}
