//! Fresh findings exports must match the shipped schema.

use kalpqc::engine::{run_scan, ScanOptions};
use kalpqc::export::findings;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn review_06_fresh_findings_match_schema() {
    let root = repo_root();
    let sample = root.join("samples/local");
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
    let export = findings(&report);
    let ids: Vec<_> = export["findings"].as_array().unwrap().iter().filter_map(|row| row["check_id"].as_str()).collect();
    assert!(ids.iter().any(|id| id.starts_with("KQ-DL-")), "sample scan should emit a published deadline id");
    let schema: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(root.join("schema/findings.schema.json")).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).expect("schema");
    let errors: Vec<_> = validator.iter_errors(&export).map(|error| error.to_string()).collect();
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn review_30_msrv_is_1_89() {
    let text = std::fs::read_to_string(repo_root().join("Cargo.toml")).unwrap();
    assert!(text.contains("rust-version = \"1.89\""));
}
