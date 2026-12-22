//! Regression tests for the 0.4.3 reviewer findings. Each case failed on 0.4.2.

use rusqlite::Connection;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kalpqc")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sample_cert() -> PathBuf {
    repo_root().join("samples/local/certs/rsa1024.crt")
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn history_status(report: &Value) -> &str {
    report["results"].as_array().unwrap().iter().find(|row| row["check_id"] == "HISTORY-DIFF").unwrap()["status"].as_str().unwrap()
}

/// Official CycloneDX 1.6 validator. Schemas are local files. Nothing is fetched.
fn cyclonedx_validator() -> jsonschema::Validator {
    let root = repo_root().join("tests/fixtures/cyclonedx");
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(root.join("bom-1.6.schema.json")).unwrap()).unwrap();
    let spdx: Value = serde_json::from_str(&std::fs::read_to_string(root.join("spdx.schema.json")).unwrap()).unwrap();
    let jsf: Value = serde_json::from_str(&std::fs::read_to_string(root.join("jsf-0.82.schema.json")).unwrap()).unwrap();
    jsonschema::options()
        .should_validate_formats(true)
        .with_resource("http://cyclonedx.org/schema/spdx.schema.json", jsonschema::Resource::from_contents(spdx).unwrap())
        .with_resource("http://cyclonedx.org/schema/jsf-0.82.schema.json", jsonschema::Resource::from_contents(jsf).unwrap())
        .build(&schema)
        .expect("CycloneDX 1.6 schema")
}

fn assert_cbom_valid(path: &Path) {
    let cbom = read_json(path);
    let validator = cyclonedx_validator();
    let errors: Vec<String> = validator.iter_errors(&cbom).map(|error| format!("{error}")).collect();
    assert!(errors.is_empty(), "{}: {errors:?}", path.display());
}

#[test]
fn high1_lab_and_empty_cbom_match_cyclonedx_16() {
    let dir = tempfile::tempdir().unwrap();
    let lab = Command::new(bin()).args([
        "scan", "--path", repo_root().join("samples/local").to_str().unwrap(),
        "--no-dns", "--no-monitor", "--out", dir.path().join("lab").to_str().unwrap(),
    ]).output().unwrap();
    assert!(lab.status.success(), "{}", String::from_utf8_lossy(&lab.stderr));
    assert_cbom_valid(&dir.path().join("lab/cbom.json"));

    std::fs::create_dir_all(dir.path().join("empty")).unwrap();
    let empty = Command::new(bin()).args([
        "scan", "--path", dir.path().join("empty").to_str().unwrap(),
        "--no-dns", "--no-monitor", "--out", dir.path().join("empty-out").to_str().unwrap(),
    ]).output().unwrap();
    assert!(empty.status.success(), "{}", String::from_utf8_lossy(&empty.stderr));
    assert_cbom_valid(&dir.path().join("empty-out/cbom.json"));
}

#[test]
fn high2_der_and_cer_scans_do_not_require_utf8() {
    let dir = tempfile::tempdir().unwrap();
    let der = dir.path().join("rsa1024.der");
    let cer = dir.path().join("rsa1024.cer");
    let status = Command::new("openssl").args([
        "x509", "-in", sample_cert().to_str().unwrap(), "-outform", "DER", "-out", der.to_str().unwrap(),
    ]).status().unwrap();
    assert!(status.success());
    std::fs::copy(&der, &cer).unwrap();

    for name in ["rsa1024.der", "rsa1024.cer"] {
        let out = dir.path().join(format!("direct-{name}"));
        let scan = Command::new(bin()).current_dir(dir.path()).args([
            "scan", "--path", name, "--no-dns", "--no-monitor", "--out", out.to_str().unwrap(),
        ]).output().unwrap();
        let stderr = String::from_utf8_lossy(&scan.stderr);
        assert!(scan.status.success(), "{name}: {stderr}");
        assert!(!stderr.contains("UTF-8") && !stderr.contains("utf-8"), "{stderr}");
        let report = read_json(&out.join("report.json"));
        let subjects: Vec<_> = report["assets"].as_array().unwrap().iter().filter_map(|asset| asset["facts"]["cert.subject"].as_str()).collect();
        assert!(subjects.iter().any(|subject| subject.contains("rsa1024")), "{name}: {subjects:?}");
    }

    let folder = dir.path().join("certs");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::copy(&der, folder.join("rsa1024.der")).unwrap();
    std::fs::copy(&cer, folder.join("rsa1024.cer")).unwrap();
    let out = dir.path().join("dir-out");
    let scan = Command::new(bin()).args([
        "scan", "--path", folder.to_str().unwrap(), "--no-dns", "--no-monitor", "--out", out.to_str().unwrap(),
    ]).output().unwrap();
    let stderr = String::from_utf8_lossy(&scan.stderr);
    assert!(scan.status.success(), "{stderr}");
    assert!(!stderr.to_lowercase().contains("utf-8"), "{stderr}");
    let report = read_json(&out.join("report.json"));
    let certs = report["assets"].as_array().unwrap().iter().filter(|asset| asset["facts"]["cert.subject"].as_str().is_some_and(|subject| subject.contains("rsa1024"))).count();
    assert_eq!(certs, 2);
}

fn write_legacy_history(path: &Path, version: &str, report: &Value) {
    let conn = Connection::open(path).unwrap();
    let schedule = if version == "0.4.0" {
        "CREATE TABLE schedule (
            id INTEGER PRIMARY KEY, targets TEXT NOT NULL, paths TEXT NOT NULL, profile TEXT NOT NULL,
            interval_hours INTEGER NOT NULL, last_run TEXT, out_dir TEXT NOT NULL DEFAULT 'kalpqc-out',
            dns INTEGER NOT NULL DEFAULT 1, timeout REAL NOT NULL DEFAULT 8
        );
        INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir, dns, timeout, last_run)
        VALUES ('[]', '[]', 'bank-baseline', 24, 'out', 0, 8, '2026-12-19T00:00:00Z');"
    } else {
        "CREATE TABLE schedule (
            id INTEGER PRIMARY KEY, targets TEXT NOT NULL, paths TEXT NOT NULL, profile TEXT NOT NULL,
            interval_hours INTEGER NOT NULL, last_run TEXT, out_dir TEXT NOT NULL DEFAULT 'kalpqc-out',
            dns INTEGER NOT NULL DEFAULT 1, timeout REAL NOT NULL DEFAULT 8, sites TEXT, geoip TEXT
        );
        INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir, dns, timeout, last_run)
        VALUES ('[]', '[]', 'bank-baseline', 24, 'out', 0, 8, '2026-12-19T00:00:00Z');"
    };
    let readiness = if version == "0.4.2" { "NULL" } else { "0" };
    conn.execute_batch(&format!(
        "CREATE TABLE runs (
            id TEXT PRIMARY KEY, started_at TEXT NOT NULL, profile TEXT NOT NULL,
            readiness INTEGER, failed INTEGER, report_json TEXT NOT NULL
        );
        {schedule}"
    )).unwrap();
    conn.execute(
        "INSERT INTO runs (id, started_at, profile, readiness, failed, report_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            report["run_id"].as_str().unwrap_or("legacy"),
            report["generated_at"].as_str().unwrap_or("2026-12-19T00:00:00Z"),
            "bank-baseline",
            if readiness == "NULL" { None } else { Some(0i64) },
            report["scores"]["failed"].as_i64().unwrap_or(0),
            report.to_string(),
        ],
    ).unwrap();
}

/// Rewrite a current report into the path-spelling identities used before 0.4.2.
fn spell_like_legacy(report: &mut Value, spelling: &str) {
    let mut remap = std::collections::BTreeMap::new();
    if let Some(assets) = report.get_mut("assets").and_then(Value::as_array_mut) {
        for asset in assets {
            let kind = asset["kind"].as_str().unwrap_or("").to_string();
            let old = asset["asset_id"].as_str().unwrap_or("").to_string();
            let new = if kind == "file" {
                format!("file:{spelling}")
            } else {
                old.clone()
            };
            if new != old {
                remap.insert(old, new.clone());
                asset["asset_id"] = Value::String(new);
            }
            if kind == "file" {
                asset["name"] = Value::String(spelling.to_string());
                asset["facts"]["file.path"] = Value::String(spelling.to_string());
                if let Some(facts) = asset.get_mut("facts").and_then(Value::as_object_mut) {
                    facts.remove("file.canonical");
                }
            }
        }
    }
    // 0.4.0 and 0.4.1 reports did not store the scan directory.
    if let Some(object) = report.as_object_mut() {
        object.remove("scan_cwd");
        object.remove("cwd");
        object.remove("scan_root");
    }
    if let Some(results) = report.get_mut("results").and_then(Value::as_array_mut) {
        for row in results {
            let old = row["asset_id"].as_str().unwrap_or("").to_string();
            if let Some(new) = remap.get(&old) {
                row["asset_id"] = Value::String(new.clone());
                let check = row["check_id"].as_str().unwrap_or("");
                row["fingerprint"] = Value::String(format!("{check}|{new}"));
            }
        }
    }
}

fn assert_upgrade_has_no_false_changes(version: &str) {
    let dir = tempfile::tempdir().unwrap();
    let origin = dir.path().join("origin");
    let other = dir.path().join("other");
    std::fs::create_dir_all(&origin).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    std::fs::copy(sample_cert(), origin.join("item.crt")).unwrap();
    std::fs::write(origin.join("sites.yaml"), "sites:\n  - id: hq\n    name: HQ\nassets:\n  - asset: item.crt\n    site: hq\n").unwrap();
    let seed_history = origin.join("seed.db");
    let seed = Command::new(bin()).current_dir(&origin).args([
        "scan", "--path", "item.crt", "--sites", "sites.yaml", "--no-dns", "--out", "seed", "--history", seed_history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(seed.status.success(), "{}", String::from_utf8_lossy(&seed.stderr));
    let mut report = read_json(&origin.join("seed/report.json"));
    spell_like_legacy(&mut report, "item.crt");
    let history = origin.join("history.db");
    write_legacy_history(&history, version, &report);

    // Same directory, relative spelling. This was the only 0.4.3 check.
    let rescan = Command::new(bin()).current_dir(&origin).args([
        "scan", "--path", "item.crt", "--sites", "sites.yaml", "--no-dns", "--out", "out", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(rescan.status.success(), "{}", String::from_utf8_lossy(&rescan.stderr));
    assert_empty_diff(&origin.join("out/diff.json"), version);
    assert_site_kept(&origin.join("out/report.json"), version);

    // Another working directory, relative path back to the original files.
    let history_b = origin.join("history-b.db");
    write_legacy_history(&history_b, version, &report);
    let relative = Command::new(bin()).current_dir(&other).args([
        "scan", "--path", "../origin/item.crt", "--sites", origin.join("sites.yaml").to_str().unwrap(),
        "--no-dns", "--out", "rel", "--history", history_b.to_str().unwrap(),
    ]).output().unwrap();
    assert!(relative.status.success(), "{}", String::from_utf8_lossy(&relative.stderr));
    assert_empty_diff(&other.join("rel/diff.json"), version);
    assert_site_kept(&other.join("rel/report.json"), version);

    // Another working directory, absolute path to the same unchanged file.
    let history_c = origin.join("history-c.db");
    write_legacy_history(&history_c, version, &report);
    let absolute = Command::new(bin()).current_dir(&other).args([
        "scan", "--path", origin.join("item.crt").to_str().unwrap(), "--sites", origin.join("sites.yaml").to_str().unwrap(),
        "--no-dns", "--out", "abs", "--history", history_c.to_str().unwrap(),
    ]).output().unwrap();
    assert!(absolute.status.success(), "{}", String::from_utf8_lossy(&absolute.stderr));
    assert_empty_diff(&other.join("abs/diff.json"), version);
    assert_site_kept(&other.join("abs/report.json"), version);
}

fn assert_empty_diff(path: &Path, version: &str) {
    let diff = read_json(path);
    for key in ["new_weak_crypto", "fixed", "missing", "skipped"] {
        let rows = diff[key].as_array().cloned().unwrap_or_default();
        assert!(rows.is_empty(), "{version} {key}: {rows:?}");
    }
}

fn assert_site_kept(path: &Path, version: &str) {
    let report = read_json(path);
    let sites = report["sites"].as_array().cloned().unwrap_or_default();
    assert!(sites.iter().any(|site| site["id"] == "hq"), "{version} sites: {sites:?}");
}

#[test]
fn high3_upgrade_from_041_and_040_reports_no_false_changes() {
    assert_upgrade_has_no_false_changes("0.4.1");
    assert_upgrade_has_no_false_changes("0.4.0");
}

#[test]
fn high4_schedule_failure_keeps_database_and_exports_in_agreement() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    let history = dir.path().join("history.db");
    let first = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", "out", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let kept = read_json(&dir.path().join("out/report.json"));
    let kept_id = kept["run_id"].as_str().unwrap().to_string();

    let conn = Connection::open(&history).unwrap();
    conn.execute_batch("CREATE TRIGGER fail_schedule BEFORE INSERT ON schedule BEGIN SELECT RAISE(ABORT, 'no'); END;").unwrap();
    drop(conn);

    let second = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", "out", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(!second.status.success());

    let report = read_json(&dir.path().join("out/report.json"));
    assert_eq!(history_status(&report), "failed");
    let findings = read_json(&dir.path().join("out/findings.json"));
    assert!(findings["findings"].as_array().unwrap().iter().any(|row| row["check_id"] == "HISTORY-DIFF"));
    let html = std::fs::read_to_string(dir.path().join("out/report.html")).unwrap();
    assert!(html.contains("HISTORY-DIFF") || html.to_lowercase().contains("history"), "{html}");
    assert!(dir.path().join("out/cbom.json").exists());
    assert!(dir.path().join("out/cbom-certin.csv").exists());
    let proof = read_json(&dir.path().join("out/egress-proof.json"));
    assert_eq!(proof["run_id"], report["run_id"]);
    assert_ne!(report["run_id"], kept_id);

    let stored = kalpqc::history::read_latest_run(&history).unwrap().unwrap();
    assert_eq!(stored["run_id"], kept_id);
    assert_eq!(history_status(&stored), "verified");
}

#[test]
fn medium5_failed_rescan_does_not_keep_previous_egress_proof() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    let history = dir.path().join("history.db");
    let out = dir.path().join("out");
    let first = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", out.to_str().unwrap(), "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let previous = read_json(&out.join("egress-proof.json"));
    let previous_id = previous["run_id"].as_str().unwrap().to_string();
    std::fs::write(out.join(format!("scan-{previous_id}.pcap")), "old-capture").unwrap();

    std::fs::remove_file(dir.path().join("item.crt")).unwrap();
    let failed = Command::new(bin()).args([
        "monitor", "--force", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(!failed.status.success(), "{}", String::from_utf8_lossy(&failed.stderr));

    let proof_path = out.join("egress-proof.json");
    assert!(proof_path.exists(), "failed rescan must replace the previous proof");
    let proof = read_json(&proof_path);
    assert_ne!(proof["run_id"], previous_id);
    assert!(!out.join(format!("scan-{previous_id}.pcap")).exists());
}

#[test]
fn medium6_run_id_is_shared_across_report_proof_and_history() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    let history = dir.path().join("history.db");
    let out = dir.path().join("out");
    let scan = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--run-id", "abc123shared",
        "--out", out.to_str().unwrap(), "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(scan.status.success(), "{}", String::from_utf8_lossy(&scan.stderr));
    let report = read_json(&out.join("report.json"));
    let findings = read_json(&out.join("findings.json"));
    let proof = read_json(&out.join("egress-proof.json"));
    let stored = kalpqc::history::read_latest_run(&history).unwrap().unwrap();
    assert_eq!(report["run_id"], "abc123shared");
    assert_eq!(findings["run_id"], "abc123shared");
    assert_eq!(proof["run_id"], "abc123shared");
    assert_eq!(stored["run_id"], "abc123shared");

    // The sandbox wrapper passes that same id into the inner scan.
    let inner = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--no-monitor", "--run-id", "sandboxid01",
        "--out", dir.path().join("inner").to_str().unwrap(),
    ]).output().unwrap();
    assert!(inner.status.success(), "{}", String::from_utf8_lossy(&inner.stderr));
    let inner_report = read_json(&dir.path().join("inner/report.json"));
    let inner_proof = read_json(&dir.path().join("inner/egress-proof.json"));
    assert_eq!(inner_report["run_id"], "sandboxid01");
    assert_eq!(inner_proof["run_id"], "sandboxid01");

    // The sandbox needs Docker and Linux. Docker Desktop on macOS does not count.
    let docker = Command::new("docker").args(["info"]).output();
    if cfg!(target_os = "linux") && docker.map(|output| output.status.success()).unwrap_or(false) {
        let sand_out = dir.path().join("sandbox");
        let sand = Command::new(bin()).current_dir(dir.path()).args([
            "scan", "--path", "item.crt", "--sandbox", "--no-dns", "--out", sand_out.to_str().unwrap(),
        ]).output().unwrap();
        assert!(sand.status.success(), "{}", String::from_utf8_lossy(&sand.stderr));
        let sand_report = read_json(&sand_out.join("report.json"));
        let sand_proof = read_json(&sand_out.join("egress-proof.json"));
        assert_eq!(sand_report["run_id"], sand_proof["run_id"]);
    }
}
