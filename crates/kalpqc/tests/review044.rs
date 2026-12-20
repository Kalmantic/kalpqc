//! Regression tests for the 0.4.4 reviewer findings. Each case failed on 0.4.3.

use rusqlite::Connection;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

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

fn latest_status(history: &Path) -> (String, String, String) {
    let conn = Connection::open(history).unwrap();
    conn.query_row(
        "SELECT id, export_status, alert_status FROM runs ORDER BY started_at DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).unwrap()
}

fn terminal(status: &str) -> bool {
    status == "ok" || status == "skipped" || status.starts_with("failed:")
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
        VALUES ('[]', '[\"item.crt\"]', 'bank-baseline', 24, 'out', 0, 8, '2026-12-19T00:00:00Z');"
    } else {
        "CREATE TABLE schedule (
            id INTEGER PRIMARY KEY, targets TEXT NOT NULL, paths TEXT NOT NULL, profile TEXT NOT NULL,
            interval_hours INTEGER NOT NULL, last_run TEXT, out_dir TEXT NOT NULL DEFAULT 'kalpqc-out',
            dns INTEGER NOT NULL DEFAULT 1, timeout REAL NOT NULL DEFAULT 8, sites TEXT, geoip TEXT
        );
        INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir, dns, timeout, last_run)
        VALUES ('[]', '[\"item.crt\"]', 'bank-baseline', 24, 'out', 0, 8, '2026-12-19T00:00:00Z');"
    };
    conn.execute_batch(&format!(
        "CREATE TABLE runs (
            id TEXT PRIMARY KEY, started_at TEXT NOT NULL, profile TEXT NOT NULL,
            readiness INTEGER, failed INTEGER, report_json TEXT NOT NULL
        );
        {schedule}"
    )).unwrap();
    conn.execute(
        "INSERT INTO runs (id, started_at, profile, readiness, failed, report_json) VALUES (?1, ?2, ?3, 0, ?4, ?5)",
        rusqlite::params![
            report["run_id"].as_str().unwrap_or("legacy"),
            report["generated_at"].as_str().unwrap_or("2026-12-19T00:00:00Z"),
            "bank-baseline",
            report["scores"]["failed"].as_i64().unwrap_or(0),
            report.to_string(),
        ],
    ).unwrap();
}

fn spell_like_legacy(report: &mut Value, spelling: &str) {
    let mut remap = std::collections::BTreeMap::new();
    if let Some(assets) = report.get_mut("assets").and_then(Value::as_array_mut) {
        for asset in assets {
            let kind = asset["kind"].as_str().unwrap_or("").to_string();
            let old = asset["asset_id"].as_str().unwrap_or("").to_string();
            let new = if kind == "file" { format!("file:{spelling}") } else { old.clone() };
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
    if let Some(object) = report.as_object_mut() {
        object.remove("scan_cwd");
        object.remove("cwd");
        object.remove("scan_root");
    }
}

fn assert_no_false_changes(diff: &Value, label: &str) {
    for key in ["new_weak_crypto", "fixed", "missing", "skipped"] {
        let rows = diff[key].as_array().cloned().unwrap_or_default();
        assert!(rows.is_empty(), "{label} {key}: {rows:?}");
    }
}

fn upgrade_from_other_directory(version: &str) {
    let root = tempfile::tempdir().unwrap();
    let origin = root.path().join("origin");
    let other = root.path().join("other");
    std::fs::create_dir_all(&origin).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    std::fs::copy(sample_cert(), origin.join("item.crt")).unwrap();
    std::fs::write(origin.join("sites.yaml"), "sites:\n  - id: hq\n    name: HQ\nassets:\n  - asset: item.crt\n    site: hq\n").unwrap();

    let seed = Command::new(bin()).current_dir(&origin).args([
        "scan", "--path", "item.crt", "--sites", "sites.yaml", "--no-dns", "--out", "seed",
        "--history", origin.join("seed.db").to_str().unwrap(),
    ]).output().unwrap();
    assert!(seed.status.success(), "{}", String::from_utf8_lossy(&seed.stderr));
    let mut report = read_json(&origin.join("seed/report.json"));
    spell_like_legacy(&mut report, "item.crt");

    let history_rel = origin.join("history-rel.db");
    write_legacy_history(&history_rel, version, &report);
    let relative = Command::new(bin()).current_dir(&other).args([
        "scan", "--path", "../origin/item.crt", "--sites", origin.join("sites.yaml").to_str().unwrap(),
        "--no-dns", "--out", "rel", "--history", history_rel.to_str().unwrap(),
    ]).output().unwrap();
    assert!(relative.status.success(), "{version} relative: {}", String::from_utf8_lossy(&relative.stderr));
    assert_no_false_changes(&read_json(&other.join("rel/diff.json")), &format!("{version} relative"));
    let relative_report = read_json(&other.join("rel/report.json"));
    assert!(relative_report["sites"].as_array().unwrap().iter().any(|site| site["id"] == "hq"), "{version} relative sites");

    let history_abs = origin.join("history-abs.db");
    write_legacy_history(&history_abs, version, &report);
    let absolute = Command::new(bin()).current_dir(&other).args([
        "scan", "--path", origin.join("item.crt").to_str().unwrap(), "--sites", origin.join("sites.yaml").to_str().unwrap(),
        "--no-dns", "--out", "abs", "--history", history_abs.to_str().unwrap(),
    ]).output().unwrap();
    assert!(absolute.status.success(), "{version} absolute: {}", String::from_utf8_lossy(&absolute.stderr));
    assert_no_false_changes(&read_json(&other.join("abs/diff.json")), &format!("{version} absolute"));
    let absolute_report = read_json(&other.join("abs/report.json"));
    assert!(absolute_report["sites"].as_array().unwrap().iter().any(|site| site["id"] == "hq"), "{version} absolute sites");
}

#[test]
fn high1_legacy_relative_ids_survive_a_rescan_from_another_directory() {
    upgrade_from_other_directory("0.4.1");
    upgrade_from_other_directory("0.4.0");
}

#[test]
fn high2_scheduled_rescan_finalises_status_and_keeps_egress_proof() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    let history = dir.path().join("history.db");
    let out = dir.path().join("out");
    let first = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", out.to_str().unwrap(), "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));

    let rescan = Command::new(bin()).args([
        "monitor", "--force", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(rescan.status.success(), "{}", String::from_utf8_lossy(&rescan.stderr));
    let (run_id, export_status, alert_status) = latest_status(&history);
    assert!(terminal(&export_status), "export {export_status}");
    assert!(terminal(&alert_status), "alert {alert_status}");
    assert_eq!(export_status, "ok");
    let proof = read_json(&out.join("egress-proof.json"));
    assert_eq!(proof["run_id"], run_id);

    // A directory where diff.json belongs makes the comparison export fail.
    let failed_history = dir.path().join("failed.db");
    let failed_out = dir.path().join("failed-out");
    let seed = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", failed_out.to_str().unwrap(), "--history", failed_history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(seed.status.success(), "{}", String::from_utf8_lossy(&seed.stderr));
    std::fs::create_dir_all(failed_out.join("diff.json")).unwrap();
    let failed = Command::new(bin()).args([
        "monitor", "--force", "--history", failed_history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(!failed.status.success(), "{}", String::from_utf8_lossy(&failed.stderr));
    let (failed_id, failed_export, failed_alert) = latest_status(&failed_history);
    assert!(failed_export.starts_with("failed:"), "{failed_export}");
    assert!(terminal(&failed_alert), "{failed_alert}");
    let failed_proof = read_json(&failed_out.join("egress-proof.json"));
    assert_eq!(failed_proof["run_id"], failed_id);
}

fn serve_once(status_line: &'static str) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        let _ = stream.write_all(format!("{status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes());
    });
    (port, handle)
}

fn scan_twice_with_webhook(dir: &Path, webhook: &str) -> PathBuf {
    let history = dir.join("history.db");
    let out = dir.join("out");
    let config = dir.join("kalpqc.yaml");
    std::fs::write(&config, format!("monitoring:\n  enabled: true\n  webhook_url: {webhook}\n")).unwrap();
    for _ in 0..2 {
        let scan = Command::new(bin()).current_dir(dir).args([
            "scan", "--path", "item.crt", "--no-dns", "--out", out.to_str().unwrap(),
            "--history", history.to_str().unwrap(), "--config", config.to_str().unwrap(),
        ]).output().unwrap();
        assert!(scan.status.success(), "{}", String::from_utf8_lossy(&scan.stderr));
    }
    history
}

#[test]
fn medium3_webhook_status_follows_the_http_outcome() {
    let ok_dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), ok_dir.path().join("item.crt")).unwrap();
    let (ok_port, ok_server) = serve_once("HTTP/1.1 200 OK");
    let ok_history = scan_twice_with_webhook(ok_dir.path(), &format!("http://127.0.0.1:{ok_port}/kalpqc"));
    ok_server.join().unwrap();
    let (_, _, ok_alert) = latest_status(&ok_history);
    assert_eq!(ok_alert, "ok");

    let fail_dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), fail_dir.path().join("item.crt")).unwrap();
    let (fail_port, fail_server) = serve_once("HTTP/1.1 500 Internal Server Error");
    let fail_history = scan_twice_with_webhook(fail_dir.path(), &format!("http://127.0.0.1:{fail_port}/kalpqc"));
    fail_server.join().unwrap();
    let (_, _, fail_alert) = latest_status(&fail_history);
    assert!(fail_alert.starts_with("failed:"), "{fail_alert}");
    assert!(fail_alert.contains("500"), "{fail_alert}");

    let closed_dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), closed_dir.path().join("item.crt")).unwrap();
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let closed_history = scan_twice_with_webhook(closed_dir.path(), &format!("http://127.0.0.1:{closed_port}/kalpqc"));
    let (_, _, closed_alert) = latest_status(&closed_history);
    assert!(closed_alert.starts_with("failed:"), "{closed_alert}");
}

#[test]
fn medium4_sandbox_path_map_keeps_host_names_and_sites() {
    let dir = tempfile::tempdir().unwrap();
    let host = dir.path().join("host");
    let mounted = dir.path().join("scan0");
    std::fs::create_dir_all(&host).unwrap();
    std::fs::create_dir_all(&mounted).unwrap();
    std::fs::copy(sample_cert(), host.join("item.crt")).unwrap();
    std::fs::copy(sample_cert(), mounted.join("item.crt")).unwrap();
    let host_file = host.join("item.crt");
    std::fs::write(dir.path().join("sites.yaml"), format!(
        "sites:\n  - id: hq\n    name: HQ\nassets:\n  - asset: {}\n    site: hq\n",
        host_file.display()
    )).unwrap();
    let map = dir.path().join("path-map.json");
    std::fs::write(&map, serde_json::json!([
        {"container": mounted.to_str().unwrap(), "host": host.to_str().unwrap()}
    ]).to_string()).unwrap();

    let out = dir.path().join("inner");
    let inner = Command::new(bin()).args([
        "scan", "--path", mounted.to_str().unwrap(), "--path-map", map.to_str().unwrap(),
        "--sites", dir.path().join("sites.yaml").to_str().unwrap(),
        "--no-dns", "--no-monitor", "--out", out.to_str().unwrap(),
    ]).output().unwrap();
    assert!(inner.status.success(), "{}", String::from_utf8_lossy(&inner.stderr));
    let report = read_json(&out.join("report.json"));
    let asset = report["assets"].as_array().unwrap().iter().find(|asset| asset["kind"] == "file").unwrap();
    let name = asset["name"].as_str().unwrap();
    let path = asset["facts"]["file.path"].as_str().unwrap();
    assert!(name.contains(host.to_str().unwrap()), "{name}");
    assert!(path.contains(host.to_str().unwrap()), "{path}");
    assert!(!name.contains("/scan0/") && !path.contains("/scan0/"), "{name} {path}");
    assert_eq!(asset["site"]["id"], "hq");
    assert!(report["sites"].as_array().unwrap().iter().any(|site| site["id"] == "hq"));

    // Live sandbox, when Docker can run. The inner path map is the required fallback.
    let docker = Command::new("sudo").args(["docker", "info"]).output();
    if docker.map(|output| output.status.success()).unwrap_or(false) {
        let sand_out = dir.path().join("sandbox");
        let sand = Command::new(bin()).current_dir(&host).args([
            "scan", "--path", "item.crt", "--sites", dir.path().join("sites.yaml").to_str().unwrap(),
            "--sandbox", "--no-dns", "--out", sand_out.to_str().unwrap(),
        ]).output().unwrap();
        assert!(sand.status.success(), "{}", String::from_utf8_lossy(&sand.stderr));
        let sand_report = read_json(&sand_out.join("report.json"));
        let sand_asset = sand_report["assets"].as_array().unwrap().iter().find(|asset| asset["kind"] == "file").unwrap();
        let sand_name = sand_asset["name"].as_str().unwrap();
        assert!(sand_name.contains(host.to_str().unwrap()) || sand_name.ends_with("item.crt"), "{sand_name}");
        assert!(!sand_name.contains("/scan/"), "{sand_name}");
        assert_eq!(sand_asset["site"]["id"], "hq");
    }
}

#[test]
fn medium5_invalid_baseline_does_not_migrate_history() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    let history = dir.path().join("history.db");
    write_legacy_history(&history, "0.4.1", &serde_json::json!({
        "run_id": "legacy",
        "generated_at": "2026-12-19T00:00:00Z",
        "scores": {"failed": 1, "verified": 0, "readiness": 10},
        "assets": [],
        "results": [],
        "executive": {"readiness": 10, "quantum_vulnerable_systems": 0, "certificates_expiring_soon": 0, "direction_breaches": 0}
    }));
    let before = std::fs::read(&history).unwrap();

    let bad_schema = dir.path().join("bad-schema.json");
    std::fs::write(&bad_schema, serde_json::json!({
        "schema_version": "9.9.9",
        "scores": {"failed": 0, "verified": 0, "readiness": 10},
        "assets": [],
        "results": [],
        "executive": {"readiness": 10, "quantum_vulnerable_systems": 0, "certificates_expiring_soon": 0, "direction_breaches": 0}
    }).to_string()).unwrap();
    let schema = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--baseline", bad_schema.to_str().unwrap(),
        "--out", "schema-out", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(!schema.status.success(), "{}", String::from_utf8_lossy(&schema.stderr));
    assert_eq!(std::fs::read(&history).unwrap(), before);
    let backups: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(|entry| entry.ok()).filter(|entry| entry.file_name().to_string_lossy().contains(".bak-")).collect();
    assert!(backups.is_empty(), "{backups:?}");

    let bad_json = dir.path().join("bad.json");
    std::fs::write(&bad_json, "{not json").unwrap();
    let parsed = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--baseline", bad_json.to_str().unwrap(),
        "--out", "json-out", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(!parsed.status.success(), "{}", String::from_utf8_lossy(&parsed.stderr));
    assert_eq!(std::fs::read(&history).unwrap(), before);
    let backups: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(|entry| entry.ok()).filter(|entry| entry.file_name().to_string_lossy().contains(".bak-")).collect();
    assert!(backups.is_empty(), "{backups:?}");
}
