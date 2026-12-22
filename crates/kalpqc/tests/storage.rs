//! History storage, migration, and read-only baseline checks. These tests use real SQLite files.

use kalpqc::history::{self, ScheduleWrite};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kalpqc")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sample_cert() -> PathBuf {
    repo_root().join("samples/local/certs/rsa1024.crt")
}

fn hash_file(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap();
    hex_sha(&bytes)
}

fn hex_sha(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn write_fixture(path: &Path, version: &str) {
    let conn = Connection::open(path).unwrap();
    let schedule = match version {
        "0.4.0" => {
            "CREATE TABLE schedule (
                id INTEGER PRIMARY KEY,
                targets TEXT NOT NULL,
                paths TEXT NOT NULL,
                profile TEXT NOT NULL,
                interval_hours INTEGER NOT NULL,
                last_run TEXT,
                out_dir TEXT NOT NULL DEFAULT 'kalpqc-out',
                dns INTEGER NOT NULL DEFAULT 1,
                timeout REAL NOT NULL DEFAULT 8
            );
            INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir, dns, timeout, last_run)
            VALUES ('[{\"host\":\"127.0.0.1\",\"ports\":[443],\"kind\":\"tls\"}]', '[\"/tmp/item.crt\"]', 'bank-baseline', 12, '/tmp/out', 0, 2.5, '2026-12-19T00:00:00Z');"
        }
        _ => {
            "CREATE TABLE schedule (
                id INTEGER PRIMARY KEY,
                targets TEXT NOT NULL,
                paths TEXT NOT NULL,
                profile TEXT NOT NULL,
                interval_hours INTEGER NOT NULL,
                last_run TEXT,
                out_dir TEXT NOT NULL DEFAULT 'kalpqc-out',
                dns INTEGER NOT NULL DEFAULT 1,
                timeout REAL NOT NULL DEFAULT 8,
                sites TEXT,
                geoip TEXT
            );
            INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir, dns, timeout, sites, geoip, last_run)
            VALUES ('[{\"host\":\"127.0.0.1\",\"ports\":[443],\"kind\":\"tls\"}]', '[\"/tmp/item.crt\"]', 'bank-baseline', 12, '/tmp/out', 0, 2.5, 'sites.yaml', 'geo.mmdb', '2026-12-19T00:00:00Z');"
        }
    };
    let readiness = if version == "0.4.2" { "NULL" } else { "0" };
    conn.execute_batch(&format!(
        "CREATE TABLE runs (
            id TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            profile TEXT NOT NULL,
            readiness INTEGER,
            failed INTEGER,
            report_json TEXT NOT NULL
        );
        INSERT INTO runs (id, started_at, profile, readiness, failed, report_json) VALUES
            ('run-old', '2026-12-18T00:00:00Z', 'bank-baseline', 40, 2, '{{\"run_id\":\"run-old\",\"scores\":{{\"readiness\":40}}}}'),
            ('run-new', '2026-12-20T00:00:00Z', 'bank-baseline', {readiness}, 0, '{{\"run_id\":\"run-new\",\"scores\":{{\"readiness\":{ready_json}}}}}');
        {schedule}",
        ready_json = if version == "0.4.2" { "null" } else { "0" },
    )).unwrap();
}

fn assert_round_trip(version: &str) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.db");
    write_fixture(&path, version);
    let before = history::snapshot(&path).unwrap();
    history::prepare_write(&path).unwrap();
    let after = history::snapshot(&path).unwrap();
    assert_eq!(before.runs.iter().map(|row| row.id.clone()).collect::<Vec<_>>(), after.runs.iter().map(|row| row.id.clone()).collect::<Vec<_>>());
    assert_eq!(before.runs.iter().map(|row| row.report_json.clone()).collect::<Vec<_>>(), after.runs.iter().map(|row| row.report_json.clone()).collect::<Vec<_>>());
    assert_eq!(before.runs.iter().map(|row| row.readiness).collect::<Vec<_>>(), after.runs.iter().map(|row| row.readiness).collect::<Vec<_>>());
    assert_eq!(before.latest.as_ref().and_then(|row| row.get("run_id")), after.latest.as_ref().and_then(|row| row.get("run_id")));
    assert_eq!(before.schedule, after.schedule);
    let backups: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(|entry| entry.ok()).filter(|entry| entry.file_name().to_string_lossy().contains(".bak-")).collect();
    assert_eq!(backups.len(), 1, "expected one backup for {version}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = backups[0].metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn migrate_040_round_trips_runs_and_schedule() {
    assert_round_trip("0.4.0");
}

#[test]
fn migrate_041_round_trips_runs_and_schedule() {
    assert_round_trip("0.4.1");
}

#[test]
fn migrate_042_round_trips_nullable_scores() {
    assert_round_trip("0.4.2");
}

#[test]
fn migrate_045_round_trips_runs_and_schedule_and_adds_the_scan_options() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.db");
    write_fixture_045(&path);
    let before = history::snapshot(&path).unwrap();
    history::prepare_write(&path).unwrap();
    let after = history::snapshot(&path).unwrap();
    assert_eq!(before.runs.iter().map(|row| row.report_json.clone()).collect::<Vec<_>>(), after.runs.iter().map(|row| row.report_json.clone()).collect::<Vec<_>>());
    assert_eq!(before.schedule, after.schedule);
    let schedule = after.schedule.clone().unwrap();
    assert_eq!(schedule.scan_cwd.as_deref(), Some("/srv/kalpqc"));
    assert_eq!(schedule.interval_hours, 12);
    // The three options this release stores start unset on a file that never had them.
    assert_eq!((schedule.ca_bundle.clone(), schedule.skip_checks.clone(), schedule.sarif), (None, Vec::<String>::new(), false));
    let conn = Connection::open(&path).unwrap();
    let version: i32 = conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
    assert_eq!(version, history::SCHEMA_VERSION);
    let stored: (Option<String>, String, i64) = conn.query_row("SELECT ca_bundle, skip_checks, sarif FROM schedule", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).unwrap();
    assert_eq!(stored, (None, "[]".to_string(), 0));
    drop(conn);
    let backups: Vec<String> = std::fs::read_dir(dir.path()).unwrap().filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".bak-")).collect();
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert!(backups[0].starts_with("history.db.bak-0.4.5-"), "{}", backups[0]);
}

/// A 0.4.5 database as 0.4.5 wrote it: schema 3, the scan directory stored, no scan options.
fn write_fixture_045(path: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        r#"CREATE TABLE runs (
            id TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            profile TEXT NOT NULL,
            readiness INTEGER,
            failed INTEGER,
            report_json TEXT NOT NULL,
            commit_status TEXT,
            export_status TEXT,
            alert_status TEXT
        );
        INSERT INTO runs (id, started_at, profile, readiness, failed, report_json) VALUES
            ('run-old', '2026-12-18T00:00:00Z', 'bank-baseline', 40, 2, '{"run_id":"run-old","scores":{"readiness":40}}'),
            ('run-new', '2026-12-20T00:00:00Z', 'bank-baseline', NULL, 0, '{"run_id":"run-new","scores":{"readiness":null}}');
        CREATE TABLE schedule (
            id INTEGER PRIMARY KEY,
            targets TEXT NOT NULL,
            paths TEXT NOT NULL,
            profile TEXT NOT NULL,
            interval_hours INTEGER NOT NULL,
            last_run TEXT,
            out_dir TEXT NOT NULL DEFAULT 'kalpqc-out',
            dns INTEGER NOT NULL DEFAULT 1,
            timeout REAL NOT NULL DEFAULT 8,
            sites TEXT,
            geoip TEXT,
            scan_cwd TEXT
        );
        INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir, dns, timeout, sites, geoip, scan_cwd, last_run)
        VALUES ('[{"host":"127.0.0.1","ports":[443],"kind":"tls"}]', '["certs"]', 'bank-baseline', 12, 'out', 0, 2.5, 'sites.yaml', 'geo.mmdb', '/srv/kalpqc', '2026-12-19T00:00:00Z');
        PRAGMA user_version = 3;"#,
    ).unwrap();
}

#[test]
fn unknown_future_schema_is_rejected_and_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.db");
    write_fixture(&path, "0.4.2");
    let conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "user_version", 99).unwrap();
    drop(conn);
    let before = hash_file(&path);
    let error = history::prepare_write(&path).unwrap_err();
    assert!(error.contains("newer") || error.contains("99"), "{error}");
    assert_eq!(hash_file(&path), before);
    let read_error = history::read_latest_run(&path).unwrap_err();
    assert!(read_error.contains("newer") || read_error.contains("99"), "{read_error}");
    assert_eq!(hash_file(&path), before);
}

#[test]
fn corrupt_database_is_rejected_and_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.db");
    std::fs::write(&path, "this is not a sqlite database").unwrap();
    let before = hash_file(&path);
    let error = history::prepare_write(&path).unwrap_err();
    assert!(error.contains("history") || error.contains("database") || error.contains("integrity") || error.contains("not a database"), "{error}");
    assert_eq!(hash_file(&path), before);
}

#[test]
fn forced_schedule_failure_rolls_back_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.db");
    let first = serde_json::json!({"run_id":"keep-me","generated_at":"2026-12-20T00:00:00Z","profile":"bank-baseline","scores":{"readiness":10,"failed":0}});
    history::commit_run_with_schedule(&path, &first, &ScheduleWrite {
        targets: "[]", paths: "[]", profile: "bank-baseline", out_dir: "out",
        interval_hours: 24, dns: false, timeout: 1.0, sites: None, geoip: None, last_run: None, ca_bundle: None, skip_checks: &[], sarif: false,
    }).unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TRIGGER fail_insert BEFORE INSERT ON schedule BEGIN SELECT RAISE(ABORT, 'no'); END;").unwrap();
    drop(conn);
    let second = serde_json::json!({"run_id":"orphan","generated_at":"2026-12-20T01:00:00Z","profile":"bank-baseline","scores":{"readiness":11,"failed":0}});
    let error = history::commit_run_with_schedule(&path, &second, &ScheduleWrite {
        targets: "[1]", paths: "[]", profile: "bank-baseline", out_dir: "out",
        interval_hours: 12, dns: false, timeout: 1.0, sites: None, geoip: None, last_run: None, ca_bundle: None, skip_checks: &[], sarif: false,
    });
    assert!(error.is_err());
    let snap = history::snapshot(&path).unwrap();
    assert!(snap.runs.iter().all(|row| row.id != "orphan"));
    assert_eq!(snap.runs.len(), 1);
}

#[test]
fn export_failure_after_commit_keeps_the_run() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    std::fs::create_dir_all(dir.path().join("out/diff.md")).unwrap();
    let history = dir.path().join("history.db");
    let first = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", "out", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let second = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", "out", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(!second.status.success());
    let stdout = String::from_utf8_lossy(&second.stdout);
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stdout.contains("history commit: recorded") || stderr.contains("history commit: recorded"), "{stdout}\n{stderr}");
    assert!(stdout.contains("export: failed") || stderr.contains("export: failed"), "{stdout}\n{stderr}");
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.path().join("out/report.json")).unwrap()).unwrap();
    let history_row = report["results"].as_array().unwrap().iter().find(|row| row["check_id"] == "HISTORY-DIFF").unwrap();
    assert_eq!(history_row["status"], "verified");
    let stored = history::read_latest_run(&history).unwrap().unwrap();
    assert_eq!(stored["run_id"], report["run_id"]);
}

#[test]
fn concurrent_writers_leave_a_sound_database() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    let history = dir.path().join("history.db");
    let mut children = Vec::new();
    for index in 0..2 {
        let out = dir.path().join(format!("out{index}"));
        children.push(Command::new(bin()).current_dir(dir.path()).args([
            "scan", "--path", "item.crt", "--no-dns", "--out", out.to_str().unwrap(), "--history", history.to_str().unwrap(),
        ]).spawn().unwrap());
    }
    let mut ok = 0;
    for mut child in children {
        let status = child.wait().unwrap();
        if status.success() {
            ok += 1;
        }
    }
    assert!(ok >= 1, "at least one concurrent writer should finish");
    assert_eq!(history::quick_check(&history).unwrap(), "ok");
    let snap = history::snapshot(&history).unwrap();
    assert!(!snap.runs.is_empty());
}

#[test]
fn baseline_latest_is_read_only() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    let history = dir.path().join("history.db");
    let first = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", "first", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let before_hash = hash_file(&history);
    let before_mtime = std::fs::metadata(&history).unwrap().modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let latest = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--no-monitor", "--baseline", "latest",
        "--out", "latest", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(latest.status.success() || latest.status.code() == Some(2), "{}", String::from_utf8_lossy(&latest.stderr));
    assert_eq!(hash_file(&history), before_hash);
    assert_eq!(std::fs::metadata(&history).unwrap().modified().unwrap_or(SystemTime::UNIX_EPOCH), before_mtime);

    let missing = dir.path().join("absent.db");
    let absent = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--no-monitor", "--baseline", "latest",
        "--out", "absent-out", "--history", missing.to_str().unwrap(),
    ]).output().unwrap();
    assert!(!absent.status.success());
    assert!(!missing.exists());
}

#[test]
fn monitoring_off_and_file_baseline_create_no_database() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    let seed = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--no-monitor", "--out", "seed",
    ]).output().unwrap();
    assert!(seed.status.success(), "{}", String::from_utf8_lossy(&seed.stderr));
    let history = dir.path().join("should-not-exist.db");
    let out = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--no-monitor",
        "--baseline", "seed/report.json",
        "--out", "compare",
        "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(out.status.success() || out.status.code() == Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!history.exists());
    assert!(!dir.path().join(".kalpqc").exists());
}

#[test]
fn previous_release_backup_stays_readable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.db");
    write_fixture(&path, "0.4.2");
    history::prepare_write(&path).unwrap();
    let backup = std::fs::read_dir(dir.path()).unwrap().filter_map(|entry| entry.ok()).find(|entry| entry.file_name().to_string_lossy().contains(".bak-0.4.2-")).unwrap();
    // The preserved backup is still a 0.4.2 database a previous release can open.
    let conn = Connection::open(backup.path()).unwrap();
    let version: i32 = conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
    assert_eq!(version, 0);
    let id: String = conn.query_row("SELECT id FROM runs ORDER BY started_at DESC LIMIT 1", [], |row| row.get(0)).unwrap();
    assert_eq!(id, "run-new");
}
