//! Regression tests for the 0.4.5 reviewer findings. Each case failed on 0.4.4.

use rusqlite::Connection;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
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

fn other_cert() -> PathBuf {
    repo_root().join("samples/local/certs/rsa2048.crt")
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn serve_tcp() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for incoming in listener.incoming().flatten() {
            let mut stream = incoming;
            let mut buf = [0u8; 16];
            let _ = stream.read(&mut buf);
        }
    });
    port
}

fn serve_http() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for incoming in listener.incoming().flatten() {
            let mut stream: TcpStream = incoming;
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    port
}

#[test]
fn high1_proof_rewrite_keeps_recorded_connections() {
    let port = serve_tcp();
    let webhook_port = serve_http();
    let dir = tempfile::tempdir().unwrap();
    let history = dir.path().join("history.db");
    let out = dir.path().join("out");
    let config = dir.path().join("kalpqc.yaml");
    std::fs::write(&config, format!("monitoring:\n  enabled: true\n  webhook_url: http://127.0.0.1:{webhook_port}/kalpqc\n")).unwrap();
    let target = format!("127.0.0.1:{port}");
    // The second scan has a previous run, so the webhook runs after the first proof write.
    for _ in 0..2 {
        let scan = Command::new(bin()).args([
            "scan", &target, "--profile", "tls-hygiene", "--no-dns",
            "--out", out.to_str().unwrap(), "--history", history.to_str().unwrap(),
            "--config", config.to_str().unwrap(), "--timeout", "2",
        ]).output().unwrap();
        assert!(scan.status.success(), "{}", String::from_utf8_lossy(&scan.stderr));
    }
    let proof = read_json(&out.join("egress-proof.json"));
    let report = read_json(&out.join("report.json"));
    assert_eq!(proof["run_id"], report["run_id"]);
    let rows = proof["connections"].as_array().cloned().unwrap_or_default();
    let target_rows = rows.iter().filter(|row| row["port"] == port).count();
    let webhook_rows = rows.iter().filter(|row| row["port"] == webhook_port).count();
    assert!(target_rows > 0, "target connection missing after rewrite: {rows:?}");
    assert!(webhook_rows > 0, "webhook connection missing: {rows:?}");
    // TLS probes open the target more than once. The rewrite must keep those earlier records, not only the later webhook.
    assert!(rows.len() > webhook_rows, "rewrite kept only later connections: {rows:?}");
    let conn = Connection::open(&history).unwrap();
    let run_id: String = conn.query_row("SELECT id FROM runs ORDER BY started_at DESC LIMIT 1", [], |row| row.get(0)).unwrap();
    assert_eq!(proof["run_id"], run_id);
    let pcap = out.join(format!("scan-{run_id}.pcap"));
    if pcap.exists() {
        let dump = Command::new("tcpdump").args(["-nn", "-r", pcap.to_str().unwrap()]).output();
        if let Ok(dump) = dump {
            if dump.status.success() {
                let text = String::from_utf8_lossy(&dump.stdout);
                assert!(text.contains(&format!(".{port}")) || text.contains(&format!(":{port}")), "pcap missing target port {port}: {text}");
            }
        }
    }
}

fn write_legacy_schedule(path: &Path, cert_report: &Value, scan_cwd: Option<&str>, out_dir: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE runs (
            id TEXT PRIMARY KEY, started_at TEXT NOT NULL, profile TEXT NOT NULL,
            readiness INTEGER, failed INTEGER, report_json TEXT NOT NULL
        );
        CREATE TABLE schedule (
            id INTEGER PRIMARY KEY, targets TEXT NOT NULL, paths TEXT NOT NULL, profile TEXT NOT NULL,
            interval_hours INTEGER NOT NULL, last_run TEXT, out_dir TEXT NOT NULL DEFAULT 'kalpqc-out',
            dns INTEGER NOT NULL DEFAULT 1, timeout REAL NOT NULL DEFAULT 8, sites TEXT, geoip TEXT
        );",
    ).unwrap();
    let mut report = cert_report.clone();
    if let Some(object) = report.as_object_mut() {
        object.remove("scan_cwd");
        object.remove("cwd");
        object.remove("scan_root");
        if let Some(cwd) = scan_cwd {
            object.insert("scan_cwd".into(), Value::String(cwd.to_string()));
        }
    }
    conn.execute(
        "INSERT INTO runs (id, started_at, profile, readiness, failed, report_json) VALUES ('legacy', '2026-12-19T00:00:00Z', 'bank-baseline', 0, 1, ?1)",
        [report.to_string()],
    ).unwrap();
    conn.execute(
        "INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir, dns, timeout, last_run) VALUES ('[]', '[\"item.crt\"]', 'bank-baseline', 24, ?1, 0, 8, '2026-12-19T00:00:00Z')",
        [out_dir.to_str().unwrap()],
    ).unwrap();
}

fn file_subject(report: &Value) -> String {
    report["assets"].as_array().unwrap().iter().find_map(|asset| asset["facts"]["cert.subject"].as_str().map(str::to_string)).unwrap_or_default()
}

#[test]
fn high2_legacy_schedule_does_not_scan_a_same_named_file_in_another_directory() {
    let root = tempfile::tempdir().unwrap();
    let origin = root.path().join("origin");
    let other = root.path().join("other");
    std::fs::create_dir_all(origin.join("out")).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    std::fs::copy(sample_cert(), origin.join("item.crt")).unwrap();
    std::fs::copy(other_cert(), other.join("item.crt")).unwrap();

    let seed = Command::new(bin()).current_dir(&origin).args([
        "scan", "--path", "item.crt", "--no-dns", "--no-monitor", "--out", "seed",
    ]).output().unwrap();
    assert!(seed.status.success(), "{}", String::from_utf8_lossy(&seed.stderr));
    let report = read_json(&origin.join("seed/report.json"));

    // Output directory already exists, so 0.4.4 reaches the scan and opens the cwd file.
    let known = origin.join("known.db");
    write_legacy_schedule(&known, &report, Some(origin.to_str().unwrap()), &origin.join("out"));
    let from_known = Command::new(bin()).current_dir(&other).args([
        "monitor", "--force", "--history", known.to_str().unwrap(),
    ]).output().unwrap();
    assert!(from_known.status.success(), "{}", String::from_utf8_lossy(&from_known.stderr));
    let known_report = read_json(&origin.join("out/report.json"));
    let subject = file_subject(&known_report);
    assert!(subject.contains("rsa1024"), "scanned the wrong file: {subject}");
    assert!(!subject.contains("rsa2048"), "scanned the file in the scheduler directory: {subject}");
    let canonical = known_report["assets"].as_array().unwrap().iter().find_map(|asset| asset["facts"]["file.canonical"].as_str()).unwrap_or("");
    assert!(canonical.contains(origin.to_str().unwrap()), "canonical path left the original directory: {canonical}");

    let unknown_out = origin.join("unknown-out");
    std::fs::create_dir_all(&unknown_out).unwrap();
    let unknown = origin.join("unknown.db");
    write_legacy_schedule(&unknown, &report, None, &unknown_out);
    let from_unknown = Command::new(bin()).current_dir(&other).args([
        "monitor", "--force", "--history", unknown.to_str().unwrap(),
    ]).output().unwrap();
    assert!(!from_unknown.status.success(), "{}", String::from_utf8_lossy(&from_unknown.stdout));
    let stderr = String::from_utf8_lossy(&from_unknown.stderr);
    assert!(stderr.contains("relative schedule target") && stderr.contains("unknown"), "{stderr}");
    assert!(!unknown_out.join("report.json").exists());
    assert!(!other.join("out/report.json").exists());
}

#[test]
fn medium3_scheduled_rescan_recreates_a_missing_output_directory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    let history = dir.path().join("history.db");
    let out = dir.path().join("out");
    let first = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", out.to_str().unwrap(), "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    std::fs::rename(&out, dir.path().join("out-archived")).unwrap();
    let rescan = Command::new(bin()).args(["monitor", "--force", "--history", history.to_str().unwrap()]).output().unwrap();
    assert!(rescan.status.success(), "{}", String::from_utf8_lossy(&rescan.stderr));
    assert!(out.join("report.json").is_file());
    assert!(out.join("egress-proof.json").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0, "recreated output directory is group or world accessible: {mode:o}");
    }

    let locked = dir.path().join("locked");
    std::fs::create_dir_all(&locked).unwrap();
    let locked_out = locked.join("out");
    let locked_history = dir.path().join("locked.db");
    let seed = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", locked_out.to_str().unwrap(), "--history", locked_history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(seed.status.success(), "{}", String::from_utf8_lossy(&seed.stderr));
    std::fs::remove_dir_all(&locked_out).unwrap();
    let mut perms = std::fs::metadata(&locked).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&locked, perms).unwrap();
    let failed = Command::new(bin()).args(["monitor", "--force", "--history", locked_history.to_str().unwrap()]).output().unwrap();
    let mut restore = std::fs::metadata(&locked).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    restore.set_readonly(false);
    std::fs::set_permissions(&locked, restore).unwrap();
    assert!(!failed.status.success(), "{}", String::from_utf8_lossy(&failed.stderr));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(stderr.contains("cannot create output directory") || stderr.contains("egress proof"), "{stderr}");
    let conn = Connection::open(&locked_history).unwrap();
    let (export_status, runs): (String, i64) = conn.query_row(
        "SELECT export_status, (SELECT COUNT(*) FROM runs) FROM runs ORDER BY started_at DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert!(export_status.starts_with("failed:"), "{export_status}");
    assert_eq!(runs, 2);
    let proofs: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(|entry| entry.ok()).filter(|entry| entry.file_name().to_string_lossy().starts_with("egress-proof-")).collect();
    assert!(!proofs.is_empty(), "fallback egress proof missing");
}

fn site_id(placement: &kalpqc::locate::Placement) -> Option<String> {
    placement.site.as_ref().map(|site| site.id.clone())
}

#[test]
fn medium4_catalogue_matching_is_exact_then_most_specific() {
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path().join("data/app");
    let application = dir.path().join("data/application");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::create_dir_all(&application).unwrap();
    std::fs::copy(sample_cert(), app.join("cert.pem")).unwrap();
    std::fs::copy(other_cert(), application.join("cert.pem")).unwrap();
    let exact_path = app.join("cert.pem");
    let sites = dir.path().join("sites.yaml");
    std::fs::write(&sites, format!("\
sites:
  - id: exact
    name: Exact
  - id: wide
    name: Wide
  - id: narrow
    name: Narrow
  - id: app
    name: App
  - id: wrong
    name: Wrong
assets:
  - asset: cert.pem
    site: wrong
  - asset: {}
    site: exact
  - asset: {}
    site: app
  - asset: {}
    site: wide
subnets:
  - cidr: 10.0.0.0/8
    site: wide
  - cidr: 10.1.0.0/16
    site: narrow
", exact_path.display(), app.display(), dir.path().join("data").display())).unwrap();
    let catalogue = kalpqc::sites::load(Some(&sites)).unwrap();

    let exact = kalpqc::locate::locate_asset(&serde_json::json!({
        "name": exact_path.to_string_lossy(),
        "facts": {"file.path": exact_path.to_string_lossy(), "file.canonical": exact_path.to_string_lossy()}
    }), &catalogue, &[], None);
    assert_eq!(site_id(&exact).as_deref(), Some("exact"));

    let host = kalpqc::locate::locate_asset(&serde_json::json!({
        "name": "payments.bank.example:443",
        "facts": {"tls.host": "payments.bank.example", "net.ip": "10.9.1.1"}
    }), &catalogue, &[], None);
    // No exact host row here. The private address is outside the listed subnets.
    assert!(host.site.is_none() || site_id(&host).as_deref() != Some("wrong"));

    let cidr = kalpqc::locate::locate_asset(&serde_json::json!({
        "name": "core:443",
        "facts": {"tls.host": "core", "net.ip": "10.1.2.3"}
    }), &catalogue, &[], None);
    assert_eq!(site_id(&cidr).as_deref(), Some("narrow"));

    let prefix = kalpqc::locate::locate_asset(&serde_json::json!({
        "name": app.join("nested.pem").to_string_lossy(),
        "facts": {"file.path": app.join("nested.pem").to_string_lossy()}
    }), &catalogue, &[], None);
    assert_eq!(site_id(&prefix).as_deref(), Some("app"));

    let substring = kalpqc::locate::locate_asset(&serde_json::json!({
        "name": application.join("cert.pem").to_string_lossy(),
        "facts": {"file.path": application.join("cert.pem").to_string_lossy()}
    }), &catalogue, &[], None);
    assert_ne!(site_id(&substring).as_deref(), Some("app"), "substring match assigned /data/application to /data/app");
    assert_eq!(site_id(&substring).as_deref(), Some("wide"));

    let tie_sites = dir.path().join("tie.yaml");
    std::fs::write(&tie_sites, "\
sites:
  - id: left
    name: Left
  - id: right
    name: Right
assets:
  - asset: cert.pem
    site: left
  - asset: cert.pem
    site: right
patterns:
  - regex: '^(?P<site>pay)-'
    map:
      pay: left
  - regex: '^pay-(?P<site>api)'
    map:
      api: right
").unwrap();
    let tie = kalpqc::sites::load(Some(&tie_sites)).unwrap();
    let tied = kalpqc::locate::locate_asset(&serde_json::json!({
        "name": "cert.pem",
        "facts": {"file.path": "cert.pem"}
    }), &tie, &[], None);
    assert!(tied.site.is_none());
    assert_eq!(tied.confidence, "unknown");
    assert!(tied.note.clone().unwrap_or_default().contains("ambiguous"));

    let pattern_tie = kalpqc::locate::locate_asset(&serde_json::json!({
        "name": "pay-api.bank.example:443",
        "facts": {"tls.host": "pay-api.bank.example"}
    }), &tie, &[], None);
    assert!(pattern_tie.site.is_none());
    assert!(pattern_tie.note.unwrap_or_default().contains("ambiguous"));

    // The same substring and tie cases through the binary, which is what 0.4.4 ran.
    let cli_sites = dir.path().join("cli-sites.yaml");
    std::fs::write(&cli_sites, format!("\
sites:
  - id: app
    name: App
  - id: wide
    name: Wide
assets:
  - asset: {}
    site: app
  - asset: {}
    site: wide
", app.display(), dir.path().join("data").display())).unwrap();
    let cli_out = dir.path().join("cli-out");
    let cli = Command::new(bin()).args([
        "scan", "--path", application.join("cert.pem").to_str().unwrap(),
        "--sites", cli_sites.to_str().unwrap(), "--no-dns", "--no-monitor",
        "--out", cli_out.to_str().unwrap(),
    ]).output().unwrap();
    assert!(cli.status.success(), "{}", String::from_utf8_lossy(&cli.stderr));
    let cli_report = read_json(&cli_out.join("report.json"));
    let asset = cli_report["assets"].as_array().unwrap().iter().find(|asset| asset["kind"] == "file").unwrap();
    assert_ne!(asset["site"]["id"], "app", "{asset}");
    assert_eq!(asset["site"]["id"], "wide");

    let tie_out = dir.path().join("tie-out");
    let tie_cli = Command::new(bin()).args([
        "scan", "--path", app.join("cert.pem").to_str().unwrap(),
        "--sites", tie_sites.to_str().unwrap(), "--no-dns", "--no-monitor",
        "--out", tie_out.to_str().unwrap(),
    ]).output().unwrap();
    assert!(tie_cli.status.success(), "{}", String::from_utf8_lossy(&tie_cli.stderr));
    let tie_report = read_json(&tie_out.join("report.json"));
    let tie_asset = tie_report["assets"].as_array().unwrap().iter().find(|asset| asset["kind"] == "file").unwrap();
    assert!(tie_asset["site"].is_null(), "{tie_asset}");
    assert_eq!(tie_asset["confidence"], "unknown");
    assert!(tie_asset["location_note"].as_str().unwrap_or("").contains("ambiguous"), "{tie_asset}");
}

#[test]
fn medium5_failed_status_update_is_not_success() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    let history = dir.path().join("history.db");
    let first = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", "out", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let conn = Connection::open(&history).unwrap();
    conn.execute_batch("CREATE TRIGGER fail_status BEFORE UPDATE OF export_status ON runs BEGIN SELECT RAISE(ABORT, 'status blocked'); END;").unwrap();
    drop(conn);
    let second = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", "out", "--history", history.to_str().unwrap(),
    ]).output().unwrap();
    assert!(!second.status.success(), "{}", String::from_utf8_lossy(&second.stdout));
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains("export status"), "{stderr}");

    let missing = dir.path().join("missing.db");
    let seed = Command::new(bin()).current_dir(dir.path()).args([
        "scan", "--path", "item.crt", "--no-dns", "--out", "missing-out", "--history", missing.to_str().unwrap(),
    ]).output().unwrap();
    assert!(seed.status.success(), "{}", String::from_utf8_lossy(&seed.stderr));
    let store = kalpqc::history::Store::open_write(&missing).unwrap();
    let error = store.record_export_status("no-such-run", "ok", "skipped").unwrap_err();
    assert!(error.contains("export status"), "{error}");
    let commit = store.record_commit_status("no-such-run", "recorded").unwrap_err();
    assert!(commit.contains("commit status"), "{commit}");
}
