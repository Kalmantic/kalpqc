//! Continuous monitoring stays local: history, diff, living CBOM, and egress proof.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kalpqc")
}

fn repo_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scan(out: &std::path::Path, history: &std::path::Path, config: Option<&std::path::Path>, extra: &[&str]) {
    let sample = repo_root().join("samples/local");
    let mut cmd = Command::new(bin());
    cmd.args([
        "scan",
        "--path",
        sample.to_str().unwrap(),
        "--profile",
        "bank-baseline",
        "--no-dns",
        "--out",
        out.to_str().unwrap(),
        "--history",
        history.to_str().unwrap(),
    ]);
    if let Some(config) = config {
        cmd.args(["--config", config.to_str().unwrap()]);
    }
    cmd.args(extra);
    let status = cmd.status().expect("run kalpqc");
    assert!(status.success());
}

#[test]
fn monitored_rescan_writes_diff_cbom_and_egress_proof() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let history = dir.path().join("history.db");
    scan(&out, &history, None, &[]);
    assert!(history.exists());
    assert!(out.join("cbom.json").exists());
    assert!(out.join("egress-proof.json").exists());
    // A second monitored scan has a previous run, so it writes the diff.
    scan(&out, &history, None, &[]);
    let diff: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(out.join("diff.json")).unwrap()).unwrap();
    assert!(diff.get("new_weak_crypto").is_some());
    assert!(diff.get("fixed").is_some());
    assert!(diff.get("certs_nearing_expiry").is_some());
    assert!(diff.get("newly_hit_deadlines").is_some());
    assert!(out.join("diff.md").exists());
    assert!(out.join("alerts.jsonl").exists());
    let proof: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(out.join("egress-proof.json")).unwrap()).unwrap();
    assert_eq!(proof["telemetry"], false);
    assert_eq!(proof["unexpected"], 0);
    assert!(out.join("cbom.json").exists());
    // Export and alert status must be terminal after the rescan, not left pending.
    let conn = rusqlite::Connection::open(&history).unwrap();
    let (export_status, alert_status): (String, String) = conn.query_row(
        "SELECT export_status, alert_status FROM runs ORDER BY started_at DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert_ne!(export_status, "pending");
    assert_ne!(alert_status, "pending");
    assert_eq!(export_status, "ok");
}

#[test]
fn no_monitor_skips_history_and_monitor_is_a_noop() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let history = dir.path().join("history.db");
    scan(&out, &history, None, &["--no-monitor"]);
    assert!(!history.exists());
    let status = Command::new(bin())
        .args(["monitor", "--no-monitor", "--history", history.to_str().unwrap(), "--force"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn local_webhook_is_posted_and_public_webhook_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        String::from_utf8_lossy(&buf).contains("POST")
    });
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let history = dir.path().join("history.db");
    let config = dir.path().join("kalpqc.yaml");
    std::fs::write(&config, format!("monitoring:\n  enabled: true\n  webhook_url: http://127.0.0.1:{port}/kalpqc\n")).unwrap();
    scan(&out, &history, Some(&config), &[]);
    scan(&out, &history, Some(&config), &[]);
    assert!(server.join().unwrap());
    let proof: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(out.join("egress-proof.json")).unwrap()).unwrap();
    assert_eq!(proof["telemetry"], false);
    assert_eq!(proof["unexpected"], 0);
    // The webhook runs after the first proof write. The rewrite must keep that connection.
    let rows = proof["connections"].as_array().cloned().unwrap_or_default();
    assert!(rows.iter().any(|row| row["port"] == port), "webhook connection missing after proof rewrite: {rows:?}");

    let public = dir.path().join("public.yaml");
    std::fs::write(&public, "monitoring:\n  enabled: true\n  webhook_url: http://8.8.8.8/kalpqc\n").unwrap();
    let out2 = dir.path().join("out2");
    let history2 = dir.path().join("history2.db");
    scan(&out2, &history2, Some(&public), &[]);
    scan(&out2, &history2, Some(&public), &[]);
    // The public webhook is refused. The file scan still records no unexpected egress.
    let proof: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(out2.join("egress-proof.json")).unwrap()).unwrap();
    assert_eq!(proof["unexpected"], 0);
    assert_eq!(proof["connections"].as_array().unwrap().len(), 0);
}
