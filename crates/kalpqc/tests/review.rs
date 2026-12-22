//! CLI regressions for the 0.4.0 functional review. These tests stay local and offline.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kalpqc")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sample_cert() -> PathBuf {
    repo_root().join("samples/local/certs/rsa2048.crt")
}

fn scan(args: &[&str]) -> std::process::Output {
    Command::new(bin()).args(args).output().expect("kalpqc")
}

#[test]
fn review_01_missing_root_exits_nonzero() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such-root");
    let out = scan(&[
        "scan", "--path", missing.to_str().unwrap(), "--no-dns", "--no-monitor",
        "--out", dir.path().join("out").to_str().unwrap(),
        "--history", dir.path().join("history.db").to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("readiness 100"));
}

#[test]
fn review_03_example_csv_keeps_declared_ports() {
    let rows = kalpqc::targets::load_file(repo_root().join("examples/targets.csv").to_str().unwrap()).unwrap();
    assert_eq!(rows[0].kind, "tls");
    assert_eq!(rows[0].ports, vec![443]);
    assert_eq!(rows[1].kind, "auto");
    assert_eq!(rows[1].ports, vec![443, 22]);
    assert_eq!(rows[2].kind, "tls");
    assert_eq!(rows[2].ports, vec![443]);
}

#[test]
fn review_04_schedule_keeps_typed_target() {
    let dir = tempfile::tempdir().unwrap();
    let history = dir.path().join("history.db");
    let out = scan(&[
        "scan", "127.0.0.1:9", "--timeout", "1", "--no-dns",
        "--out", dir.path().join("out").to_str().unwrap(),
        "--history", history.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let schedule = kalpqc::history::load_schedule(&history).unwrap().unwrap();
    let targets = kalpqc::targets::decode_targets(&schedule.targets);
    assert_eq!(targets[0].host, "127.0.0.1");
    assert_eq!(targets[0].ports, vec![9]);
    assert_eq!(targets[0].kind, "tls");
}

#[test]
fn review_05_comma_path_survives_rescan() {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("a,b.crt");
    std::fs::copy(sample_cert(), &cert).unwrap();
    let history = dir.path().join("history.db");
    let out_dir = dir.path().join("out");
    let first = scan(&[
        "scan", "--path", cert.to_str().unwrap(), "--no-dns",
        "--out", out_dir.to_str().unwrap(),
        "--history", history.to_str().unwrap(),
    ]);
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let schedule = kalpqc::history::load_schedule(&history).unwrap().unwrap();
    let paths = kalpqc::targets::decode_paths(&schedule.paths);
    assert_eq!(paths.len(), 1);
    assert!(paths[0].ends_with("a,b.crt"));
    let second = Command::new(bin())
        .args(["monitor", "--force", "--history", history.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(second.status.success(), "{}", String::from_utf8_lossy(&second.stderr));
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(out_dir.join("report.json")).unwrap()).unwrap();
    let names: Vec<_> = report["assets"].as_array().unwrap().iter().filter_map(|asset| asset["name"].as_str()).collect();
    assert!(names.iter().any(|name| name.ends_with("a,b.crt")), "{names:?}");
}

#[test]
fn review_07_bad_history_path_fails() {
    let dir = tempfile::tempdir().unwrap();
    let history = dir.path().join("history.db");
    std::fs::write(&history, "not sqlite").unwrap();
    let out = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--no-dns",
        "--out", dir.path().join("out").to_str().unwrap(),
        "--history", history.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("monitoring on"));
}

#[test]
fn review_08_mcp_stdio_accepts_newline_json() {
    let mut child = Command::new(bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(stdin, "{}", serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}})).unwrap();
    }
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let reply: serde_json::Value = serde_json::from_str(line.trim()).expect(&line);
    assert_eq!(reply["id"], 1);
    assert_eq!(reply["result"]["serverInfo"]["name"], "kalpqc");
}

#[test]
fn review_10_history_diff_follows_recording() {
    let dir = tempfile::tempdir().unwrap();
    let out_dir = dir.path().join("out");
    let off = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--no-dns", "--no-monitor",
        "--out", out_dir.to_str().unwrap(),
        "--history", dir.path().join("history.db").to_str().unwrap(),
    ]);
    assert!(off.status.success(), "{}", String::from_utf8_lossy(&off.stderr));
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(out_dir.join("report.json")).unwrap()).unwrap();
    let history = report["results"].as_array().unwrap().iter().find(|row| row["check_id"] == "HISTORY-DIFF").unwrap();
    assert_eq!(history["status"], "failed");

    let bad = dir.path().join("bad.db");
    std::fs::write(&bad, "not sqlite").unwrap();
    let failed = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--no-dns",
        "--out", dir.path().join("out2").to_str().unwrap(),
        "--history", bad.to_str().unwrap(),
    ]);
    assert!(!failed.status.success());
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.path().join("out2/report.json")).unwrap()).unwrap();
    let history = report["results"].as_array().unwrap().iter().find(|row| row["check_id"] == "HISTORY-DIFF").unwrap();
    assert_eq!(history["status"], "failed");
}

#[test]
fn review_11_overlapping_roots_do_not_duplicate_bom_refs() {
    let dir = tempfile::tempdir().unwrap();
    let sample = repo_root().join("samples/local");
    let certs = sample.join("certs");
    let out_dir = dir.path().join("out");
    let out = scan(&[
        "scan", "--path", sample.to_str().unwrap(), "--path", certs.to_str().unwrap(),
        "--no-dns", "--no-monitor",
        "--out", out_dir.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let cbom: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(out_dir.join("cbom.json")).unwrap()).unwrap();
    let refs: Vec<_> = cbom["components"].as_array().unwrap().iter().filter_map(|row| row["bom-ref"].as_str()).collect();
    let unique: std::collections::BTreeSet<_> = refs.iter().copied().collect();
    assert_eq!(refs.len(), unique.len());
}

#[test]
fn review_12_rescan_keeps_sites() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    // Relative spellings are the default operator input. The earlier test used only absolute paths.
    std::fs::write(dir.path().join("sites.yaml"), "sites:\n  - id: hq\n    name: HQ\n    city: Mumbai\n    state: Maharashtra\n    country: IN\n    type: office\nassets:\n  - asset: item.crt\n    site: hq\n").unwrap();
    let history = dir.path().join("history.db");
    let first = Command::new(bin())
        .current_dir(dir.path())
        .args(["scan", "--path", "item.crt", "--sites", "sites.yaml", "--no-dns", "--out", "out", "--history", history.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let before: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.path().join("out/report.json")).unwrap()).unwrap();
    let site = before["assets"].as_array().unwrap().iter().find(|asset| asset["kind"] == "file").unwrap()["site"]["id"].clone();
    assert_eq!(site, "hq");
    let second = Command::new(bin()).args(["monitor", "--force", "--history", history.to_str().unwrap()]).output().unwrap();
    assert!(second.status.success(), "{}", String::from_utf8_lossy(&second.stderr));
    let after: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.path().join("out/report.json")).unwrap()).unwrap();
    let site = after["assets"].as_array().unwrap().iter().find(|asset| asset["kind"] == "file").unwrap()["site"]["id"].clone();
    assert_eq!(site, "hq");
    let before_id = before["assets"].as_array().unwrap().iter().find(|asset| asset["kind"] == "file").unwrap()["asset_id"].clone();
    let after_id = after["assets"].as_array().unwrap().iter().find(|asset| asset["kind"] == "file").unwrap()["asset_id"].clone();
    assert_eq!(before_id, after_id);
}

#[test]
fn review_13_baseline_typo_fails() {
    let dir = tempfile::tempdir().unwrap();
    let out = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--no-dns", "--no-monitor",
        "--baseline", "latesst",
        "--out", dir.path().join("out").to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unsupported baseline"));

    // An existing but invalid report must fail even with monitoring left on.
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, "{}\n").unwrap();
    let invalid = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--no-dns",
        "--baseline", bad.to_str().unwrap(),
        "--out", dir.path().join("out-bad").to_str().unwrap(),
        "--history", dir.path().join("history.db").to_str().unwrap(),
    ]);
    assert!(!invalid.status.success(), "{}", String::from_utf8_lossy(&invalid.stderr));
}

#[test]
fn review_14_latest_baseline_is_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let history = dir.path().join("missing.db");
    let out = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--no-dns", "--no-monitor",
        "--baseline", "latest",
        "--history", history.to_str().unwrap(),
        "--out", dir.path().join("out").to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(!history.exists());
}

#[test]
fn review_15_empty_report_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("empty.json");
    std::fs::write(&report, "{}\n").unwrap();
    let report_cmd = Command::new(bin()).args(["report", "--report", report.to_str().unwrap(), "--out", dir.path().to_str().unwrap()]).output().unwrap();
    assert!(!report_cmd.status.success());
    let draft = Command::new(bin()).args(["regulator-draft", "--report", report.to_str().unwrap(), "--out", dir.path().to_str().unwrap()]).output().unwrap();
    assert!(!draft.status.success());
}

#[test]
fn review_16_draft_counts_components_from_the_report() {
    let dir = tempfile::tempdir().unwrap();
    let out_dir = dir.path().join("out");
    let scanned = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--no-dns", "--no-monitor",
        "--out", out_dir.to_str().unwrap(),
    ]);
    assert!(scanned.status.success());
    std::fs::write(out_dir.join("cbom.json"), "{\"components\":[]}\n").unwrap();
    let draft_dir = dir.path().join("draft");
    let draft = Command::new(bin()).args([
        "regulator-draft", "--report", out_dir.join("report.json").to_str().unwrap(),
        "--out", draft_dir.to_str().unwrap(),
    ]).output().unwrap();
    assert!(draft.status.success(), "{}", String::from_utf8_lossy(&draft.stderr));
    let text = std::fs::read_to_string(draft_dir.join("rbi-qsafe-draft.md")).unwrap();
    assert!(!text.contains("CBOM with 0 component"));
}

#[test]
fn review_19_stale_pcap_is_not_this_run() {
    let dir = tempfile::tempdir().unwrap();
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(out_dir.join("scan.pcap"), "old").unwrap();
    let out = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--no-dns", "--no-monitor",
        "--out", out_dir.to_str().unwrap(),
    ]);
    assert!(out.status.success());
    let proof: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(out_dir.join("egress-proof.json")).unwrap()).unwrap();
    assert_ne!(proof["pcap"], "scan.pcap");
}

#[test]
fn review_20_stale_diff_is_cleared() {
    let dir = tempfile::tempdir().unwrap();
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(out_dir.join("diff.json"), "{}\n").unwrap();
    std::fs::write(out_dir.join("diff.md"), "old\n").unwrap();
    let out = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--no-dns", "--no-monitor",
        "--out", out_dir.to_str().unwrap(),
    ]);
    assert!(out.status.success());
    assert!(!out_dir.join("diff.json").exists());
    assert!(!out_dir.join("diff.md").exists());
}

#[test]
fn review_23_force_watch_runs_first_iteration() {
    let dir = tempfile::tempdir().unwrap();
    let history = dir.path().join("history.db");
    let out_dir = dir.path().join("out");
    let first = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--no-dns",
        "--out", out_dir.to_str().unwrap(),
        "--history", history.to_str().unwrap(),
    ]);
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let before = std::fs::read_to_string(out_dir.join("report.json")).unwrap();
    struct Once;
    impl kalpqc::monitor::Clock for Once {
        fn now(&self) -> time::OffsetDateTime { time::OffsetDateTime::now_utc() }
        fn sleep(&self, _seconds: u64) {}
    }
    kalpqc::monitor::watch_with(&history, None, true, &Once, Some(1)).unwrap();
    let after = std::fs::read_to_string(out_dir.join("report.json")).unwrap();
    assert_ne!(before, after);
}

#[test]
fn review_24_schedule_paths_are_absolute() {
    let dir = tempfile::tempdir().unwrap();
    let work_a = dir.path().join("a");
    let work_b = dir.path().join("b");
    std::fs::create_dir_all(&work_a).unwrap();
    std::fs::create_dir_all(&work_b).unwrap();
    std::fs::copy(sample_cert(), work_a.join("cert.crt")).unwrap();
    let history = dir.path().join("history.db");
    let status = Command::new(bin())
        .current_dir(&work_a)
        .args(["scan", "--path", "cert.crt", "--no-dns", "--out", "out", "--history", history.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());
    let schedule = kalpqc::history::load_schedule(&history).unwrap().unwrap();
    let paths = kalpqc::targets::decode_paths(&schedule.paths);
    assert!(Path::new(&paths[0]).is_absolute());
    assert!(Path::new(&schedule.out_dir).is_absolute());
    let status = Command::new(bin())
        .current_dir(&work_b)
        .args(["monitor", "--force", "--history", history.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());
    assert!(work_a.join("out/report.json").exists());
}

#[test]
fn review_27_missing_config_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let out = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--no-dns",
        "--config", dir.path().join("missing.yaml").to_str().unwrap(),
        "--out", dir.path().join("out").to_str().unwrap(),
    ]);
    assert!(!out.status.success());
}

#[test]
fn review_28_sandbox_rejects_baseline() {
    let dir = tempfile::tempdir().unwrap();
    let out = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--sandbox", "--baseline", "latest",
        "--out", dir.path().join("out").to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("baseline"));
}

#[test]
fn review_29_missing_geoip_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let sites = dir.path().join("sites.yaml");
    std::fs::write(&sites, "geoip: missing.mmdb\nsites: []\n").unwrap();
    let out = scan(&[
        "scan", "--path", sample_cert().to_str().unwrap(), "--sites", sites.to_str().unwrap(),
        "--no-dns", "--no-monitor",
        "--out", dir.path().join("out").to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("GeoIP") || String::from_utf8_lossy(&out.stderr).contains("missing.mmdb"));
}

#[test]
fn review_31_permission_findings_are_separate_from_umask() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("open.key");
    std::fs::copy(repo_root().join("samples/local/certs/rsa2048.key"), &key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&key).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&key, perms).unwrap();
    }
    let report = kalpqc::engine::run_scan(&[], &kalpqc::engine::ScanOptions {
        profile: "bank-baseline".into(),
        paths: vec![key.to_string_lossy().into_owned()],
        timeout: 1.0,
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
    }).unwrap();
    #[cfg(unix)]
    {
        let failed = report["results"].as_array().unwrap().iter().any(|row| row["check_id"] == "KQ-FILE-001" && row["status"] == "failed");
        assert!(failed);
    }
}
