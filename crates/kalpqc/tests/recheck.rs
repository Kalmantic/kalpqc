//! CLI recheck of the 0.4.1 follow-up review. Each case runs the real binary from a temp dir.
//! Assertions are the outcomes expected after the 0.4.2 fixes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kalpqc")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sample_cert() -> PathBuf {
    repo_root().join("samples/local/certs/rsa1024.crt")
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(bin()).current_dir(dir).args(args).env_remove("KALPQC_MONITOR").output().expect("kalpqc")
}

fn scan(dir: &Path, name: &str, path: &str, extra: &[&str]) -> Output {
    let history = format!("{name}.db");
    let mut args = vec!["scan", "--no-dns", "--out", name, "--history", &history, "--path", path];
    args.extend_from_slice(extra);
    run(dir, &args)
}

fn read_json(dir: &Path, name: &str, file: &str) -> serde_json::Value {
    let text = std::fs::read_to_string(dir.join(name).join(format!("{file}.json"))).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn history_status(report: &serde_json::Value) -> String {
    report["results"].as_array().unwrap().iter().find(|row| row["check_id"] == "HISTORY-DIFF").unwrap()["status"].as_str().unwrap().to_string()
}

fn file_asset(report: &serde_json::Value) -> &serde_json::Value {
    report["assets"].as_array().unwrap().iter().find(|asset| asset["kind"] == "file").unwrap()
}

fn setup() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(sample_cert(), dir.path().join("item.crt")).unwrap();
    std::fs::write(dir.path().join("sites.yaml"), "assets:\n  - asset: item.crt\n    site: HQ\n").unwrap();
    dir
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap_or(1)
}

#[test]
fn recheck_relative_rescan_keeps_identity_and_site() {
    let dir = setup();
    let first = scan(dir.path(), "first", "item.crt", &["--sites", "sites.yaml"]);
    assert_eq!(code(&first), 0, "{}", String::from_utf8_lossy(&first.stderr));
    let before = read_json(dir.path(), "first", "report");
    let rescan = run(dir.path(), &["monitor", "--force", "--history", "first.db"]);
    assert_eq!(code(&rescan), 0, "{}", String::from_utf8_lossy(&rescan.stderr));
    let after = read_json(dir.path(), "first", "report");
    assert_eq!(file_asset(&before)["asset_id"], file_asset(&after)["asset_id"]);
    assert_eq!(file_asset(&before)["name"], "item.crt");
    assert_eq!(file_asset(&after)["name"], "item.crt");
    assert_eq!(before["sites"].as_array().unwrap().len(), 1);
    assert_eq!(after["sites"].as_array().unwrap().len(), 1);
    let delta = read_json(dir.path(), "first", "diff");
    assert_eq!(delta["missing"].as_array().unwrap().len(), 0);
    assert_eq!(delta["new_weak_crypto"].as_array().unwrap().len(), 0);
}

#[test]
fn recheck_rescan_from_a_second_working_directory() {
    let dir = setup();
    let other = dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    let first = scan(dir.path(), "first", "item.crt", &["--sites", "sites.yaml"]);
    assert_eq!(code(&first), 0, "{}", String::from_utf8_lossy(&first.stderr));
    let before = read_json(dir.path(), "first", "report");
    let history = dir.path().join("first.db");
    let rescan = Command::new(bin())
        .current_dir(&other)
        .args(["monitor", "--force", "--history", history.to_str().unwrap()])
        .env_remove("KALPQC_MONITOR")
        .output()
        .unwrap();
    assert_eq!(code(&rescan), 0, "{}", String::from_utf8_lossy(&rescan.stderr));
    let after = read_json(dir.path(), "first", "report");
    assert_eq!(file_asset(&before)["asset_id"], file_asset(&after)["asset_id"]);
    assert_eq!(after["sites"].as_array().unwrap().len(), 1);
    let delta = read_json(dir.path(), "first", "diff");
    assert_eq!(delta["missing"].as_array().unwrap().len(), 0);
}

#[test]
fn recheck_equivalent_paths_do_not_duplicate() {
    let dir = setup();
    let out = scan(dir.path(), "dup", "item.crt", &["--no-monitor", "--path", "./item.crt"]);
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    let cbom = read_json(dir.path(), "dup", "cbom");
    let refs: Vec<_> = cbom["components"].as_array().unwrap().iter().filter_map(|row| row["bom-ref"].as_str()).collect();
    let unique: std::collections::BTreeSet<_> = refs.iter().copied().collect();
    assert_eq!(refs.len(), unique.len(), "{refs:?}");
    assert_eq!(refs.iter().filter(|item| item.starts_with("cert:")).count(), 1);
}

#[test]
fn recheck_explicit_baseline_is_used_with_default_monitoring() {
    let dir = setup();
    assert_eq!(code(&scan(dir.path(), "first", "item.crt", &[])), 0);
    let valid = scan(dir.path(), "valid", "item.crt", &["--baseline", "first/report.json"]);
    assert!(matches!(code(&valid), 0 | 2), "{}", String::from_utf8_lossy(&valid.stderr));
    assert!(dir.path().join("valid/diff.json").exists());

    std::fs::write(dir.path().join("bad.json"), "{}\n").unwrap();
    let bad = scan(dir.path(), "bad", "item.crt", &["--baseline", "bad.json"]);
    assert_ne!(code(&bad), 0);
    assert_ne!(code(&bad), 2);

    // Fresh history: --baseline latest is an explicit initialisation failure.
    let latest_fresh = scan(dir.path(), "latest-fresh", "item.crt", &["--baseline", "latest"]);
    assert_ne!(code(&latest_fresh), 0);
    assert_ne!(code(&latest_fresh), 2);
    assert!(String::from_utf8_lossy(&latest_fresh.stderr).contains("initialisation"));

    let latest = run(dir.path(), &["scan", "--no-dns", "--out", "latest", "--history", "first.db", "--path", "item.crt", "--baseline", "latest"]);
    assert!(matches!(code(&latest), 0 | 2), "{}", String::from_utf8_lossy(&latest.stderr));
    assert!(dir.path().join("latest/diff.json").exists());

    let control = scan(dir.path(), "control", "item.crt", &["--baseline", "first/report.json", "--no-monitor"]);
    assert!(matches!(code(&control), 0 | 2), "{}", String::from_utf8_lossy(&control.stderr));
    assert!(dir.path().join("control/diff.json").exists());
}

#[test]
fn recheck_quoted_false_config_is_rejected() {
    let dir = setup();
    std::fs::write(dir.path().join("config.yaml"), "monitoring:\n  enabled: \"false\"\n").unwrap();
    let out = scan(dir.path(), "config", "item.crt", &["--config", "config.yaml"]);
    assert_ne!(code(&out), 0);
    assert!(!dir.path().join("config.db").exists());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("enabled") || stderr.contains("invalid type") || stderr.contains("invalid config"), "{stderr}");
}

#[test]
fn recheck_empty_assessment_is_not_assessed() {
    let dir = setup();
    std::fs::create_dir_all(dir.path().join("empty")).unwrap();
    let out = scan(dir.path(), "blank", "empty", &["--no-monitor"]);
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    let report = read_json(dir.path(), "blank", "report");
    assert!(report["scores"]["readiness"].is_null());
    let html = std::fs::read_to_string(dir.path().join("blank/report.html")).unwrap();
    assert!(html.contains("Not assessed"));
    assert!(!html.contains("Overall readiness 0"));
}

#[test]
fn recheck_wrong_readiness_type_is_rejected() {
    let dir = setup();
    assert_eq!(code(&scan(dir.path(), "first", "item.crt", &["--no-monitor"])), 0);
    let mut report = read_json(dir.path(), "first", "report");
    report["executive"]["readiness"] = serde_json::json!("invalid");
    std::fs::write(dir.path().join("invalid.json"), serde_json::to_string(&report).unwrap()).unwrap();
    for cmd in ["report", "regulator-draft"] {
        let out = run(dir.path(), &[cmd, "--report", "invalid.json", "--out", "invalid"]);
        assert_ne!(code(&out), 0, "{cmd}");
    }
}

#[test]
fn recheck_directory_occupying_diff_md_keeps_history_status() {
    let dir = setup();
    std::fs::create_dir_all(dir.path().join("late/diff.md")).unwrap();
    let first = scan(dir.path(), "late", "item.crt", &[]);
    assert_eq!(code(&first), 0, "{}", String::from_utf8_lossy(&first.stderr));
    let second = scan(dir.path(), "late", "item.crt", &[]);
    assert_ne!(code(&second), 0);
    let disk = read_json(dir.path(), "late", "report");
    let stored = kalpqc::history::latest(&dir.path().join("late.db")).unwrap().unwrap();
    assert_eq!(history_status(&stored), history_status(&disk));
    assert_eq!(history_status(&disk), "verified");
}

#[test]
fn recheck_unreadable_explicit_file_fails() {
    if running_as_root() {
        eprintln!("skipping unreadable-file check: running as root, mode 000 is still readable");
        return;
    }
    let dir = setup();
    std::fs::copy(sample_cert(), dir.path().join("locked.crt")).unwrap();
    set_mode(&dir.path().join("locked.crt"), 0o000);
    let out = scan(dir.path(), "locked", "locked.crt", &["--no-monitor"]);
    set_mode(&dir.path().join("locked.crt"), 0o644);
    assert_ne!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot read") || stderr.contains("locked.crt") || stderr.contains("Permission"), "{stderr}");
}

#[test]
fn recheck_history_error_replaces_stale_proof() {
    let dir = setup();
    std::fs::write(dir.path().join("bad.db"), "unusable database").unwrap();
    std::fs::create_dir_all(dir.path().join("failed")).unwrap();
    std::fs::write(dir.path().join("failed/egress-proof.json"), "{\"prior\":true}\n").unwrap();
    let out = run(dir.path(), &["scan", "--path", "item.crt", "--history", "bad.db", "--out", "failed", "--no-dns"]);
    assert_ne!(code(&out), 0);
    let proof: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.path().join("failed/egress-proof.json")).unwrap()).unwrap();
    assert!(proof.get("prior").is_none());
    assert!(proof.get("run_id").is_some());
    let report = read_json(dir.path(), "failed", "report");
    assert_eq!(proof["run_id"], report["run_id"]);
}

#[test]
fn recheck_invalid_cloud_data_names_the_file() {
    let dir = setup();
    std::fs::write(dir.path().join("ranges.json"), "{").unwrap();
    std::fs::write(dir.path().join("ranges.yaml"), "cloud_ranges: [ranges.json]\n").unwrap();
    let out = scan(dir.path(), "ranges", "item.crt", &["--sites", "ranges.yaml", "--no-monitor"]);
    assert_ne!(code(&out), 0);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ranges.json"), "{stderr}");
}

#[test]
fn recheck_explicit_baseline_beats_populated_history() {
    let dir = setup();
    assert_eq!(code(&scan(dir.path(), "first", "item.crt", &[])), 0);
    std::fs::create_dir_all(dir.path().join("empty")).unwrap();
    assert_eq!(code(&scan(dir.path(), "fallback", "empty", &[])), 0);
    let second = scan(dir.path(), "fallback", "empty", &["--baseline", "first/report.json"]);
    assert!(matches!(code(&second), 0 | 2), "{}", String::from_utf8_lossy(&second.stderr));
    let delta = read_json(dir.path(), "fallback", "diff");
    assert!(!delta["missing"].as_array().unwrap().is_empty(), "{delta}");
}

#[test]
fn recheck_csv_path_rescans_from_another_directory() {
    let dir = setup();
    std::fs::write(dir.path().join("targets.csv"), "host,ports,kind\nitem.crt,,\n").unwrap();
    let first = run(dir.path(), &["scan", "--targets-file", "targets.csv", "--no-dns", "--out", "csv", "--history", "csv.db"]);
    assert_eq!(code(&first), 0, "{}", String::from_utf8_lossy(&first.stderr));
    let before = read_json(dir.path(), "csv", "report");
    assert_eq!(file_asset(&before)["kind"], "file");
    let other = dir.path().join("elsewhere");
    std::fs::create_dir_all(&other).unwrap();
    let history = dir.path().join("csv.db");
    let rescan = Command::new(bin())
        .current_dir(&other)
        .args(["monitor", "--force", "--history", history.to_str().unwrap()])
        .env_remove("KALPQC_MONITOR")
        .output()
        .unwrap();
    assert_eq!(code(&rescan), 0, "{}", String::from_utf8_lossy(&rescan.stderr));
    let after = read_json(dir.path(), "csv", "report");
    assert_eq!(file_asset(&before)["asset_id"], file_asset(&after)["asset_id"]);
}

fn running_as_root() -> bool {
    std::fs::read_to_string("/proc/self/status").ok().and_then(|text| {
        text.lines().find_map(|line| line.strip_prefix("Uid:").and_then(|rest| rest.split_whitespace().next()?.parse::<u32>().ok()))
    }) == Some(0)
}

fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(mode);
        std::fs::set_permissions(path, perms).unwrap();
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}
