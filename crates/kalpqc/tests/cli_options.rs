//! The options a pipeline uses: `--sarif`, `--fail-on`, `--skip-check`, and `--ca`.
//! Each one changed a result on 0.4.5, which had none of them.

use kalpqc::history;
use serde_json::Value;
use std::io::{BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kalpqc")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture(relative: &str) -> PathBuf {
    repo_root().join("tests/fixtures").join(relative)
}

/// Run the binary from the repository root. Returns the exit code, stdout, and stderr.
fn run(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(bin()).current_dir(repo_root()).args(args).output().unwrap();
    (output.status.code().unwrap_or(-1), String::from_utf8_lossy(&output.stdout).into_owned(), String::from_utf8_lossy(&output.stderr).into_owned())
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn results<'a>(report: &'a Value, check: &str) -> Vec<&'a str> {
    report["results"].as_array().unwrap().iter()
        .filter(|row| row["check_id"] == check)
        .filter_map(|row| row["status"].as_str())
        .collect()
}

fn sarif_validator() -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(fixture("sarif/sarif-2.1.0.json")).unwrap()).unwrap();
    jsonschema::options().should_validate_formats(true).build(&schema).expect("SARIF 2.1.0 schema")
}

fn assert_valid_sarif(path: &Path) -> Value {
    let log = read_json(path);
    let errors: Vec<String> = sarif_validator().iter_errors(&log).map(|error| error.to_string()).collect();
    assert!(errors.is_empty(), "{}: {errors:?}", path.display());
    log
}

const SRCROOT: &str = "%SRCROOT%";

#[test]
fn sarif_is_valid_and_holds_the_failed_results() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let (code, _, stderr) = run(&["scan", "--path", "samples/local", "--no-dns", "--no-monitor", "--sarif", "--out", out.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");

    let log = assert_valid_sarif(&out.join("findings.sarif"));
    let report = read_json(&out.join("report.json"));
    let findings = read_json(&out.join("findings.json"));
    assert_eq!(report["options"]["sarif"], true);

    assert_eq!(log["version"], "2.1.0");
    let run = &log["runs"][0];
    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "kalpqc");
    assert_eq!(driver["version"], report["tool_version"]);
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), findings["findings"].as_array().unwrap().len());
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    assert_eq!(run["invocations"][0]["properties"]["runId"], report["run_id"]);

    // One rule per check. Every result names a rule at its index.
    let rules = driver["rules"].as_array().unwrap();
    let ids: Vec<&str> = rules.iter().filter_map(|rule| rule["id"].as_str()).collect();
    let mut unique = ids.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(ids.len(), unique.len());
    for result in results {
        let rule = &rules[result["ruleIndex"].as_u64().unwrap() as usize];
        assert_eq!(rule["id"], result["ruleId"]);
        let severity = result["properties"]["severity"].as_str().unwrap();
        let level = match severity {
            "critical" | "high" => "error",
            "medium" => "warning",
            _ => "note",
        };
        assert_eq!(result["level"], level, "{severity}");
        assert_eq!(rule["defaultConfiguration"]["level"], level);
        assert!(result["message"]["text"].as_str().is_some_and(|text| !text.is_empty()));
        // The fingerprint is the check id and the asset id, as in report.json.
        let fingerprint = result["partialFingerprints"]["kalpqcFinding/v1"].as_str().unwrap();
        assert!(fingerprint.starts_with(&format!("{}|", result["ruleId"].as_str().unwrap())), "{fingerprint}");
        assert!(report["results"].as_array().unwrap().iter().any(|row| row["fingerprint"] == fingerprint));
    }

    // A source line is located in the repository, by a path relative to the scan directory.
    let code = results.iter().find(|result| result["ruleId"] == "KQ-CODE-001" && result["properties"]["assetId"].as_str().is_some_and(|id| id.ends_with(":MD5")))
        .expect("the samples hash with MD5");
    let physical = &code["locations"][0]["physicalLocation"];
    assert_eq!(physical["artifactLocation"]["uri"], "samples/local/code/WeakCrypto.java");
    assert_eq!(physical["artifactLocation"]["uriBaseId"], SRCROOT);
    assert_eq!(physical["region"]["startLine"], 6);
    assert_eq!(physical["region"]["snippet"]["text"], "MessageDigest.getInstance(\"MD5\");");
    // The base is the scan directory as the process saw it, with `..` resolved.
    let cwd = std::fs::canonicalize(repo_root()).unwrap();
    assert_eq!(run["originalUriBaseIds"][SRCROOT]["uri"], format!("file://{}/", cwd.to_str().unwrap()));
    assert_eq!(run["columnKind"], "utf16CodeUnits");

    // A certificate file is located without a region, and the inventory row has no location.
    let file = results.iter().find(|result| result["ruleId"] == "KQ-FILE-001").expect("the samples hold a loose key");
    assert_eq!(file["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "samples/local/certs/rsa1024.key");
    assert!(file["locations"][0]["physicalLocation"].get("region").is_none());
    let inventory = results.iter().find(|result| result["ruleId"] == "HISTORY-DIFF").expect("HISTORY-DIFF fails with monitoring off");
    assert!(inventory.get("locations").is_none());
    assert_eq!(inventory["level"], "note");
}

#[test]
fn without_the_flag_no_sarif_is_written_and_an_earlier_one_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let (code, _, stderr) = run(&["scan", "--path", "samples/local", "--no-dns", "--no-monitor", "--sarif", "--out", out.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    assert!(out.join("findings.sarif").is_file());
    let (code, _, stderr) = run(&["scan", "--path", "samples/local", "--no-dns", "--no-monitor", "--out", out.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!out.join("findings.sarif").exists());
    assert_eq!(read_json(&out.join("report.json"))["options"]["sarif"], false);
}

#[test]
fn fail_on_exits_two_at_or_above_the_severity() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    // The samples fail critical, high, and medium checks.
    for severity in ["critical", "high", "medium", "low"] {
        let (code, stdout, _) = run(&["scan", "--path", "samples/local", "--no-dns", "--no-monitor", "--fail-on", severity, "--out", out.to_str().unwrap()]);
        assert_eq!(code, 2, "{severity}: {stdout}");
        assert!(stdout.contains(&format!("fail-on {severity}: ")), "{stdout}");
    }

    // Nothing to find. A gate at the lowest severity still passes.
    let quiet = tempfile::tempdir().unwrap();
    std::fs::write(quiet.path().join("notes.txt"), "no cryptography here\n").unwrap();
    let (code, stdout, stderr) = run(&["scan", "--path", quiet.path().to_str().unwrap(), "--no-dns", "--no-monitor", "--fail-on", "low", "--out", out.to_str().unwrap()]);
    assert_eq!(code, 0, "{stdout}{stderr}");

    // `info` is a note, never a gate. An unknown word is refused before anything runs.
    for bad in ["info", "urgent", ""] {
        let (code, stdout, stderr) = run(&["scan", "--path", "samples/local", "--no-dns", "--no-monitor", "--fail-on", bad, "--out", out.to_str().unwrap()]);
        assert_eq!(code, 1, "{bad:?}: {stdout}{stderr}");
        assert!(stderr.contains("unsupported --fail-on"), "{stderr}");
    }
}

#[test]
fn skip_check_reports_the_check_as_skipped_and_never_as_passed() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain");
    let skipped = dir.path().join("skipped");
    let (code, _, stderr) = run(&["scan", "--path", "samples/local", "--no-dns", "--no-monitor", "--out", plain.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    let (code, _, stderr) = run(&[
        "scan", "--path", "samples/local", "--no-dns", "--no-monitor", "--skip-check", "KQ-FILE-001", "--skip-check", "KQ-TLS-011", "--out", skipped.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");

    let before = read_json(&plain.join("report.json"));
    let after = read_json(&skipped.join("report.json"));
    for check in ["KQ-FILE-001", "KQ-TLS-011"] {
        assert!(results(&before, check).contains(&"failed"), "{check} fails on the samples");
        let statuses = results(&after, check);
        assert!(!statuses.is_empty());
        assert!(statuses.iter().all(|status| *status == "skipped"), "{check}: {statuses:?}");
    }
    let rows = after["results"].as_array().unwrap();
    let reason = rows.iter().find(|row| row["check_id"] == "KQ-FILE-001").unwrap()["reason"].as_str().unwrap();
    assert_eq!(reason, "Excluded on this run by --skip-check.");
    // Every other result is the same, and the score leaves the excluded checks out.
    for row in rows.iter().filter(|row| !matches!(row["check_id"].as_str(), Some("KQ-FILE-001") | Some("KQ-TLS-011"))) {
        let twin = before["results"].as_array().unwrap().iter().find(|other| other["fingerprint"] == row["fingerprint"]).unwrap();
        assert_eq!(twin["status"], row["status"]);
    }
    assert_eq!(after["scores"]["failed"].as_u64().unwrap() + 5, before["scores"]["failed"].as_u64().unwrap());
    assert_eq!(after["skipped_checks"], serde_json::json!(["KQ-FILE-001", "KQ-TLS-011"]));
    assert_eq!(after["options"]["skip_checks"], serde_json::json!(["KQ-FILE-001", "KQ-TLS-011"]));
    assert_eq!(after["options"]["ca_bundle"], Value::Null);
    let findings = read_json(&skipped.join("findings.json"));
    assert!(!findings["findings"].as_array().unwrap().iter().any(|finding| finding["check_id"] == "KQ-FILE-001"));

    // A check outside the profile is known, so it is accepted and changes nothing.
    let (code, _, stderr) = run(&["scan", "--path", "samples/local", "--no-dns", "--no-monitor", "--skip-check", "KQ-SSH-002", "--out", skipped.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    // A mistyped id stops the scan before anything is written.
    let (code, stdout, stderr) = run(&["scan", "--path", "samples/local", "--no-dns", "--no-monitor", "--skip-check", "KQ-FILE-999", "--out", skipped.to_str().unwrap()]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stderr.contains("unknown check KQ-FILE-999"), "{stderr}");
}

/// A local listener with the certificate a private CA signed.
fn serve_private_tls() -> u16 {
    let certs = rustls_pemfile::certs(&mut BufReader::new(std::fs::File::open(fixture("crypto/trust/site.crt")).unwrap()))
        .collect::<Result<Vec<_>, _>>().unwrap();
    let key = rustls_pemfile::private_key(&mut BufReader::new(std::fs::File::open(fixture("crypto/trust/site.key")).unwrap())).unwrap().unwrap();
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions().unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let Ok(mut conn) = rustls::ServerConnection::new(std::sync::Arc::new(config.clone())) else { continue };
            let mut tls = rustls::Stream::new(&mut conn, &mut stream);
            let mut buffer = [0u8; 4096];
            // Read the request, answer it, and wait for the client to close.
            let _ = tls.read(&mut buffer);
            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nStrict-Transport-Security: max-age=31536000\r\nConnection: close\r\n\r\n");
            let _ = tls.read(&mut buffer);
        }
    });
    port
}

#[test]
fn a_ca_bundle_makes_a_private_chain_trusted() {
    let port = serve_private_tls();
    let target = format!("127.0.0.1:{port}");
    let dir = tempfile::tempdir().unwrap();
    let bundle = fixture("crypto/trust/internal-ca.crt");

    let public = dir.path().join("public");
    let (code, _, stderr) = run(&["scan", &target, "--no-dns", "--no-monitor", "--timeout", "1", "--out", public.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    let report = read_json(&public.join("report.json"));
    let asset = &report["assets"].as_array().unwrap().iter().find(|asset| asset["kind"] == "tls").expect("the listener answers");
    assert_eq!(asset["facts"]["tls.reachable"], true);
    assert_eq!(asset["facts"]["tls.trusted"], false);
    assert_eq!(asset["facts"]["tls.trust_store"], "public");
    assert_eq!(results(&report, "KQ-TLS-008"), vec!["failed"]);

    let trusted = dir.path().join("trusted");
    let (code, _, stderr) = run(&[
        "scan", &target, "--no-dns", "--no-monitor", "--timeout", "1", "--ca", bundle.to_str().unwrap(), "--out", trusted.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let report = read_json(&trusted.join("report.json"));
    let asset = &report["assets"].as_array().unwrap().iter().find(|asset| asset["kind"] == "tls").unwrap();
    assert_eq!(asset["facts"]["tls.trusted"], true);
    assert_eq!(asset["facts"]["tls.trust_store"], "public+bundle");
    assert_eq!(results(&report, "KQ-TLS-008"), vec!["verified"]);
    assert_eq!(report["options"]["ca_bundle"], bundle.to_str().unwrap());

    // A bundle with no certificate in it stops the scan before it reaches a listener, whichever
    // way it is wrong.
    for (name, text, expected) in [
        ("empty.txt", "this is not a certificate\n", "holds no certificate"),
        ("cut-off.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n", "is not a PEM certificate file"),
    ] {
        let bundle = dir.path().join(name);
        std::fs::write(&bundle, text).unwrap();
        let refused = dir.path().join(format!("refused-{name}"));
        let (code, stdout, stderr) = run(&["scan", &target, "--no-dns", "--no-monitor", "--ca", bundle.to_str().unwrap(), "--out", refused.to_str().unwrap()]);
        assert_eq!(code, 1, "{stdout}{stderr}");
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!refused.join("report.json").exists(), "{name}");
    }
}

#[cfg(unix)]
#[test]
fn a_ca_bundle_is_refused_inside_the_sandbox() {
    // The container would not see the file. The message says so before Docker is looked for.
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("ca.pem");
    std::fs::write(&bundle, "").unwrap();
    let (code, _, stderr) = run(&["scan", "--path", "samples/local", "--sandbox", "--ca", bundle.to_str().unwrap(), "--out", dir.path().join("out").to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("--sandbox cannot read a CA bundle"), "{stderr}");
}

#[test]
fn a_rescan_repeats_the_skipped_checks_and_the_sarif_output() {
    let dir = tempfile::tempdir().unwrap();
    let history = dir.path().join("history.db");
    let out = dir.path().join("out");
    let bundle = dir.path().join("ca.pem");
    std::fs::copy(fixture("crypto/trust/internal-ca.crt"), &bundle).unwrap();
    let (code, stdout, stderr) = run(&[
        "scan", "--path", "samples/local", "--no-dns", "--skip-check", "KQ-FILE-001", "--skip-check", "KQ-TLS-011", "--sarif",
        "--ca", bundle.to_str().unwrap(), "--history", history.to_str().unwrap(), "--out", out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(out.join("findings.sarif").is_file());

    let schedule = history::load_schedule(&history).unwrap().expect("a monitored scan saves a schedule");
    assert_eq!(schedule.skip_checks, vec!["KQ-FILE-001".to_string(), "KQ-TLS-011".to_string()]);
    assert!(schedule.sarif);
    assert_eq!(schedule.ca_bundle.as_deref(), Some(bundle.to_str().unwrap()));

    // The file scan is clean where the first one was, so the rescan compares equal and writes
    // the same outputs.
    std::fs::remove_dir_all(&out).unwrap();
    let (code, stdout, stderr) = run(&["monitor", "--force", "--history", history.to_str().unwrap()]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let report = read_json(&out.join("report.json"));
    assert_eq!(report["options"]["skip_checks"], serde_json::json!(["KQ-FILE-001", "KQ-TLS-011"]));
    assert_eq!(report["options"]["ca_bundle"], bundle.to_str().unwrap());
    assert_eq!(report["options"]["sarif"], true);
    assert!(results(&report, "KQ-FILE-001").iter().all(|status| *status == "skipped"));
    assert!(out.join("findings.sarif").is_file());
    assert_valid_sarif(&out.join("findings.sarif"));
    // The schedule keeps the options for the next rescan as well.
    let schedule = history::load_schedule(&history).unwrap().unwrap();
    assert!(schedule.sarif);
    assert_eq!(schedule.skip_checks.len(), 2);
}

#[test]
fn a_wrong_argument_exits_1_and_help_exits_0() {
    // Exit code 2 says that a finding was found. A typo in a pipeline flag must not say that.
    let (code, _, stderr) = run(&["scan", "--path", "samples/local", "--fail-on", "hgh"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("unsupported --fail-on hgh"), "{stderr}");
    for args in [vec!["scan", "--no-such-flag"], vec!["scan", "--skip-check"], vec!["--no-such-command"], vec![]] {
        let (code, _, stderr) = run(&args);
        assert_eq!(code, 1, "{args:?}: {stderr}");
    }
    let (code, stdout, _) = run(&["--version"]);
    assert_eq!(code, 0);
    assert_eq!(stdout.trim(), format!("kalpqc {}", kalpqc::VERSION));
    let (code, stdout, _) = run(&["scan", "--help"]);
    assert_eq!(code, 0);
    for option in ["--fail-on", "--sarif", "--skip-check", "--ca"] {
        assert!(stdout.contains(option), "{option}: {stdout}");
    }
}
