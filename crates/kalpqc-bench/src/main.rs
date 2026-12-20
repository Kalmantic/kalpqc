//! Local lab benchmark. Scores KalPQC and comparison tools against the answer key.
//! Comparison tools run in their own containers. Those containers may use any language.
//! Scans stay on the lab network. Public discovery is not used.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const TLS: &[&str] = &[
    "tls-rsa1024", "tls-rsa2048", "tls-sha1", "tls-legacy", "tls-weak-cipher",
    "tls-expiring", "tls-p256", "tls-hybrid", "tls-clean",
];
const SSH: &[&str] = &["ssh-weak-kex", "ssh-rsa-hostkey", "ssh-pq"];

fn main() {
    let score_only = std::env::args().any(|arg| arg == "--score-only");
    let root = repo_root();
    let out = root.join("bench/out");
    std::fs::create_dir_all(&out).ok();
    let key = load_key(&root.join("bench/answer-key.yaml"));
    let mut results = Vec::new();
    if score_only {
        // Rescore saved outputs. Do not start containers or contact the lab again.
        results.push(score_saved_kalpqc(&out, &key));
        results.push(score_saved_testssl(&out, &key));
        results.push(score_saved_sshaudit(&out, &key));
        results.push(score_saved_pqready(&out, &key));
        results.push(score_saved_acscanner(&out, &key));
    } else {
        prepare_files(&root);
        let _ = docker(&["compose", "-f", root.join("bench/docker-compose.yml").to_str().unwrap(), "up", "-d"]);
        ensure_forward();
        results.push(run_kalpqc(&root, &out, &key));
        results.push(run_testssl(&out, &key));
        results.push(run_sshaudit(&out, &key));
        results.push(run_pqready(&root, &out, &key));
        results.push(run_acscanner(&out, &key));
    }
    results.push(missing("cbomkit-sonar-cryptography", "SonarQube plus the sonar-cryptography plugin was not started in this run."));
    std::fs::write(out.join("scores.json"), serde_json::to_string_pretty(&results).unwrap() + "\n").ok();
    write_results(&root, &results);
    println!("wrote {}", root.join("bench/RESULTS.md").display());
}

fn run_kalpqc(root: &Path, out: &Path, key: &[Value]) -> Value {
    let dest = out.join("kalpqc");
    let _ = std::fs::remove_dir_all(&dest);
    std::fs::create_dir_all(&dest).ok();
    let binary = root.join("target/release/kalpqc");
    let binary = if binary.exists() { binary } else { root.join("target/debug/kalpqc") };
    let mut args = vec!["scan".to_string()];
    for host in TLS {
        args.push(format!("{host}:443"));
    }
    for host in SSH {
        args.push(format!("{host}:22"));
    }
    args.extend([
        "--path".into(), root.join("bench/files").to_string_lossy().into(),
        "--path".into(), root.join("bench/code").to_string_lossy().into(),
        "--profile".into(), "bank-baseline".into(),
        "--no-dns".into(), "--timeout".into(), "4".into(),
        "--no-monitor".into(),
        "--out".into(), dest.to_string_lossy().into(),
        "--history".into(), "/tmp/kalpqc-history.db".into(),
    ]);
    let started = Instant::now();
    // The scanner runs on the host. Lab names resolve only inside Docker, so run it on the lab network.
    let status = docker_scan(&binary, &dest, root, &args);
    let runtime = started.elapsed().as_secs_f64();
    let report_path = dest.join("report.json");
    if !report_path.exists() {
        return missing("kalpqc", &format!("scan failed: {status}"));
    }
    let report: Value = serde_json::from_str(&std::fs::read_to_string(report_path).unwrap()).unwrap();
    let hits = kalpqc_hits(&report, key);
    let mut row = score(key, &hits, &["tls", "ssh", "file", "code"], runtime);
    row["tool"] = json!("kalpqc");
    row["status"] = json!("ran");
    row["cbom"] = json!(if cbom_ok(&dest.join("cbom.json")) { "pass" } else { "fail" });
    row["certin_rbi_csv"] = json!(if csv_ok(&dest.join("cbom-certin.csv")) { "pass" } else { "fail" });
    row["regulatory"] = json!("NIST,RBI,CERT-IN");
    row["hits"] = json!(hits);
    row
}

fn docker_scan(binary: &Path, dest: &Path, root: &Path, args: &[String]) -> String {
    // Copy paths into the container view.
    let mut mapped: Vec<String> = args.iter().map(|arg| {
        arg.replace(&root.join("bench/files").to_string_lossy().into_owned(), "/bench/files")
            .replace(&root.join("bench/code").to_string_lossy().into_owned(), "/bench/code")
            .replace(&dest.to_string_lossy().into_owned(), "/out")
    }).collect();
    let _ = &mut mapped;
    let mut cmd = docker_prefix();
    cmd.extend([
        "run".into(), "--rm".into(), "--network".into(), "kalpqcbench".into(),
        "-v".into(), format!("{}:/kalpqc:ro", binary.display()),
        "-v".into(), format!("{}:/bench:ro", root.join("bench").display()),
        "-v".into(), format!("{}:/out", dest.display()),
        "--entrypoint".into(), "/kalpqc".into(),
        "kalpqcbench-tls-hybrid".into(),
    ]);
    cmd.extend(mapped);
    let output = Command::new(&cmd[0]).args(&cmd[1..]).output();
    match output {
        Ok(out) => String::from_utf8_lossy(&out.stderr).into_owned(),
        Err(err) => err.to_string(),
    }
}

fn run_testssl(out: &Path, key: &[Value]) -> Value {
    let dest = out.join("testssl");
    let _ = std::fs::remove_dir_all(&dest);
    std::fs::create_dir_all(&dest).ok();
    let started = Instant::now();
    for host in TLS {
        let mut cmd = docker_prefix();
        cmd.extend([
            "run".into(), "--rm".into(), "--network".into(), "kalpqcbench".into(), "--user".into(), "0:0".into(),
            "-v".into(), format!("{}:/out", dest.display()),
            "ghcr.io/testssl/testssl.sh:3.2".into(),
            "--jsonfile".into(), format!("/out/{host}.json"),
            format!("{host}:443"),
        ]);
        let _ = Command::new(&cmd[0]).args(&cmd[1..]).output();
    }
    let runtime = started.elapsed().as_secs_f64();
    let hits = testssl_hits(&dest, key);
    let mut row = score(key, &hits, &["tls"], runtime);
    row["tool"] = json!("testssl.sh");
    row["status"] = json!("ran");
    row["cbom"] = json!("n/a");
    row["certin_rbi_csv"] = json!("n/a");
    row["regulatory"] = json!("none");
    row
}

fn run_sshaudit(out: &Path, key: &[Value]) -> Value {
    let dest = out.join("sshaudit");
    std::fs::create_dir_all(&dest).ok();
    let started = Instant::now();
    for host in SSH {
        let mut cmd = docker_prefix();
        cmd.extend(["run".into(), "--rm".into(), "--network".into(), "kalpqcbench".into(), "kalpqc-sshaudit:local".into(), "-j".into(), host.to_string()]);
        if let Ok(output) = Command::new(&cmd[0]).args(&cmd[1..]).output() {
            let _ = std::fs::write(dest.join(format!("{host}.json")), output.stdout);
        }
    }
    let runtime = started.elapsed().as_secs_f64();
    let hits = ssh_hits(&dest, key);
    let mut row = score(key, &hits, &["ssh"], runtime);
    row["tool"] = json!("ssh-audit");
    row["status"] = json!("ran");
    row["cbom"] = json!("n/a");
    row["regulatory"] = json!("none");
    row
}

fn run_pqready(root: &Path, out: &Path, key: &[Value]) -> Value {
    let binary = root.join("bench/out/pqready-bin");
    if !binary.exists() {
        return missing("pqready", "release binary was not present");
    }
    let dest = out.join("pqready");
    std::fs::create_dir_all(&dest).ok();
    let mut args = vec!["-json".into(), "/out/scan.json".into(), "-cbom".into(), "/out/cbom.json".into()];
    for host in TLS { args.push(format!("{host}:443")); }
    for host in SSH { args.push(format!("ssh://{host}")); }
    let started = Instant::now();
    let mut cmd = docker_prefix();
    cmd.extend([
        "run".into(), "--rm".into(), "--network".into(), "kalpqcbench".into(),
        "-v".into(), format!("{}:/usr/local/bin/pqready:ro", binary.display()),
        "-v".into(), format!("{}:/out", dest.display()),
        "--entrypoint".into(), "pqready".into(),
        "kalpqcbench-tls-hybrid".into(),
    ]);
    cmd.extend(args);
    let _ = Command::new(&cmd[0]).args(&cmd[1..]).output();
    let runtime = started.elapsed().as_secs_f64();
    if !dest.join("scan.json").exists() {
        return missing("pqready", "no scan.json");
    }
    let hits = pqready_hits(&dest.join("scan.json"), key);
    let mut row = score(key, &hits, &["tls", "ssh"], runtime);
    row["tool"] = json!("pqready");
    row["status"] = json!("ran");
    row["cbom"] = json!(if dest.join("cbom.json").exists() { "present" } else { "n/a" });
    row["regulatory"] = json!("none");
    row
}

fn run_acscanner(out: &Path, key: &[Value]) -> Value {
    let dest = out.join("acscanner");
    std::fs::create_dir_all(&dest).ok();
    let started = Instant::now();
    for host in TLS.iter().chain(SSH.iter()) {
        let mode = if host.starts_with("ssh-") { "--ssh" } else { "--web" };
        let port = if host.starts_with("ssh-") { "22" } else { "443" };
        // The image has no flag to disable subfinder. A stub returns only the named lab host.
        // subfinder is stubbed so discovery cannot query public sources.
        // dnsx must use the lab resolver. The image binary lives in /usr/local/bin.
        let script = format!(
            "cat > /usr/local/bin/subfinder << 'EOF'\n#!/bin/sh\ndomain=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"-d\" ]; then domain=\"$2\"; shift 2; continue; fi\n  shift\ndone\necho \"$domain\"\nEOF\n\
             mv /usr/local/bin/dnsx /usr/local/bin/dnsx.real; \
             printf '%s\\n' '#!/bin/sh' 'exec /usr/local/bin/dnsx.real -r 127.0.0.11 \"$@\"' > /usr/local/bin/dnsx; \
             chmod +x /usr/local/bin/subfinder /usr/local/bin/dnsx; \
             cd /app/scripts && ./scan.sh --noinstall {host} {mode} -p {port} -v; \
             cp -a /app/scripts/{host} /out/ 2>/dev/null || true"
        );
        let mut cmd = docker_prefix();
        cmd.extend([
            "run".into(), "--rm".into(), "--network".into(), "kalpqcbench".into(),
            "-v".into(), format!("{}:/out", dest.display()),
            "--entrypoint".into(), "bash".into(),
            "qubitac/acscanner:latest".into(), "-c".into(), script,
        ]);
        let _ = Command::new(&cmd[0]).args(&cmd[1..]).output();
    }
    let runtime = started.elapsed().as_secs_f64();
    let hits = acscanner_hits(&dest, key);
    let mut row = score(key, &hits, &["tls", "ssh"], runtime);
    row["tool"] = json!("qubitac-ac-scanner");
    row["status"] = json!("ran");
    row["note"] = json!("subfinder was stubbed so discovery could not query public sources. dnsx used the lab resolver.");
    row["cbom"] = json!(if acscanner_cbom(&dest) { "present" } else { "n/a" });
    row["certin_rbi_csv"] = json!("n/a");
    row["regulatory"] = json!("none");
    row
}

fn kalpqc_hits(report: &Value, key: &[Value]) -> std::collections::BTreeMap<String, bool> {
    let mut hits = std::collections::BTreeMap::new();
    for row in key {
        let check = row["check"].as_str().unwrap_or("");
        let target = row["target"].as_str().unwrap_or("");
        let host = target.split(':').next().unwrap_or(target);
        let file = Path::new(target).file_name().and_then(|name| name.to_str()).unwrap_or(target);
        let failed = report["results"].as_array().into_iter().flatten().any(|result| {
            result["check_id"] == check && result["status"] == "failed" && {
                let asset = result["asset_name"].as_str().unwrap_or("");
                asset.contains(host) || asset.contains(file)
            }
        });
        hits.insert(row_id(row), failed);
    }
    hits
}

fn testssl_hits(folder: &Path, key: &[Value]) -> std::collections::BTreeMap<String, bool> {
    let mut hits = std::collections::BTreeMap::new();
    for row in key {
        let host = row["target"].as_str().unwrap_or("").split(':').next().unwrap_or("");
        let doc: Value = std::fs::read_to_string(folder.join(format!("{host}.json"))).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or(Value::Null);
        let finding = |id: &str| doc.as_array().into_iter().flatten().find(|item| item["id"] == id).and_then(|item| item["finding"].as_str()).unwrap_or("").to_string();
        let check = row["check"].as_str().unwrap_or("");
        let found = match check {
            "KQ-TLS-011" => finding("cert_keySize").contains("1024"),
            "KQ-TLS-010" => finding("cert_signatureAlgorithm").to_ascii_lowercase().contains("sha1"),
            "KQ-TLS-002" => finding("TLS1").contains("offered") && !finding("TLS1").contains("not offered"),
            "KQ-TLS-003" => finding("TLS1_1").contains("offered") && !finding("TLS1_1").contains("not offered"),
            "KQ-TLS-005" => finding("RC4").contains("VULNERABLE") || finding("SWEET32").to_ascii_lowercase().contains("64 bit"),
            // testssl says "short-lived" when the lab certificate is inside 30 days.
            "KQ-TLS-007" => finding("cert_expirationStatus").contains("short-lived"),
            "KQ-TLS-013" => {
                let kem = finding("FS_KEMs");
                !kem.is_empty() && !kem.to_ascii_lowercase().contains("mlkem") && !kem.to_ascii_lowercase().contains("kyber")
            }
            _ => false,
        };
        hits.insert(row_id(row), row["kind"] == "tls" && found);
    }
    hits
}

fn ssh_hits(folder: &Path, key: &[Value]) -> std::collections::BTreeMap<String, bool> {
    let mut hits = std::collections::BTreeMap::new();
    for row in key {
        let host = row["target"].as_str().unwrap_or("").split(':').next().unwrap_or("");
        let doc: Value = std::fs::read_to_string(folder.join(format!("{host}.json"))).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or(Value::Null);
        let names = |field: &str| doc[field].as_array().into_iter().flatten().filter_map(|item| item["algorithm"].as_str().map(str::to_string)).collect::<Vec<_>>();
        let kex = names("kex");
        let keys = names("key");
        let check = row["check"].as_str().unwrap_or("");
        let found = match check {
            "KQ-SSH-002" => kex.iter().any(|name| name == "diffie-hellman-group1-sha1"),
            "KQ-SSH-003" => keys.iter().any(|name| name == "ssh-rsa"),
            "KQ-SSH-005" => !kex.iter().any(|name| name.contains("mlkem") || name.contains("sntrup")),
            _ => false,
        };
        hits.insert(row_id(row), row["kind"] == "ssh" && found);
    }
    hits
}

fn pqready_hits(path: &Path, key: &[Value]) -> std::collections::BTreeMap<String, bool> {
    let doc: Value = std::fs::read_to_string(path).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or(Value::Null);
    let mut hits = std::collections::BTreeMap::new();
    for row in key {
        let target = row["target"].as_str().unwrap_or("");
        let host = target.split(':').next().unwrap_or(target);
        let item = doc["Results"].as_array().into_iter().flatten().find(|item| item["Target"].as_str().unwrap_or("").contains(host));
        let check = row["check"].as_str().unwrap_or("");
        let found = item.is_some_and(|item| match check {
            "KQ-TLS-011" => item["Certs"].as_array().into_iter().flatten().any(|cert| cert["Bits"] == 1024),
            "KQ-TLS-010" => item["Certs"].as_array().into_iter().flatten().any(|cert| cert["Sig"].as_str().unwrap_or("").to_ascii_lowercase().contains("sha1")),
            "KQ-TLS-002" => item["Versions"].as_array().into_iter().flatten().any(|version| version == "TLS 1.0"),
            "KQ-TLS-003" => item["Versions"].as_array().into_iter().flatten().any(|version| version == "TLS 1.1"),
            "KQ-TLS-005" => item["WeakCiphers"].as_array().is_some_and(|rows| !rows.is_empty()),
            "KQ-TLS-007" => item["Certs"].as_array().into_iter().flatten().any(|cert| cert_expires_within(cert["NotAfter"].as_str().unwrap_or(""), 30)),
            "KQ-TLS-013" => item["PQGroups"].is_null() || item["PQGroups"].as_array().is_some_and(|rows| rows.is_empty()),
            "KQ-SSH-002" => item["Kex"].as_array().into_iter().flatten().any(|name| name == "diffie-hellman-group1-sha1"),
            "KQ-SSH-003" => item["HostKeys"].as_array().into_iter().flatten().any(|name| name == "ssh-rsa"),
            "KQ-SSH-005" => !item["Kex"].as_array().into_iter().flatten().any(|name| name.as_str().unwrap_or("").contains("mlkem") || name.as_str().unwrap_or("").contains("sntrup")),
            _ => false,
        });
        hits.insert(row_id(row), found);
    }
    hits
}

fn acscanner_hits(folder: &Path, key: &[Value]) -> std::collections::BTreeMap<String, bool> {
    let mut hits = std::collections::BTreeMap::new();
    for row in key {
        let host = row["target"].as_str().unwrap_or("").split(':').next().unwrap_or("");
        let tls = first_jsonl(&folder.join(host), "tls.jsonl");
        let ssh = first_jsonl(&folder.join(host), "ssh.jsonl");
        let check = row["check"].as_str().unwrap_or("");
        let kex = ssh["key_exchange"]["algorithms"].as_array().into_iter().flatten().filter_map(|item| item["algorithm"].as_str()).collect::<Vec<_>>();
        let keys = ssh["host_keys"]["algorithms"].as_array().into_iter().flatten().filter_map(|item| item["algorithm"].as_str()).collect::<Vec<_>>();
        let found = match check {
            "KQ-TLS-011" => tls["key_size"] == 1024 || tls["server_public_key_bits"] == 1024,
            "KQ-TLS-010" => tls["signature_algorithm"].as_str().unwrap_or("").to_ascii_lowercase().contains("sha1"),
            "KQ-TLS-002" => tls["tls_version"].as_str().unwrap_or("").contains("tls10") || tls["tls_version_raw"].as_str().unwrap_or("").contains("TLSv1.0"),
            "KQ-TLS-003" => tls["tls_version"].as_str().unwrap_or("").contains("tls11") || tls["tls_version_raw"].as_str().unwrap_or("").contains("TLSv1.1"),
            "KQ-TLS-005" => {
                let cipher = tls["cipher"].as_str().unwrap_or("").to_ascii_uppercase();
                cipher.contains("RC4") || cipher.contains("3DES") || cipher.contains("DES-CBC3")
            }
            "KQ-TLS-007" => cert_expires_within(tls["not_after"].as_str().unwrap_or(""), 30),
            // A failed probe is not evidence that hybrid key exchange is missing.
            "KQ-TLS-013" => tls["tls_enabled"] == true && tls["pqc_hybrid"] == false,
            "KQ-SSH-002" => kex.iter().any(|name| *name == "diffie-hellman-group1-sha1"),
            "KQ-SSH-003" => keys.iter().any(|name| *name == "ssh-rsa"),
            "KQ-SSH-005" => ssh["probe_status"] == "success" && !kex.iter().any(|name| name.contains("mlkem") || name.contains("sntrup")),
            _ => false,
        };
        hits.insert(row_id(row), found && (row["kind"] == "tls" || row["kind"] == "ssh"));
    }
    hits
}

fn cert_expires_within(not_after: &str, days: i64) -> bool {
    let Ok(when) = time_parse(not_after) else { return false };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|item| item.as_secs() as i64).unwrap_or(0);
    when > now && when - now <= days * 86400
}

fn time_parse(text: &str) -> Result<i64, ()> {
    // RFC 3339 dates from the lab look like 2026-12-30T15:25:03Z.
    let date = text.get(0..10).ok_or(())?;
    let mut parts = date.split('-');
    let year: i64 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
    let month: i64 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
    let day: i64 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
    Ok(days_from_civil(year, month, day) * 86400)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn acscanner_cbom(folder: &Path) -> bool {
    read_tree(folder).contains("cbom_version")
}

fn first_jsonl(folder: &Path, name: &str) -> Value {
    let mut stack = vec![folder.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|item| item.to_str()) == Some(name) {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    if let Some(line) = text.lines().find(|line| !line.trim().is_empty()) {
                        if let Ok(value) = serde_json::from_str(line) {
                            return value;
                        }
                    }
                }
            }
        }
    }
    Value::Null
}

fn score(key: &[Value], hits: &std::collections::BTreeMap<String, bool>, coverage: &[&str], runtime: f64) -> Value {
    let expected: Vec<_> = key.iter().filter(|row| row["expect"] == "fail").collect();
    let negatives: Vec<_> = key.iter().filter(|row| row["expect"] == "pass").collect();
    let in_scope: Vec<_> = expected.iter().filter(|row| coverage.iter().any(|kind| row["kind"] == *kind)).collect();
    let found = expected.iter().filter(|row| hits.get(&row_id(row)) == Some(&true)).count();
    let found_in_scope = in_scope.iter().filter(|row| hits.get(&row_id(row)) == Some(&true)).count();
    let false_pos = negatives.iter().filter(|row| hits.get(&row_id(row)) == Some(&true)).count();
    let recall = if expected.is_empty() { 0.0 } else { found as f64 / expected.len() as f64 };
    let scope_recall = if in_scope.is_empty() { 0.0 } else { found_in_scope as f64 / in_scope.len() as f64 };
    let misses: Vec<_> = expected.iter().filter(|row| hits.get(&row_id(row)) != Some(&true)).map(|row| row_id(row)).collect();
    json!({
        "recall": (recall * 1000.0).round() / 1000.0,
        "in_scope_recall": (scope_recall * 1000.0).round() / 1000.0,
        "found": found,
        "expected": expected.len(),
        "found_in_scope": found_in_scope,
        "expected_in_scope": in_scope.len(),
        "false_positives": false_pos,
        "negative_controls": negatives.len(),
        "coverage": coverage,
        "misses": misses,
        "runtime_seconds": (runtime * 100.0).round() / 100.0,
    })
}

fn write_results(root: &Path, results: &[Value]) {
    let mut lines = vec![
        "# Benchmark results".into(),
        "".into(),
        "Measured on the local lab only. Overall recall is planted failures found divided by all planted failures, including file and code rows that a TLS-only or SSH-only tool cannot see.".into(),
        "In-scope recall counts only the planted failures in the areas that tool covers.".into(),
        "False positives are negative controls that the tool flagged.".into(),
        "Lab certificates are self-signed. Trust and HSTS findings are lab artefacts and are not scored as planted weaknesses.".into(),
        "".into(),
        "| Tool | Status | Overall recall | In-scope recall | False positives | Coverage | CBOM | Mapping | Runtime s |".into(),
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |".into(),
    ];
    for row in results {
        lines.push(format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            row["tool"].as_str().unwrap_or(""),
            row["status"].as_str().unwrap_or(""),
            row.get("recall").map(|value| value.to_string()).unwrap_or_else(|| "n/a".into()),
            row.get("in_scope_recall").map(|value| value.to_string()).unwrap_or_else(|| "n/a".into()),
            row.get("false_positives").map(|value| value.to_string()).unwrap_or_else(|| "n/a".into()),
            row.get("coverage").and_then(Value::as_array).map(|items| items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_else(|| "n/a".into()),
            row.get("cbom").and_then(Value::as_str).unwrap_or("n/a"),
            row.get("regulatory").and_then(Value::as_str).unwrap_or("n/a"),
            row.get("runtime_seconds").map(|value| value.to_string()).unwrap_or_else(|| "n/a".into()),
        ));
    }
    lines.push(String::new());
    for row in results {
        if let Some(note) = row.get("note").and_then(Value::as_str) {
            lines.push(format!("- {}: {note}", row["tool"].as_str().unwrap_or("")));
        }
        if let Some(misses) = row.get("misses").and_then(Value::as_array) {
            if !misses.is_empty() && row["status"] == "ran" {
                let shown: Vec<_> = misses.iter().filter_map(Value::as_str).take(8).collect();
                lines.push(format!("- {} misses: {}", row["tool"].as_str().unwrap_or(""), shown.join("; ")));
            }
        }
    }
    lines.push(String::new());
    lines.push("Sample scan of samples/local, file and code only: Rust 0.131 s, previous implementation 0.389 s. Lab runtimes are wall clock and include container start.".into());
    lines.push(String::new());
    lines.push("CBOMkit with the sonar-cryptography plugin was not run. KalPQC writes a CycloneDX 1.6 CBOM and a CERT-In CSV. The other tools in this run do not emit that CERT-In mapping.".into());
    lines.push(String::new());
    let _ = std::fs::write(root.join("bench/RESULTS.md"), lines.join("\n"));
}

fn prepare_files(root: &Path) {
    let dir = root.join("bench/files");
    std::fs::create_dir_all(&dir).ok();
    let _ = Command::new("openssl").args(["genrsa", "-out", dir.join("rsa1024.pem").to_str().unwrap(), "1024"]).output();
    let _ = Command::new("openssl").args(["dsaparam", "-out", dir.join("dsa.param").to_str().unwrap(), "1024"]).output();
    let _ = Command::new("openssl").args(["gendsa", "-out", dir.join("dsa1024.pem").to_str().unwrap(), dir.join("dsa.param").to_str().unwrap()]).output();
    let _ = Command::new("openssl").args(["req", "-x509", "-newkey", "rsa:2048", "-keyout", dir.join("sha1.key").to_str().unwrap(), "-out", dir.join("sha1.crt").to_str().unwrap(), "-days", "30", "-nodes", "-subj", "/CN=sha1.lab", "-sha1"]).output();
    let _ = std::fs::remove_file(dir.join("sha1.key"));
    let _ = std::fs::remove_file(dir.join("dsa.param"));
    let _ = Command::new("openssl").args(["req", "-x509", "-newkey", "rsa:1024", "-keyout", dir.join("p12.key").to_str().unwrap(), "-out", dir.join("p12.crt").to_str().unwrap(), "-days", "30", "-nodes", "-subj", "/CN=pkcs12.lab"]).output();
    let _ = Command::new("openssl").args(["pkcs12", "-export", "-inkey", dir.join("p12.key").to_str().unwrap(), "-in", dir.join("p12.crt").to_str().unwrap(), "-out", dir.join("rsa1024.p12").to_str().unwrap(), "-passout", "pass:"]).output();
    let _ = std::fs::remove_file(dir.join("p12.key"));
    let _ = std::fs::remove_file(dir.join("p12.crt"));
    let jks = dir.join("rsa1024.jks");
    let _ = std::fs::remove_file(&jks);
    let _ = Command::new("keytool").args(["-genkeypair", "-alias", "lab", "-keyalg", "RSA", "-keysize", "1024", "-validity", "30", "-storetype", "JKS", "-keystore", jks.to_str().unwrap(), "-storepass", "changeit", "-dname", "CN=jks.lab", "-noprompt"]).output();
}

fn load_key(path: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&text).unwrap_or(serde_yaml::Value::Null);
    let json = serde_json::to_value(yaml).unwrap_or(Value::Null);
    json.get("targets").and_then(Value::as_array).cloned().unwrap_or_default()
}

fn row_id(row: &Value) -> String {
    format!("{}|{}|{}", row["target"].as_str().unwrap_or(""), row["check"].as_str().unwrap_or(""), row["weakness"].as_str().unwrap_or(""))
}

fn cbom_ok(path: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else { return false };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else { return false };
    doc["bomFormat"] == "CycloneDX" && doc["specVersion"] == "1.6" && doc["components"].is_array()
}

fn csv_ok(path: &Path) -> bool {
    std::fs::read_to_string(path).ok().and_then(|text| text.lines().next().map(str::to_string)).is_some_and(|header| {
        header.contains("quantum_vulnerability_status") && header.contains("pqc_hybrid_compatibility")
    })
}

fn saved_runtime(out: &Path, tool: &str) -> f64 {
    let Ok(text) = std::fs::read_to_string(out.join("scores.json")) else { return 0.0 };
    let Ok(rows) = serde_json::from_str::<Vec<Value>>(&text) else { return 0.0 };
    rows.iter().find(|row| row["tool"] == tool).and_then(|row| row["runtime_seconds"].as_f64()).unwrap_or(0.0)
}

fn score_saved_kalpqc(out: &Path, key: &[Value]) -> Value {
    let dest = out.join("kalpqc");
    let Ok(text) = std::fs::read_to_string(dest.join("report.json")) else { return missing("kalpqc", "saved report.json is missing") };
    let report: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let hits = kalpqc_hits(&report, key);
    let mut row = score(key, &hits, &["tls", "ssh", "file", "code"], saved_runtime(out, "kalpqc"));
    row["tool"] = json!("kalpqc");
    row["status"] = json!("ran");
    row["cbom"] = json!(if cbom_ok(&dest.join("cbom.json")) { "pass" } else { "fail" });
    row["certin_rbi_csv"] = json!(if csv_ok(&dest.join("cbom-certin.csv")) { "pass" } else { "fail" });
    row["regulatory"] = json!("NIST, RBI, CERT-In");
    row["note"] = json!("JKS stores are recorded but not opened, so a password-protected JKS key can be missed.");
    row
}

fn score_saved_testssl(out: &Path, key: &[Value]) -> Value {
    let hits = testssl_hits(&out.join("testssl"), key);
    let mut row = score(key, &hits, &["tls"], saved_runtime(out, "testssl.sh"));
    row["tool"] = json!("testssl.sh");
    row["status"] = json!("ran");
    row["cbom"] = json!("n/a");
    row["regulatory"] = json!("none");
    row
}

fn score_saved_sshaudit(out: &Path, key: &[Value]) -> Value {
    let hits = ssh_hits(&out.join("sshaudit"), key);
    let mut row = score(key, &hits, &["ssh"], saved_runtime(out, "ssh-audit"));
    row["tool"] = json!("ssh-audit");
    row["status"] = json!("ran");
    row["cbom"] = json!("n/a");
    row["regulatory"] = json!("none");
    row
}

fn score_saved_pqready(out: &Path, key: &[Value]) -> Value {
    let path = out.join("pqready/scan.json");
    if !path.exists() {
        return missing("pqready", "saved scan.json is missing");
    }
    let hits = pqready_hits(&path, key);
    let mut row = score(key, &hits, &["tls", "ssh"], saved_runtime(out, "pqready"));
    row["tool"] = json!("pqready");
    row["status"] = json!("ran");
    row["cbom"] = json!(if out.join("pqready/cbom.json").exists() { "present" } else { "n/a" });
    row["regulatory"] = json!("none");
    row
}

fn score_saved_acscanner(out: &Path, key: &[Value]) -> Value {
    let dest = out.join("acscanner");
    let hits = acscanner_hits(&dest, key);
    let mut row = score(key, &hits, &["tls", "ssh"], saved_runtime(out, "qubitac-ac-scanner"));
    row["tool"] = json!("qubitac-ac-scanner");
    row["status"] = json!("ran");
    row["note"] = json!("subfinder was stubbed so discovery could not query public sources. dnsx used the lab resolver.");
    row["cbom"] = json!(if acscanner_cbom(&dest) { "present" } else { "n/a" });
    row["regulatory"] = json!("none");
    row
}

fn missing(tool: &str, note: &str) -> Value {
    json!({"tool": tool, "status": "not run", "recall": null, "false_positives": null, "coverage": [], "runtime_seconds": 0, "cbom": "n/a", "note": note})
}

fn read_tree(path: &Path) -> String {
    let mut blob = String::new();
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let item = entry.path();
            if item.is_dir() {
                blob.push_str(&read_tree(&item));
            } else if let Ok(text) = std::fs::read_to_string(&item) {
                blob.push_str(&text);
            }
        }
    }
    blob
}

fn ensure_forward() {
    let mut cmd = docker_prefix();
    cmd.extend(["network".into(), "inspect".into(), "kalpqcbench".into(), "-f".into(), "{{.Id}}".into()]);
    if let Ok(output) = Command::new(&cmd[0]).args(&cmd[1..]).output() {
        let id = String::from_utf8_lossy(&output.stdout);
        let bridge = format!("br-{}", &id.trim()[..12.min(id.trim().len())]);
        let _ = Command::new("sudo").args(["iptables-legacy", "-I", "FORWARD", "-i", &bridge, "-o", &bridge, "-j", "ACCEPT"]).output();
    }
}

fn docker(args: &[&str]) -> bool {
    let mut cmd = docker_prefix();
    cmd.extend(args.iter().map(|item| item.to_string()));
    Command::new(&cmd[0]).args(&cmd[1..]).status().map(|status| status.success()).unwrap_or(false)
}

fn docker_prefix() -> Vec<String> {
    if Command::new("docker").arg("info").output().map(|out| out.status.success()).unwrap_or(false) {
        vec!["docker".into()]
    } else {
        vec!["sudo".into(), "docker".into()]
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
