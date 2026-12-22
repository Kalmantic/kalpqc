//! KalPQC command line. Read-only. No telemetry.

use clap::{Parser, Subcommand};
use kalpqc::engine::{run_scan, ScanOptions};
use kalpqc::monitor::{self, Settings};
use kalpqc::targets::{encode_targets, load_file, parse_token};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "kalpqc", version = kalpqc::VERSION, about = "Read-only cryptographic verification harness")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Scan targets and write reports.
    Scan {
        targets: Vec<String>,
        #[arg(long)]
        targets_file: Option<String>,
        #[arg(long = "path")]
        paths: Vec<String>,
        #[arg(long, default_value = "bank-baseline")]
        profile: String,
        #[arg(long, default_value = "kalpqc-out")]
        out: PathBuf,
        /// History database. Defaults to `<data_dir>/history.db`.
        #[arg(long)]
        history: Option<PathBuf>,
        #[arg(long, default_value_t = 8.0)]
        timeout: f64,
        #[arg(long)]
        no_dns: bool,
        /// Turn off continuous monitoring for this run.
        #[arg(long)]
        no_monitor: bool,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Run file and code scans in a container with no network. Linux only.
        #[arg(long)]
        sandbox: bool,
        /// Compare with the previous local report. Use `latest` or a report JSON file.
        #[arg(long)]
        baseline: Option<String>,
        /// Bank site catalogue. Locate stays offline.
        #[arg(long)]
        sites: Option<PathBuf>,
        /// Optional offline GeoIP database for public IPs.
        #[arg(long)]
        geoip: Option<PathBuf>,
        /// Run id chosen by the outer sandbox scan. Hidden from normal use.
        #[arg(long, hide = true)]
        run_id: Option<String>,
        /// JSON map of container paths to host paths. Hidden from normal use.
        #[arg(long, hide = true)]
        path_map: Option<PathBuf>,
        /// PEM file with CA certificates to trust, for a listener whose chain ends in a private CA.
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        /// Leave one check out of this run. Its results are reported as skipped. Repeat for each check.
        #[arg(long = "skip-check", value_name = "CHECK_ID")]
        skip_checks: Vec<String>,
        /// Exit 2 when a failed finding is at this severity or above: low, medium, high, or critical.
        #[arg(long = "fail-on", value_name = "SEVERITY")]
        fail_on: Option<String>,
        /// Also write findings.sarif, a SARIF 2.1.0 log file, for code-scanning viewers.
        #[arg(long)]
        sarif: bool,
    },
    /// Write an example sites.yaml.
    Sites {
        /// Write sites.yaml in the current directory.
        #[arg(long)]
        init: bool,
    },
    /// Emit report blocks. `--format pdf-data` writes the JSON a bank PDF renderer needs.
    Report {
        #[arg(long, default_value = "pdf-data")]
        format: String,
        #[arg(long, default_value = "kalpqc-out/report.json")]
        report: PathBuf,
        #[arg(long, default_value = "kalpqc-out")]
        out: PathBuf,
    },
    /// List checks.
    Checks,
    /// List profiles.
    Profiles,
    /// Write a local RBI Q-SAFE draft. Nothing is sent.
    RegulatorDraft {
        #[arg(long, default_value = "rbi-qsafe")]
        regulator: String,
        #[arg(long, default_value = "kalpqc-out/report.json")]
        report: PathBuf,
        #[arg(long, default_value = "kalpqc-out")]
        out: PathBuf,
    },
    /// Run due rescans from the local schedule.
    Monitor {
        #[arg(long)]
        history: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Turn monitoring off. The command then does nothing.
        #[arg(long)]
        no_monitor: bool,
        /// Rescan even if the configured interval has not elapsed.
        #[arg(long)]
        force: bool,
        /// Keep rescanning on the saved interval until the process is stopped.
        #[arg(long)]
        watch: bool,
    },
    /// Optional local MCP server on stdio. Off unless this command is run.
    Mcp,
}

fn main() {
    // A wrong argument is a failed scan, exit code 1. clap's own error path exits with 2, which
    // this binary reserves for a finding. Help and version are not errors.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            let usage = matches!(error.kind(), clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion);
            std::process::exit(if usage { 0 } else { 1 });
        }
    };
    let code = match cli.command {
        Command::Scan { targets, targets_file, paths, profile, out, history, timeout, no_dns, no_monitor, config, sandbox, baseline, sites, geoip, run_id, path_map, ca, skip_checks, fail_on, sarif } => {
            scan(targets, targets_file, paths, profile, out, history, timeout, no_dns, no_monitor, config, sandbox, baseline, sites, geoip, run_id, path_map, ca, skip_checks, fail_on, sarif)
        }
        Command::Sites { init } => sites_cmd(init),
        Command::Report { format, report, out } => report_cmd(&format, &report, &out),
        Command::Checks => {
            for check in kalpqc::catalog::load_checks(None) {
                println!("{}\t{}\t{}\t{}", check.id, check.severity, check.category, check.title);
            }
            0
        }
        Command::Profiles => {
            for (id, profile) in kalpqc::catalog::profiles() {
                println!("{id}\t{}", profile.get("title").and_then(|value| value.as_str()).unwrap_or(""));
            }
            0
        }
        Command::RegulatorDraft { regulator, report, out } => draft(&regulator, &report, &out),
        Command::Monitor { history, config, no_monitor, force, watch } => monitor_cmd(history, config, no_monitor, force, watch),
        Command::Mcp => kalpqc::mcp::serve(),
    };
    std::process::exit(code);
}

fn history_db(explicit: Option<PathBuf>, settings: &Settings) -> PathBuf {
    explicit.unwrap_or_else(|| monitor::history_path(&settings.data_dir))
}

fn monitor_cmd(history: Option<PathBuf>, config: Option<PathBuf>, no_monitor: bool, force: bool, watch: bool) -> i32 {
    match monitor::enabled(no_monitor, config.as_deref()) {
        Ok(false) => {
            println!("monitoring off");
            return 0;
        }
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
        Ok(true) => {}
    }
    let settings = match monitor::load_settings(config.as_deref()) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    let history = history_db(history, &settings);
    let webhook = settings.webhook_url.as_deref();
    let result = if watch {
        monitor::watch(&history, webhook, force)
    } else {
        monitor::run_due(&history, force, webhook)
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan(
    tokens: Vec<String>,
    targets_file: Option<String>,
    mut paths: Vec<String>,
    profile: String,
    out: PathBuf,
    history: Option<PathBuf>,
    timeout: f64,
    no_dns: bool,
    no_monitor: bool,
    config: Option<PathBuf>,
    sandbox: bool,
    baseline: Option<String>,
    sites: Option<PathBuf>,
    geoip: Option<PathBuf>,
    run_id: Option<String>,
    path_map: Option<PathBuf>,
    ca: Option<PathBuf>,
    skip_checks: Vec<String>,
    fail_on: Option<String>,
    sarif: bool,
) -> i32 {
    eprintln!("{}", kalpqc::NOTICE);
    let gate = match fail_on.as_deref().map(severity_rank) {
        None => None,
        Some(rank) => match rank {
            None => {
                eprintln!("unsupported --fail-on {}; use low, medium, high, or critical", fail_on.as_deref().unwrap_or(""));
                return 1;
            }
            Some(rank) => Some(rank),
        },
    };
    // Typed config is loaded before monitoring is decided, so a quoted false cannot enable history.
    let settings = match monitor::load_settings(config.as_deref()) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    let monitoring = match monitor::enabled(no_monitor, config.as_deref()) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    if let Err(error) = check_baseline(baseline.as_deref()) {
        eprintln!("{error}");
        return 1;
    }
    // An explicit baseline file is parsed and validated before history is opened or migrated.
    let file_baseline = match load_file_baseline(baseline.as_deref()) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    let history = history_db(history, &settings);
    // `--baseline latest` is read-only and never migrates. A monitored scan without that flag may migrate first.
    if monitoring && baseline.as_deref() != Some("latest") && history.exists() {
        if let Err(error) = kalpqc::history::prepare_write(&history) {
            eprintln!("{error}");
        }
    }
    let mut previous_history = match file_baseline {
        Some(report) => Some(report),
        None => match load_baseline(baseline.as_deref(), monitoring, &history) {
            Ok(value) => value,
            Err(error) => {
                // A corrupt history file must not hide the scan report. Persistence still fails later.
                if monitoring && baseline.is_none() {
                    eprintln!("{error}");
                    None
                } else {
                    eprintln!("{error}");
                    return 1;
                }
            }
        },
    };
    if sandbox {
        if !tokens.is_empty() || targets_file.is_some() {
            eprintln!("--sandbox is for file and code scans only");
            return 1;
        }
        if ca.is_some() {
            eprintln!("--sandbox cannot read a CA bundle; the container sees only the scanned paths. Run the same file scan without --sandbox to use --ca.");
            return 1;
        }
        // One id for the outer proof and the inner container scan.
        let run_id = run_id.filter(|value| !value.is_empty()).unwrap_or_else(kalpqc::new_run_id);
        let _ = std::fs::create_dir_all(&out);
        kalpqc::egress::clear(&out);
        return match kalpqc::sandbox::run(&paths, &profile, &out, timeout, sites.as_deref(), geoip.as_deref(), baseline.as_deref(), &run_id, &skip_checks, sarif) {
            Ok(()) => {
                let proof = serde_json::json!({"telemetry": false, "sandbox": true, "network": "none", "unexpected": 0, "connections": [], "run_id": run_id});
                if let Err(error) = kalpqc::egress::write_atomic(&out.join("egress-proof.json"), &(serde_json::to_string_pretty(&proof).unwrap_or_default() + "\n")) {
                    eprintln!("sandbox proof: {error}");
                    return 1;
                }
                println!("sandbox scan finished with no network");
                // The container scan wrote the report. The gate reads it as the outer scan would.
                let gate_code = match gate {
                    None => 0,
                    Some(rank) => match read_report(&out.join("report.json")) {
                        Ok(inner) => gate_exit(&inner, rank, fail_on.as_deref().unwrap_or("")),
                        Err(error) => {
                            eprintln!("{error}");
                            return 1;
                        }
                    },
                };
                gate_code
            }
            Err(error) => {
                eprintln!("{error}");
                let _ = write_failure_proof(&out, &[], !no_dns, &run_id);
                1
            }
        };
    }
    let mut targets = Vec::new();
    for token in tokens {
        let target = parse_token(&token);
        if target.kind == "path" {
            paths.push(target.host);
        } else {
            targets.push(target);
        }
    }
    if let Some(path) = targets_file {
        match load_file(&path) {
            Ok(rows) => {
                // CSV path rows follow the same schedule handling as --path.
                for row in rows {
                    if row.kind == "path" {
                        paths.push(row.host);
                    } else {
                        targets.push(row);
                    }
                }
            }
            Err(error) => {
                eprintln!("{error}");
                return 1;
            }
        }
    }
    if targets.is_empty() && paths.is_empty() {
        eprintln!("Provide targets, --targets-file, or --path.");
        return 1;
    }
    let run_id = run_id.filter(|value| !value.is_empty()).unwrap_or_else(kalpqc::new_run_id);
    if let Err(error) = monitor::ensure_out_dir(&out) {
        eprintln!("{error}");
        return 1;
    }
    // Drop a leftover proof so an earlier run cannot pass as this one.
    kalpqc::egress::clear(&out);
    // Capture stops when this guard drops, including when the scan returns early.
    let capture = kalpqc::pcap::Capture::start(&out, !targets.is_empty(), &run_id);
    let options = ScanOptions {
        profile: profile.clone(),
        paths: paths.clone(),
        timeout,
        dns: !no_dns,
        sites: sites.as_ref().map(|path| path.to_string_lossy().into_owned()),
        geoip: geoip.as_ref().map(|path| path.to_string_lossy().into_owned()),
        history_recorded: monitoring,
        today: None,
        path_spellings: paths.clone(),
        path_map: match load_path_map(path_map.as_deref()) {
            Ok(map) => map,
            Err(error) => {
                eprintln!("{error}");
                return 1;
            }
        },
        skip_checks: skip_checks.clone(),
        ca_bundle: ca.as_ref().map(|path| path.to_string_lossy().into_owned()),
        sarif,
    };
    let mut report = match run_scan(&targets, &options) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("{error}");
            capture.stop();
            let _ = write_failure_proof(&out, &targets, !no_dns, &run_id);
            return 1;
        }
    };
    report["run_id"] = serde_json::json!(run_id);
    if let Some(previous) = previous_history.as_mut() {
        if let Err(error) = kalpqc::identity::align_to_current(previous, &report) {
            eprintln!("{error}");
            capture.stop();
            let _ = write_failure_proof(&out, &targets, !no_dns, &run_id);
            return 1;
        }
    }
    let outcome = capture.stop();
    // History is committed before exports, so a failed schedule write cannot leave a recorded report.
    let committed = if monitoring {
        match persist_monitor(&history, &out, &mut report, &settings, &targets, &paths, &profile, !no_dns, timeout, sites.as_deref(), geoip.as_deref(), ca.as_deref(), &skip_checks, sarif) {
            Ok(committed_id) => {
                println!("history commit: recorded");
                Some(committed_id)
            }
            Err(error) => {
                eprintln!("monitoring: {error}");
                eprintln!("history commit: failed");
                kalpqc::engine::mark_history_unrecorded(&mut report);
                let _ = kalpqc::export::write_outputs(&report, &out);
                let _ = finish_proof(&out, &targets, !no_dns, &settings, !targets.is_empty(), &outcome, &run_id);
                return 1;
            }
        }
    } else {
        None
    };
    // Write the proof before exports so a later export failure still leaves this run's evidence.
    if let Err(error) = finish_proof(&out, &targets, !no_dns, &settings, !targets.is_empty(), &outcome, &run_id) {
        eprintln!("{error}");
        if let Some(run_id) = committed.as_deref() {
            if let Err(status_error) = record_status(&history, run_id, "skipped", "skipped") {
                eprintln!("{status_error}");
            }
        }
        return 1;
    }
    if let Err(error) = kalpqc::export::write_outputs(&report, &out) {
        eprintln!("{error}");
        if committed.is_some() {
            eprintln!("history commit: recorded");
            eprintln!("export: failed");
        }
        if let Some(run_id) = committed.as_deref() {
            if let Err(status_error) = record_status(&history, run_id, &format!("failed: {error}"), "skipped") {
                eprintln!("{status_error}");
                return 1;
            }
        }
        return 1;
    }
    if monitoring {
        // Diff export is separate from history persistence. A failed write does not rewrite HISTORY-DIFF.
        let alert = match monitor::export_diff(&out, &report, previous_history.as_ref(), settings.webhook_url.as_deref()) {
            Ok(alert) => alert,
            Err(error) => {
                eprintln!("export: {error}");
                eprintln!("history commit: recorded");
                eprintln!("export: failed");
                if let Some(run_id) = committed.as_deref() {
                    let alert = if settings.webhook_url.as_deref().filter(|item| !item.is_empty()).is_some() {
                        "failed: export did not finish"
                    } else {
                        "skipped"
                    };
                    if let Err(status_error) = record_status(&history, run_id, &format!("failed: {error}"), alert) {
                        eprintln!("{status_error}");
                    }
                }
                return 1;
            }
        };
        // Rewrite the proof after the webhook. Earlier connection records stay in the proof.
        if let Err(error) = finish_proof(&out, &targets, !no_dns, &settings, !targets.is_empty(), &outcome, &run_id) {
            eprintln!("{error}");
            if let Some(run_id) = committed.as_deref() {
                if let Err(status_error) = record_status(&history, run_id, "ok", &alert.status()) {
                    eprintln!("{status_error}");
                }
            }
            return 1;
        }
        println!("export: ok");
        println!("alerts: {}", alert.status());
        if let Some(run_id) = committed.as_deref() {
            if let Err(status_error) = record_status(&history, run_id, "ok", &alert.status()) {
                eprintln!("{status_error}");
                return 1;
            }
        }
        println!("monitoring on: local rescan every {} hour(s)", settings.interval_hours);
    } else {
        println!("monitoring off");
        println!("history commit: skipped");
        // A reused output directory must not keep an earlier comparison.
        if baseline.is_none() {
            monitor::clear_diff(&out);
        }
    }
    let proof = match read_proof(&out) {
        Ok(proof) => proof,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    if proof["unexpected"].as_u64().unwrap_or(0) > 0 {
        eprintln!("egress proof recorded {} connection(s) outside the target allowlist", proof["unexpected"]);
    }
    let mut code = 0;
    if let Some(previous) = previous_history.as_ref() {
        if !monitoring {
            let mut delta = kalpqc::diffreport::diff_reports(previous, &report);
            delta["run_id"] = serde_json::json!(run_id);
            if let Err(error) = monitor::write_diff(&out, &delta, None) {
                eprintln!("{error}");
                return 1;
            }
        }
        if new_critical(previous, &report) {
            code = 2;
        }
    } else if baseline.is_some() && !monitoring {
        monitor::clear_diff(&out);
    }
    if code == 0 {
        if let Some(rank) = gate {
            code = gate_exit(&report, rank, fail_on.as_deref().unwrap_or(""));
        }
    }
    let scores = &report["scores"];
    if scores["empty"] == true {
        println!("empty assessment  verified {}  failed {}", scores["verified"], scores["failed"]);
    } else {
        println!(
            "readiness {}  verified {}  failed {}",
            scores["readiness"], scores["verified"], scores["failed"]
        );
    }
    println!("report: {}", out.join("report.html").display());
    code
}

fn finish_proof(
    out: &Path,
    targets: &[kalpqc::model::Target],
    dns: bool,
    settings: &Settings,
    network: bool,
    outcome: &kalpqc::pcap::CaptureOutcome,
    run_id: &str,
) -> Result<serde_json::Value, String> {
    let pcap_note = kalpqc::pcap::proof_note(network, outcome);
    let extra = settings.webhook_url.as_deref().and_then(kalpqc::alerts::webhook_host).into_iter().collect::<Vec<_>>();
    kalpqc::egress::write_with(out, targets, dns, false, pcap_note.as_deref(), &extra, Some(run_id)).map_err(|err| err.to_string())
}

fn write_failure_proof(out: &Path, targets: &[kalpqc::model::Target], dns: bool, run_id: &str) -> Result<(), String> {
    kalpqc::egress::write_with(out, targets, dns, false, None, &[], Some(run_id)).map(|_| ()).map_err(|err| err.to_string())
}

fn record_status(history: &Path, run_id: &str, export_status: &str, alert_status: &str) -> Result<(), String> {
    kalpqc::history::Store::open_write(history)?.record_export_status(run_id, export_status, alert_status)
}

fn read_proof(out: &Path) -> Result<serde_json::Value, String> {
    let text = std::fs::read_to_string(out.join("egress-proof.json")).map_err(|err| format!("egress proof: {err}"))?;
    serde_json::from_str(&text).map_err(|err| format!("egress proof: {err}"))
}

#[allow(clippy::too_many_arguments)]
fn persist_monitor(
    history: &Path,
    out: &Path,
    report: &mut serde_json::Value,
    settings: &Settings,
    targets: &[kalpqc::model::Target],
    paths: &[String],
    profile: &str,
    dns: bool,
    timeout: f64,
    sites: Option<&Path>,
    geoip: Option<&Path>,
    ca: Option<&Path>,
    skip_checks: &[String],
    sarif: bool,
) -> Result<String, String> {
    // Open paths are absolute so a rescan can run from another directory.
    // Spellings stay as the operator wrote them, for catalogue matching and display.
    let entries: Vec<kalpqc::targets::PathEntry> = paths.iter().map(|path| {
        Ok(kalpqc::targets::PathEntry {
            open: absolutize(Path::new(path))?,
            spelling: path.clone(),
        })
    }).collect::<Result<_, String>>()?;
    let abs_out = absolutize(out)?;
    let sites = sites.map(absolutize).transpose()?;
    let geoip = geoip.map(absolutize).transpose()?;
    let ca = ca.map(absolutize).transpose()?;
    let encoded_targets = encode_targets(targets);
    let encoded_paths = kalpqc::targets::encode_path_entries(&entries);
    let now = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    let run_id = kalpqc::history::commit_run_with_schedule(history, report, &kalpqc::history::ScheduleWrite {
        targets: &encoded_targets,
        paths: &encoded_paths,
        profile,
        out_dir: &abs_out,
        interval_hours: settings.interval_hours,
        dns,
        timeout,
        sites: sites.as_deref(),
        geoip: geoip.as_deref(),
        last_run: Some(&now),
        ca_bundle: ca.as_deref(),
        skip_checks,
        sarif,
    })?;
    println!("living CBOM updated");
    Ok(run_id)
}

/// Severity from low to critical. `info` is a note and never gates a pipeline.
fn severity_rank(severity: &str) -> Option<u8> {
    match severity {
        "low" => Some(1),
        "medium" => Some(2),
        "high" => Some(3),
        "critical" => Some(4),
        _ => None,
    }
}

/// The exit code for a severity gate, and the line that says what it counted.
fn gate_exit(report: &serde_json::Value, rank: u8, severity: &str) -> i32 {
    let count = report["results"].as_array().into_iter().flatten()
        .filter(|row| row["status"] == "failed")
        .filter(|row| row["severity"].as_str().and_then(severity_rank).is_some_and(|found| found >= rank))
        .count();
    if count > 0 {
        println!("fail-on {severity}: {count} finding(s) at or above {severity}");
        2
    } else {
        0
    }
}

fn check_baseline(baseline: Option<&str>) -> Result<(), String> {
    let Some(value) = baseline else { return Ok(()) };
    if value == "latest" || Path::new(value).is_file() {
        Ok(())
    } else {
        Err(format!("unsupported baseline {value}; use latest or a report JSON file"))
    }
}

fn load_file_baseline(baseline: Option<&str>) -> Result<Option<serde_json::Value>, String> {
    let Some(path) = baseline.filter(|value| *value != "latest") else { return Ok(None) };
    let text = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
    let mut report: serde_json::Value = serde_json::from_str(&text).map_err(|err| err.to_string())?;
    kalpqc::engine::validate_report(&report)?;
    // Absolute legacy ids can be rewritten now. Relative ids wait until the current scan exists.
    kalpqc::identity::normalize_report(&mut report);
    Ok(Some(report))
}

fn load_path_map(path: Option<&Path>) -> Result<Vec<(String, String)>, String> {
    let Some(path) = path else { return Ok(Vec::new()) };
    let text = std::fs::read_to_string(path).map_err(|err| format!("cannot read path map {}: {err}", path.display()))?;
    let rows: Vec<serde_json::Value> = serde_json::from_str(&text).map_err(|err| format!("path map is not valid JSON: {err}"))?;
    let mut map = Vec::new();
    for row in rows {
        let container = row.get("container").and_then(serde_json::Value::as_str).ok_or_else(|| "path map row is missing container".to_string())?;
        let host = row.get("host").and_then(serde_json::Value::as_str).ok_or_else(|| "path map row is missing host".to_string())?;
        map.push((container.to_string(), host.to_string()));
    }
    Ok(map)
}

fn load_baseline(baseline: Option<&str>, monitoring: bool, history: &Path) -> Result<Option<serde_json::Value>, String> {
    if baseline == Some("latest") {
        return match kalpqc::history::read_latest_run(history)? {
            Some(report) => Ok(Some(report)),
            // Explicit latest with no history is an initialisation failure, not a silent first scan.
            None => Err("baseline latest: no stored run yet (initialisation)".into()),
        };
    }
    if monitoring {
        kalpqc::history::read_latest_run(history)
    } else {
        Ok(None)
    }
}

fn absolutize(path: &Path) -> Result<String, String> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_err(|err| err.to_string())?.join(path)
    };
    Ok(absolute.to_string_lossy().into_owned())
}

fn new_critical(previous: &serde_json::Value, current: &serde_json::Value) -> bool {
    let before = failed_critical(previous);
    current["results"].as_array().into_iter().flatten().any(|row| {
        row["status"] == "failed" && row["severity"] == "critical" && !before.contains(&format!("{}|{}", row["check_id"].as_str().unwrap_or(""), row["asset_id"].as_str().unwrap_or("")))
    })
}

fn failed_critical(report: &serde_json::Value) -> std::collections::BTreeSet<String> {
    report["results"].as_array().into_iter().flatten().filter(|row| row["status"] == "failed" && row["severity"] == "critical").map(|row| {
        format!("{}|{}", row["check_id"].as_str().unwrap_or(""), row["asset_id"].as_str().unwrap_or(""))
    }).collect()
}

fn sites_cmd(init: bool) -> i32 {
    if !init {
        eprintln!("use kalpqc sites --init to write an example sites.yaml");
        return 1;
    }
    match kalpqc::sites::write_example(PathBuf::from("sites.yaml").as_path()) {
        Ok(()) => {
            println!("wrote sites.yaml");
            0
        }
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

fn report_cmd(format: &str, report_path: &Path, out: &Path) -> i32 {
    if format != "pdf-data" {
        eprintln!("only --format pdf-data is supported");
        return 1;
    }
    let report: serde_json::Value = match read_report(report_path) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    if let Err(error) = kalpqc::pdfdata::write(&report, out) {
        eprintln!("{error}");
        return 1;
    }
    println!("wrote {}", out.join("pdf-data.json").display());
    0
}

fn draft(regulator: &str, report_path: &Path, out: &Path) -> i32 {
    if regulator != "rbi-qsafe" {
        eprintln!("only --regulator rbi-qsafe is supported");
        return 1;
    }
    let report: serde_json::Value = match read_report(report_path) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    // The count comes from the selected report. A sibling CBOM is not trusted.
    let cbom = kalpqc::export::cbom(&report);
    if let Err(error) = kalpqc::regulator::write_draft(&report, &cbom, out) {
        eprintln!("{error}");
        return 1;
    }
    println!("wrote {}", out.join("rbi-qsafe-draft.md").display());
    0
}

fn read_report(path: &Path) -> Result<serde_json::Value, String> {
    let text = std::fs::read_to_string(path).map_err(|_| format!("cannot read {}", path.display()))?;
    let report: serde_json::Value = serde_json::from_str(&text).map_err(|err| err.to_string())?;
    kalpqc::engine::validate_report(&report)?;
    Ok(report)
}
