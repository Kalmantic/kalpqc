//! KalPQC command line. Read-only. No telemetry.

use clap::{Parser, Subcommand};
use kalpqc::engine::{run_scan, ScanOptions};
use kalpqc::monitor::{self, Settings};
use kalpqc::targets::{encode_paths, encode_targets, load_file, parse_token};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "kalpqc", version = kalpqc::VERSION, about = "Read-only cryptographic verification harness")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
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
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Scan { targets, targets_file, paths, profile, out, history, timeout, no_dns, no_monitor, config, sandbox, baseline, sites, geoip } => {
            scan(targets, targets_file, paths, profile, out, history, timeout, no_dns, no_monitor, config, sandbox, baseline, sites, geoip)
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
) -> i32 {
    eprintln!("{}", kalpqc::NOTICE);
    if let Err(error) = check_baseline(baseline.as_deref()) {
        eprintln!("{error}");
        return 1;
    }
    if sandbox {
        if !tokens.is_empty() || targets_file.is_some() {
            eprintln!("--sandbox is for file and code scans only");
            return 1;
        }
        return match kalpqc::sandbox::run(&paths, &profile, &out, timeout, sites.as_deref(), geoip.as_deref(), baseline.as_deref()) {
            Ok(()) => {
                let proof = serde_json::json!({"telemetry": false, "sandbox": true, "network": "none", "unexpected": 0, "connections": []});
                if let Err(error) = std::fs::create_dir_all(&out).and_then(|_| std::fs::write(out.join("egress-proof.json"), serde_json::to_string_pretty(&proof).unwrap_or_default() + "\n")) {
                    eprintln!("sandbox proof: {error}");
                    return 1;
                }
                println!("sandbox scan finished with no network");
                0
            }
            Err(error) => {
                eprintln!("{error}");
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
            Ok(mut rows) => targets.append(&mut rows),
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
    let history = history_db(history, &settings);
    let previous_history = match load_baseline(baseline.as_deref(), monitoring, &history) {
        Ok(value) => value,
        Err(error) => {
            // A corrupt history file must not hide the scan report. Persistence still fails later.
            if monitoring && baseline.as_deref() != Some("latest") {
                eprintln!("{error}");
                None
            } else {
                eprintln!("{error}");
                return 1;
            }
        }
    };
    // Capture stops when this guard drops, including when the scan returns early.
    let capture = kalpqc::pcap::Capture::start(&out, !targets.is_empty());
    let options = ScanOptions {
        profile: profile.clone(),
        paths: paths.clone(),
        timeout,
        dns: !no_dns,
        sites: sites.as_ref().map(|path| path.to_string_lossy().into_owned()),
        geoip: geoip.as_ref().map(|path| path.to_string_lossy().into_owned()),
        history_recorded: monitoring,
        today: None,
    };
    let mut report = match run_scan(&targets, &options) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    let captured = capture.started();
    capture.stop();
    if let Err(error) = kalpqc::export::write_outputs(&report, &out) {
        eprintln!("{error}");
        return 1;
    }
    if monitoring {
        if let Err(error) = persist_monitor(&history, &out, &mut report, previous_history.as_ref(), &settings, &targets, &paths, &profile, !no_dns, timeout, sites.as_deref(), geoip.as_deref()) {
            eprintln!("monitoring: {error}");
            kalpqc::engine::mark_history_unrecorded(&mut report);
            let _ = kalpqc::export::write_outputs(&report, &out);
            return 1;
        }
        println!("monitoring on: local rescan every {} hour(s)", settings.interval_hours);
    } else {
        println!("monitoring off");
        // A reused output directory must not keep an earlier comparison.
        if baseline.is_none() {
            monitor::clear_diff(&out);
        }
    }
    // Write the proof after alerts so a local webhook connection is included.
    let pcap_note = kalpqc::pcap::proof_note(&out, !targets.is_empty(), captured);
    let extra = settings.webhook_url.as_deref().and_then(kalpqc::alerts::webhook_host).into_iter().collect::<Vec<_>>();
    let proof = match kalpqc::egress::write_with(&out, &targets, !no_dns, false, pcap_note, &extra) {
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
            let delta = kalpqc::diffreport::diff_reports(previous, &report);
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

#[allow(clippy::too_many_arguments)]
fn persist_monitor(
    history: &Path,
    out: &Path,
    report: &mut serde_json::Value,
    previous: Option<&serde_json::Value>,
    settings: &Settings,
    targets: &[kalpqc::model::Target],
    paths: &[String],
    profile: &str,
    dns: bool,
    timeout: f64,
    sites: Option<&Path>,
    geoip: Option<&Path>,
) -> Result<(), String> {
    monitor::record_run(history, out, report, previous, settings.webhook_url.as_deref())?;
    let abs_paths: Vec<String> = paths.iter().map(|path| absolutize(Path::new(path))).collect::<Result<_, _>>()?;
    let abs_out = absolutize(out)?;
    let sites = sites.map(absolutize).transpose()?;
    let geoip = geoip.map(absolutize).transpose()?;
    kalpqc::history::remember_schedule(history, &kalpqc::history::ScheduleWrite {
        targets: &encode_targets(targets),
        paths: &encode_paths(&abs_paths),
        profile,
        out_dir: &abs_out,
        interval_hours: settings.interval_hours,
        dns,
        timeout,
        sites: sites.as_deref(),
        geoip: geoip.as_deref(),
    })?;
    let now = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    kalpqc::history::mark_schedule_run(history, &now)?;
    Ok(())
}

fn check_baseline(baseline: Option<&str>) -> Result<(), String> {
    let Some(value) = baseline else { return Ok(()) };
    if value == "latest" || Path::new(value).is_file() {
        Ok(())
    } else {
        Err(format!("unsupported baseline {value}; use latest or a report JSON file"))
    }
}

fn load_baseline(baseline: Option<&str>, monitoring: bool, history: &Path) -> Result<Option<serde_json::Value>, String> {
    if baseline == Some("latest") || monitoring {
        match kalpqc::history::latest(history)? {
            Some(report) => Ok(Some(report)),
            None if baseline == Some("latest") && !monitoring => Err("no baseline run is stored".into()),
            None => Ok(None),
        }
    } else if let Some(path) = baseline {
        let text = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
        let report: serde_json::Value = serde_json::from_str(&text).map_err(|err| err.to_string())?;
        kalpqc::engine::validate_report(&report)?;
        Ok(Some(report))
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
