//! KalPQC command line. Read-only. No telemetry.

use clap::{Parser, Subcommand};
use kalpqc::engine::{run_scan, ScanOptions};
use kalpqc::targets::{load_file, parse_token};
use std::path::PathBuf;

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
        #[arg(long, default_value = "kalpqc-history.db")]
        history: PathBuf,
        #[arg(long, default_value_t = 8.0)]
        timeout: f64,
        #[arg(long)]
        no_dns: bool,
        /// Turn off continuous monitoring for this run.
        #[arg(long)]
        no_monitor: bool,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Run file and code scans in a container with no network.
        #[arg(long)]
        sandbox: bool,
        /// Compare with the previous local report. Use `latest` for the history database.
        #[arg(long)]
        baseline: Option<String>,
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
        #[arg(long, default_value = "kalpqc-history.db")]
        history: PathBuf,
        /// Rescan even if the daily interval has not elapsed.
        #[arg(long)]
        force: bool,
    },
    /// Optional local MCP server on stdio. Off unless this command is run.
    Mcp,
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Scan { targets, targets_file, paths, profile, out, history, timeout, no_dns, no_monitor, config, sandbox, baseline } => {
            scan(targets, targets_file, paths, profile, out, history, timeout, no_dns, no_monitor, config, sandbox, baseline)
        }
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
        Command::Monitor { history, force } => match kalpqc::monitor::run_due(&history, force) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("{error}");
                1
            }
        },
        Command::Mcp => kalpqc::mcp::serve(),
    };
    std::process::exit(code);
}

fn scan(
    tokens: Vec<String>,
    targets_file: Option<String>,
    mut paths: Vec<String>,
    profile: String,
    out: PathBuf,
    history: PathBuf,
    timeout: f64,
    no_dns: bool,
    no_monitor: bool,
    config: Option<PathBuf>,
    sandbox: bool,
    baseline: Option<String>,
) -> i32 {
    eprintln!("{}", kalpqc::NOTICE);
    if sandbox {
        if !tokens.is_empty() || targets_file.is_some() {
            eprintln!("--sandbox is for file and code scans only");
            return 1;
        }
        return match kalpqc::sandbox::run(&paths, &profile, &out, timeout) {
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
    let previous = if baseline.as_deref() == Some("latest") {
        kalpqc::history::latest(&history)
    } else {
        None
    };
    let pcap = start_pcap(&out, !targets.is_empty());
    let options = ScanOptions { profile: profile.clone(), paths: paths.clone(), timeout, dns: !no_dns };
    let report = match run_scan(&targets, &options) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    stop_pcap(pcap);
    if let Err(error) = kalpqc::export::write_outputs(&report, &out) {
        eprintln!("{error}");
        return 1;
    }
    let pcap_note = if out.join("scan.pcap").exists() { Some("scan.pcap") } else if targets.is_empty() { None } else { Some("pcap not captured") };
    let proof = match kalpqc::egress::write(&out, &targets, !no_dns, false, pcap_note) {
        Ok(proof) => proof,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    if proof["unexpected"].as_u64().unwrap_or(0) > 0 {
        eprintln!("egress proof recorded {} connection(s) outside the target allowlist", proof["unexpected"]);
    }
    let monitoring = kalpqc::monitor::enabled(no_monitor, config.as_deref());
    if monitoring {
        if let Err(error) = kalpqc::history::save_run(&history, &report) {
            eprintln!("history: {error}");
        }
        let target_text = targets.iter().map(|target| target.host.clone()).collect::<Vec<_>>().join(",");
        let _ = kalpqc::history::remember_schedule(&history, &target_text, &paths.join(","), &profile, &out.to_string_lossy());
        println!("monitoring on: daily local rescan schedule recorded");
    } else {
        println!("monitoring off");
    }
    let mut code = 0;
    if let Some(previous) = previous {
        let delta = kalpqc::monitor::diff(&previous, &report);
        let _ = std::fs::write(out.join("diff.json"), serde_json::to_string_pretty(&delta).unwrap_or_default() + "\n");
        if new_critical(&previous, &report) {
            code = 2;
        }
    }
    let scores = &report["scores"];
    println!(
        "readiness {}  verified {}  failed {}",
        scores["readiness"], scores["verified"], scores["failed"]
    );
    println!("report: {}", out.join("report.html").display());
    code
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

fn start_pcap(out: &PathBuf, network: bool) -> Option<std::process::Child> {
    if !network {
        return None;
    }
    let _ = std::fs::create_dir_all(out);
    // Capture is best effort. The proof records whether a file was written.
    std::process::Command::new("tcpdump")
        .args(["-i", "any", "-w", out.join("scan.pcap").to_str().unwrap_or("scan.pcap"), "-U"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()
        .or_else(|| {
            std::process::Command::new("sudo")
                .args(["tcpdump", "-i", "any", "-w", out.join("scan.pcap").to_str().unwrap_or("scan.pcap"), "-U"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .ok()
        })
}

fn stop_pcap(child: Option<std::process::Child>) {
    if let Some(mut child) = child {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn draft(regulator: &str, report_path: &PathBuf, out: &PathBuf) -> i32 {
    if regulator != "rbi-qsafe" {
        eprintln!("only --regulator rbi-qsafe is supported");
        return 1;
    }
    let report: serde_json::Value = match std::fs::read_to_string(report_path).ok().and_then(|text| serde_json::from_str(&text).ok()) {
        Some(value) => value,
        None => {
            eprintln!("cannot read {}", report_path.display());
            return 1;
        }
    };
    let cbom_path = report_path.parent().unwrap_or(out).join("cbom.json");
    let cbom = std::fs::read_to_string(cbom_path).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or(serde_json::json!({}));
    if let Err(error) = kalpqc::regulator::write_draft(&report, &cbom, out) {
        eprintln!("{error}");
        return 1;
    }
    println!("wrote {}", out.join("rbi-qsafe-draft.md").display());
    0
}
