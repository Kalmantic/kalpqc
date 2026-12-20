//! Continuous monitoring. On by default. History, diffs, and alerts stay local.
//! A rescan is read-only. It writes the same reports as a normal scan, including the egress proof.

use crate::diffreport::diff_reports;
use crate::engine::{run_scan, ScanOptions};
use crate::export::write_outputs;
use crate::history::{self, Schedule};
use crate::targets::parse_token;
use serde_json::Value;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

/// Settings loaded from the config file. Missing keys keep the defaults.
#[derive(Debug, Clone)]
pub struct Settings {
    pub enabled: bool,
    pub interval_hours: u32,
    pub data_dir: PathBuf,
    pub webhook_url: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { enabled: true, interval_hours: 24, data_dir: PathBuf::from(".kalpqc"), webhook_url: None }
    }
}

/// Read monitoring settings. A missing file leaves monitoring on.
pub fn load_settings(config_path: Option<&Path>) -> Settings {
    let mut settings = Settings::default();
    let Some(path) = config_path else { return settings };
    let Ok(text) = std::fs::read_to_string(path) else { return settings };
    let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(&text) else { return settings };
    let Some(monitoring) = value.get("monitoring") else { return settings };
    if let Some(enabled) = monitoring.get("enabled").and_then(|item| item.as_bool()) {
        settings.enabled = enabled;
    }
    if let Some(hours) = monitoring.get("interval_hours").and_then(|item| item.as_u64()) {
        settings.interval_hours = hours.max(1) as u32;
    }
    if let Some(dir) = monitoring.get("data_dir").and_then(|item| item.as_str()) {
        settings.data_dir = PathBuf::from(dir);
    }
    if let Some(url) = monitoring.get("webhook_url").and_then(|item| item.as_str()) {
        settings.webhook_url = Some(url.to_string());
    }
    settings
}

/// Monitoring is on unless the operator turns it off.
pub fn enabled(flag_off: bool, config_path: Option<&Path>) -> bool {
    if flag_off {
        return false;
    }
    if std::env::var("KALPQC_MONITOR").ok().as_deref() == Some("0") {
        return false;
    }
    load_settings(config_path).enabled
}

/// History database under the local data directory.
pub fn history_path(data_dir: &Path) -> PathBuf {
    data_dir.join("history.db")
}

/// True when the configured interval has elapsed. A missing last run is due.
pub fn due(last_run: Option<&str>, interval_hours: u32) -> bool {
    let Some(last) = last_run else { return true };
    let Ok(then) = OffsetDateTime::parse(last, &time::format_description::well_known::Rfc3339) else { return true };
    (OffsetDateTime::now_utc() - then).whole_hours() >= i64::from(interval_hours)
}

/// Save the run, rewrite the living CBOM outputs, and write a diff when a previous run exists.
pub fn record_run(history_db: &Path, out: &Path, report: &Value, previous: Option<&Value>, webhook: Option<&str>) -> Result<(), String> {
    history::save_run(history_db, report)?;
    if let Some(previous) = previous {
        let delta = diff_reports(previous, report);
        std::fs::create_dir_all(out).map_err(|err| err.to_string())?;
        std::fs::write(out.join("diff.json"), serde_json::to_string_pretty(&delta).unwrap_or_default() + "\n").map_err(|err| err.to_string())?;
        std::fs::write(out.join("diff.md"), markdown(&delta)).map_err(|err| err.to_string())?;
        crate::alerts::deliver(out, &delta, webhook)?;
    }
    // write_outputs already rewrote cbom.json. Say so for the living inventory.
    println!("living CBOM updated in {}", out.display());
    Ok(())
}

/// Rescan the saved schedule when it is due, or immediately when force is set.
pub fn run_due(history_db: &Path, force: bool, webhook: Option<&str>) -> Result<i32, String> {
    let Some(schedule) = history::load_schedule(history_db) else {
        return Err("no local schedule yet; run a scan with monitoring on".into());
    };
    if !force && !due(schedule.last_run.as_deref(), schedule.interval_hours as u32) {
        println!("next rescan is not due yet");
        return Ok(0);
    }
    rescan(&schedule, history_db, webhook)?;
    Ok(0)
}

/// Keep rescanning on the saved interval until the process is stopped.
pub fn watch(history_db: &Path, webhook: Option<&str>) -> Result<i32, String> {
    loop {
        let code = run_due(history_db, false, webhook)?;
        let hours = history::load_schedule(history_db).map(|item| item.interval_hours).unwrap_or(24).max(1) as u64;
        println!("sleeping {hours} hour(s) until the next local rescan");
        std::thread::sleep(std::time::Duration::from_secs(hours * 3600));
        let _ = code;
    }
}

fn rescan(schedule: &Schedule, history_db: &Path, webhook: Option<&str>) -> Result<(), String> {
    let targets: Vec<_> = schedule.targets.split(',').filter(|item| !item.is_empty()).map(parse_token).collect();
    let paths: Vec<_> = schedule.paths.split(',').filter(|item| !item.is_empty()).map(str::to_string).collect();
    let previous = history::latest(history_db);
    let report = run_scan(&targets, &ScanOptions {
        profile: schedule.profile.clone(),
        paths,
        timeout: schedule.timeout,
        dns: schedule.dns,
        sites: None,
        geoip: None,
    })?;
    let out = Path::new(&schedule.out_dir);
    write_outputs(&report, out).map_err(|err| err.to_string())?;
    record_run(history_db, out, &report, previous.as_ref(), webhook)?;
    // Egress proof is written after alerts so a local webhook connection is included.
    let extra = webhook.and_then(crate::alerts::webhook_host).into_iter().collect::<Vec<_>>();
    let pcap_note = crate::pcap::missing_note(!targets.is_empty());
    crate::egress::write_with(out, &targets, schedule.dns, false, pcap_note, &extra).map_err(|err| err.to_string())?;
    let now = OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    history::mark_schedule_run(history_db, &now)?;
    Ok(())
}

fn markdown(diff: &Value) -> String {
    let mut text = String::from("# KalPQC monitoring diff\n\n");
    text.push_str(&crate::alerts::summary(diff));
    text.push_str("\n\n");
    for key in ["new_weak_crypto", "fixed", "certs_nearing_expiry", "newly_hit_deadlines"] {
        text.push_str(&format!("## {key}\n\n"));
        let rows = diff.get(key).and_then(Value::as_array).cloned().unwrap_or_default();
        if rows.is_empty() {
            text.push_str("None.\n\n");
            continue;
        }
        for row in rows {
            text.push_str(&format!("- {}\n", row));
        }
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitoring_stays_on_unless_config_turns_it_off() {
        let dir = std::env::temp_dir().join("kalpqc-monitor-config");
        let _ = std::fs::create_dir_all(&dir);
        let on = dir.join("on.yaml");
        let off = dir.join("off.yaml");
        std::fs::write(&on, "monitoring:\n  enabled: true\n  interval_hours: 6\n").unwrap();
        std::fs::write(&off, "monitoring:\n  enabled: false\n").unwrap();
        assert!(load_settings(Some(&on)).enabled);
        assert_eq!(load_settings(Some(&on)).interval_hours, 6);
        assert!(!enabled(false, Some(&off)));
        assert!(!enabled(true, Some(&on)));
        assert!(enabled(false, None));
    }

    #[test]
    fn a_missing_last_run_is_due() {
        assert!(due(None, 24));
    }
}
