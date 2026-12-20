//! Continuous monitoring. On by default. Alerts stay on the local disk.

use crate::engine::{run_scan, ScanOptions};
use crate::export::write_outputs;
use crate::history;
use crate::targets::parse_token;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use time::OffsetDateTime;

/// Monitoring is on unless the operator turns it off.
pub fn enabled(flag_off: bool, config_path: Option<&Path>) -> bool {
    if flag_off {
        return false;
    }
    if std::env::var("KALPQC_MONITOR").ok().as_deref() == Some("0") {
        return false;
    }
    if let Some(path) = config_path {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(&text) {
                if value.get("monitoring").and_then(|item| item.get("enabled")).and_then(|item| item.as_bool()) == Some(false) {
                    return false;
                }
            }
        }
    }
    true
}

/// Write a local alert file. Nothing is sent off the machine.
pub fn write_alert(dir: &Path, message: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("alerts.jsonl"))?;
    writeln!(file, "{}", serde_json::json!({"message": message, "local_only": true}))
}

/// Compare failed controls in two reports.
pub fn diff(previous: &Value, current: &Value) -> Value {
    let before = failed_keys(previous);
    let after = failed_keys(current);
    let new: Vec<_> = after.difference(&before).cloned().collect();
    let resolved: Vec<_> = before.difference(&after).cloned().collect();
    json!({"new_failures": new, "resolved": resolved, "new_count": new.len(), "resolved_count": resolved.len()})
}

/// True when a daily rescan is due. A missing last run is due.
pub fn due(last_run: Option<&str>) -> bool {
    let Some(last) = last_run else { return true };
    let Ok(then) = OffsetDateTime::parse(last, &time::format_description::well_known::Rfc3339) else { return true };
    (OffsetDateTime::now_utc() - then).whole_hours() >= 24
}

/// Rescan the saved schedule and rewrite the living CBOM and the diff.
pub fn run_due(history_path: &Path, force: bool) -> Result<i32, String> {
    let Some(schedule) = history::load_schedule(history_path) else {
        return Err("no local schedule yet; run a scan with monitoring on".into());
    };
    if !force && !due(schedule.last_run.as_deref()) {
        println!("next daily rescan is not due yet");
        return Ok(0);
    }
    let targets: Vec<_> = schedule.targets.split(',').filter(|item| !item.is_empty()).map(parse_token).collect();
    let paths: Vec<_> = schedule.paths.split(',').filter(|item| !item.is_empty()).map(str::to_string).collect();
    let previous = history::latest(history_path);
    let report = run_scan(&targets, &ScanOptions {
        profile: schedule.profile.clone(),
        paths,
        timeout: 8.0,
        dns: false,
    })?;
    let out = Path::new(&schedule.out_dir);
    write_outputs(&report, out).map_err(|err| err.to_string())?;
    let _ = crate::egress::write(out, &targets, false, false, None);
    if let Some(previous) = previous {
        let delta = diff(&previous, &report);
        std::fs::write(out.join("diff.json"), serde_json::to_string_pretty(&delta).unwrap_or_default() + "\n").map_err(|err| err.to_string())?;
        if delta["new_count"].as_u64().unwrap_or(0) > 0 {
            let _ = write_alert(out, "new failed controls since the previous scan");
        }
        println!("diff: {} new, {} resolved", delta["new_count"], delta["resolved_count"]);
    }
    history::save_run(history_path, &report)?;
    let now = OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    history::mark_schedule_run(history_path, &now)?;
    println!("living CBOM updated in {}", out.display());
    Ok(0)
}

fn failed_keys(report: &Value) -> BTreeSet<String> {
    report.get("results").and_then(Value::as_array).into_iter().flatten().filter(|row| row["status"] == "failed").map(|row| {
        format!("{}|{}", row["check_id"].as_str().unwrap_or(""), row["asset_id"].as_str().unwrap_or(""))
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_reports_new_and_resolved_failures() {
        let previous = json!({"results":[{"check_id":"KQ-TLS-002","asset_id":"tls:a:443","status":"failed"}]});
        let current = json!({"results":[{"check_id":"KQ-TLS-011","asset_id":"tls:a:443","status":"failed"}]});
        let delta = diff(&previous, &current);
        assert_eq!(delta["new_count"], 1);
        assert_eq!(delta["resolved_count"], 1);
    }
}
