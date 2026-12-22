//! Continuous monitoring. On by default. History, diffs, and alerts stay local.
//! A rescan is read-only. It writes the same reports as a normal scan, including the egress proof.

use crate::diffreport::diff_reports;
use crate::engine::{run_scan, ScanOptions};
use crate::export::write_outputs;
use crate::history::{self, Schedule};
use crate::targets::{decode_path_entries, decode_targets};
use serde::Deserialize;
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

/// Clock used by watch so tests can freeze time.
pub trait Clock {
    fn now(&self) -> OffsetDateTime;
    fn sleep(&self, seconds: u64);
}

/// Real clock. Watch sleeps for the remaining time until the next due scan.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
    fn sleep(&self, seconds: u64) {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
    }
}

/// Typed config file. Unknown top-level keys such as profile are ignored.
#[derive(Debug, Default, Deserialize)]
struct ConfigFile {
    #[serde(default)]
    monitoring: Option<MonitoringFile>,
}

/// Monitoring keys. Wrong types are rejected with the field name.
#[derive(Debug, Default, Deserialize)]
struct MonitoringFile {
    enabled: Option<bool>,
    interval_hours: Option<u32>,
    data_dir: Option<String>,
    webhook_url: Option<String>,
}

/// Read monitoring settings. An omitted file leaves monitoring on.
/// An explicit file that is missing or invalid is an error.
pub fn load_settings(config_path: Option<&Path>) -> Result<Settings, String> {
    let mut settings = Settings::default();
    let Some(path) = config_path else { return Ok(settings) };
    let text = std::fs::read_to_string(path).map_err(|err| format!("cannot read config {}: {err}", path.display()))?;
    let parsed: ConfigFile = serde_yaml::from_str(&text).map_err(|err| format!("invalid config {}: {err}", path.display()))?;
    let Some(monitoring) = parsed.monitoring else { return Ok(settings) };
    if let Some(enabled) = monitoring.enabled {
        settings.enabled = enabled;
    }
    if let Some(hours) = monitoring.interval_hours {
        settings.interval_hours = hours.max(1);
    }
    if let Some(dir) = monitoring.data_dir {
        settings.data_dir = PathBuf::from(dir);
    }
    if monitoring.webhook_url.is_some() {
        settings.webhook_url = monitoring.webhook_url;
    }
    Ok(settings)
}

/// Monitoring is on unless the operator turns it off.
pub fn enabled(flag_off: bool, config_path: Option<&Path>) -> Result<bool, String> {
    if flag_off {
        return Ok(false);
    }
    if std::env::var("KALPQC_MONITOR").ok().as_deref() == Some("0") {
        return Ok(false);
    }
    Ok(load_settings(config_path)?.enabled)
}

/// History database under the local data directory.
pub fn history_path(data_dir: &Path) -> PathBuf {
    data_dir.join("history.db")
}

/// True when the configured interval has elapsed. A missing last run is due.
pub fn due(last_run: Option<&str>, interval_hours: u32) -> bool {
    due_at(last_run, interval_hours, OffsetDateTime::now_utc())
}

/// Same check against an injected clock.
pub fn due_at(last_run: Option<&str>, interval_hours: u32, now: OffsetDateTime) -> bool {
    seconds_until_due(last_run, interval_hours, now) == 0
}

/// Seconds to sleep before the next scan. Zero means the scan is due now.
pub fn seconds_until_due(last_run: Option<&str>, interval_hours: u32, now: OffsetDateTime) -> u64 {
    let Some(last) = last_run else { return 0 };
    let Ok(then) = OffsetDateTime::parse(last, &time::format_description::well_known::Rfc3339) else { return 0 };
    let elapsed = (now - then).whole_seconds();
    let interval = i64::from(interval_hours.max(1)) * 3600;
    if elapsed >= interval {
        0
    } else {
        (interval - elapsed).max(0) as u64
    }
}

/// Save the run. Diff export is a separate step so a later write failure does not rewrite history status.
pub fn record_run(history_db: &Path, out: &Path, report: &Value, previous: Option<&Value>, webhook: Option<&str>) -> Result<(), String> {
    persist_run(history_db, report)?;
    export_diff(out, report, previous, webhook).map(|_| ())
}

/// The CA bundle of the schedule as a path the rescan can open. A bundle that has been
/// moved or deleted fails the rescan, as a missing site catalogue does.
fn resolve_ca_bundle(schedule: &history::Schedule, previous: Option<&Value>) -> Result<Option<String>, String> {
    schedule.ca_bundle.as_deref().filter(|path| !path.is_empty()).map(|path| resolve_stored_path(path, schedule, previous)).transpose()
}

/// Persist the report. HISTORY-DIFF stays verified after this succeeds.
pub fn persist_run(history_db: &Path, report: &Value) -> Result<String, String> {
    let schedule = history::load_schedule(history_db)?.ok_or("no local schedule yet; run a scan with monitoring on")?;
    let previous = history::read_latest_run(history_db)?;
    // Store absolute paths so the next rescan does not depend on the scheduler cwd.
    let entries = resolve_schedule_paths(&schedule, previous.as_ref())?;
    let encoded_paths = crate::targets::encode_path_entries(&entries);
    let out_dir = resolve_stored_path(&schedule.out_dir, &schedule, previous.as_ref())?;
    let sites = schedule.sites.as_deref().map(|path| resolve_stored_path(path, &schedule, previous.as_ref())).transpose()?;
    let geoip = schedule.geoip.as_deref().map(|path| resolve_stored_path(path, &schedule, previous.as_ref())).transpose()?;
    let now = OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    let ca_bundle = resolve_ca_bundle(&schedule, previous.as_ref())?;
    let run_id = history::commit_run_with_schedule(history_db, report, &history::ScheduleWrite {
        targets: &schedule.targets,
        paths: &encoded_paths,
        profile: &schedule.profile,
        out_dir: &out_dir,
        interval_hours: schedule.interval_hours as u32,
        dns: schedule.dns,
        timeout: schedule.timeout,
        sites: sites.as_deref(),
        geoip: geoip.as_deref(),
        last_run: Some(&now),
        ca_bundle: ca_bundle.as_deref(),
        skip_checks: &schedule.skip_checks,
        sarif: schedule.sarif,
    })?;
    println!("living CBOM updated");
    Ok(run_id)
}

/// Write the comparison files for this run, or clear leftovers when there is no previous report.
/// Returns the webhook result so the caller can store a terminal alert status.
pub fn export_diff(out: &Path, report: &Value, previous: Option<&Value>, webhook: Option<&str>) -> Result<crate::alerts::WebhookResult, String> {
    if let Some(previous) = previous {
        let mut previous = previous.clone();
        // Relative ids from an older release are matched to this scan before the diff.
        crate::identity::align_to_current(&mut previous, report)?;
        let mut delta = diff_reports(&previous, report);
        if let Some(run_id) = report.get("run_id").cloned() {
            delta["run_id"] = run_id;
        }
        write_diff(out, &delta, webhook)
    } else {
        clear_diff(out);
        Ok(crate::alerts::WebhookResult::Skipped)
    }
}

/// Write diff.json and diff.md together, then send local alerts.
pub fn write_diff(out: &Path, delta: &Value, webhook: Option<&str>) -> Result<crate::alerts::WebhookResult, String> {
    std::fs::create_dir_all(out).map_err(|err| err.to_string())?;
    crate::egress::write_atomic(&out.join("diff.json"), &(serde_json::to_string_pretty(delta).unwrap_or_default() + "\n")).map_err(|err| err.to_string())?;
    crate::egress::write_atomic(&out.join("diff.md"), &markdown(delta)).map_err(|err| err.to_string())?;
    crate::alerts::deliver(out, delta, webhook)
}

/// Store terminal export and alert statuses. A missing row or a failed write is an error.
pub fn finalize_status(history_db: &Path, run_id: &str, export_status: &str, alert_status: &str) -> Result<(), String> {
    history::Store::open_write(history_db)?.record_export_status(run_id, export_status, alert_status)
}

/// Resolve relative schedule paths against the original scan directory.
/// A relative path with no stored directory is refused. The current cwd is never used as a guess.
pub fn resolve_schedule_paths(schedule: &Schedule, previous: Option<&Value>) -> Result<Vec<crate::targets::PathEntry>, String> {
    let cwd = schedule_cwd(schedule, previous);
    let mut resolved = Vec::new();
    for entry in decode_path_entries(&schedule.paths) {
        if Path::new(&entry.open).is_absolute() {
            resolved.push(entry);
            continue;
        }
        let Some(cwd) = cwd.as_deref() else {
            return Err(format!(
                "relative schedule target {} cannot be resolved: the original scan directory is unknown",
                entry.open
            ));
        };
        // Join the original directory, then canonicalize when the file is still there.
        let joined = Path::new(cwd).join(&entry.open);
        let open = std::fs::canonicalize(&joined).unwrap_or(joined).to_string_lossy().into_owned();
        resolved.push(crate::targets::PathEntry { open, spelling: entry.spelling });
    }
    Ok(resolved)
}

/// Recreate a missing output directory. The requested mode is 0700, reduced by the process umask.
pub fn ensure_out_dir(out: &Path) -> Result<(), String> {
    if out.is_dir() {
        return Ok(());
    }
    if out.exists() {
        return Err(format!("cannot create output directory {}: path exists and is not a directory", out.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        // mkdir applies the process umask to 0700. Do not chmod afterwards, or a stricter umask is ignored.
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(out)
            .map_err(|err| format!("cannot create output directory {}: {err}", out.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(out).map_err(|err| format!("cannot create output directory {}: {err}", out.display()))?;
    }
    Ok(())
}

/// Resolve a stored schedule path against the original scan directory.
/// A relative path with no stored directory is refused.
pub fn resolve_stored_path(path: &str, schedule: &Schedule, previous: Option<&Value>) -> Result<String, String> {
    if path.is_empty() || Path::new(path).is_absolute() {
        return Ok(path.to_string());
    }
    let cwd = schedule_cwd(schedule, previous).ok_or_else(|| {
        format!("relative schedule path {path} cannot be resolved: the original scan directory is unknown")
    })?;
    Ok(Path::new(&cwd).join(path).to_string_lossy().into_owned())
}

fn schedule_cwd(schedule: &Schedule, previous: Option<&Value>) -> Option<String> {
    schedule.scan_cwd.clone().filter(|value| !value.is_empty()).or_else(|| {
        previous.and_then(|report| {
            ["scan_cwd", "cwd", "scan_root"].iter().find_map(|key| {
                report.get(*key).and_then(Value::as_str).filter(|value| !value.is_empty()).map(str::to_string)
            })
        })
    })
}

/// Remove leftover comparison files when this run did not compare.
pub fn clear_diff(out: &Path) {
    let _ = std::fs::remove_file(out.join("diff.json"));
    let _ = std::fs::remove_file(out.join("diff.md"));
}

/// Rescan the saved schedule when it is due, or immediately when force is set.
pub fn run_due(history_db: &Path, force: bool, webhook: Option<&str>) -> Result<i32, String> {
    history::prepare_write(history_db)?;
    let Some(schedule) = history::load_schedule(history_db)? else {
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
pub fn watch(history_db: &Path, webhook: Option<&str>, force: bool) -> Result<i32, String> {
    watch_with(history_db, webhook, force, &SystemClock, None)
}

/// Watch loop with an injectable clock. `max_loops` stops the loop in tests.
pub fn watch_with(history_db: &Path, webhook: Option<&str>, force: bool, clock: &dyn Clock, max_loops: Option<u32>) -> Result<i32, String> {
    let mut first = true;
    let mut loops = 0u32;
    loop {
        // --force applies to the first watch iteration only.
        let code = run_due(history_db, first && force, webhook)?;
        first = false;
        loops += 1;
        if max_loops.is_some_and(|limit| loops >= limit) {
            return Ok(code);
        }
        let schedule = history::load_schedule(history_db)?;
        let hours = schedule.as_ref().map(|item| item.interval_hours as u32).unwrap_or(24);
        let last = schedule.as_ref().and_then(|item| item.last_run.as_deref());
        let wait = seconds_until_due(last, hours, clock.now());
        println!("sleeping {wait} second(s) until the next local rescan");
        clock.sleep(wait.max(1));
    }
}

fn rescan(schedule: &Schedule, history_db: &Path, webhook: Option<&str>) -> Result<(), String> {
    let targets = decode_targets(&schedule.targets);
    let mut previous = history::read_latest_run(history_db)?;
    let entries = resolve_schedule_paths(schedule, previous.as_ref())?;
    let paths: Vec<String> = entries.iter().map(|entry| entry.open.clone()).collect();
    let spellings: Vec<String> = entries.iter().map(|entry| entry.spelling.clone()).collect();
    let planned_out = PathBuf::from(resolve_stored_path(&schedule.out_dir, schedule, previous.as_ref())?);
    let sites = schedule.sites.as_deref().map(|path| resolve_stored_path(path, schedule, previous.as_ref())).transpose()?;
    let geoip = schedule.geoip.as_deref().map(|path| resolve_stored_path(path, schedule, previous.as_ref())).transpose()?;
    let ca_bundle = resolve_ca_bundle(schedule, previous.as_ref())?;
    let run_id = crate::new_run_id();
    // A moved or deleted output directory is recreated. If that fails, evidence goes beside the history database.
    let (out_buf, out_failed) = match ensure_out_dir(&planned_out) {
        Ok(()) => (planned_out.clone(), None),
        Err(error) => {
            let fallback = fallback_out(history_db, &run_id);
            // Keep going even if the fallback directory cannot be created. History and the proof still have a home beside the database.
            let _ = ensure_out_dir(&fallback);
            (fallback, Some(error))
        }
    };
    let out = out_buf.as_path();
    // Drop the previous proof and capture before this rescan can fail.
    supersede_evidence(out);
    let scan = run_scan(&targets, &ScanOptions {
        profile: schedule.profile.clone(),
        paths,
        timeout: schedule.timeout,
        dns: schedule.dns,
        sites: sites.clone(),
        geoip: geoip.clone(),
        history_recorded: true,
        today: None,
        path_spellings: spellings,
        path_map: Vec::new(),
        skip_checks: schedule.skip_checks.clone(),
        ca_bundle: ca_bundle.clone(),
        sarif: schedule.sarif,
    });
    let mut report = match scan {
        Ok(report) => report,
        Err(error) => {
            let _ = crate::egress::write_with(out, &targets, schedule.dns, false, None, &[], Some(&run_id));
            return Err(error);
        }
    };
    report["run_id"] = serde_json::json!(run_id);
    if let Some(previous) = previous.as_mut() {
        if let Err(error) = crate::identity::align_to_current(previous, &report) {
            let _ = crate::egress::write_with(out, &targets, schedule.dns, false, None, &[], Some(&run_id));
            return Err(error);
        }
    }
    if let Some(error) = out_failed {
        // The scan finished, but the stored output directory could not be recreated.
        // Save the run first so history stays consistent even when exports cannot use the old directory.
        persist_run(history_db, &report)?;
        let export_error = write_outputs(&report, out).err().map(|err| err.to_string());
        let proof_path = history_db.parent().unwrap_or(Path::new(".")).join(format!("egress-proof-{run_id}.json"));
        crate::egress::write_fallback(&proof_path, &targets, schedule.dns, &run_id)
            .map_err(|proof_error| format!("egress proof: {proof_error}"))?;
        let reason = match export_error {
            Some(export_error) => format!("failed: {error}; {export_error}"),
            None => format!("failed: {error}"),
        };
        finalize_status(history_db, &run_id, &reason, "skipped")?;
        return Err(format!("{error}; egress proof written to {}", proof_path.display()));
    }
    // Commit first. Exports are written only after the run and schedule are both stored.
    if let Err(error) = persist_run(history_db, &report) {
        crate::engine::mark_history_unrecorded(&mut report);
        let _ = write_outputs(&report, out);
        let _ = crate::egress::write_with(out, &targets, schedule.dns, false, None, &[], Some(&run_id));
        return Err(error);
    }
    // Write the proof before exports so a later export failure still leaves this run's evidence.
    let extra = webhook.and_then(crate::alerts::webhook_host).into_iter().collect::<Vec<_>>();
    let pcap_note = crate::pcap::missing_note(!targets.is_empty());
    if let Err(error) = crate::egress::write_with(out, &targets, schedule.dns, false, pcap_note, &extra, Some(&run_id)) {
        finalize_status(history_db, &run_id, "skipped", "skipped")?;
        return Err(format!("egress proof: {error}"));
    }
    if let Err(error) = write_outputs(&report, out) {
        finalize_status(history_db, &run_id, &format!("failed: {error}"), "skipped")?;
        return Err(error.to_string());
    }
    match export_diff(out, &report, previous.as_ref(), webhook) {
        Ok(alert) => {
            // Rewrite the proof after the webhook. Connection rows from earlier in the run stay in the proof.
            if let Err(error) = crate::egress::write_with(out, &targets, schedule.dns, false, pcap_note, &extra, Some(&run_id)) {
                finalize_status(history_db, &run_id, "ok", &alert.status())?;
                return Err(format!("egress proof: {error}"));
            }
            finalize_status(history_db, &run_id, "ok", &alert.status())?;
            Ok(())
        }
        Err(error) => {
            // The run is already committed. Export failure must not rewrite history commit status.
            let alert = if webhook.filter(|item| !item.is_empty()).is_some() { "failed: export did not finish" } else { "skipped" };
            finalize_status(history_db, &run_id, &format!("failed: {error}"), alert)?;
            Err(format!("export: {error}"))
        }
    }
}

/// Directory used when the scheduled output directory cannot be created.
fn fallback_out(history_db: &Path, run_id: &str) -> PathBuf {
    history_db.parent().unwrap_or(Path::new(".")).join(format!("kalpqc-fallback-{run_id}"))
}

/// Remove the previous run's egress proof and packet captures so they cannot stand in for this run.
fn supersede_evidence(out: &Path) {
    crate::egress::clear(out);
    let Ok(entries) = std::fs::read_dir(out) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("scan-") && name.ends_with(".pcap") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn markdown(diff: &Value) -> String {
    let mut text = String::from("# KalPQC monitoring diff\n\n");
    text.push_str(&crate::alerts::summary(diff));
    text.push_str("\n\n");
    for key in ["new_weak_crypto", "fixed", "missing", "skipped", "certs_nearing_expiry", "certs_expired", "newly_hit_deadlines"] {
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
        assert!(load_settings(Some(&on)).unwrap().enabled);
        assert_eq!(load_settings(Some(&on)).unwrap().interval_hours, 6);
        assert!(!enabled(false, Some(&off)).unwrap());
        assert!(!enabled(true, Some(&on)).unwrap());
        assert!(enabled(false, None).unwrap());
    }

    #[test]
    fn a_missing_last_run_is_due() {
        assert!(due(None, 24));
    }

    #[test]
    fn review_22_watch_sleeps_only_the_remaining_time() {
        let last = "2026-12-19T00:00:00Z";
        let now = OffsetDateTime::parse("2026-12-19T23:00:00Z", &time::format_description::well_known::Rfc3339).unwrap();
        assert_eq!(seconds_until_due(Some(last), 24, now), 3600);
        assert!(!due_at(Some(last), 24, now));
    }

    #[test]
    fn review_27_invalid_config_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.yaml");
        assert!(load_settings(Some(&missing)).is_err());
        let bad = dir.path().join("bad.yaml");
        std::fs::write(&bad, "monitoring: [\n").unwrap();
        assert!(load_settings(Some(&bad)).is_err());
    }

    #[test]
    fn review_j_quoted_false_is_a_typed_config_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quoted.yaml");
        std::fs::write(&path, "monitoring:\n  enabled: \"false\"\n").unwrap();
        let error = load_settings(Some(&path)).unwrap_err();
        assert!(error.contains("enabled") || error.contains("invalid type"), "{error}");
    }
}
