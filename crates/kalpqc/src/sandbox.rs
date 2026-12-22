//! Run a file and code scan in a container with no network.
//! The container sees only the paths the operator named.
//! This wrapper uses Docker and Linux user IDs. On macOS and Windows it stops with a clear message.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Re-run this scan inside Docker with `--network none`.
#[allow(clippy::too_many_arguments)]
pub fn run(paths: &[String], profile: &str, out: &Path, timeout: f64, sites: Option<&Path>, geoip: Option<&Path>, baseline: Option<&str>, run_id: &str, skip_checks: &[String], sarif: bool) -> Result<(), String> {
    if baseline.is_some() {
        return Err("--sandbox cannot compare a baseline because the container scan does not record history".into());
    }
    // The container sees only the scanned paths. A bundle outside them could not be opened.
    if skip_checks.iter().any(|id| id.is_empty()) {
        return Err("--skip-check needs a check id".into());
    }
    if !cfg!(target_os = "linux") {
        return Err("--sandbox is available on Linux only. On macOS and Windows, run the same file scan without --sandbox. The scan stays read-only and still writes egress-proof.json.".into());
    }
    if paths.is_empty() {
        return Err("--sandbox needs at least one --path".into());
    }
    let binary = std::env::current_exe().map_err(|err| err.to_string())?;
    let out = absolutize(out)?;
    std::fs::create_dir_all(&out).map_err(|err| err.to_string())?;
    let mut cmd = docker();
    // Run as the caller so the report directory stays writable after the container exits.
    let user = format!("{}:{}", uid(), gid());
    cmd.args(["run", "--rm", "--network", "none", "--user", &user]);
    cmd.args(["-v", &format!("{}:/kalpqc:ro", binary.display())]);
    cmd.args(["-v", &format!("{}:/out", out.display())]);
    let mut inner_paths = Vec::new();
    let mut path_map = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        let host = absolutize(Path::new(path))?;
        let mount = format!("/scan/{index}");
        cmd.args(["-v", &format!("{}:{mount}:ro", host.display())]);
        // The inner scan opens the mount, then maps it back to this host path.
        path_map.push(serde_json::json!({"container": mount, "host": host.to_string_lossy()}));
        inner_paths.push(mount);
    }
    let map_path = out.join(".kalpqc-path-map.json");
    std::fs::write(&map_path, serde_json::to_string_pretty(&path_map).unwrap_or_default() + "\n").map_err(|err| err.to_string())?;
    // Stage the catalogue and every file it names before Docker starts.
    let staged = if let Some(sites) = sites {
        let staging = out.join(".kalpqc-catalogue");
        stage_catalogue(sites, geoip, &staging)?;
        cmd.args(["-v", &format!("{}:/catalogue:ro", staging.display())]);
        true
    } else {
        if let Some(geoip) = geoip {
            let host = absolutize(geoip)?;
            cmd.args(["-v", &format!("{}:/geoip.mmdb:ro", host.display())]);
        }
        false
    };
    // debian is only the sandbox shell. The scan itself is the KalPQC binary.
    cmd.args(["--entrypoint", "/kalpqc", "debian:trixie-slim", "scan"]);
    for path in &inner_paths {
        cmd.args(["--path", path]);
    }
    for arg in inner_scan_tail(profile, timeout, run_id) {
        cmd.arg(arg);
    }
    for arg in extra_args(skip_checks, sarif) {
        cmd.arg(arg);
    }
    if staged {
        cmd.args(["--sites", "/catalogue/sites.yaml"]);
    }
    if geoip.is_some() && !staged {
        cmd.args(["--geoip", "/geoip.mmdb"]);
    } else if geoip.is_some() && staged {
        cmd.args(["--geoip", "/catalogue/geoip.mmdb"]);
    }
    let status = cmd.status().map_err(|err| format!("sandbox needs Docker: {err}"))?;
    let _ = std::fs::remove_file(&map_path);
    if status.success() {
        Ok(())
    } else {
        Err(format!("sandbox scan failed: {status}"))
    }
}

/// Arguments the container scan receives after the mounted paths.
/// The run id is the one the outer sandbox invocation already chose.
pub fn inner_scan_tail(profile: &str, timeout: f64, run_id: &str) -> Vec<String> {
    vec![
        "--profile".into(), profile.into(),
        "--no-dns".into(),
        "--no-monitor".into(),
        "--out".into(), "/out".into(),
        "--timeout".into(), timeout.to_string(),
        "--history".into(), "/tmp/kalpqc-history.db".into(),
        "--run-id".into(), run_id.into(),
        "--path-map".into(), "/out/.kalpqc-path-map.json".into(),
    ]
}

/// The scan options the container scan repeats from the outer command.
pub fn extra_args(skip_checks: &[String], sarif: bool) -> Vec<String> {
    let mut args = Vec::new();
    for id in skip_checks {
        args.push("--skip-check".into());
        args.push(id.clone());
    }
    if sarif {
        args.push("--sarif".into());
    }
    args
}

/// Copy the catalogue and its referenced files into `staging`, preserving relative paths.
/// Missing references are rejected before Docker starts.
pub fn stage_catalogue(sites: &Path, geoip: Option<&Path>, staging: &Path) -> Result<(), String> {
    let sites = absolutize(sites)?;
    if !sites.is_file() {
        return Err(format!("sites catalogue does not exist: {}", sites.display()));
    }
    let _ = std::fs::remove_dir_all(staging);
    std::fs::create_dir_all(staging).map_err(|err| err.to_string())?;
    let text = std::fs::read_to_string(&sites).map_err(|err| err.to_string())?;
    let mut yaml: serde_yaml::Value = serde_yaml::from_str(&text).map_err(|err| err.to_string())?;
    let base = sites.parent().unwrap_or(Path::new("."));
    if let Some(register) = yaml.get("asset_register").and_then(|item| item.as_str()).map(str::to_string) {
        let staged = stage_one(base, &register, staging)?;
        yaml["asset_register"] = serde_yaml::Value::String(staged);
    }
    if let Some(path) = yaml.get("geoip").and_then(|item| item.as_str()).map(str::to_string) {
        let staged = stage_one(base, &path, staging)?;
        yaml["geoip"] = serde_yaml::Value::String(staged);
    }
    if let Some(paths) = yaml.get("cloud_ranges").and_then(|item| item.as_sequence()).cloned() {
        let mut rewritten = Vec::new();
        for item in paths {
            if let Some(path) = item.as_str() {
                rewritten.push(serde_yaml::Value::String(stage_one(base, path, staging)?));
            }
        }
        yaml["cloud_ranges"] = serde_yaml::Value::Sequence(rewritten);
    }
    let staged_yaml = serde_yaml::to_string(&yaml).map_err(|err| err.to_string())?;
    std::fs::write(staging.join("sites.yaml"), staged_yaml).map_err(|err| err.to_string())?;
    if let Some(geoip) = geoip {
        let host = absolutize(geoip)?;
        if !host.is_file() {
            return Err(format!("GeoIP database does not exist: {}", host.display()));
        }
        std::fs::copy(&host, staging.join("geoip.mmdb")).map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn stage_one(base: &Path, item: &str, staging: &Path) -> Result<String, String> {
    let source = if Path::new(item).is_absolute() {
        PathBuf::from(item)
    } else {
        base.join(item)
    };
    if !source.is_file() {
        return Err(format!("catalogue reference does not exist: {item}"));
    }
    // Absolute references are copied under external/ so the container can still read them.
    let relative = if Path::new(item).is_absolute() {
        PathBuf::from("external").join(source.file_name().unwrap_or_default())
    } else {
        PathBuf::from(item)
    };
    let dest = staging.join(&relative);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    std::fs::copy(&source, &dest).map_err(|err| err.to_string())?;
    Ok(relative.to_string_lossy().into_owned())
}

fn absolutize(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    std::env::current_dir().map(|cwd| cwd.join(path)).map_err(|err| err.to_string())
}

fn uid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        proc_id("Uid:")
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn gid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        proc_id("Gid:")
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[cfg(target_os = "linux")]
fn proc_id(label: &str) -> u32 {
    std::fs::read_to_string("/proc/self/status").ok().and_then(|text| {
        text.lines().find_map(|line| line.strip_prefix(label).and_then(|rest| rest.split_whitespace().next()?.parse().ok()))
    }).unwrap_or(0)
}

fn docker() -> Command {
    if Command::new("docker").arg("info").output().map(|out| out.status.success()).unwrap_or(false) {
        Command::new("docker")
    } else {
        let mut cmd = Command::new("sudo");
        cmd.args(["docker"]);
        cmd
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_n_stages_catalogue_references_or_rejects_them() {
        let dir = tempfile::tempdir().unwrap();
        let sites = dir.path().join("sites.yaml");
        std::fs::write(&sites, "asset_register: cmdb.csv\ncloud_ranges: [ranges.json]\nsites: []\n").unwrap();
        std::fs::write(dir.path().join("cmdb.csv"), "asset,site\nitem.crt,hq\n").unwrap();
        std::fs::write(dir.path().join("ranges.json"), "{\"prefixes\":[]}").unwrap();
        let staging = dir.path().join("stage");
        stage_catalogue(&sites, None, &staging).unwrap();
        assert!(staging.join("sites.yaml").is_file());
        assert!(staging.join("cmdb.csv").is_file());
        assert!(staging.join("ranges.json").is_file());

        std::fs::remove_file(dir.path().join("ranges.json")).unwrap();
        let error = stage_catalogue(&sites, None, &staging).unwrap_err();
        assert!(error.contains("ranges.json"), "{error}");
    }

    #[test]
    fn sandbox_inner_scan_reuses_the_outer_run_id() {
        let args = inner_scan_tail("bank-baseline", 8.0, "outer-run-id");
        let pos = args.iter().position(|arg| arg == "--run-id").expect("run id flag");
        assert_eq!(args[pos + 1], "outer-run-id");
        let map = args.iter().position(|arg| arg == "--path-map").expect("path map flag");
        assert_eq!(args[map + 1], "/out/.kalpqc-path-map.json");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn the_container_scan_receives_the_skipped_checks_and_the_sarif_choice() {
        let args = extra_args(&["KQ-FILE-001".to_string(), "KQ-AGI-001".to_string()], true);
        assert_eq!(args, vec!["--skip-check", "KQ-FILE-001", "--skip-check", "KQ-AGI-001", "--sarif"]);
        assert!(extra_args(&[], false).is_empty());
    }

    #[test]
    fn sandbox_explains_that_it_is_linux_only() {
        let error = run(&["samples".into()], "bank-baseline", Path::new("out"), 1.0, None, None, None, "testrun", &[], false).unwrap_err();
        assert!(error.contains("Linux only"));
        assert!(error.contains("egress-proof.json"));
    }
}
