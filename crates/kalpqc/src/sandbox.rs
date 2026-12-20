//! Run a file and code scan in a container with no network.
//! The container sees only the paths the operator named.
//! This wrapper uses Docker and Linux user IDs. On macOS and Windows it stops with a clear message.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Re-run this scan inside Docker with `--network none`.
pub fn run(paths: &[String], profile: &str, out: &Path, timeout: f64, sites: Option<&Path>, geoip: Option<&Path>, baseline: Option<&str>) -> Result<(), String> {
    if baseline.is_some() {
        return Err("--sandbox cannot compare a baseline because the container scan does not record history".into());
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
    for (index, path) in paths.iter().enumerate() {
        let host = absolutize(Path::new(path))?;
        let mount = format!("/scan/{index}");
        cmd.args(["-v", &format!("{}:{mount}:ro", host.display())]);
        inner_paths.push(mount);
    }
    if let Some(sites) = sites {
        let host = absolutize(sites)?;
        cmd.args(["-v", &format!("{}:/sites.yaml:ro", host.display())]);
    }
    if let Some(geoip) = geoip {
        let host = absolutize(geoip)?;
        cmd.args(["-v", &format!("{}:/geoip.mmdb:ro", host.display())]);
    }
    // debian is only the sandbox shell. The scan itself is the KalPQC binary.
    cmd.args(["--entrypoint", "/kalpqc", "debian:trixie-slim", "scan"]);
    for path in &inner_paths {
        cmd.args(["--path", path]);
    }
    cmd.args([
        "--profile", profile,
        "--no-dns",
        "--no-monitor",
        "--out", "/out",
        "--timeout", &timeout.to_string(),
        "--history", "/tmp/kalpqc-history.db",
    ]);
    if sites.is_some() {
        cmd.args(["--sites", "/sites.yaml"]);
    }
    if geoip.is_some() {
        cmd.args(["--geoip", "/geoip.mmdb"]);
    }
    let status = cmd.status().map_err(|err| format!("sandbox needs Docker: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("sandbox scan failed: {status}"))
    }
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

#[cfg(all(test, not(target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn sandbox_explains_that_it_is_linux_only() {
        let error = run(&["samples".into()], "bank-baseline", Path::new("out"), 1.0, None, None, None).unwrap_err();
        assert!(error.contains("Linux only"));
        assert!(error.contains("egress-proof.json"));
    }
}
