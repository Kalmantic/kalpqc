//! Run a file and code scan in a container with no network.
//! The container sees only the paths the operator named.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Re-run this scan inside Docker with `--network none`.
pub fn run(paths: &[String], profile: &str, out: &Path, timeout: f64) -> Result<(), String> {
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
    std::fs::read_to_string("/proc/self/status").ok().and_then(|text| text.lines().find_map(|line| line.strip_prefix("Uid:").and_then(|rest| rest.split_whitespace().next()?.parse().ok()))).unwrap_or(0)
}

fn gid() -> u32 {
    std::fs::read_to_string("/proc/self/status").ok().and_then(|text| text.lines().find_map(|line| line.strip_prefix("Gid:").and_then(|rest| rest.split_whitespace().next()?.parse().ok()))).unwrap_or(0)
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
