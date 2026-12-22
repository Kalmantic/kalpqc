//! Optional packet capture for a network scan.
//! Capture uses tcpdump and is available on Linux. Other platforms still write the egress proof.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// A capture that stops its child when the scan ends, including on error.
pub struct Capture {
    child: Option<Child>,
    started: bool,
    dest: Option<PathBuf>,
    /// True when the child exited before the scan asked it to stop.
    early_exit: bool,
}

impl Capture {
    /// Start tcpdump when this is a Linux network scan. Otherwise explain and continue.
    pub fn start(out: &Path, network: bool, run_id: &str) -> Self {
        let dest = out.join(format!("scan-{run_id}.pcap"));
        let child = start_child(out, network, &dest);
        let started = child.is_some();
        Self { child, started, dest: started.then_some(dest), early_exit: false }
    }

    /// Start a named program. Tests use this to exercise real process cleanup.
    pub fn start_program(out: &Path, run_id: &str, program: &str, args: &[&str]) -> Self {
        let dest = out.join(format!("scan-{run_id}.pcap"));
        let _ = std::fs::create_dir_all(out);
        let child = spawn(program, args);
        let started = child.is_some();
        Self { child, started, dest: started.then_some(dest), early_exit: false }
    }

    /// True when this run started a capture process that is still treated as this run's capture.
    pub fn started(&self) -> bool {
        self.started && !self.early_exit
    }

    /// Process id of the capture child, when one is running.
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Stop the capture now. Drop also stops it.
    pub fn stop(mut self) -> CaptureOutcome {
        self.halt();
        self.outcome()
    }

    fn halt(&mut self) {
        if let Some(mut child) = self.child.take() {
            match child.try_wait() {
                Ok(Some(_)) => {
                    // The child finished on its own. That is a failed capture for this run.
                    self.early_exit = true;
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
    }

    fn outcome(&self) -> CaptureOutcome {
        let file = self.dest.as_ref().and_then(|path| {
            let name = path.file_name()?.to_str()?.to_string();
            if !self.early_exit && path.exists() {
                Some(name)
            } else {
                None
            }
        });
        CaptureOutcome { started: self.started && !self.early_exit, file }
    }
}

/// Result of one capture attempt.
pub struct CaptureOutcome {
    pub started: bool,
    pub file: Option<String>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.halt();
    }
}

/// Stop a child on both the success path and the error path.
pub struct ScopeGuard<F: FnMut()> {
    stop: Option<F>,
}

impl<F: FnMut()> ScopeGuard<F> {
    pub fn new(stop: F) -> Self {
        Self { stop: Some(stop) }
    }
}

impl<F: FnMut()> Drop for ScopeGuard<F> {
    fn drop(&mut self) {
        if let Some(mut stop) = self.stop.take() {
            stop();
        }
    }
}

fn start_child(out: &Path, network: bool, dest: &Path) -> Option<Child> {
    if !network {
        return None;
    }
    if !cfg!(target_os = "linux") {
        // The connection list in egress-proof.json does not need a packet capture.
        eprintln!("packet capture is available on Linux only. KalPQC still writes egress-proof.json from the connections this process recorded.");
        return None;
    }
    let _ = std::fs::create_dir_all(out);
    let dest = dest.to_str().unwrap_or("scan.pcap");
    // Capture is best effort. The proof records whether a file was written.
    spawn("tcpdump", &["-i", "any", "-w", dest, "-U"]).or_else(|| spawn_sudo(dest))
}

/// Note stored in the egress proof when no capture file was written.
pub fn missing_note(network: bool) -> Option<&'static str> {
    if !network {
        None
    } else if cfg!(target_os = "linux") {
        Some("pcap not captured")
    } else {
        Some("packet capture is available on Linux only")
    }
}

/// Proof note for this run. A leftover file from an earlier scan is ignored.
pub fn proof_note(network: bool, outcome: &CaptureOutcome) -> Option<String> {
    if let Some(file) = &outcome.file {
        Some(file.clone())
    } else {
        missing_note(network).map(str::to_string)
    }
}

fn spawn(program: &str, args: &[&str]) -> Option<Child> {
    Command::new(program).args(args).stdout(Stdio::null()).stderr(Stdio::null()).spawn().ok()
}

fn spawn_sudo(dest: &str) -> Option<Child> {
    Command::new("sudo")
        .args(["tcpdump", "-i", "any", "-w", dest, "-U"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    #[test]
    fn review_09_scope_guard_stops_the_child_on_success_and_error() {
        let stopped = Rc::new(Cell::new(false));
        {
            let flag = stopped.clone();
            let _guard = ScopeGuard::new(move || flag.set(true));
            // Success path: the guard drops at the end of the scope.
        }
        assert!(stopped.get());

        let stopped = Rc::new(Cell::new(false));
        let flag = stopped.clone();
        let result: Result<(), &str> = {
            let _guard = ScopeGuard::new(move || flag.set(true));
            Err("unknown profile")
        };
        assert!(result.is_err());
        assert!(stopped.get());
    }

    /// Whether a process with this id exists. Linux answers from `/proc`. macOS has no `/proc`,
    /// so the shell's `kill -0` asks the kernel.
    fn running(pid: u32) -> bool {
        if cfg!(target_os = "linux") {
            return std::path::Path::new(&format!("/proc/{pid}")).exists();
        }
        std::process::Command::new("kill").args(["-0", &pid.to_string()]).status().map(|status| status.success()).unwrap_or(false)
    }

    #[cfg(unix)]
    #[test]
    fn review_09_capture_stops_a_real_stub_child() {
        let dir = tempfile::tempdir().unwrap();
        let capture = Capture::start_program(dir.path(), "cleanup", "sleep", &["30"]);
        let pid = capture.pid().expect("stub child");
        assert!(running(pid));
        drop(capture);
        std::thread::sleep(std::time::Duration::from_millis(80));
        // The child was killed and waited for, so it is gone and not a zombie.
        assert!(!running(pid), "capture child {pid} was still running");
    }

    #[test]
    fn review_o_early_exit_is_a_failed_capture() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("scan.pcap"), "old").unwrap();
        let capture = Capture::start_program(dir.path(), "early", "true", &[]);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let outcome = capture.stop();
        assert!(!outcome.started);
        assert!(outcome.file.is_none());
        let note = proof_note(true, &outcome);
        assert_ne!(note.as_deref(), Some("scan.pcap"));
        assert_ne!(note.as_deref(), Some("scan-early.pcap"));
    }
}
