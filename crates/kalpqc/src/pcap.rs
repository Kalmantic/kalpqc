//! Optional packet capture for a network scan.
//! Capture uses tcpdump and is available on Linux. Other platforms still write the egress proof.

use std::path::Path;
use std::process::{Child, Command, Stdio};

/// A capture that stops its child when the scan ends, including on error.
pub struct Capture {
    child: Option<Child>,
    started: bool,
}

impl Capture {
    /// Start tcpdump when this is a Linux network scan. Otherwise explain and continue.
    pub fn start(out: &Path, network: bool) -> Self {
        let child = start_child(out, network);
        let started = child.is_some();
        Self { child, started }
    }

    /// True when this run started a capture process.
    pub fn started(&self) -> bool {
        self.started
    }

    /// Stop the capture now. Drop also stops it.
    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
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

fn start_child(out: &Path, network: bool) -> Option<Child> {
    if !network {
        return None;
    }
    if !cfg!(target_os = "linux") {
        // The connection list in egress-proof.json does not need a packet capture.
        eprintln!("packet capture is available on Linux only. KalPQC still writes egress-proof.json from the connections this process recorded.");
        return None;
    }
    let _ = std::fs::create_dir_all(out);
    let dest = out.join("scan.pcap");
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
pub fn proof_note(out: &Path, network: bool, started: bool) -> Option<&'static str> {
    if started && out.join("scan.pcap").exists() {
        Some("scan.pcap")
    } else {
        missing_note(network)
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
}
