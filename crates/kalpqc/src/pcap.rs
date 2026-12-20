//! Optional packet capture for a network scan.
//! Capture uses tcpdump and is available on Linux. Other platforms still write the egress proof.

use std::path::Path;
use std::process::{Child, Command, Stdio};

/// Start tcpdump when this is a Linux network scan. Otherwise explain and continue.
pub fn start(out: &Path, network: bool) -> Option<Child> {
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

/// Stop a capture started by `start`.
pub fn stop(child: Option<Child>) {
    if let Some(mut child) = child {
        let _ = child.kill();
        let _ = child.wait();
    }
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
