//! Compare connections opened during a scan with the target allowlist.
//! The proof stays on the local disk. KalPQC sends no telemetry.

use crate::model::Target;
use serde_json::{json, Value};
use std::net::ToSocketAddrs;
use std::path::Path;

/// Build the egress proof for one scan.
pub fn proof(targets: &[Target], dns: bool, sandbox: bool, pcap: Option<&str>) -> Value {
    proof_with(targets, dns, sandbox, pcap, &[])
}

/// Same proof, plus hosts the operator explicitly allowed, such as a local webhook.
pub fn proof_with(targets: &[Target], dns: bool, sandbox: bool, pcap: Option<&str>, extra_allow: &[String]) -> Value {
    // Snapshot, do not drain. A later rewrite must keep connections recorded earlier in the run.
    let connects = crate::tls::snapshot_connects();
    let mut allow_hosts: Vec<String> = targets.iter().map(|target| target.host.clone()).collect();
    allow_hosts.extend(extra_allow.iter().cloned());
    let mut allow_ips = resolved_ips(targets);
    for host in extra_allow {
        if let Ok(addrs) = (host.as_str(), 80).to_socket_addrs() {
            for addr in addrs {
                let ip = addr.ip().to_string();
                if !allow_ips.contains(&ip) {
                    allow_ips.push(ip);
                }
            }
        }
    }
    if dns {
        if let Some(ip) = crate::dns::resolver_ip() {
            allow_ips.push(ip.clone());
            allow_hosts.push(ip);
        }
    }
    let mut unexpected = 0usize;
    let mut rows = Vec::new();
    for (ip, port) in connects {
        let allowed = allow_ips.iter().any(|item| item == &ip) || allow_hosts.iter().any(|host| host == &ip);
        if !allowed {
            unexpected += 1;
        }
        rows.push(json!({"ip": ip, "port": port, "allowed": allowed}));
    }
    json!({
        "telemetry": false,
        "sandbox": sandbox,
        "unexpected": unexpected,
        "connections": rows,
        "allowlist": allow_hosts,
        "allowed_ips": allow_ips,
        "pcap": pcap,
    })
}

/// Write egress-proof.json into the report directory.
pub fn write(out: &Path, targets: &[Target], dns: bool, sandbox: bool, pcap: Option<&str>) -> std::io::Result<Value> {
    write_with(out, targets, dns, sandbox, pcap, &[], None)
}

/// Write the proof and allow extra hosts, such as a local monitoring webhook.
/// A rewrite for the same run id keeps every connection already stored for that run.
pub fn write_with(out: &Path, targets: &[Target], dns: bool, sandbox: bool, pcap: Option<&str>, extra_allow: &[String], run_id: Option<&str>) -> std::io::Result<Value> {
    let mut proof = proof_with(targets, dns, sandbox, pcap, extra_allow);
    if let Some(run_id) = run_id {
        proof["run_id"] = serde_json::json!(run_id);
        merge_disk_connections(out, run_id, &mut proof);
    }
    write_atomic(&out.join("egress-proof.json"), &(serde_json::to_string_pretty(&proof).unwrap_or_default() + "\n"))?;
    Ok(proof)
}

/// Write a proof to an explicit path. Used when the scheduled output directory cannot be created.
pub fn write_fallback(path: &Path, targets: &[Target], dns: bool, run_id: &str) -> std::io::Result<Value> {
    let mut proof = proof_with(targets, dns, false, None, &[]);
    proof["run_id"] = serde_json::json!(run_id);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_atomic(path, &(serde_json::to_string_pretty(&proof).unwrap_or_default() + "\n"))?;
    Ok(proof)
}

/// Remove a leftover proof so a failed run cannot leave an earlier connection record in place.
pub fn clear(out: &Path) {
    let _ = std::fs::remove_file(out.join("egress-proof.json"));
}

/// Keep connection rows already written for this run id. Status fields may still change.
fn merge_disk_connections(out: &Path, run_id: &str, proof: &mut Value) {
    let Ok(text) = std::fs::read_to_string(out.join("egress-proof.json")) else { return };
    let Ok(previous) = serde_json::from_str::<Value>(&text) else { return };
    if previous.get("run_id").and_then(Value::as_str) != Some(run_id) {
        return;
    }
    let current = proof.get("connections").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut rows = previous.get("connections").and_then(Value::as_array).cloned().unwrap_or_default();
    for row in current {
        // Same ip and port is the same observation. The rewrite may update allowed.
        if let Some(existing) = rows.iter_mut().find(|seen| seen.get("ip") == row.get("ip") && seen.get("port") == row.get("port")) {
            *existing = row;
        } else {
            rows.push(row);
        }
    }
    let unexpected = rows.iter().filter(|row| row.get("allowed").and_then(Value::as_bool) == Some(false)).count();
    proof["connections"] = Value::Array(rows);
    proof["unexpected"] = json!(unexpected);
}

/// Write through a temporary file and rename so a crash cannot leave a partial file.
pub fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension().and_then(|ext| ext.to_str()).unwrap_or("tmp")
    ));
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn resolved_ips(targets: &[Target]) -> Vec<String> {
    let mut ips = Vec::new();
    for target in targets {
        let ports = if target.ports.is_empty() { vec![443] } else { target.ports.clone() };
        for port in ports {
            if let Ok(addrs) = (target.host.as_str(), port).to_socket_addrs() {
                for addr in addrs {
                    let ip = addr.ip().to_string();
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
    }
    ips
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_scan_with_no_connections_has_no_unexpected_egress() {
        let _guard = crate::tls::CONNECT_TEST_LOCK.lock().unwrap();
        crate::tls::clear_connects();
        let proof = proof(&[], false, false, None);
        assert_eq!(proof["unexpected"], 0);
        assert_eq!(proof["telemetry"], false);
    }

    #[test]
    fn rewriting_a_proof_keeps_earlier_connections() {
        let _guard = crate::tls::CONNECT_TEST_LOCK.lock().unwrap();
        crate::tls::clear_connects();
        crate::tls::note_connect("127.0.0.1", 443);
        let dir = tempfile::tempdir().unwrap();
        let first = write_with(dir.path(), &[], false, false, None, &[], Some("run-a")).unwrap();
        assert_eq!(first["connections"].as_array().unwrap().len(), 1);
        crate::tls::note_connect("127.0.0.1", 9);
        let second = write_with(dir.path(), &[], false, false, None, &[], Some("run-a")).unwrap();
        let rows = second["connections"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows.iter().any(|row| row["port"] == 443));
        assert!(rows.iter().any(|row| row["port"] == 9));
    }
}
