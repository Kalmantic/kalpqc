//! Compare connections opened during a scan with the target allowlist.
//! The proof stays on the local disk. KalPQC sends no telemetry.

use crate::model::Target;
use serde_json::{json, Value};
use std::net::ToSocketAddrs;
use std::path::Path;

/// Build the egress proof for one scan.
pub fn proof(targets: &[Target], dns: bool, sandbox: bool, pcap: Option<&str>) -> Value {
    let connects = crate::tls::take_connects();
    let mut allow_hosts: Vec<String> = targets.iter().map(|target| target.host.clone()).collect();
    let mut allow_ips = resolved_ips(targets);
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
    let proof = proof(targets, dns, sandbox, pcap);
    std::fs::write(out.join("egress-proof.json"), serde_json::to_string_pretty(&proof).unwrap_or_default() + "\n")?;
    Ok(proof)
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
        let proof = proof(&[], false, false, None);
        assert_eq!(proof["unexpected"], 0);
        assert_eq!(proof["telemetry"], false);
    }
}
