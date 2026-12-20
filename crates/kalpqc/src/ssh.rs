//! Observe an SSH server's advertised algorithms.
//! The server sends its banner and KEXINIT before authentication.
//! KalPQC reads those two messages and disconnects. No username or key is sent.

use crate::model::Asset;
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const PQ: &[&str] = &["sntrup761", "mlkem", "kyber"];
const WEAK_KEX: &[&str] = &[
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "rsa1024-sha1",
];

pub fn collect_ssh(host: &str, port: u16, timeout: Duration) -> Asset {
    let mut asset = Asset::new(format!("ssh:{host}:{port}"), "ssh", format!("{host}:{port}"));
    asset.set("ssh.host", host);
    asset.set("ssh.port", port as i64);
    asset.set("ssh.reachable", false);
    match read_kexinit(host, port, timeout) {
        Ok((banner, kex)) => fill(&mut asset, banner, kex),
        Err(error) => asset.error = Some(error),
    }
    asset
}

fn fill(asset: &mut Asset, banner: String, kex: Kex) {
    asset.set("ssh.reachable", true);
    asset.set("ssh.banner", banner);
    let weak_kex: Vec<_> = kex.kex.iter().filter(|name| WEAK_KEX.contains(&name.as_str()) || name.ends_with("-sha1")).cloned().collect();
    let weak_keys: Vec<_> = kex.host_keys.iter().filter(|name| weak_host_key(name)).cloned().collect();
    let weak_ciphers: Vec<_> = kex.ciphers.iter().filter(|name| weak_cipher(name)).cloned().collect();
    let pq = kex.kex.iter().any(|name| PQ.iter().any(|marker| name.to_lowercase().contains(marker)));
    let mut families: Vec<_> = kex.host_keys.iter().map(|name| host_family(name)).collect();
    families.sort();
    families.dedup();
    asset.set("ssh.kex", json!(kex.kex));
    asset.set("ssh.host_keys", json!(kex.host_keys));
    asset.set("ssh.ciphers", json!(kex.ciphers));
    asset.set("ssh.macs", json!(kex.macs));
    asset.set("ssh.pq_hybrid", pq);
    asset.set("ssh.weak_kex", json!(weak_kex));
    asset.set("ssh.weak_host_keys", json!(weak_keys));
    asset.set("ssh.weak_ciphers", json!(weak_ciphers));
    asset.set("ssh.host_key_families", json!(families.clone()));
    // A single host-key family makes an algorithm change a coordinated cutover.
    asset.set("ssh.single_host_key", families.len() <= 1);
}

struct Kex {
    kex: Vec<String>,
    host_keys: Vec<String>,
    ciphers: Vec<String>,
    macs: Vec<String>,
}

fn read_kexinit(host: &str, port: u16, timeout: Duration) -> Result<(String, Kex), String> {
    let addr = (host, port).to_socket_addrs().map_err(|err| err.to_string())?.next().ok_or("no address")?;
    crate::tls::note_resolved(host, &addr.ip().to_string());
    crate::tls::note_connect(&addr.ip().to_string(), port);
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|err| err.to_string())?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    let banner = read_banner(&mut stream)?;
    // Identify ourselves so the server sends KEXINIT. This is not authentication.
    stream.write_all(b"SSH-2.0-kalpqc_0.2\r\n").map_err(|err| err.to_string())?;
    let packet = read_packet(&mut stream)?;
    Ok((banner, parse_kexinit(&packet)?))
}

fn read_banner(stream: &mut TcpStream) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < 512 {
        stream.read_exact(&mut byte).map_err(|err| err.to_string())?;
        buf.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    let line = String::from_utf8_lossy(&buf).trim().to_string();
    if !line.starts_with("SSH-") {
        return Err("not an SSH banner".into());
    }
    Ok(line)
}

fn read_packet(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).map_err(|err| err.to_string())?;
    let packet_len = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
    if packet_len < 2 || packet_len > 35000 {
        return Err("bad SSH packet length".into());
    }
    let padding = header[4] as usize;
    let mut rest = vec![0u8; packet_len - 1];
    stream.read_exact(&mut rest).map_err(|err| err.to_string())?;
    let payload_len = packet_len.saturating_sub(padding + 1);
    Ok(rest[..payload_len.min(rest.len())].to_vec())
}

/// Parse SSH_MSG_KEXINIT name-lists. The payload starts with the message type.
fn parse_kexinit(payload: &[u8]) -> Result<Kex, String> {
    if payload.first() != Some(&20) || payload.len() < 17 {
        return Err("expected SSH KEXINIT".into());
    }
    let mut offset = 17;
    let mut lists = Vec::new();
    for _ in 0..6 {
        if offset + 4 > payload.len() {
            return Err("short KEXINIT".into());
        }
        let len = u32::from_be_bytes(payload[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        let raw = payload.get(offset..offset + len).ok_or("short name-list")?;
        offset += len;
        let text = String::from_utf8_lossy(raw);
        lists.push(text.split(',').filter(|item| !item.is_empty()).map(str::to_string).collect::<Vec<_>>());
    }
    let mut ciphers = lists[2].clone();
    ciphers.extend(lists[3].clone());
    ciphers.sort();
    ciphers.dedup();
    let mut macs = lists[4].clone();
    macs.extend(lists[5].clone());
    macs.sort();
    macs.dedup();
    Ok(Kex { kex: lists[0].clone(), host_keys: lists[1].clone(), ciphers, macs })
}

fn weak_host_key(name: &str) -> bool {
    // ssh-rsa means RSA with SHA-1 signatures. rsa-sha2-* is the modern form.
    name == "ssh-rsa" || name.starts_with("ssh-dss") || name == "ssh-rsa-cert"
}

fn weak_cipher(name: &str) -> bool {
    let lowered = name.to_lowercase();
    ["arcfour", "3des", "blowfish", "cast128", "none"].iter().any(|token| lowered.contains(token)) || lowered.ends_with("-cbc")
}

fn host_family(name: &str) -> String {
    let lowered = name.to_lowercase();
    if lowered.contains("ed25519") {
        "ed25519".into()
    } else if lowered.contains("rsa") {
        "rsa".into()
    } else if lowered.contains("ecdsa") || lowered.contains("nistp") {
        "ecdsa".into()
    } else if lowered.contains("dss") {
        "dsa".into()
    } else {
        lowered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_name_lists() {
        let mut payload = vec![20u8];
        payload.extend([0u8; 16]);
        for name in ["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256"] {
            payload.extend((name.len() as u32).to_be_bytes());
            payload.extend(name.as_bytes());
        }
        let parsed = parse_kexinit(&payload).unwrap();
        assert_eq!(parsed.kex, vec!["curve25519-sha256"]);
        assert_eq!(parsed.host_keys, vec!["ssh-ed25519"]);
    }
}
