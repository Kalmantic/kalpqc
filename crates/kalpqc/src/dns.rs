//! Read public DNS records for email and certificate posture.
//! Queries go only to the configured resolver, and only for the domain under test.

use crate::model::Asset;
use crate::tls::note_connect;
use serde_json::json;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

const DKIM: &[&str] = &["default", "google", "selector1", "selector2", "k1", "s1", "dkim", "mail"];

/// Collect SPF, DMARC, DKIM selectors, CAA, and DNSSEC presence.
pub fn collect_dns(domain: &str, timeout: Duration) -> Asset {
    let mut asset = Asset::new(format!("dns:{domain}"), "dns", domain.to_string());
    asset.set("dns.domain", domain);
    asset.set("dns.reachable", false);
    let Some(resolver) = nameserver() else {
        asset.error = Some("no DNS resolver was found".into());
        return asset;
    };
    note_connect(&resolver.ip().to_string(), 53);
    let txt = query_txt(resolver, domain, timeout);
    let spf: Vec<_> = txt.iter().filter(|item| item.to_ascii_lowercase().starts_with("v=spf1")).cloned().collect();
    asset.set("dns.spf", !spf.is_empty());
    asset.set("dns.spf_records", json!(spf));
    let dmarc = query_txt(resolver, &format!("_dmarc.{domain}"), timeout);
    asset.set("dns.dmarc", dmarc.iter().any(|item| item.to_ascii_lowercase().starts_with("v=dmarc1")));
    asset.set("dns.dmarc_policy", dmarc_policy(&dmarc));
    let mut found = Vec::new();
    for selector in DKIM {
        let records = query_txt(resolver, &format!("{selector}._domainkey.{domain}"), timeout);
        if records.iter().any(|item| item.to_ascii_lowercase().contains("v=dkim1") || item.contains("p=")) {
            found.push((*selector).to_string());
        }
    }
    asset.set("dns.dkim_present", !found.is_empty());
    asset.set("dns.dkim_selectors", json!(found));
    let caa = query_present(resolver, domain, 257, timeout);
    asset.set("dns.caa", caa);
    let dnssec = query_present(resolver, domain, 48, timeout) || query_present(resolver, domain, 43, timeout);
    asset.set("dns.dnssec", dnssec);
    asset.set("dns.reachable", true);
    asset
}

/// Resolver address, used by the egress proof when DNS checks are on.
pub fn resolver_ip() -> Option<String> {
    nameserver().map(|addr| addr.ip().to_string())
}

fn nameserver() -> Option<SocketAddr> {
    if let Some(addr) = resolv_conf() {
        return Some(addr);
    }
    #[cfg(windows)]
    {
        return windows_nameserver();
    }
    #[cfg(not(windows))]
    None
}

fn resolv_conf() -> Option<SocketAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(ip) = line.strip_prefix("nameserver ") {
            return parse_nameserver(ip.trim());
        }
    }
    None
}

fn parse_nameserver(ip: &str) -> Option<SocketAddr> {
    format!("{ip}:53").to_socket_addrs().ok()?.next()
}

/// Read the first IPv4 DNS server from `ipconfig` on Windows.
#[cfg(windows)]
fn windows_nameserver() -> Option<SocketAddr> {
    let output = std::process::Command::new("ipconfig").arg("/all").output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut seen_label = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.to_ascii_lowercase().contains("dns servers") {
            seen_label = true;
            if let Some(ip) = trimmed.split(':').nth(1).map(str::trim).filter(|item| !item.is_empty()) {
                if let Some(addr) = parse_nameserver(ip) {
                    return Some(addr);
                }
            }
            continue;
        }
        if seen_label {
            if let Some(addr) = parse_nameserver(trimmed) {
                return Some(addr);
            }
            if !trimmed.is_empty() && !trimmed.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
                seen_label = false;
            }
        }
    }
    None
}

fn query_txt(resolver: SocketAddr, name: &str, timeout: Duration) -> Vec<String> {
    let Some(answers) = query(resolver, name, 16, timeout) else { return Vec::new() };
    answers.into_iter().filter_map(|rdata| decode_txt(&rdata)).flatten().collect()
}

fn query_present(resolver: SocketAddr, name: &str, qtype: u16, timeout: Duration) -> bool {
    query(resolver, name, qtype, timeout).is_some_and(|rows| !rows.is_empty())
}

fn query(resolver: SocketAddr, name: &str, qtype: u16, timeout: Duration) -> Option<Vec<Vec<u8>>> {
    let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend(label.as_bytes());
    }
    packet.push(0);
    packet.extend(qtype.to_be_bytes());
    packet.extend(1u16.to_be_bytes());
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(timeout)).ok();
    socket.send_to(&packet, resolver).ok()?;
    let mut buf = [0u8; 2048];
    let (len, _) = socket.recv_from(&mut buf).ok()?;
    parse_answers(&buf[..len])
}

fn parse_answers(packet: &[u8]) -> Option<Vec<Vec<u8>>> {
    if packet.len() < 12 {
        return None;
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let answers = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12;
    for _ in 0..questions {
        offset = skip_name(packet, offset)? + 4;
    }
    let mut rows = Vec::new();
    for _ in 0..answers {
        offset = skip_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > packet.len() {
            return None;
        }
        rows.push(packet[offset..offset + rdlen].to_vec());
        offset += rdlen;
    }
    Some(rows)
}

fn skip_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let len = *packet.get(offset)?;
        if len & 0xc0 == 0xc0 {
            return Some(offset + 2);
        }
        offset += 1;
        if len == 0 {
            return Some(offset);
        }
        offset += len as usize;
    }
}

fn decode_txt(rdata: &[u8]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut offset = 0;
    let mut current = String::new();
    while offset < rdata.len() {
        let len = rdata[offset] as usize;
        offset += 1;
        if offset + len > rdata.len() {
            return None;
        }
        current.push_str(&String::from_utf8_lossy(&rdata[offset..offset + len]));
        offset += len;
    }
    if !current.is_empty() {
        out.push(current);
    }
    Some(out)
}

fn dmarc_policy(records: &[String]) -> String {
    for record in records {
        for part in record.split(';') {
            let part = part.trim();
            if let Some(policy) = part.strip_prefix("p=") {
                return policy.trim().to_string();
            }
        }
    }
    String::new()
}
