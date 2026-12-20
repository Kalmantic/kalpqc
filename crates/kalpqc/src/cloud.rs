//! Offline cloud-provider IP ranges. Files are read from the repo snapshot or a bank-supplied path.
//! Matching a public IP to a region is inferred. This module opens no sockets.

use crate::sites::Site;
use serde_json::Value;
use std::net::IpAddr;

const AWS: &str = include_str!("../../../data/cloud/aws-ip-ranges.json");
const GCP: &str = include_str!("../../../data/cloud/gcp-cloud.json");
const AZURE: &str = include_str!("../../../data/cloud/azure-servicetags.json");
const REGIONS: &str = include_str!("../../../data/cloud/region-sites.json");

/// One published prefix and the region that owns it.
#[derive(Debug, Clone)]
pub struct Prefix {
    pub cidr: String,
    pub region: String,
    pub provider: String,
}

/// Load the shipped snapshots, then any extra files named in sites.yaml.
pub fn load(extra: &[String]) -> Result<Vec<Prefix>, String> {
    let mut rows = Vec::new();
    rows.extend(parse("aws", AWS).unwrap_or_default());
    rows.extend(parse("gcp", GCP).unwrap_or_default());
    rows.extend(parse("azure", AZURE).unwrap_or_default());
    for path in extra {
        let text = std::fs::read_to_string(path).map_err(|err| format!("cannot read cloud ranges {path}: {err}"))?;
        // A supplied file that does not parse must name the file. Silent zero rows hid bad catalogues.
        let parsed = parse("file", &text).map_err(|err| format!("cannot parse cloud ranges {path}: {err}"))?;
        rows.extend(parsed);
    }
    Ok(rows)
}

/// Find the longest prefix that contains this public IP.
/// A shorter covering range must not hide a more specific region.
pub fn lookup(ip: IpAddr, prefixes: &[Prefix]) -> Option<Site> {
    let mut best: Option<(&Prefix, u32)> = None;
    let mut tied = false;
    for row in prefixes {
        if !crate::locate::cidr_contains(&row.cidr, ip) {
            continue;
        }
        let bits = row.cidr.split_once('/').and_then(|(_, bits)| bits.parse::<u32>().ok()).unwrap_or(0);
        match best {
            Some((_, best_bits)) if bits < best_bits => {}
            Some((current, best_bits)) if bits == best_bits => {
                // Same prefix length and a different region is ambiguous. Do not pick one silently.
                if current.region != row.region || current.provider != row.provider {
                    tied = true;
                }
            }
            _ => {
                best = Some((row, bits));
                tied = false;
            }
        }
    }
    if tied {
        return None;
    }
    best.map(|(row, _)| region_site(&row.provider, &row.region))
}

fn parse(provider: &str, text: &str) -> Result<Vec<Prefix>, String> {
    let value = serde_json::from_str::<Value>(text).map_err(|err| err.to_string())?;
    let mut rows = Vec::new();
    // AWS published format.
    for row in value.get("prefixes").and_then(Value::as_array).into_iter().flatten() {
        if let (Some(cidr), Some(region)) = (row.get("ip_prefix").and_then(Value::as_str), row.get("region").and_then(Value::as_str)) {
            rows.push(Prefix { cidr: cidr.into(), region: region.into(), provider: provider.into() });
        }
        // GCP published format uses ipv4Prefix and scope.
        if let (Some(cidr), Some(region)) = (row.get("ipv4Prefix").and_then(Value::as_str), row.get("scope").and_then(Value::as_str)) {
            if region != "global" {
                rows.push(Prefix { cidr: cidr.into(), region: region.into(), provider: "gcp".into() });
            }
        }
    }
    for row in value.get("ipv6_prefixes").and_then(Value::as_array).into_iter().flatten() {
        if let (Some(cidr), Some(region)) = (row.get("ipv6_prefix").and_then(Value::as_str), row.get("region").and_then(Value::as_str)) {
            rows.push(Prefix { cidr: cidr.into(), region: region.into(), provider: provider.into() });
        }
    }
    for row in value.get("prefixes").and_then(Value::as_array).into_iter().flatten() {
        if let (Some(cidr), Some(region)) = (row.get("ipv6Prefix").and_then(Value::as_str), row.get("scope").and_then(Value::as_str)) {
            rows.push(Prefix { cidr: cidr.into(), region: region.into(), provider: "gcp".into() });
        }
    }
    // Azure Service Tags. Keep regional AzureCloud prefixes.
    for row in value.get("values").and_then(Value::as_array).into_iter().flatten() {
        let name = row.get("name").and_then(Value::as_str).unwrap_or("");
        let region = row.get("properties").and_then(|item| item.get("region")).and_then(Value::as_str).unwrap_or("");
        if !name.starts_with("AzureCloud.") || region.is_empty() {
            continue;
        }
        for cidr in row.get("properties").and_then(|item| item.get("addressPrefixes")).and_then(Value::as_array).into_iter().flatten() {
            if let Some(cidr) = cidr.as_str() {
                rows.push(Prefix { cidr: cidr.into(), region: region.into(), provider: "azure".into() });
            }
        }
    }
    Ok(rows)
}

fn region_site(provider: &str, region: &str) -> Site {
    let table: Value = serde_json::from_str(REGIONS).unwrap_or(Value::Null);
    let info = table.get(region);
    Site {
        id: format!("{provider}:{region}"),
        name: format!("{provider} {region}"),
        city: info.and_then(|row| row.get("city")).and_then(Value::as_str).unwrap_or(region).to_string(),
        state: info.and_then(|row| row.get("state")).and_then(Value::as_str).unwrap_or("").to_string(),
        country: info.and_then(|row| row.get("country")).and_then(Value::as_str).unwrap_or("").to_string(),
        lat: info.and_then(|row| row.get("lat")).and_then(Value::as_f64),
        lon: info.and_then(|row| row.get("lon")).and_then(Value::as_f64),
        kind: "cloud".into(),
    }
}
