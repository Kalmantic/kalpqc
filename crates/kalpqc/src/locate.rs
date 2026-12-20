//! Assign each asset a site from offline sources. Highest priority wins.
//! Locate adds no network traffic. It reuses addresses the scan already resolved.

use crate::cloud;
use crate::geoip;
use crate::sites::{Catalogue, Site};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::path::Path;

/// Result of locating one asset.
#[derive(Debug, Clone)]
pub struct Placement {
    pub site: Option<Site>,
    pub source: String,
    pub confidence: String,
    /// Set when two catalogue entries tie and the location stays unknown.
    pub note: Option<String>,
}

/// Apply location to every asset in a finished report.
pub fn apply(report: &mut Value, sites_path: Option<&Path>, geoip_path: Option<&str>) -> Result<(), String> {
    let catalogue = crate::sites::load(sites_path)?;
    let geoip = geoip_path.map(str::to_string).or(catalogue.geoip.clone());
    let prefixes = cloud::load(&catalogue.cloud_ranges)?;
    let reader = geoip::open(geoip.as_deref())?;
    let mut sites = Vec::new();
    if let Some(assets) = report.get_mut("assets").and_then(Value::as_array_mut) {
        for asset in assets {
            let placement = locate_asset(asset, &catalogue, &prefixes, reader.as_ref());
            write_asset(asset, &placement);
            if let Some(site) = &placement.site {
                if !sites.iter().any(|row: &Value| row.get("id").and_then(Value::as_str) == Some(site.id.as_str())) {
                    sites.push(site_json(site));
                }
            }
        }
    }
    report["sites"] = json!(sites);
    Ok(())
}

/// Locate one asset. RFC1918 addresses without a register or subnet stay unknown unless a higher name or certificate source matches.
/// Catalogue order is exact host, path, or IP, then longest CIDR, then longest path prefix, then hostname pattern.
pub fn locate_asset(asset: &Value, catalogue: &Catalogue, prefixes: &[cloud::Prefix], reader: Option<&maxminddb::Reader<Vec<u8>>>) -> Placement {
    match catalogue_site(asset, catalogue) {
        CatalogueHit::Site(site_id, source) => return confirmed(catalogue, &site_id, source),
        CatalogueHit::Ambiguous(note) => {
            return Placement { site: None, source: "ambiguous".into(), confidence: "unknown".into(), note: Some(note) };
        }
        CatalogueHit::None => {}
    }
    let ip = asset_ip(asset);
    match pattern_site(asset, catalogue) {
        CatalogueHit::Site(site_id, _) => return inferred(catalogue, &site_id, "hostname-pattern"),
        CatalogueHit::Ambiguous(note) => {
            return Placement { site: None, source: "ambiguous".into(), confidence: "unknown".into(), note: Some(note) };
        }
        CatalogueHit::None => {}
    }
    if let Some(site) = cert_site(asset) {
        return Placement { site: Some(site), source: "certificate-subject".into(), confidence: "inferred".into(), note: None };
    }
    // Private addresses are never guessed from cloud ranges or GeoIP.
    if let Some(ip) = ip {
        if !is_private(ip) {
            if let Some(site) = cloud::lookup(ip, prefixes) {
                return Placement { site: Some(site), source: "cloud-range".into(), confidence: "inferred".into(), note: None };
            }
            if let Some(reader) = reader {
                if let Some(site) = geoip::lookup(reader, ip) {
                    return Placement { site: Some(site), source: "geoip".into(), confidence: "inferred".into(), note: None };
                }
            }
        }
    }
    Placement { site: None, source: "none".into(), confidence: "unknown".into(), note: None }
}

enum CatalogueHit {
    Site(String, &'static str),
    Ambiguous(String),
    None,
}

/// Exact catalogue keys win. Then the longest CIDR. Then the longest path prefix on a component boundary.
fn catalogue_site(asset: &Value, catalogue: &Catalogue) -> CatalogueHit {
    let keys = asset_keys(asset);
    let mut exact = Vec::new();
    for (key, site) in &catalogue.assets {
        if keys.iter().any(|item| item == key || ip_equal(item, key) || crate::identity::same_file(item, key)) {
            exact.push(site.clone());
        }
    }
    if let Some(hit) = unique_site(exact, "exact catalogue match") {
        return hit;
    }
    if let Some(ip) = asset_ip(asset) {
        let mut best_bits = None;
        let mut sites = Vec::new();
        for (cidr, site) in &catalogue.subnets {
            if !cidr_contains(cidr, ip) {
                continue;
            }
            let bits = cidr.split_once('/').and_then(|(_, bits)| bits.parse::<u32>().ok()).unwrap_or(0);
            match best_bits {
                Some(best) if bits < best => {}
                Some(best) if bits == best => sites.push(site.clone()),
                _ => {
                    best_bits = Some(bits);
                    sites.clear();
                    sites.push(site.clone());
                }
            }
        }
        if let Some(hit) = unique_site(sites, "CIDR prefix") {
            return hit;
        }
    }
    let mut best_len = 0usize;
    let mut prefix_sites = Vec::new();
    for (key, site) in &catalogue.assets {
        if !keys.iter().any(|item| path_prefix_match(item, key)) {
            continue;
        }
        let len = key.trim_end_matches('/').len();
        if len < best_len {
            continue;
        }
        if len > best_len {
            best_len = len;
            prefix_sites.clear();
        }
        prefix_sites.push(site.clone());
    }
    if let Some(hit) = unique_site(prefix_sites, "path prefix") {
        return hit;
    }
    // A filename key matches only the final path component, never a longer name that merely starts with it.
    let mut base_sites = Vec::new();
    for (key, site) in &catalogue.assets {
        if key.contains('/') || key.contains('\\') {
            continue;
        }
        if keys.iter().any(|item| Path::new(item).file_name().and_then(|name| name.to_str()) == Some(key.as_str())) {
            base_sites.push(site.clone());
        }
    }
    unique_site(base_sites, "file name").unwrap_or(CatalogueHit::None)
}

fn unique_site(mut sites: Vec<String>, label: &str) -> Option<CatalogueHit> {
    sites.sort();
    sites.dedup();
    match sites.len() {
        0 => None,
        1 => Some(CatalogueHit::Site(sites.remove(0), source_for(label))),
        _ => Some(CatalogueHit::Ambiguous(format!("ambiguous {label}: {}", sites.join(", ")))),
    }
}

fn source_for(label: &str) -> &'static str {
    if label.starts_with("CIDR") { "subnet-map" } else { "asset-register" }
}

fn ip_equal(left: &str, right: &str) -> bool {
    match (left.parse::<IpAddr>(), right.parse::<IpAddr>()) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// True when `key` is the asset path or a directory prefix of it, on a component boundary.
/// `/data/app` matches `/data/app/cert.pem` and does not match `/data/application`.
fn path_prefix_match(asset_path: &str, key: &str) -> bool {
    let key = key.trim_end_matches('/');
    if key.is_empty() || key == "." {
        return false;
    }
    let path = asset_path.trim_end_matches('/');
    path == key || path.starts_with(&format!("{key}/"))
}

/// True when `ip` sits inside `cidr`.
pub fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let Some((base, bits)) = cidr.split_once('/') else { return false };
    let Ok(base) = base.parse::<IpAddr>() else { return false };
    let Ok(bits) = bits.parse::<u32>() else { return false };
    match (base, ip) {
        (IpAddr::V4(base), IpAddr::V4(ip)) if bits <= 32 => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(base) & mask == u32::from(ip) & mask
        }
        (IpAddr::V6(base), IpAddr::V6(ip)) if bits <= 128 => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(base) & mask == u128::from(ip) & mask
        }
        _ => false,
    }
}

/// RFC1918, loopback, and link-local addresses are private.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || (ip.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn confirmed(catalogue: &Catalogue, site_id: &str, source: &str) -> Placement {
    Placement { site: catalogue.sites.get(site_id).cloned().or_else(|| Some(bare(site_id))), source: source.into(), confidence: "confirmed".into(), note: None }
}

fn inferred(catalogue: &Catalogue, site_id: &str, source: &str) -> Placement {
    Placement { site: catalogue.sites.get(site_id).cloned().or_else(|| Some(bare(site_id))), source: source.into(), confidence: "inferred".into(), note: None }
}

fn bare(id: &str) -> Site {
    Site { id: id.into(), name: id.into(), city: String::new(), state: String::new(), country: String::new(), lat: None, lon: None, kind: "site".into() }
}

fn asset_keys(asset: &Value) -> Vec<String> {
    let mut keys = Vec::new();
    for key in ["name", "asset_id"] {
        if let Some(value) = asset.get(key).and_then(Value::as_str) {
            keys.push(value.to_string());
        }
    }
    for key in ["tls.host", "ssh.host", "http.host", "file.path", "file.canonical", "net.ip"] {
        if let Some(value) = asset.get("facts").and_then(|facts| facts.get(key)).and_then(Value::as_str) {
            keys.push(value.to_string());
        }
    }
    keys
}

fn asset_ip(asset: &Value) -> Option<IpAddr> {
    if let Some(ip) = asset.get("facts").and_then(|facts| facts.get("net.ip")).and_then(Value::as_str).and_then(|text| text.parse().ok()) {
        return Some(ip);
    }
    let host = asset.get("facts").and_then(|facts| facts.get("tls.host").or_else(|| facts.get("ssh.host")).or_else(|| facts.get("http.host"))).and_then(Value::as_str)?;
    if let Ok(ip) = host.parse() {
        return Some(ip);
    }
    crate::tls::resolved_ip(host)?.parse().ok()
}

fn pattern_site(asset: &Value, catalogue: &Catalogue) -> CatalogueHit {
    // Prefer the bare hostname the scan already used. Asset names often add a port.
    let Some(host) = ["tls.host", "ssh.host", "http.host"].iter().find_map(|key| {
        asset.get("facts").and_then(|facts| facts.get(*key)).and_then(Value::as_str).map(str::to_string)
    }).or_else(|| asset.get("name").and_then(Value::as_str).map(|name| name.split(':').next().unwrap_or(name).to_string())) else {
        return CatalogueHit::None;
    };
    let mut sites = Vec::new();
    for (regex, map) in &catalogue.patterns {
        if let Some(caps) = regex.captures(&host) {
            let token = caps.name("site").map(|item| item.as_str()).unwrap_or("");
            if let Some(site) = map.get(token) {
                sites.push(site.clone());
            } else if !token.is_empty() {
                sites.push(token.to_string());
            }
        }
    }
    unique_site(sites, "hostname pattern").unwrap_or(CatalogueHit::None)
}

fn cert_site(asset: &Value) -> Option<Site> {
    let facts = asset.get("facts")?;
    let city = facts.get("cert.locality").and_then(Value::as_str).unwrap_or("");
    let state = facts.get("cert.state").and_then(Value::as_str).unwrap_or("");
    let country = facts.get("cert.country").and_then(Value::as_str).unwrap_or("");
    if city.is_empty() && state.is_empty() && country.is_empty() {
        return None;
    }
    Some(Site {
        id: format!("cert:{country}:{city}"),
        name: if city.is_empty() { country.to_string() } else { city.to_string() },
        city: city.into(),
        state: state.into(),
        country: country.into(),
        lat: None,
        lon: None,
        kind: "certificate".into(),
    })
}

fn write_asset(asset: &mut Value, placement: &Placement) {
    asset["location_source"] = json!(placement.source);
    asset["confidence"] = json!(placement.confidence);
    asset["site"] = placement.site.as_ref().map(site_json).unwrap_or(Value::Null);
    if let Some(note) = &placement.note {
        asset["location_note"] = json!(note);
    }
}

pub fn site_json(site: &Site) -> Value {
    json!({
        "id": site.id,
        "name": site.name,
        "city": site.city,
        "state": site.state,
        "country": site.country,
        "lat": site.lat,
        "lon": site.lon,
        "type": site.kind,
    })
}
