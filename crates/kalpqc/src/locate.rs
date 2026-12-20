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
pub fn locate_asset(asset: &Value, catalogue: &Catalogue, prefixes: &[cloud::Prefix], reader: Option<&maxminddb::Reader<Vec<u8>>>) -> Placement {
    let name = asset_keys(asset);
    if let Some(site_id) = catalogue.assets.iter().find(|(key, _)| name.iter().any(|item| catalogue_key_matches(item, key))).map(|(_, site)| site.clone()) {
        return confirmed(catalogue, &site_id, "asset-register");
    }
    let ip = asset_ip(asset);
    if let Some(ip) = ip {
        if let Some((_, site_id)) = catalogue.subnets.iter().find(|(cidr, _)| cidr_contains(cidr, ip)) {
            return confirmed(catalogue, site_id, "subnet-map");
        }
    }
    if let Some(site_id) = pattern_site(asset, catalogue) {
        return inferred(catalogue, &site_id, "hostname-pattern");
    }
    if let Some(site) = cert_site(asset) {
        return Placement { site: Some(site), source: "certificate-subject".into(), confidence: "inferred".into() };
    }
    // Private addresses are never guessed from cloud ranges or GeoIP.
    if let Some(ip) = ip {
        if !is_private(ip) {
            if let Some(site) = cloud::lookup(ip, prefixes) {
                return Placement { site: Some(site), source: "cloud-range".into(), confidence: "inferred".into() };
            }
            if let Some(reader) = reader {
                if let Some(site) = geoip::lookup(reader, ip) {
                    return Placement { site: Some(site), source: "geoip".into(), confidence: "inferred".into() };
                }
            }
        }
    }
    Placement { site: None, source: "none".into(), confidence: "unknown".into() }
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
    Placement { site: catalogue.sites.get(site_id).cloned().or_else(|| Some(bare(site_id))), source: source.into(), confidence: "confirmed".into() }
}

fn inferred(catalogue: &Catalogue, site_id: &str, source: &str) -> Placement {
    Placement { site: catalogue.sites.get(site_id).cloned().or_else(|| Some(bare(site_id))), source: source.into(), confidence: "inferred".into() }
}

fn bare(id: &str) -> Site {
    Site { id: id.into(), name: id.into(), city: String::new(), state: String::new(), country: String::new(), lat: None, lon: None, kind: "site".into() }
}

/// Match a catalogue key to an asset name or path.
/// Relative keys still match after a scan records the absolute host path.
fn catalogue_key_matches(asset_key: &str, catalogue_key: &str) -> bool {
    if asset_key == catalogue_key || crate::identity::same_file(asset_key, catalogue_key) {
        return true;
    }
    if Path::new(catalogue_key).is_absolute() {
        return false;
    }
    let key = catalogue_key.trim_start_matches("./");
    let path = asset_key.trim_end_matches('/');
    path == key || path.ends_with(&format!("/{key}"))
}

fn asset_keys(asset: &Value) -> Vec<String> {
    let mut keys = Vec::new();
    for key in ["name", "asset_id"] {
        if let Some(value) = asset.get(key).and_then(Value::as_str) {
            keys.push(value.to_string());
        }
    }
    for key in ["tls.host", "ssh.host", "http.host", "file.path"] {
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

fn pattern_site(asset: &Value, catalogue: &Catalogue) -> Option<String> {
    // Prefer the bare hostname the scan already used. Asset names often add a port.
    let host = ["tls.host", "ssh.host", "http.host"].iter().find_map(|key| {
        asset.get("facts").and_then(|facts| facts.get(*key)).and_then(Value::as_str).map(str::to_string)
    }).or_else(|| asset.get("name").and_then(Value::as_str).map(|name| name.split(':').next().unwrap_or(name).to_string()))?;
    for (regex, map) in &catalogue.patterns {
        if let Some(caps) = regex.captures(&host) {
            let token = caps.name("site").map(|item| item.as_str()).unwrap_or("");
            if let Some(site) = map.get(token) {
                return Some(site.clone());
            }
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    None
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
