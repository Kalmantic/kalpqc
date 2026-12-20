//! Bank-supplied site catalogue. Confirmed locations come from this file only.
//! The file can name sites, map assets, map CIDR ranges, and hold hostname regexes.

use regex::Regex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

/// One physical or logical site.
#[derive(Debug, Clone)]
pub struct Site {
    pub id: String,
    pub name: String,
    pub city: String,
    pub state: String,
    pub country: String,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub kind: String,
}

/// Loaded sites.yaml plus any asset register it points at.
#[derive(Debug, Default)]
pub struct Catalogue {
    pub sites: BTreeMap<String, Site>,
    pub assets: Vec<(String, String)>,
    pub subnets: Vec<(String, String)>,
    pub patterns: Vec<(Regex, BTreeMap<String, String>)>,
    pub geoip: Option<String>,
    pub cloud_ranges: Vec<String>,
}

/// Example file written by `kalpqc sites --init`.
pub const EXAMPLE: &str = r#"# Bank site catalogue for KalPQC. Confirmed locations come from this file.
sites:
  - id: mum-dc1
    name: Mumbai DC1
    city: Mumbai
    state: Maharashtra
    country: IN
    lat: 19.0760
    lon: 72.8777
    type: datacenter
  - id: chn-dc1
    name: Chennai DC1
    city: Chennai
    state: Tamil Nadu
    country: IN
    lat: 13.0827
    lon: 80.2707
    type: datacenter

# Optional CMDB export. CSV columns: asset,site. JSON may be a list of those objects.
# asset_register: cmdb.csv

assets:
  - asset: payments.bank.example
    site: mum-dc1

subnets:
  - cidr: 10.10.0.0/16
    site: mum-dc1
  - cidr: 10.20.0.0/16
    site: chn-dc1

patterns:
  - regex: '^(?P<site>mum|chn|blr)-'
    map:
      mum: mum-dc1
      chn: chn-dc1

# Optional offline GeoIP database supplied by the bank. Not bundled.
# geoip: /var/lib/kalpqc/GeoLite2-City.mmdb
"#;

/// Write the example catalogue. Refuse to overwrite an existing file.
pub fn write_example(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} already exists", path.display()));
    }
    std::fs::write(path, EXAMPLE).map_err(|err| err.to_string())
}

/// Load sites.yaml. A missing path yields an empty catalogue.
pub fn load(path: Option<&Path>) -> Result<Catalogue, String> {
    let Some(path) = path else { return Ok(Catalogue::default()) };
    let text = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
    let yaml: serde_yaml::Value = serde_yaml::from_str(&text).map_err(|err| err.to_string())?;
    let value = yaml_to_json(yaml);
    let mut catalogue = Catalogue::default();
    for row in value.get("sites").and_then(Value::as_array).into_iter().flatten() {
        let site = site_from(row);
        catalogue.sites.insert(site.id.clone(), site);
    }
    for row in value.get("assets").and_then(Value::as_array).into_iter().flatten() {
        if let (Some(asset), Some(site)) = (row.get("asset").and_then(Value::as_str), row.get("site").and_then(Value::as_str)) {
            catalogue.assets.push((asset.to_string(), site.to_string()));
        }
    }
    for row in value.get("subnets").and_then(Value::as_array).into_iter().flatten() {
        if let (Some(cidr), Some(site)) = (row.get("cidr").and_then(Value::as_str), row.get("site").and_then(Value::as_str)) {
            catalogue.subnets.push((cidr.to_string(), site.to_string()));
        }
    }
    for row in value.get("patterns").and_then(Value::as_array).into_iter().flatten() {
        let Some(regex) = row.get("regex").and_then(Value::as_str) else { continue };
        let compiled = Regex::new(regex).map_err(|err| err.to_string())?;
        let mut map = BTreeMap::new();
        if let Some(items) = row.get("map").and_then(Value::as_object) {
            for (key, site) in items {
                if let Some(site) = site.as_str() {
                    map.insert(key.clone(), site.to_string());
                }
            }
        }
        catalogue.patterns.push((compiled, map));
    }
    let base = path.parent().unwrap_or(Path::new("."));
    // GeoIP and cloud files resolve next to the catalogue, same as the asset register.
    catalogue.geoip = value.get("geoip").and_then(Value::as_str).map(|item| resolve(base, item));
    if let Some(paths) = value.get("cloud_ranges").and_then(Value::as_array) {
        catalogue.cloud_ranges = paths.iter().filter_map(Value::as_str).map(|item| resolve(base, item)).collect();
    }
    if let Some(register) = value.get("asset_register").and_then(Value::as_str) {
        load_register(&base.join(register), &mut catalogue)?;
    }
    Ok(catalogue)
}

fn resolve(base: &Path, item: &str) -> String {
    let path = Path::new(item);
    if path.is_absolute() {
        item.to_string()
    } else {
        base.join(path).to_string_lossy().into_owned()
    }
}

fn load_register(path: &Path, catalogue: &mut Catalogue) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
    if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
        let value: Value = serde_json::from_str(&text).map_err(|err| err.to_string())?;
        for row in value.as_array().into_iter().flatten() {
            if let (Some(asset), Some(site)) = (row.get("asset").and_then(Value::as_str), row.get("site").and_then(Value::as_str)) {
                catalogue.assets.push((asset.to_string(), site.to_string()));
            }
        }
        return Ok(());
    }
    for (index, line) in text.lines().enumerate() {
        if index == 0 && line.to_ascii_lowercase().contains("asset") {
            continue;
        }
        let mut parts = line.split(',');
        if let (Some(asset), Some(site)) = (parts.next(), parts.next()) {
            catalogue.assets.push((asset.trim().to_string(), site.trim().to_string()));
        }
    }
    Ok(())
}

fn site_from(row: &Value) -> Site {
    Site {
        id: text(row, "id"),
        name: text(row, "name"),
        city: text(row, "city"),
        state: text(row, "state"),
        country: text(row, "country"),
        lat: row.get("lat").and_then(Value::as_f64),
        lon: row.get("lon").and_then(Value::as_f64),
        kind: row.get("type").and_then(Value::as_str).unwrap_or("site").to_string(),
    }
}

fn text(row: &Value, key: &str) -> String {
    row.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn yaml_to_json(value: serde_yaml::Value) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}
