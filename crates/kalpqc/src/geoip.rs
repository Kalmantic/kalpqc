//! Optional offline GeoIP lookup. The bank supplies a MaxMind or DB-IP .mmdb file.
//! Only public addresses are looked up. No online geolocation API is called.

use crate::sites::Site;
use maxminddb::Reader;
use std::net::IpAddr;
use std::path::Path;

/// Open a city database from disk. A missing path means GeoIP is off.
/// An explicit path that cannot be read is an error.
pub fn open(path: Option<&str>) -> Result<Option<Reader<Vec<u8>>>, String> {
    let Some(path) = path.filter(|item| !item.is_empty()) else { return Ok(None) };
    Reader::open_readfile(Path::new(path)).map(Some).map_err(|err| format!("cannot read GeoIP database {path}: {err}"))
}

/// City-level lookup for one public IP.
pub fn lookup(reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<Site> {
    let result = reader.lookup(ip).ok()?;
    let city: maxminddb::geoip2::City = result.decode().ok()??;
    let city_name = city.city.names.english.unwrap_or("");
    let country = city.country.iso_code.unwrap_or("");
    let state = city.subdivisions.first().and_then(|item| item.iso_code).unwrap_or("");
    let lat = city.location.latitude;
    let lon = city.location.longitude;
    if city_name.is_empty() && country.is_empty() {
        return None;
    }
    Some(Site {
        id: format!("geoip:{country}:{city_name}"),
        name: if city_name.is_empty() { country.to_string() } else { city_name.to_string() },
        city: city_name.to_string(),
        state: state.to_string(),
        country: country.to_string(),
        lat,
        lon,
        kind: "geoip".into(),
    })
}
