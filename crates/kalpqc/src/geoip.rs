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

#[cfg(test)]
mod tests {
    use super::*;

    // The MaxMind DB binary format, written by hand, so that the tests need no database from
    // a vendor. A one-node tree sends every address to the one record.

    // A control byte holds the type in its top three bits and the size in the low five.
    // A string of up to 28 bytes carries its length in the control byte.
    fn text(value: &str) -> Vec<u8> {
        let length = value.len();
        assert!(length <= 28, "longer strings need a second length byte");
        let mut out = vec![0x40 | length as u8];
        out.extend_from_slice(value.as_bytes());
        out
    }

    /// A map with up to 28 entries. Entries follow, each as a key and a value.
    fn map(entries: usize) -> Vec<u8> {
        assert!(entries <= 28);
        vec![0xe0 | entries as u8]
    }

    /// An array with up to 28 values. Type 11 does not fit in three bits, so the control
    /// byte holds only the size, and the next byte holds the type less seven.
    fn array(entries: usize) -> Vec<u8> {
        assert!(entries <= 28);
        vec![entries as u8, 0x04]
    }

    fn uint16(value: u16) -> Vec<u8> {
        let mut out = vec![0xa2];
        out.extend_from_slice(&value.to_be_bytes());
        out
    }

    fn uint32(value: u32) -> Vec<u8> {
        let mut out = vec![0xc4];
        out.extend_from_slice(&value.to_be_bytes());
        out
    }

    /// An unsigned 64-bit int is type 9, also an extended type. The control byte still
    /// carries the payload size.
    fn uint64(value: u64) -> Vec<u8> {
        let mut out = vec![0x08, 0x02];
        out.extend_from_slice(&value.to_be_bytes());
        out
    }

    fn double(value: f64) -> Vec<u8> {
        let mut out = vec![0x68];
        out.extend_from_slice(&value.to_be_bytes());
        out
    }

    /// The parts joined, with a map header that counts the entries.
    fn pairs(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = map(entries.len());
        for (name, value) in entries {
            out.extend(text(name));
            out.extend_from_slice(value);
        }
        out
    }

    /// A city record in the layout of a GeoLite2-City database.
    fn city_record(city: &str, country: &str, state: &str) -> Vec<u8> {
        let names = pairs(&[("en", text(city))]);
        let location = pairs(&[("latitude", double(19.0760)), ("longitude", double(72.8777))]);
        let subdivision = pairs(&[("iso_code", text(state))]);
        let mut subdivisions = array(1);
        subdivisions.extend(subdivision);
        pairs(&[
            ("city", pairs(&[("names", names)])),
            ("country", pairs(&[("iso_code", text(country))])),
            ("location", location),
            ("subdivisions", subdivisions),
        ])
    }

    /// An IPv4 database whose one record is `record`.
    fn database(record: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        // One 24-bit node. A record holds the node count, plus the sixteen bytes of the
        // separator, plus the offset of the data record. The node count alone would mean
        // "no data". Both children point at the record at offset 0: 1 + 16 + 0.
        out.extend_from_slice(&[0x00, 0x00, 0x11, 0x00, 0x00, 0x11]);
        // The sixteen zero bytes that end the search tree.
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(record);
        // The metadata marker, then the metadata as a map in the same encoding.
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        let mut description = map(1);
        description.extend(text("en"));
        description.extend(text("KalPQC test"));
        let metadata = pairs(&[
            ("binary_format_major_version", uint16(2)),
            ("binary_format_minor_version", uint16(0)),
            ("build_epoch", uint64(1_762_000_000)),
            ("database_type", text("GeoLite2-City")),
            ("description", description),
            ("ip_version", uint16(4)),
            ("languages", { let mut out = array(1); out.extend(text("en")); out }),
            ("node_count", uint32(1)),
            ("record_size", uint16(24)),
        ]);
        out.extend(metadata);
        out
    }

    fn open_bytes(dir: &Path, name: &str, bytes: &[u8]) -> Reader<Vec<u8>> {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        open(Some(path.to_str().unwrap())).unwrap().expect("the database opens")
    }

    #[test]
    fn a_city_record_is_read_from_a_maxmind_db_file() {
        let dir = tempfile::tempdir().unwrap();
        let reader = open_bytes(dir.path(), "city.mmdb", &database(&city_record("Mumbai", "IN", "MH")));
        let site = lookup(&reader, "203.0.113.10".parse().unwrap()).expect("every address resolves to the record");
        assert_eq!(site.city, "Mumbai");
        assert_eq!(site.country, "IN");
        assert_eq!(site.state, "MH");
        assert_eq!(site.lat, Some(19.0760));
        assert_eq!(site.lon, Some(72.8777));
        assert_eq!(site.id, "geoip:IN:Mumbai");
        assert_eq!(site.kind, "geoip");
        // Every IPv4 address walks the same one node to the same record.
        assert_eq!(lookup(&reader, "198.51.100.254".parse().unwrap()).map(|site| site.id).as_deref(), Some("geoip:IN:Mumbai"));
    }

    #[test]
    fn a_record_without_a_city_and_a_country_is_no_site() {
        let dir = tempfile::tempdir().unwrap();
        let reader = open_bytes(dir.path(), "coordinates.mmdb", &database(&pairs(&[("location", pairs(&[("latitude", double(1.0))]))])));
        // The walk reaches the record. It names no city and no country, so it is no site.
        let record: serde_json::Value = reader.lookup("203.0.113.10".parse().unwrap()).unwrap().decode().unwrap().unwrap();
        assert_eq!(record["location"]["latitude"], 1.0);
        assert!(lookup(&reader, "203.0.113.10".parse().unwrap()).is_none());
    }

    #[test]
    fn no_path_leaves_geoip_off_and_a_file_that_cannot_be_read_is_an_error() {
        assert!(open(None).unwrap().is_none());
        assert!(open(Some("")).unwrap().is_none());
        let dir = tempfile::tempdir().unwrap();
        let not_a_database = dir.path().join("not-a-database.mmdb");
        std::fs::write(&not_a_database, b"this is not a MaxMind database").unwrap();
        let error = open(Some(not_a_database.to_str().unwrap())).unwrap_err();
        assert!(error.contains("cannot read GeoIP database"), "{error}");
        let error = open(Some(dir.path().join("missing.mmdb").to_str().unwrap())).unwrap_err();
        assert!(error.contains("cannot read GeoIP database"), "{error}");
    }
}
