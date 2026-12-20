//! Offline location inference. These tests open no network sockets.

use kalpqc::locate::{cidr_contains, is_private, locate_asset};
use kalpqc::sites::{self, Catalogue};
use serde_json::json;
use std::net::IpAddr;
use std::path::Path;

fn catalogue() -> Catalogue {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sites.yaml");
    std::fs::write(&path, sites::EXAMPLE).unwrap();
    // Keep the temp dir alive by leaking it for the process. Tests only need the parsed catalogue.
    let loaded = sites::load(Some(&path)).unwrap();
    std::mem::forget(dir);
    loaded
}

#[test]
fn register_beats_subnet_and_pattern() {
    let catalogue = catalogue();
    let asset = json!({
        "name": "payments.bank.example:443",
        "asset_id": "tls:payments.bank.example:443",
        "facts": {"tls.host": "payments.bank.example", "net.ip": "10.10.1.8"}
    });
    let placement = locate_asset(&asset, &catalogue, &[], None);
    assert_eq!(placement.confidence, "confirmed");
    assert_eq!(placement.source, "asset-register");
    assert_eq!(placement.site.unwrap().id, "mum-dc1");
}

#[test]
fn subnet_map_confirms_a_private_address() {
    let catalogue = catalogue();
    let asset = json!({
        "name": "core.internal:443",
        "facts": {"tls.host": "core.internal", "net.ip": "10.20.4.9"}
    });
    let placement = locate_asset(&asset, &catalogue, &[], None);
    assert_eq!(placement.source, "subnet-map");
    assert_eq!(placement.site.unwrap().id, "chn-dc1");
}

#[test]
fn hostname_pattern_is_inferred() {
    let catalogue = catalogue();
    let asset = json!({
        "name": "mum-api.bank.example:443",
        "facts": {"tls.host": "mum-api.bank.example", "net.ip": "10.9.1.1"}
    });
    let placement = locate_asset(&asset, &catalogue, &[], None);
    assert_eq!(placement.confidence, "inferred");
    assert_eq!(placement.source, "hostname-pattern");
    assert_eq!(placement.site.unwrap().city, "Mumbai");
}

#[test]
fn certificate_subject_is_inferred_when_no_higher_source_matches() {
    let catalogue = Catalogue::default();
    let asset = json!({
        "name": "files/cert.pem",
        "facts": {"cert.locality": "Pune", "cert.state": "Maharashtra", "cert.country": "IN"}
    });
    let placement = locate_asset(&asset, &catalogue, &[], None);
    assert_eq!(placement.source, "certificate-subject");
    assert_eq!(placement.site.unwrap().city, "Pune");
}

#[test]
fn private_address_without_a_subnet_map_is_unknown() {
    let catalogue = Catalogue::default();
    let asset = json!({
        "name": "10.1.2.3:443",
        "facts": {"tls.host": "10.1.2.3", "net.ip": "10.1.2.3"}
    });
    let placement = locate_asset(&asset, &catalogue, &[], None);
    assert_eq!(placement.confidence, "unknown");
    assert!(placement.site.is_none());
    assert!(is_private("192.168.1.10".parse::<IpAddr>().unwrap()));
    assert!(cidr_contains("10.10.0.0/16", "10.10.9.1".parse().unwrap()));
}

#[test]
fn cloud_range_matches_a_public_aws_address() {
    let prefixes = kalpqc::cloud::load(&[]).unwrap();
    // 3.5.0.0/16 is a published ap-south-1 style range only if present. Use lookup on the loaded table.
    let hit = prefixes.iter().find(|row| row.region == "ap-south-1" && row.cidr.contains('.'));
    let Some(hit) = hit else { return };
    let ip = hit.cidr.split('/').next().unwrap();
    let asset = json!({"name": format!("{ip}:443"), "facts": {"tls.host": ip, "net.ip": ip}});
    let placement = locate_asset(&asset, &Catalogue::default(), &prefixes, None);
    assert_eq!(placement.source, "cloud-range");
    assert_eq!(placement.confidence, "inferred");
    assert_eq!(placement.site.unwrap().city, "Mumbai");
}

#[test]
fn path_prefix_does_not_match_a_longer_sibling_name() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sites.yaml");
    std::fs::write(&path, "sites:\n  - id: app\n    name: App\n  - id: application\n    name: Application\nassets:\n  - asset: /data/app\n    site: app\n  - asset: /data/application\n    site: application\n").unwrap();
    let catalogue = sites::load(Some(&path)).unwrap();
    let asset = json!({"name": "/data/application/cert.pem", "facts": {"file.path": "/data/application/cert.pem"}});
    let placement = locate_asset(&asset, &catalogue, &[], None);
    assert_eq!(placement.site.unwrap().id, "application");
}

#[test]
fn tied_catalogue_sites_stay_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sites.yaml");
    std::fs::write(&path, "sites:\n  - id: left\n    name: Left\n  - id: right\n    name: Right\nassets:\n  - asset: item.crt\n    site: left\n  - asset: item.crt\n    site: right\n").unwrap();
    let catalogue = sites::load(Some(&path)).unwrap();
    let asset = json!({"name": "item.crt", "facts": {"file.path": "item.crt"}});
    let placement = locate_asset(&asset, &catalogue, &[], None);
    assert!(placement.site.is_none());
    assert_eq!(placement.confidence, "unknown");
    assert!(placement.note.unwrap_or_default().contains("ambiguous"));
}

#[test]
fn sites_init_writes_the_example() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sites.yaml");
    sites::write_example(&path).unwrap();
    assert!(Path::new(&path).exists());
    let loaded = sites::load(Some(&path)).unwrap();
    assert!(loaded.sites.contains_key("mum-dc1"));
}
