//! PEM files that hold a certificate and a key together, curve facts on certificate files, and
//! one certificate per signature scheme. On 0.4.5 a combined file was reported as a key whose
//! certificate was never read, and its PKCS#8 RSA key was labelled EC. The curve of a P-256
//! certificate was never recorded. Only nine signature algorithms were recognised, so a
//! certificate signed with ECDSA-SHA512 was reported as signed with SHA-1 or MD5. And no key
//! was ever named ML-DSA or SLH-DSA, so a certificate that had migrated was reported as not.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kalpqc")
}

fn fixtures(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/crypto").join(kind)
}

/// Copies one fixture directory into a private directory and scans it with the binary.
fn scan_copy(kind: &str, dir: &Path, mode: u32) -> Value {
    let files = dir.join("files");
    std::fs::create_dir_all(&files).unwrap();
    for entry in std::fs::read_dir(fixtures(kind)).unwrap().flatten() {
        let to = files.join(entry.file_name());
        std::fs::copy(entry.path(), &to).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }
    let out = dir.join("out");
    let scan = Command::new(bin()).args([
        "scan", "--path", files.to_str().unwrap(), "--no-dns", "--no-monitor", "--out", out.to_str().unwrap(),
    ]).output().unwrap();
    assert!(scan.status.success(), "{}", String::from_utf8_lossy(&scan.stderr));
    serde_json::from_str(&std::fs::read_to_string(out.join("report.json")).unwrap()).unwrap()
}

/// The file asset for one file name. The name is matched with the separator before it, so
/// that `short.pem` does not also select `pkcs8-short.pem`.
fn asset<'a>(report: &'a Value, file: &str) -> &'a Value {
    let tail = format!("/{file}");
    report["assets"].as_array().unwrap().iter()
        .find(|asset| asset["kind"] == "file" && asset["name"].as_str().is_some_and(|name| name.ends_with(&tail)))
        .unwrap_or_else(|| panic!("no file asset for {file}"))
}

fn results<'a>(report: &'a Value, file: &str, check: &str) -> Vec<&'a str> {
    let tail = format!("/{file}");
    report["results"].as_array().unwrap().iter()
        .filter(|row| row["asset_id"].as_str().is_some_and(|id| id.ends_with(&tail)) && row["check_id"] == check)
        .filter_map(|row| row["status"].as_str())
        .collect()
}

/// The check fails on exactly this file.
fn fails(report: &Value, file: &str, check: &str) {
    let statuses = results(report, file, check);
    assert_eq!(statuses, vec!["failed"], "{check} on {file}");
}

/// The check passes on exactly this file.
fn passes(report: &Value, file: &str, check: &str) {
    let statuses = results(report, file, check);
    assert_eq!(statuses, vec!["verified"], "{check} on {file}");
}

#[test]
fn a_combined_pem_is_read_as_a_key_and_as_a_certificate() {
    let dir = tempfile::tempdir().unwrap();
    // Owner-only permissions, so that KQ-FILE-001 passes and the key size is what is tested.
    let report = scan_copy("bundles", dir.path(), 0o600);

    let good = asset(&report, "good.pem");
    assert_eq!(good["facts"]["file.kind"], "private_key");
    assert_eq!(good["facts"]["cert.key_type"], "RSA");
    assert_eq!(good["facts"]["cert.key_bits"], 2048);
    assert_eq!(good["facts"]["cert.p256"], false);
    assert!(good["facts"]["cert.subject"].as_str().unwrap().contains("good.example.test"));
    assert_eq!(good["facts"]["cert.sig_hash"], "sha256");
    passes(&report, "good.pem", "KQ-FILE-002");
    passes(&report, "good.pem", "KQ-TLS-010");
    passes(&report, "good.pem", "KQ-TLS-011");

    // PKCS#1 and PKCS#8 RSA-1024 keys beside RSA-2048 certificates: the stored key is the
    // authority on the size, and both size checks fail.
    for file in ["short.pem", "pkcs8-short.pem"] {
        assert_eq!(asset(&report, file)["facts"]["cert.key_type"], "RSA", "{file}");
        assert_eq!(asset(&report, file)["facts"]["cert.key_bits"], 1024, "{file}");
        assert_eq!(asset(&report, file)["facts"]["cert.p256"], false, "{file}");
        fails(&report, file, "KQ-FILE-002");
        fails(&report, file, "KQ-TLS-011");
    }

    // An Ed25519 key written before its certificate.
    let ed = asset(&report, "ed25519.pem");
    assert_eq!(ed["facts"]["file.kind"], "private_key");
    assert_eq!(ed["facts"]["cert.key_type"], "Ed25519");
    assert_eq!(ed["facts"]["cert.key_bits"], 256);
    assert_eq!(ed["facts"]["cert.curve"], "ed25519");
    assert_eq!(ed["facts"]["cert.p256"], false);
    assert!(ed["facts"]["cert.subject"].as_str().unwrap().contains("ed.example.test"));

    // The signature hash comes from the certificate in the same file.
    assert_eq!(asset(&report, "sha1.pem")["facts"]["cert.sig_hash"], "sha1");
    fails(&report, "sha1.pem", "KQ-TLS-010");

    // An EC key names its curve, and the P-256 deadline finds it.
    let ec = asset(&report, "ec-p256.pem");
    assert_eq!(ec["facts"]["cert.key_type"], "EC");
    assert_eq!(ec["facts"]["cert.key_bits"], 256);
    assert_eq!(ec["facts"]["cert.curve"], "secp256r1");
    assert_eq!(ec["facts"]["cert.p256"], true);
    assert!(results(&report, "ec-p256.pem", "KQ-FILE-002").is_empty()
        || results(&report, "ec-p256.pem", "KQ-FILE-002") == vec!["skipped"]);
    fails(&report, "ec-p256.pem", "KQ-DL-in-cca-dsc-2027");
}

#[test]
fn a_combined_pem_lists_key_and_certificate_in_the_cbom() {
    let dir = tempfile::tempdir().unwrap();
    scan_copy("bundles", dir.path(), 0o600);
    let cbom: Value = serde_json::from_str(&std::fs::read_to_string(dir.path().join("out/cbom.json")).unwrap()).unwrap();
    let types: Vec<(String, String)> = cbom["components"].as_array().unwrap().iter()
        .map(|component| (
            component["bom-ref"].as_str().unwrap().to_string(),
            component["cryptoProperties"]["assetType"].as_str().unwrap().to_string(),
        ))
        .collect();
    for file in ["good.pem", "short.pem", "pkcs8-short.pem", "sha1.pem", "ec-p256.pem", "ed25519.pem", "locked.pem"] {
        let tail = format!("/{file}");
        let listed: Vec<&str> = types.iter().filter(|(r, _)| r.ends_with(&tail)).map(|(_, kind)| kind.as_str()).collect();
        assert_eq!(listed, vec!["certificate", "related-crypto-material"], "{file}");
    }
}

#[cfg(unix)]
#[test]
fn a_world_readable_combined_pem_fails_the_key_permission_check() {
    let dir = tempfile::tempdir().unwrap();
    let report = scan_copy("bundles", dir.path(), 0o644);
    fails(&report, "good.pem", "KQ-FILE-001");
    // An encrypted key is not readable without its passphrase, whatever the mode says.
    assert_eq!(asset(&report, "locked.pem")["facts"]["file.encrypted"], true);
    passes(&report, "locked.pem", "KQ-FILE-001");
}

#[test]
fn an_encrypted_key_keeps_the_facts_of_the_certificate_beside_it() {
    let dir = tempfile::tempdir().unwrap();
    let report = scan_copy("bundles", dir.path(), 0o600);
    let locked = asset(&report, "locked.pem");
    assert_eq!(locked["facts"]["file.kind"], "private_key");
    assert_eq!(locked["facts"]["file.unencrypted_private_key"], false);
    assert!(locked["facts"]["cert.subject"].as_str().unwrap().contains("locked.example.test"));
    assert_eq!(locked["facts"]["cert.key_type"], "RSA");
    passes(&report, "locked.pem", "KQ-FILE-001");
}

#[test]
fn a_certificate_file_names_its_curve() {
    let dir = tempfile::tempdir().unwrap();
    let report = scan_copy("curves", dir.path(), 0o644);

    let p256 = asset(&report, "p256-ca.crt");
    assert_eq!(p256["facts"]["cert.key_type"], "EC");
    assert_eq!(p256["facts"]["cert.curve"], "secp256r1");
    assert_eq!(p256["facts"]["cert.p256"], true);
    fails(&report, "p256-ca.crt", "KQ-DL-in-cca-dsc-2027");

    let p384 = asset(&report, "p384-ca.crt");
    assert_eq!(p384["facts"]["cert.key_type"], "EC");
    assert_eq!(p384["facts"]["cert.curve"], "secp384r1");
    assert_eq!(p384["facts"]["cert.key_bits"], 384);
    assert_eq!(p384["facts"]["cert.p256"], false);
    passes(&report, "p384-ca.crt", "KQ-DL-in-cca-dsc-2027");

    // The leaf is RSA-2048, which the same deadline covers. A certificate file carries facts
    // about its own key only, so the curve of the CA that signed it is not a fact of the file.
    let leaf = asset(&report, "leaf-by-p256.crt");
    assert_eq!(leaf["facts"]["cert.key_type"], "RSA");
    assert_eq!(leaf["facts"]["cert.key_bits"], 2048);
    assert_eq!(leaf["facts"]["cert.curve"], Value::Null);
    assert_eq!(leaf["facts"]["cert.p256"], false);
    assert!(leaf["facts"]["cert.issuer"].as_str().unwrap().contains("P256"));
    fails(&report, "leaf-by-p256.crt", "KQ-DL-in-cca-dsc-2027");

    // A P-256 key on its own names its curve.
    let key = asset(&report, "p256-ca.key");
    assert_eq!(key["facts"]["file.kind"], "private_key");
    assert_eq!(key["facts"]["cert.key_type"], "EC");
    assert_eq!(key["facts"]["cert.key_bits"], 256);
    assert_eq!(key["facts"]["cert.curve"], "secp256r1");
    assert_eq!(key["facts"]["cert.p256"], true);
    fails(&report, "p256-ca.key", "KQ-DL-in-cca-dsc-2027");
    assert_eq!(asset(&report, "p384-ca.key")["facts"]["cert.curve"], "secp384r1");
}

#[test]
fn a_signature_is_judged_by_its_real_hash() {
    let dir = tempfile::tempdir().unwrap();
    let report = scan_copy("signatures", dir.path(), 0o644);

    // A current hash or scheme passes, and names itself. RSASSA-PSS reads its hash from the
    // parameters, and a pure scheme has no separate hash.
    for (file, algorithm, hash) in [
        ("rsa-sha256.pem", "sha256WithRSAEncryption", "sha256"),
        ("rsa-sha224.pem", "sha224WithRSAEncryption", "sha224"),
        ("rsa-pss-sha256.pem", "rsassaPss", "sha256"),
        ("ecdsa-sha512.pem", "ecdsa-with-SHA512", "sha512"),
        ("ecdsa-sha3-256.pem", "ecdsa-with-SHA3-256", "sha3-256"),
        ("ed25519.pem", "ed25519", "ed25519"),
        ("ed448.pem", "ed448", "ed448"),
        ("ML-DSA-65.pem", "ML-DSA-65", "ml-dsa"),
        ("SLH-DSA-SHA2-128s.pem", "SLH-DSA-SHA2-128s", "slh-dsa"),
    ] {
        let facts = &asset(&report, file)["facts"];
        assert_eq!(facts["cert.sig_alg"], algorithm, "{file}");
        assert_eq!(facts["cert.sig_hash"], hash, "{file}");
        passes(&report, file, "KQ-TLS-010");
    }

    // A SHA-1 signature fails under either padding. RSASSA-PSS parameters that are empty mean
    // the DEFAULT, which is SHA-1.
    assert_eq!(asset(&report, "rsa-pss-sha1.pem")["facts"]["cert.sig_hash"], "sha1");
    for file in ["rsa-sha1.pem", "rsa-pss-sha1.pem"] {
        fails(&report, file, "KQ-TLS-010");
        let tail = format!("/{file}");
        let row = report["results"].as_array().unwrap().iter()
            .find(|row| row["check_id"] == "KQ-TLS-010" && row["asset_id"].as_str().is_some_and(|id| id.ends_with(&tail)))
            .unwrap();
        assert!(row["reason"].as_str().unwrap().ends_with("Observed: cert.sig_hash=\"sha1\""), "{}", row["reason"]);
    }
}

#[test]
fn a_post_quantum_certificate_is_not_reported_as_quantum_vulnerable() {
    let dir = tempfile::tempdir().unwrap();
    let report = scan_copy("signatures", dir.path(), 0o644);

    // KQ-TLS-014 passes for an ML-DSA or SLH-DSA key, on a certificate and on a stored key.
    for (file, kind, param) in [
        ("ML-DSA-65.pem", "ML-DSA", "ML-DSA-65"),
        ("SLH-DSA-SHA2-128s.pem", "SLH-DSA", "SLH-DSA-SHA2-128s"),
    ] {
        let facts = &asset(&report, file)["facts"];
        assert_eq!(facts["cert.key_type"], kind, "{file}");
        assert_eq!(facts["cert.key_param"], param, "{file}");
        assert_eq!(facts["cert.key_bits"], Value::Null, "{file}");
        assert_eq!(facts["cert.curve"], Value::Null, "{file}");
        for check in ["KQ-TLS-014", "KQ-DL-nist-ir8547-deprecate", "KQ-DL-nist-ir8547-disallow"] {
            passes(&report, file, check);
        }
    }
    for (file, kind, param) in [("ml-dsa-65.key", "ML-DSA", "ML-DSA-65"), ("slh-dsa-sha2-128s.key", "SLH-DSA", "SLH-DSA-SHA2-128s")] {
        let facts = &asset(&report, file)["facts"];
        assert_eq!(facts["file.kind"], "private_key", "{file}");
        assert_eq!(facts["cert.key_type"], kind, "{file}");
        assert_eq!(facts["cert.key_param"], param, "{file}");
        assert_eq!(facts["cert.key_bits"], Value::Null, "{file}");
        passes(&report, file, "KQ-TLS-014");
        passes(&report, file, "KQ-DL-nist-ir8547-deprecate");
    }

    // Every classical key still fails, EdDSA included.
    for file in ["rsa-sha256.pem", "rsa-sha224.pem", "ecdsa-sha512.pem", "ecdsa-sha3-256.pem", "ed25519.pem", "ed448.pem"] {
        fails(&report, file, "KQ-TLS-014");
        fails(&report, file, "KQ-DL-nist-ir8547-deprecate");
    }
    // The reason names the match that held, not the negation around it.
    let tail = "/ed25519.pem";
    let row = report["results"].as_array().unwrap().iter()
        .find(|row| row["check_id"] == "KQ-DL-nist-ir8547-deprecate" && row["asset_id"].as_str().is_some_and(|id| id.ends_with(tail)))
        .unwrap();
    assert!(row["reason"].as_str().unwrap().ends_with("Observed: any(cert.key_type=\"Ed25519\")"), "{}", row["reason"]);
}
