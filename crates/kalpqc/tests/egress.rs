//! A file and code scan must not open a network socket.

use std::process::Command;

#[test]
fn file_scan_opens_no_socket() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out = std::env::temp_dir().join("kalpqc-egress-test");
    let _ = std::fs::remove_dir_all(&out);
    let status = Command::new(env!("CARGO_BIN_EXE_kalpqc"))
        .args([
            "scan",
            "--path",
            root.join("samples/local").to_str().unwrap(),
            "--profile",
            "bank-baseline",
            "--no-dns",
            "--no-monitor",
            "--sites",
            root.join("examples/sites.yaml").to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--history",
            out.join("history.db").to_str().unwrap(),
        ])
        .status()
        .expect("run kalpqc");
    assert!(status.success());
    let proof: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(out.join("egress-proof.json")).unwrap()).unwrap();
    assert_eq!(proof["unexpected"], 0);
    assert_eq!(proof["telemetry"], false);
    assert_eq!(proof["connections"].as_array().unwrap().len(), 0);
}
