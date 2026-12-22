//! KalPQC library. The binary and the benchmark runner share this code.
//! Every scan is read-only. Nothing here phones home.

pub mod alerts;
pub mod catalog;
pub mod cert;
pub mod code;
pub mod diffreport;
pub mod dns;
pub mod egress;
pub mod engine;
pub mod export;
pub mod files;
pub mod cloud;
pub mod geoip;
pub mod history;
pub mod http;
pub mod identity;
pub mod locate;
pub mod matcher;
pub mod mcp;
pub mod model;
pub mod monitor;
pub mod pcap;
pub mod pdfdata;
pub mod sites;
pub mod regulator;
pub mod report;
pub mod sandbox;
pub mod sarif;
pub mod ssh;
pub mod targets;
pub mod tls;

pub const VERSION: &str = "0.4.6";

pub const NOTICE: &str = "KalPQC is a read-only defensive scanner.\nScan only systems you are authorized to test.\nIt does not exploit, brute-force, or submit credentials.\nIt makes no telemetry or update calls.\n";

/// Short id shared by every artifact of one scan.
pub fn new_run_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_string()
}
