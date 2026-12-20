//! KalPQC library. The binary and the benchmark runner share this code.
//! Every scan is read-only. Nothing here phones home.

pub mod catalog;
pub mod cert;
pub mod code;
pub mod dns;
pub mod egress;
pub mod engine;
pub mod export;
pub mod files;
pub mod history;
pub mod http;
pub mod matcher;
pub mod mcp;
pub mod model;
pub mod monitor;
pub mod regulator;
pub mod report;
pub mod sandbox;
pub mod ssh;
pub mod targets;
pub mod tls;

pub const VERSION: &str = "0.2.0-rs";

pub const NOTICE: &str = "KalPQC is a read-only defensive scanner.\nScan only systems you are authorized to test.\nIt does not exploit, brute-force, or submit credentials.\nIt makes no telemetry or update calls.\n";
