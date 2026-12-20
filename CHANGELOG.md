# Changelog

## 0.4.0

- Add offline physical-location inference. Each asset gets a site, a location source, and a confidence of confirmed, inferred, or unknown.
- Location sources, highest first: asset register, subnet map, hostname pattern, certificate subject, shipped cloud IP ranges, and an optional bank-supplied GeoIP database.
- RFC1918 addresses without a subnet map stay unknown. Locate adds no network traffic.
- Findings schema 1.1.0 and the CBOM carry site fields.
- Add documentation: the sample bank report (SAMPLE DATA, fictional Meridian Bank Ltd) in `docs/sample-report/`, the lab benchmark in `docs/benchmark.md`, and a comparison with 22 other tools ranked on seven elements in `docs/comparison.md`.
- `kalpqc sites --init` writes an example catalogue. `kalpqc report --format pdf-data` writes the JSON blocks for a bank PDF renderer.

## 0.3.0

- Continuous monitoring is on by default. History lives under `.kalpqc/`. The rescan interval is configurable. A due rescan writes a diff of new weak crypto, fixed items, certificates nearing expiry, and newly hit deadlines, updates the living CBOM, and writes the egress proof.
- Alerts stay local: console, `alerts.jsonl`, and an optional local webhook. A public webhook URL is refused.
- Release binaries cover Linux musl x86_64 and aarch64, macOS Intel, Apple silicon, and a universal binary, and Windows x86_64 with a static CRT. The release workflow attaches those binaries and SHA-256 checksums on version tags.
- `--sandbox` and packet capture stay Linux-only and print a clear message on macOS and Windows. The egress proof is still written.

## 0.2.0-rs

- Rewrite KalPQC in Rust. The scanner, exports, mappings, monitoring, egress proof, benchmark runner, and MCP server are Rust.
- Keep the NIST, RBI, CERT-In, DST, and CCA mappings, the deadline file, the `rbi-qsafe` profile, and the CXO summary.
- Add `kalpqc regulator-draft --regulator rbi-qsafe`. It writes a local Markdown and print-ready HTML draft and sends nothing.
- Compare Rust sample results with committed golden fixtures. The fixtures were produced from the previous implementation and do not require it at test time.
- Continuous monitoring stays on by default and can be turned off with `--no-monitor`, config, or `KALPQC_MONITOR=0`. `kalpqc monitor` rescans when the daily schedule is due.
- File scans can run in a container with `--sandbox` and `--network none`. Each scan writes a local egress proof.

## 0.2.0

- Add RBI Q-SAFE mappings, the `rbi-qsafe` profile, CERT-In CSV export, deadline data, and agility checks.

## 0.1.0

- First defensive verification harness for TLS, SSH, files, and code.
