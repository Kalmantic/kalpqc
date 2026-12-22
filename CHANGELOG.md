# Changelog

## Unreleased

- Licence changed from Apache-2.0 to MIT.

## 0.4.5

- An egress proof rewrite keeps every connection recorded earlier in the same run. The proof is written through a temporary file and renamed into place.
- A relative schedule path from 0.4.0 or 0.4.1 is resolved against the stored original scan directory. If that directory is unknown, the rescan stops with an error and does not open a same-named file in the current directory.
- A scheduled rescan recreates a missing output directory. If the directory cannot be created, the run is still saved, the export status is `failed` with the reason, and the egress proof is written next to the history database as `egress-proof-<run-id>.json`.
- Site catalogue matching prefers an exact host, path, or IP, then the longest CIDR prefix, then the longest path prefix on a component boundary, then a hostname pattern. A tie between different sites leaves the location unknown and records an ambiguity note.
- A failed export, alert, commit, or schedule status write, including an update that changes no row, exits non-zero and names the status that failed.

## 0.4.4

- A 0.4.0 or 0.4.1 history with relative asset ids compares cleanly when the next scan runs from another directory or with absolute paths. Relative ids are resolved against the original scan directory when that directory was stored. Otherwise they are matched to the current assets by path suffix. An ambiguous match is an error.
- Every monitored run, including a scheduled rescan, stores a terminal export status and alert status: `ok`, `skipped`, or `failed` with a reason.
- The egress proof is written even when a later export fails. A proof write failure is reported.
- A local webhook records `failed` when the connection fails, times out, or returns a non-2xx status. A 2xx reply records `ok`. The webhook stays local-only.
- A sandbox scan maps container mount paths back to the host paths before identity, site matching, and reporting.
- An explicit `--baseline` file is parsed and checked before history is opened or migrated. An invalid baseline leaves the database bytes unchanged and creates no backup.

## 0.4.3

- History storage uses ordered schema migrations, a backup taken before migrate, and one transaction for the run and the schedule.
- `--baseline latest` stays read-only. It does not create or migrate a database.
- A failed export after a successful commit leaves the run recorded and reports the export separately.
- Generated CBOM files validate against the official CycloneDX 1.6 JSON schema.
- Certificate and key scans read bytes and accept PEM or DER without requiring UTF-8.
- The first rescan after an upgrade from 0.4.0 or 0.4.1 does not treat rewritten asset ids as new or missing findings.
- A failed schedule write rolls back the run, and the exported reports say history was not recorded.
- A failed scheduled rescan replaces the previous egress proof and packet capture.
- A sandbox scan uses one run id for the report, the egress proof, and any capture file.

## 0.4.2

- A. Explicit `--baseline` files are loaded and validated first and take precedence over history, including when monitoring is on.
- B. File and code assets use one canonical absolute identity on every run. The original spelling is kept for catalogue matching and display.
- C. History persistence and diff export are tracked separately, so a failed `diff.md` write does not rewrite HISTORY-DIFF.
- D. Every artifact of a run carries the same run ID. A leftover egress proof is removed or replaced on failure paths.
- E. `--baseline latest` with no stored run exits non-zero and reports initialisation.
- F. Equivalent path spellings such as `item.crt` and `./item.crt` collapse to one inventory component.
- G. An unreadable explicit input fails the scan. Unreadable files found in a walk are listed in `scan_errors`.
- H. Empty assessments keep null scores and display `Not assessed` in HTML, the regulator draft, and history.
- I. Report validation checks readiness type and range, and still allows null for an empty assessment.
- J. Monitoring config is deserialized into typed fields. A wrong type is rejected with the field name.
- K. A malformed cloud range file names the file and the parse error.
- L. CSV path targets are separated before the schedule is saved and follow the same absolute-path handling as `--path`.
- M. A declared protocol is never overridden by the port heuristic. Port 22 selects SSH only for auto targets.
- N. Sandbox scans stage catalogue registers, range files, and GeoIP databases, or reject missing references before Docker starts.
- O. Packet capture writes a unique per-run file. A child that exits early is a failed capture.

## 0.4.1

- #1 Missing scan roots now fail, partial walk errors are reported, and an empty assessment is not scored 100.
- #2 A moved or skipped result is no longer counted as fixed. Diffs list missing and skipped rows separately.
- #3 CSV target files keep quoted ports and the declared kind, including multiple ports.
- #4 Scheduled rescans store the full typed target, including protocol and ports.
- #5 Scan paths are stored as a JSON array, so a comma in a filename survives a rescan.
- #6 Findings schema allows the published deadline-ID syntax, and CI validates a fresh export.
- #7 Monitoring reports success only after history, schedule, and timestamp writes succeed.
- #8 MCP stdio uses newline-delimited JSON-RPC. Content-Length framing remains a fallback.
- #9 Packet capture stops when a scan ends, including when the scan returns an error.
- #10 HISTORY-DIFF follows whether this run actually recorded history.
- #11 Duplicate and overlapping inputs are evaluated once, so CBOM bom-ref values stay unique.
- #12 Rescans keep the sites catalogue and GeoIP database from the original scan.
- #13 `--baseline` accepts only `latest` or a report JSON file.
- #14 A latest-baseline lookup is read-only and does not create a missing database.
- #15 Report and regulator-draft commands reject an empty or incomplete report.
- #16 The regulator draft counts CBOM components from the selected report.
- #17 Overdue deadlines are listed separately from the next-90-days window.
- #18 Expired certificates are listed separately from certificates nearing expiry.
- #19 Capture status comes from the current run, not a leftover `scan.pcap`.
- #20 A reused output directory does not keep comparison files from an earlier run.
- #21 Bare IPv6 addresses are hosts. Bracketed IPv6 endpoints keep their port.
- #22 Watch sleeps only the remaining time until the next due rescan.
- #23 `monitor --force --watch` honors force on the first iteration.
- #24 Schedule paths are resolved to absolute paths when the schedule is saved.
- #25 Replacing a schedule is one transaction, so a failed insert keeps the previous row.
- #26 A local webhook is notified only after a successful HTTP response.
- #27 An explicit config file that is missing or invalid is an error.
- #28 Sandbox scans forward sites and GeoIP files, and reject `--baseline`.
- #29 GeoIP and cloud-range paths resolve next to the catalogue, and read failures are reported.
- #30 The minimum Rust version is 1.89, matching the locked dependencies. CI tests that version.
- #31 The golden parity test copies fixtures and sets key permissions, so umask does not change the result.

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
