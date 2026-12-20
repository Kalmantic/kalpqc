# KalPQC

Find your weak crypto today, plan your quantum migration tomorrow.

KalPQC is a defensive verification harness from Kalmantic AI Labs. It helps banks and other regulated enterprises inventory cryptographic assets, find weak points that matter today, and plan a post-quantum migration.

The implementation is Rust. Engineers run the command. CXOs and boards read the HTML report and the bank PDF report.

- [Sample bank report](docs/sample-report/README.md) (SAMPLE DATA)
- [Benchmark](docs/benchmark.md)
- [How KalPQC compares with other tools](docs/comparison.md)

## What it finds

**Weak today**

- Expired or soon-to-expire certificates
- Short RSA keys, SHA-1 or MD5 signatures
- TLS 1.0 and TLS 1.1, weak cipher suites
- Self-signed or untrusted chains, name mismatches
- Missing HSTS
- Weak SSH key exchange, SHA-1 host keys, and weak ciphers

**Quantum risk**

- RSA, ECDSA, and classical Diffie-Hellman
- TLS without a hybrid post-quantum group such as X25519MLKEM768
- SSH without sntrup761 or ML-KEM hybrid key exchange
- Harvest-now-decrypt-later exposure on recorded traffic

**Deadlines**

Dates live in `data/deadlines.yaml`, not in code. The CXO summary highlights deadlines in the next 90 days. As verified on 20 December 2026:

- 1 January 2027: Indian certifying authorities stop issuing new RSA-2048 and P-256 digital signature certificates. Existing certificates stay valid until expiry.
- 23 February 2027: Windows removes trust in ECDSA P-256 roots.
- 15 March 2027: Chrome, Edge, Apple, and Firefox stop trusting public chains whose issuing CA or root uses a P-256 key.
- NIST IR 8547 is final (October 2026): RSA, ECDSA, EdDSA, Diffie-Hellman, and MQV are deprecated after 2030 and disallowed after 2035.
- 31 December 2027: DST roadmap foundations, and the RBI Q-SAFE recommendation for a baseline inventory. Both are advisory. The Q-SAFE report is under consultation.

## Sample report

> **SAMPLE DATA.** The sample report is for **Meridian Bank Ltd**, a fictional bank. Every system and finding in it is made up.

[Download the sample report (PDF, 16 pages)](docs/sample-report/KalPQC_Sample_Report.pdf)

The bank report is laid out for a board or CEO, high level first and detail second: **Summary** (a one-page board brief), **Detail** (one card per finding, most serious first), **Map** (the physical site map of India, then technical maps for IT) and **Appendices** (inventory, compliance mapping, method). See [docs/sample-report](docs/sample-report/README.md).

[![Sample board brief, page 2, SAMPLE DATA](docs/sample-report/page-02-board-brief.png)](docs/sample-report/KalPQC_Sample_Report.pdf)

## Install

```bash
cargo build --release -p kalpqc
./target/release/kalpqc --help
```

Release binaries are built for every major platform. See Supported platforms. Copy the x86_64 Linux binary to `dist/kalpqc` before `docker build`. The container image is distroless and runs that static binary.

## Supported platforms

KalPQC ships native release binaries for:

| Platform | Target | Notes |
| --- | --- | --- |
| Linux x86_64 | `x86_64-unknown-linux-musl` | Static binary |
| Linux aarch64 | `aarch64-unknown-linux-musl` | Static binary |
| macOS Intel | `x86_64-apple-darwin` | Native binary |
| macOS Apple silicon | `aarch64-apple-darwin` | Native binary |
| macOS universal | lipo of the two Darwin binaries | One file for both Mac CPUs |
| Windows x86_64 | `x86_64-pc-windows-msvc` | Static CRT |

`.github/workflows/release.yml` builds these on `ubuntu`, `macos-14`, and `windows-latest`, runs the test suite on each runner, and attaches the binaries plus SHA-256 checksums to a GitHub Release when a `v*` tag is pushed.

The egress test and the zero-telemetry rule apply on every platform. Every scan writes `egress-proof.json`. `--sandbox` and packet capture use Linux tools. On macOS and Windows those commands stop or skip with a clear message, and a normal scan still writes the egress proof.

## Run

Scan only systems you are authorized to test. KalPQC is read-only. It does not exploit, brute-force, or send credentials. It makes no telemetry or update calls.

```bash
kalpqc scan www.example.com --profile bank-baseline --out kalpqc-out
kalpqc scan --path ./certs --path ./src --no-dns --no-monitor
kalpqc checks
kalpqc profiles
kalpqc regulator-draft --regulator rbi-qsafe --report kalpqc-out/report.json --out kalpqc-out
kalpqc scan --path ./certs --sites sites.yaml --out kalpqc-out
kalpqc sites --init
kalpqc report --format pdf-data --report kalpqc-out/report.json --out kalpqc-out
```

Profiles:

- `bank-baseline` — weak-today crypto, quantum risk, deadlines, and hygiene
- `tls-hygiene` — TLS certificates, protocols, ciphers, and HSTS
- `pqc-readiness` — quantum risk, deadlines, and the crypto inventory
- `rbi-qsafe` — inventory, deprecated algorithms, certificate renewal, post-quantum key exchange, and crypto-agility. The HTML report opens with a one-page board summary.

Outputs in the `--out` directory:

- `report.html` — executive summary, deadlines, and failed controls
- `report.json` — full machine-readable result
- `cbom.json` — CycloneDX 1.6 cryptographic bill of materials
- `cbom-certin.csv` — CERT-In Table 9 fields and the RBI Q-SAFE Annex III fields the scan can fill
- `findings.json` — versioned findings with a stable check ID and a fix hint
- `egress-proof.json` — connections compared with the target allowlist
- `rbi-qsafe-draft.md` and `rbi-qsafe-draft.html` — local regulator draft, written only by `regulator-draft`
- `pdf-data.json` — summary, detail and map data for the bank PDF report, written only by `report --format pdf-data`

## Continuous monitoring

Monitoring is on by default. A scan records local history under `.kalpqc/history.db` and a rescan schedule. The default interval is 24 hours. Turn monitoring off with `--no-monitor`, `monitoring.enabled: false` in the config file, or `KALPQC_MONITOR=0`.

An explicit `--baseline` report file is parsed and validated before history is opened. An invalid baseline exits non-zero and does not migrate or rewrite `history.db`.

History from 0.4.0, 0.4.1, 0.4.2, and 0.4.4 is upgraded the next time a monitored scan or `kalpqc monitor` opens the database for writing. The upgrade stores the original scan directory when the latest report has one, and it rewrites a relative schedule path to an absolute path only when that directory is known. A 0.4.0 or 0.4.1 report that stored relative path spellings is compared with the current scan even when the rescan runs from another directory. Before that upgrade, KalPQC copies the database to `history.db.bak-<old-version>-<timestamp>` beside the original, with mode 0600. If the upgrade fails, the original file is restored and the error names the backup. A previous release can reopen that backup. `--baseline latest` opens an existing database read-only and does not migrate it. If the database still needs an upgrade, that read-only lookup says so.

```yaml
monitoring:
  enabled: true
  interval_hours: 24
  data_dir: .kalpqc
  # Optional. The URL must be http and must resolve only to a loopback or private address.
  # webhook_url: http://127.0.0.1:8080/kalpqc
```

```bash
kalpqc scan --targets-file cmdb.csv --profile bank-baseline --config examples/kalpqc.yaml --out kalpqc-out
kalpqc monitor --force
kalpqc monitor --watch
```

A due rescan is read-only. It rewrites the living CBOM, writes `diff.json` and `diff.md`, and writes `egress-proof.json`. The proof is written even if a later export fails. A later rewrite keeps every connection recorded earlier in the same run. A relative path saved by 0.4.0 or 0.4.1 is resolved against the original scan directory. If that directory was not stored, the rescan stops instead of opening a same-named file in the current directory. If the saved output directory is missing, the rescan recreates it with mode 0700, reduced by the process umask. If it cannot be created, the history run is still saved, the export status is `failed`, reports go to `kalpqc-fallback-<run-id>` beside the history database when that directory can be created, and the egress proof is written beside the history database as `egress-proof-<run-id>.json`. Each run stores a terminal export status and alert status: `ok`, `skipped`, or `failed` with a reason. The diff lists new weak crypto, fixed items, certificates nearing expiry, and assets newly hit by a date in `deadlines.yaml`. Alerts go to the console and to `alerts.jsonl`. A webhook is used only when the bank sets `webhook_url`, and only for a local address. A connection error, timeout, or non-2xx reply is stored as a failed alert. Nothing is sent by default. `kalpqc monitor --watch` repeats the rescan on the saved interval.

`--sandbox` mounts each named path inside the container and maps that mount back to the host path, so the report keeps the host filename and the `sites.yaml` assignment.

## Physical location

Each asset gets a `site` `{id, name, city, state, country, lat, lon, type}`, a `location_source`, and a `confidence` of `confirmed`, `inferred`, or `unknown`. An ambiguous catalogue match leaves `site` empty and writes `location_note`. Locate is read-only and offline. It adds no DNS lookups, traceroute, latency checks, or online geolocation calls.

Highest priority wins:

1. Bank asset register or CMDB export in `--sites sites.yaml`, confirmed. An exact host, path, or IP wins first. Then the longest CIDR prefix. Then the longest path prefix on a directory boundary. `/data/app` does not match `/data/application`. A filename-only catalogue key matches only that final path component. If two catalogue entries tie at the same specificity with different sites, the location stays unknown and the asset records an ambiguity note.
2. Hostname patterns in `sites.yaml`, using names the scan already has, inferred. A tie between different sites stays unknown.
3. Certificate subject `L`, `ST`, and `C` fields already collected, inferred.
4. Published AWS, Azure, and GCP IP-range files shipped in `data/cloud/`, or a bank-supplied offline copy, inferred. The longest matching prefix wins.
5. An optional bank-supplied MaxMind or DB-IP `.mmdb` file, public IPs only, city-level, inferred. No GeoIP database is bundled.

RFC1918 addresses without a subnet map are `unknown`. They are never guessed from cloud ranges or GeoIP.

`kalpqc sites --init` writes an example `sites.yaml`. Findings schema `1.1.0` includes `sites` and per-finding site fields. The CBOM carries the same site properties. `kalpqc report --format pdf-data` writes `pdf-data.json` with summary, detail, map severity counts, and a logical topology of zones and links.

## Regulatory mappings

Each finding carries references from `data/mappings.yaml`: framework, clause, title, URL, and whether the clause is binding, advisory, or a NIST planning schedule. A check with no clause has an explicit unmapped note.

`kalpqc regulator-draft --regulator rbi-qsafe` writes a draft feedback note for SETU recommendations 3, 5, 6, 7, 10, and 20. The draft includes CBOM evidence, the NIST position, deadlines, and the CXO summary. It runs offline and never sends the draft. A person must review it.

## Benchmark

`kalpqc-bench` starts the local lab and scores each tool against `bench/answer-key.yaml`. Results are in [bench/RESULTS.md](bench/RESULTS.md). The table is filled from the measured run, including misses.

Overall recall uses every planted failure, including file and code rows. In-scope recall counts only the areas that tool covers.

| Tool | Overall recall | In-scope recall | False positives | CBOM | Runtime s |
| --- | --- | --- | --- | --- | --- |
| KalPQC | 0.952 | 0.952 | 0 | pass | 49.98 |
| testssl.sh | 0.381 | 1.0 | 0 | n/a | 681.03 |
| ssh-audit | 0.095 | 1.0 | 0 | n/a | 5.6 |
| pqready | 0.476 | 1.0 | 0 | present | 0.53 |
| AC-Scanner | 0.333 | 0.7 | 0 | present | 43.13 |
| CBOMkit + sonar-cryptography | not run | not run | not run | not run | not run |

KalPQC missed the password-protected JKS store. testssl.sh found every planted TLS failure and does not scan SSH, files, or code. ssh-audit found both planted SSH failures. pqready found the planted TLS and SSH failures. AC-Scanner missed TLS 1.0, TLS 1.1, and the weak-cipher host. On `samples/local`, the Rust scan took 0.131 s and the previous implementation took 0.389 s.

Details, method, corpus and limits: [docs/benchmark.md](docs/benchmark.md).

## How it compares

KalPQC is compared with 22 other crypto-inventory and post-quantum tools on the seven things that matter most to a bank, in order of importance:

| # | Element | KalPQC 0.4.0 | Closest rivals |
| --- | --- | --- | --- |
| 1 | Detection recall (benchmark) | 0.952 overall, 0 false positives | pqready 0.476, testssl.sh 0.381, AC-Scanner 0.333, ssh-audit 0.095 |
| 2 | Breadth of surfaces | TLS, SSH, files and key stores, source code | pqready: TLS, SSH, files. PQ Crypta: wide, including binaries |
| 3 | CBOM output | CycloneDX 1.6, plus CERT-In CSV | CycloneDX CBOMs from pqready, cdxgen, CBOMkit and others |
| 4 | Regulatory mapping | NIST, RBI, CERT-In, DST, CCA | No other tool reviewed maps findings to Indian rules |
| 5 | Safety: read-only, offline, no telemetry | Yes, with an egress proof per scan | pqready and PQ Crypta also state no telemetry and offline use |
| 6 | Deployment: single binary, no runtime | Static binary on Linux, native on macOS and Windows | pqready (Go) and PQ Crypta (Rust) also ship single binaries |
| 7 | Licence, openness and language | Apache-2.0, Rust | PQ Crypta is closed source; five of the twelve open-source tools are Python |

KalPQC meets all seven. The next tools meet four each: pqready and PQ Crypta. Full ranked table and sources: [docs/comparison.md](docs/comparison.md).

## Zero egress, demonstrated

Every scan writes `egress-proof.json`. A file and code scan records no connections. `cargo test` fails if that scan opens a socket.

```bash
kalpqc scan --path ./src --no-dns --no-monitor --out kalpqc-out
kalpqc scan --path ./src --sandbox --out kalpqc-out
```

`--sandbox` reruns the file scan in a container with `--network none`. That wrapper is Linux only. On macOS and Windows it prints a clear message and does not start a scan. A network scan records each connection and marks any address outside the resolved target list as unexpected. When `tcpdump` is allowed to run on Linux, the scan also writes a per-run capture file named `scan-<run-id>.pcap`. On macOS and Windows, packet capture is skipped with a clear message and `egress-proof.json` is still written. The proof stays on the local disk.

## Coding agents

Read [AGENTS.md](AGENTS.md). `kalpqc mcp` is an optional local MCP server on standard input and output. It is off by default, makes no network calls of its own, and is not part of the bank deployment. It refuses a network scan unless an allowlist is passed.

## Safety

KalPQC is read-only: it does not exploit, brute-force, or send credentials. It runs offline apart from connections to the targets you list, and it sends no telemetry. Every scan writes `egress-proof.json`, and a file and code scan records no connections. See Zero egress, demonstrated above.

Read [docs/deploying-regulated-enterprise.md](docs/deploying-regulated-enterprise.md) before a production scan. To add a check, read [docs/writing-checks.md](docs/writing-checks.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
