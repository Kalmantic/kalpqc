# KalPQC

Find your weak crypto today, plan your quantum migration tomorrow.

KalPQC is a Post-Quantum Cryptography (PQC) readiness scanner: a defensive verification harness from Kalmantic AI Labs that finds weak cryptography today and plans the migration to Post-Quantum Cryptography (PQC). It helps banks and other regulated enterprises inventory cryptographic assets, find weak points that matter today, and plan a post-quantum migration.

Post-Quantum Cryptography (PQC) is the set of algorithms built to stay secure against a quantum computer: ML-KEM for key establishment (FIPS 203), and ML-DSA and SLH-DSA for digital signatures (FIPS 204 and FIPS 205). A PQC migration replaces RSA, ECDSA, and Diffie-Hellman with them. KalPQC checks each TLS and SSH listener for a hybrid PQC key exchange such as X25519MLKEM768, and lists every classical public-key algorithm still in use.

The implementation is Rust. Engineers run the command. CXOs and boards read the HTML report and the bank PDF report.

**In one pass:** 20 of the 21 planted weaknesses in the lab benchmark (0.952), with 0 false positives. TLS, SSH, certificates and keys on disk, and source code, in a single static binary with no runtime and no telemetry.

## At a glance

| | |
| --- | --- |
| Benchmark recall | 0.952 overall. 20 of 21 planted weaknesses found, 0 of 6 negative controls flagged. |
| What one scan covers | TLS endpoints, SSH servers, certificate and key files, source code and configuration |
| Speed | 0.131 s for the offline sample set. 49.98 s for the whole lab, container start included. |
| Checks and profiles | 47 checks, 4 profiles |
| Outputs | `findings.json`, `report.json`, `report.html`, a CycloneDX 1.6 CBOM, a CERT-In CSV, `egress-proof.json`, and `findings.sarif` with `--sarif` |
| Install | One binary. No runtime, database, or configuration file. Six platform builds. |
| Safety | Read-only. No telemetry. Every scan writes `egress-proof.json`. |
| Licence | MIT |

Sources for every figure: [Benchmark](#benchmark), [Zero egress, demonstrated](#zero-egress-demonstrated), [Supported platforms](#supported-platforms).

## Contents

- [Quick start](#quick-start)
- [What it finds](#what-it-finds)
- [How a scan works](#how-a-scan-works)
- [Reverse proxies and load balancers](#reverse-proxies-and-load-balancers)
- [Run](#run)
- [Profiles](#profiles)
- [Outputs](#outputs)
- [Exit codes and CI](#exit-codes-and-ci)
- [Continuous monitoring](#continuous-monitoring)
- [Coding agents](#coding-agents)
- [Concepts](#concepts)
- [Benchmark](#benchmark)
- [How it compares](#how-it-compares)
- [Deadlines](#deadlines)
- [Sample report](#sample-report)
- [Physical location](#physical-location)
- [Regulatory mappings](#regulatory-mappings)
- [Zero egress, demonstrated](#zero-egress-demonstrated)
- [Install](#install)
- [Supported platforms](#supported-platforms)
- [Safety](#safety)
- [Contributors](#contributors)
- [License](#license)

## Quick start

Three commands, no configuration, and no network for the first one.

```bash
cargo build --release -p kalpqc
./target/release/kalpqc scan --path samples/local --profile bank-baseline --no-dns --no-monitor --out kalpqc-out
./target/release/kalpqc checks
```

```text
readiness 42  verified 23  failed 44
report: kalpqc-out/report.html
```

The sample set ships with the repository and plants short RSA keys, a SHA-1 certificate, and source that names weak algorithms. `kalpqc-out/findings.json` lists each failure with a stable `check_id` and a `fix_hint`. Open `kalpqc-out/report.html` for the report. The scan takes about a tenth of a second and opens no connection.

Then scan a listener you are authorized to test:

```bash
./target/release/kalpqc scan www.example.com --profile tls-hygiene --no-dns --no-monitor --out kalpqc-out
```

For everything else there is a recipe: [concepts/developer-workflows.md](concepts/developer-workflows.md).

## What it finds

**Weak today**

- Expired or soon-to-expire certificates
- Short RSA keys, SHA-1 or MD5 signatures
- TLS 1.0 and TLS 1.1, weak cipher suites
- Self-signed or untrusted chains, name mismatches
- Missing HSTS
- Weak SSH key exchange, SHA-1 host keys, and weak ciphers
- Private key files that are unencrypted and world-readable
- Broken algorithms named in source code and in nginx, HAProxy, Caddy, and Envoy configuration

**Quantum risk: Post-Quantum Cryptography (PQC) readiness**

- RSA, ECDSA, and classical Diffie-Hellman
- P-256 certificates, P-256 keys on disk, and chains issued by a P-256 CA, which is what the 2027 browser and CCA deadlines name
- TLS without a hybrid post-quantum group such as X25519MLKEM768
- SSH without sntrup761 or ML-KEM hybrid key exchange
- Harvest-now-decrypt-later exposure on recorded traffic
- A certificate that has already migrated is recognised: an ML-DSA or SLH-DSA key passes the signature checks and is named in the inventory with its parameter set

**Inventory**

- Every certificate, protocol, key, and algorithm the scan observed, as a CycloneDX 1.6 cryptographic bill of materials

The full list of checks with the condition each one passes on is in [concepts/how-it-works.md](concepts/how-it-works.md#checks).

## How a scan works

Collectors observe one thing each and record plain facts: `tls.versions`, `cert.days_remaining`, `file.world_readable`. Checks are conditions over those facts, written in YAML. A result is `verified`, `failed`, or `skipped`, and every fact is kept in `report.json` so you can ask questions the built-in checks do not.

| You give it | KalPQC does |
| --- | --- |
| a host or `host:port` | opens a normal TLS or SSH handshake, sends `GET` requests, and reads DNS records |
| a path | walks the tree offline and opens no connection |
| a CSV of targets | the same, for every row |

The hostname you pass is the server name. Each virtual host on a proxy is a separate target. A profile selects which checks and which collectors run. Details: [concepts/how-it-works.md](concepts/how-it-works.md).

## Reverse proxies and load balancers

nginx, HAProxy, Caddy, and Envoy terminate TLS for everything behind them. Clients see the proxy's certificate, protocol versions, and key-exchange groups, so the proxy is the asset to verify. Scan it twice: the listener tells you what it serves, and the configuration tree tells you what is on disk.

One result from the lab is worth knowing. Whether a listener offers the hybrid group `X25519MLKEM768` is a property of the TLS library in the proxy's image, not of a line in its configuration.

| Proxy | Checked against | Hybrid group with no setting | Setting that names it |
| --- | --- | --- | --- |
| nginx | 1.30.9, 1.31.11 on OpenSSL 3.5.10 | yes | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` |
| HAProxy | 3.5.1, 3.4.10 on OpenSSL 3.5.10 | yes | `curves X25519MLKEM768:X25519:secp256r1` |
| Caddy | 2.11.9 on Go 1.24.4 | yes | `curves x25519mlkem768 x25519` |
| Envoy | 1.36.13 on BoringSSL | no | `tls_params.ecdh_curves: [X25519MLKEM768, X25519, P-256]` |

Each guide maps every finding to the directive or field that fixes it, and lists the results measured in the lab:

- [concepts/reverse-proxies.md](concepts/reverse-proxies.md): the method, addressing, client certificates, and what the config scan does and does not catch
- [concepts/proxies/nginx.md](concepts/proxies/nginx.md)
- [concepts/proxies/haproxy.md](concepts/proxies/haproxy.md)
- [concepts/proxies/caddy.md](concepts/proxies/caddy.md)
- [concepts/proxies/envoy.md](concepts/proxies/envoy.md)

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

A target file takes a CSV with `host`, `ports`, `kind`, and `label` columns, or a plain list.

```bash
kalpqc scan --targets-file cmdb.csv --profile bank-baseline --out kalpqc-out
```

| `scan` option | Meaning |
| --- | --- |
| `[TARGETS]`, `--targets-file` | `host`, `host:port`, a bracketed IPv6 address, or a path. A file of them. |
| `--path` | a file or directory to scan offline. Repeatable. |
| `--profile` | `bank-baseline` by default |
| `--out` | output directory, `kalpqc-out` by default |
| `--no-dns` | skip the DNS checks for a hostname |
| `--no-monitor` | do not record history or a rescan schedule |
| `--baseline` | `latest` or a `report.json` to compare with |
| `--timeout` | seconds per probe, 8 by default |
| `--config` | a YAML file with a `monitoring:` block |
| `--sites`, `--geoip` | the site catalogue and an optional offline GeoIP database |
| `--sandbox` | rerun a file scan in a container with no network. Linux only. |
| `--history` | the history database. Defaults to `<data_dir>/history.db`. |
| `--ca` | a PEM file of CA certificates to trust, for a listener whose chain ends in a private CA |
| `--skip-check` | leave one check out of this run. Its results are reported as skipped, never as passed. Repeatable. |
| `--fail-on` | exit 2 when a failed finding is at or above `low`, `medium`, `high`, or `critical` |
| `--sarif` | also write `findings.sarif`, a SARIF 2.1.0 log file for code-scanning viewers |

`host:80` on the command line is scanned as plain HTTP, `host:22` as SSH, and every other port as TLS. A CSV can declare a different kind for a port.

A PEM file that holds a certificate and its key together, the layout HAProxy and nginx accept, is read as both. The key decides the key checks, and the certificate adds its dates and signature.

Use `--no-dns` and `--no-monitor` for a one-off or CI scan. Monitoring is on by default otherwise. `kalpqc <command> --help` lists the options of the other commands.

## Profiles

A profile selects which categories of checks run and which collectors run.

| Profile | Answers | Collectors |
| --- | --- | --- |
| `bank-baseline` | everything: weak-today crypto, quantum risk, deadlines, and hygiene | tls, ssh, http, dns, files, code |
| `tls-hygiene` | is this listener sound today? Certificates, protocols, ciphers, and HSTS | tls, http |
| `pqc-readiness` | what is exposed to a future quantum computer? Quantum risk, deadlines, and the crypto inventory | tls, ssh, files, code |
| `rbi-qsafe` | inventory, deprecated algorithms, certificate renewal, post-quantum key exchange, and crypto-agility. The HTML report opens with a one-page board summary. | tls, ssh, files, code |

`kalpqc profiles` lists them.

## Outputs

Files in the `--out` directory:

- `report.html`: executive summary, deadlines, and failed controls
- `report.json`: full machine-readable result, with every fact the scan gathered
- `findings.json`: the failed results, versioned with a stable check ID and a fix hint. The schema is `schema/findings.schema.json`.
- `cbom.json`: CycloneDX 1.6 cryptographic bill of materials
- `cbom-certin.csv`: CERT-In Table 9 fields and the RBI Q-SAFE Annex III fields the scan can fill
- `egress-proof.json`: connections compared with the target allowlist
- `findings.sarif`: the failed results as a SARIF 2.1.0 log file, written with `--sarif`
- `diff.json` and `diff.md`: the change against a baseline, when one is given
- `rbi-qsafe-draft.md` and `rbi-qsafe-draft.html`: local regulator draft, written only by `regulator-draft`
- `pdf-data.json`: summary, detail and map data for the bank PDF report, written only by `report --format pdf-data`

The shape of each file and `jq` recipes for them: [concepts/outputs-and-automation.md](concepts/outputs-and-automation.md).

## Exit codes and CI

| Code | Meaning |
| --- | --- |
| 0 | the scan ran. Findings may be present. |
| 1 | the scan failed: bad arguments, an unreadable path, an invalid baseline, a failed export. |
| 2 | a new critical finding appeared against a baseline, or a failed finding is at or above `--fail-on`. |

`--fail-on` needs no baseline. It fails the run on what this scan found, at the severity you name:

```bash
kalpqc scan --path . --no-dns --no-monitor --fail-on high --sarif --out kalpqc-out
```

`info` never fails a run, and `--fail-on info` is refused. To gate a pull request on *new* findings only, keep `report.json` from the main branch and scan the branch against it:

```bash
kalpqc scan --path . --no-dns --no-monitor --baseline main-report.json --out kalpqc-out
```

Run both scans from the same checkout path, because asset ids hold the absolute path. A worked CI example is in [concepts/developer-workflows.md](concepts/developer-workflows.md#gate-a-pull-request).

A check that does not apply to your estate can be left out by id. It is reported as skipped, so a diff does not read it as fixed and a score does not count it as passed:

```bash
kalpqc scan www.example.com --no-dns --no-monitor --skip-check KQ-TLS-008 --skip-check KQ-HTTP-003
```

An unknown id stops the scan before anything is written. `kalpqc checks` lists the ids. A monitored scan remembers the skipped checks, the CA bundle, and `--sarif`, and every rescan repeats them.

For a listener whose certificate comes from an internal CA, name the CA so that the trust check judges the chain you meant:

```bash
kalpqc scan intranet.example.com --ca internal-ca.pem --no-dns --no-monitor
```

The public roots stay trusted as well. `tls.trust_store` in `report.json` says which store decided, `public` or `public+bundle`.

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

## Coding agents

Read [AGENTS.md](AGENTS.md). `kalpqc mcp` is an optional local MCP server on standard input and output. It is off by default, makes no network calls of its own, and is not part of the bank deployment. It refuses a network scan unless an allowlist is passed.

Every row of `findings.json` has a stable `check_id`, the file and line, and a `fix_hint`. A skill for coding agents is in `agents/kalpqc/SKILL.md`, and a worked repair is in `examples/agent-fix/`. The MCP tools are `scan_code`, `scan_files`, `read_report`, `explain_finding`, and `scan_network`.

## Concepts

Long-form guides for engineers, checked against the 0.4.5 binary on 22 December 2026:

| Guide | Content |
| --- | --- |
| [concepts/how-it-works.md](concepts/how-it-works.md) | Targets, profiles, checks, scores, exit codes, what a scan does on the wire, known limits |
| [concepts/developer-workflows.md](concepts/developer-workflows.md) | First scan, CI gate, proxy fleet, certificate watch, fix and verify, coding agents, inventory |
| [concepts/outputs-and-automation.md](concepts/outputs-and-automation.md) | Every output file, `findings.json` and `report.json` shapes, the CBOM, the Rust library |
| [concepts/extending-kalpqc.md](concepts/extending-kalpqc.md) | Adding a check, a profile, a deadline, or a mapping. The fact reference |
| [concepts/reverse-proxies.md](concepts/reverse-proxies.md) and `concepts/proxies/` | Scanning nginx, HAProxy, Caddy, and Envoy |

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

The lab has 21 planted weaknesses and 6 negative controls. KalPQC was the only tool in the run that scans TLS, SSH, files, and code in one pass, and the only one that writes the CERT-In CBOM mapping. Lab runtimes are wall clock and include container start.

Details, method, corpus and limits: [docs/benchmark.md](docs/benchmark.md). Reproduce it:

```bash
cargo run --release -p kalpqc-bench
```

## How it compares

KalPQC is compared with 22 other crypto-inventory and post-quantum tools on the seven things that matter most to a bank, in order of importance:

| # | Element | KalPQC 0.4.5 | Closest rivals |
| --- | --- | --- | --- |
| 1 | Detection recall (benchmark) | 0.952 overall, 0 false positives | pqready 0.476, testssl.sh 0.381, AC-Scanner 0.333, ssh-audit 0.095 |
| 2 | Breadth of surfaces | TLS, SSH, files and key stores, source code | pqready: TLS, SSH, files. PQ Crypta: wide, including binaries |
| 3 | CBOM output | CycloneDX 1.6, plus CERT-In CSV | CycloneDX CBOMs from pqready, cdxgen, CBOMkit and others |
| 4 | Regulatory mapping | NIST, RBI, CERT-In, DST, CCA | No other tool reviewed maps findings to Indian rules |
| 5 | Safety: read-only, offline, no telemetry | Yes, with an egress proof per scan | pqready and PQ Crypta also state no telemetry and offline use |
| 6 | Deployment: single binary, no runtime | Static binary on Linux, native on macOS and Windows | pqready (Go) and PQ Crypta (Rust) also ship single binaries |
| 7 | Licence, openness and language | MIT, Rust | PQ Crypta is closed source; five of the twelve open-source tools are Python |

KalPQC meets all seven. The next tools meet four each: pqready and PQ Crypta. Full ranked table and sources: [docs/comparison.md](docs/comparison.md).

## Deadlines

Dates live in `data/deadlines.yaml`, not in code. The CXO summary highlights deadlines in the next 90 days. As verified on 20 December 2026:

- 1 January 2027: Indian certifying authorities stop issuing new RSA-2048 and P-256 digital signature certificates. Existing certificates stay valid until expiry.
- 23 February 2027: Windows removes trust in ECDSA P-256 roots.
- 15 March 2027: Chrome, Edge, Apple, and Firefox stop trusting public chains whose issuing CA or root uses a P-256 key.
- NIST IR 8547 is final (October 2026): RSA, ECDSA, EdDSA, Diffie-Hellman, and MQV are deprecated after 2030 and disallowed after 2035.
- 31 December 2027: DST roadmap foundations, and the RBI Q-SAFE recommendation for a baseline inventory. Both are advisory. The Q-SAFE report is under consultation.

A P-256 certificate, a chain whose CA or root uses P-256, and a P-256 key stored on disk each hit the deadlines that name P-256. The facts are `cert.curve`, `cert.p256`, `chain.has_p256_ca`, and `chain.has_p256_root`. See [concepts/how-it-works.md](concepts/how-it-works.md).

## Sample report

> **SAMPLE DATA.** The sample report is for **Meridian Bank Ltd**, a fictional bank. Every system and finding in it is made up.

[Download the sample report (PDF, 16 pages)](docs/sample-report/KalPQC_Sample_Report.pdf)

- [Sample bank report](docs/sample-report/README.md) (SAMPLE DATA)
- [Benchmark](docs/benchmark.md)
- [How KalPQC compares with other tools](docs/comparison.md)

The bank report is laid out for a board or CEO, high level first and detail second: **Summary** (a one-page board brief), **Detail** (one card per finding, most serious first), **Map** (the physical site map of India, then technical maps for IT) and **Appendices** (inventory, compliance mapping, method). See [docs/sample-report](docs/sample-report/README.md).

[![Sample board brief, page 2, SAMPLE DATA](docs/sample-report/page-02-board-brief.png)](docs/sample-report/KalPQC_Sample_Report.pdf)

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

## Zero egress, demonstrated

Every scan writes `egress-proof.json`. A file and code scan records no connections. `cargo test` fails if that scan opens a socket.

```bash
kalpqc scan --path ./src --no-dns --no-monitor --out kalpqc-out
kalpqc scan --path ./src --sandbox --out kalpqc-out
```

`--sandbox` reruns the file scan in a container with `--network none`. That wrapper is Linux only. On macOS and Windows it prints a clear message and does not start a scan. A network scan records each connection and marks any address outside the resolved target list as unexpected. When `tcpdump` is allowed to run on Linux, the scan also writes a per-run capture file named `scan-<run-id>.pcap`. On macOS and Windows, packet capture is skipped with a clear message and `egress-proof.json` is still written. The proof stays on the local disk.

## Install

Build from source. The minimum Rust version is 1.89.

```bash
cargo build --release -p kalpqc
./target/release/kalpqc --version
```

Release binaries are built for every major platform. See [Supported platforms](#supported-platforms). Copy the x86_64 Linux binary to `dist/kalpqc` before `docker build`. The container image is distroless and runs that static binary.

To add a check or change a profile, read [concepts/extending-kalpqc.md](concepts/extending-kalpqc.md) and [docs/writing-checks.md](docs/writing-checks.md). Checks and profiles are embedded in the binary, so a change needs a rebuild.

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

## Safety

KalPQC is read-only: it does not exploit, brute-force, or send credentials. It runs offline apart from connections to the targets you list, and it sends no telemetry. Every scan writes `egress-proof.json`, and a file and code scan records no connections. See [Zero egress, demonstrated](#zero-egress-demonstrated).

Read [docs/deploying-regulated-enterprise.md](docs/deploying-regulated-enterprise.md) before a production scan. To add a check, read [docs/writing-checks.md](docs/writing-checks.md).

## Contributors

- Kashi ([@Juskashi](https://github.com/Juskashi))

## License

MIT. See [LICENSE](LICENSE).
