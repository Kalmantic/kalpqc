# How KalPQC compares with other tools

This page compares KalPQC 0.4.0 with the 22 other crypto-inventory and post-quantum readiness tools reviewed on 20 December 2026, ranked on the seven things that matter most to a bank choosing a tool.

**Sources.** Tool facts come from the KalPQC comparison of 23 tools, researched on 20 December 2026 from each tool's own repository, README, product pages and documentation. Benchmark recall comes from [the KalPQC lab benchmark](benchmark.md). The comparison was written while KalPQC was still at v0.1, so its KalPQC rows describe planned features. For KalPQC, this page uses what 0.4.0 ships today, as recorded in the [README](../README.md) and [CHANGELOG](../CHANGELOG.md). Each row links its source.

## The seven elements, in order of importance

| # | Element | Why it matters to a bank | Counts as ✓ when |
| --- | --- | --- | --- |
| 1 | **Detection recall** | A scanner is only useful if it finds the weaknesses that are there | Benchmarked in the KalPQC lab with overall recall of at least 0.9 and 0 false positives. A benchmarked tool below 0.9 is partial. A tool not in the benchmark is "not benchmarked" |
| 2 | **Breadth of surfaces** | Weak crypto sits on the network (TLS, SSH), in files and key stores, and in source code | Scans live TLS, live SSH, files and key stores, and source code |
| 3 | **CBOM output** | Regulators and auditors expect a cryptographic bill of materials in a standard format | Writes a CycloneDX CBOM |
| 4 | **Regulatory mapping** | The bank must show which findings relate to which rule | Maps findings to Indian rules (RBI, CERT-In, DST or CCA). Mapping to other rules only, such as NIST, CNSA 2.0 or US rules, is partial |
| 5 | **Safety** | A scan inside a bank must not change systems or send data out | Documented as read-only or offline or air-gappable, and documented as sending no telemetry |
| 6 | **Deployment** | Fewer things to install means less to patch, audit and approve | One binary or executable that needs no separate runtime, on every supported platform |
| 7 | **Licence, openness and language** | Open source can be reviewed by the bank's own security team | Open-source licence and free. Dual-licensed, closed-source or quote-only tools are partial or ✗. The language is shown for information |

## Ranked comparison

KalPQC is listed first. The other tools follow by how many of the seven elements they meet (✓), then by benchmark recall where available, then by partial credit.

Key: ✓ meets · partial · ✗ does not · not benchmarked · not disclosed (the vendor's public material does not say)

| Rank | Tool | 1 Recall | 2 Breadth | 3 CBOM | 4 Mapping | 5 Safety | 6 Deployment | 7 Licence and language | ✓ of 7 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | **KalPQC** | ✓ 0.952 overall, 0 false positives | ✓ TLS, SSH, files and key stores, source code | ✓ CycloneDX 1.6, plus CERT-In CSV | ✓ NIST, RBI, CERT-In, DST, CCA | ✓ read-only, offline, zero telemetry, egress proof per scan | ✓ static binary, no runtime | ✓ Apache-2.0; Rust | **7** |
| 2 | [pqready](https://github.com/Hopline-AI/pqready) (Hopline-AI) | partial 0.476 overall, 1.0 in scope | partial TLS, SSH, certificates, keys and key stores; no source code | ✓ CycloneDX 1.6 | partial CNSA 2.0 option; no India mapping | ✓ offline, connects only to listed hosts, no telemetry or update check, lists connections | ✓ one static binary | ✓ Apache-2.0; Go | 4 |
| 3 | [PQ Crypta Discovery Agent](https://pqcrypta.com/discovery/) | not benchmarked | ✓ live TLS, SSH, files, key stores, source code, binaries and more | ✓ CycloneDX 1.6 | partial US executive order and CISA/NIST; no India mapping | ✓ read-only, no telemetry, air-gap bundle | ✓ single native binary | partial free download, closed source, offline-verified licence; Rust | 4 |
| 4 | [cdxgen](https://github.com/cdxgen/cdxgen) (CycloneDX) | not benchmarked | partial source code, key stores, certificates, containers; TLS and SSH config files only | ✓ CycloneDX 1.6/1.7 | partial NIST IR 8547 and CNSA 2.0 policies; no India mapping | partial offline rootfs scans; telemetry not stated | partial standalone executable that bundles a JavaScript runtime | ✓ Apache-2.0; JavaScript | 2 |
| 5 | [pqc-readiness](https://github.com/aclater/pqc-readiness) (aclater) | not benchmarked | partial Linux host libraries, policy and configs; optional endpoint probe; no source code | ✓ CycloneDX CBOM | partial CNSA 2.0, NIST, ANSSI/BSI; no India mapping | partial read-only, offline image scans; telemetry not stated | partial one zipapp file, but needs Python | ✓ Apache-2.0; Python | 2 |
| 6 | [QCI PQC Scanner](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner) | not benchmarked | partial source code, configs, certificates, keys; no live TLS | ✓ CycloneDX 1.6 | partial NIST IR 8547 and FIPS tags; no India mapping | partial says nothing leaves your machine; schema validation fetches the schema over the network | ✗ needs Python | ✓ MIT; Python | 2 |
| 7 | [IBM CBOMkit](https://github.com/cbomkit/cbomkit) (PQCA) | not run | partial source code, certificates, keys, container images; no live TLS or SSH | ✓ CycloneDX JSON | ✗ none stated | partial local CLI; telemetry not stated; image scans may pull from a registry | ✗ JVM; CLI bundle carries Java | ✓ Apache-2.0; Java | 2 |
| 8 | [SandboxAQ AQtive Guard](https://www.aqtiveguard.com/platform) | not benchmarked | ✓ binaries, network traffic, endpoints, cloud, filesystems, code | ✓ CBOM generation (secondary source) | partial NIST PQC, CNSA 2.0, OWASP; no India mapping | partial on-prem install with a licence file; telemetry not stated | ✗ on-prem server or SaaS | ✗ commercial, quote; language not disclosed | 2 |
| 9 | [testssl.sh](https://github.com/testssl/testssl.sh) | partial 0.381 overall, 1.0 in scope | partial TLS only | ✗ none | ✗ none | partial local; CRL and OCSP lookups off by default; telemetry not stated | ✗ shell script needing bash and OpenSSL | ✓ GPL-2.0; Bash | 1 |
| 10 | [AC-Scanner](https://github.com/qubitac/AC-Scanner) (Qubitac) | partial 0.333 overall, 0.7 in scope | partial TLS and SSH; no files or source code | partial JSON CBOM, not stated as CycloneDX | partial NIST IR 8547, PCI-DSS; no India mapping | partial says air-gapped, but discovery uses subfinder, which queries public sources | ✗ Python plus several external tools | ✓ AGPL-3.0; Python | 1 |
| 11 | [ssh-audit](https://github.com/jtesta/ssh-audit) | partial 0.095 overall, 1.0 in scope | partial SSH only | ✗ none | ✗ hardening policies, not regulations | partial local; telemetry not stated | partial Windows executable only; elsewhere needs Python | ✓ MIT; Python | 1 |
| 12 | [CipherIQ CBOM Generator](https://github.com/CipherIQ/cbom-generator) | not benchmarked | partial Linux host certificates, keys, libraries, services; no live TLS or SSH, no source code | ✓ CycloneDX 1.6/1.7 | partial US HR 7535 and NSM-10; no India mapping | partial runs on the host; telemetry not stated | partial native binary that needs system libraries | partial GPL-3.0 or commercial; C | 1 |
| 13 | [Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography) (PQCA) | not run | partial source code only | partial feeds CBOMkit's CycloneDX output | ✗ none stated | partial runs in a self-hosted SonarQube; telemetry not stated | ✗ needs a SonarQube server | ✓ Apache-2.0; Java | 1 |
| 14 | [SSLyze](https://github.com/nabla-c0d3/sslyze) | not benchmarked | partial TLS only | ✗ none | ✗ Mozilla TLS profiles only | partial local; telemetry not stated | partial Windows executable only; elsewhere needs Python | ✓ AGPL-3.0; Python | 1 |
| 15 | [Keyfactor AgileSec](https://www.keyfactor.com/products/cryptographic-discovery-inventory/) | not benchmarked | ✓ file systems, networks, cloud, code | partial imports CycloneDX CBOMs | partial US EO 14412 and M-26-15; no India mapping | partial remote sensors suit air-gapped networks; telemetry not stated | ✗ multi-node platform | ✗ commercial, quote; language not disclosed | 1 |
| 16 | [QuSecure QuProtect Recon](https://www.qusecure.com/recon/) | not benchmarked | partial passive network discovery from a traffic mirror | ✓ CycloneDX CBOM | partial NIST, FIPS, CNSA 2.0; no India mapping | partial on premises, air-gapped or cloud (secondary source); telemetry not stated | not disclosed | ✗ commercial, quote; language not disclosed | 1 |
| 17 | [nmap ssl-enum-ciphers](https://github.com/nmap/nmap) | not benchmarked | partial TLS cipher suites and protocol versions | ✗ none | ✗ none | partial local; telemetry not stated | ✗ needs nmap installed | ✓ nmap licence; Lua inside nmap | 1 |
| 18 | [IBM Quantum Safe](https://www.ibm.com/products/quantum-safe) | not benchmarked | partial IT operations and source code | ✓ CBOMs (IBM case study) | partial policy compliance; India mapping not stated | not disclosed | not stated | ✗ commercial, quote; language not disclosed | 1 |
| 19 | [PQShield PQInsight](https://www.prnewswire.com/news-releases/pqshield-extends-early-access-to-pqinsight-due-to-unprecedented-demand-for-enterprise-post-quantum-cryptographic-resilience-302970961.html) | not benchmarked | partial passive analysis of complex estates | partial signed evidence packs | partial DORA, NIS2, G7 framework; no India mapping | partial passive analysis in disconnected environments; telemetry not stated | not disclosed | ✗ commercial, early access; language not disclosed | 0 |
| 20 | [QNu Labs QShield 2.0](https://www.qnulabs.com/quantum-security-ai-platform/qshield-2-0) | not benchmarked | partial discovery of certificates, keys and algorithms | not disclosed | partial publishes an RBI SETU migration guide; mapping findings to RBI or CERT-In not stated | partial on-premises or air-gapped by design; telemetry not stated | not disclosed | ✗ commercial, licence not disclosed; language not disclosed | 0 |
| 21 | [Entrust Cryptographic Security Platform](https://www.entrust.com/company/newsroom/entrust-expands-cryptographic-security-platform-with-cbom) | not benchmarked | partial keys, secrets, certificates | partial CBOM import and export; format not stated | not disclosed | partial as a service or on premises (secondary source); telemetry not stated | not disclosed | ✗ commercial, quote; language not disclosed | 0 |
| 22 | [Next-Gen Trust Security](https://www.paloaltonetworks.com/) (ex-Venafi) | not benchmarked | partial certificate discovery and lifecycle | not disclosed | not disclosed | not disclosed | ✗ hosted service | ✗ commercial, quote; language not disclosed | 0 |
| 23 | [QuintessenceLabs TSF Sentry](https://www.prnewswire.com/news-releases/quintessencelabs-introduces-tsf-sentry-cryptographic-assessment-and-pqc-readiness-assessment-at-quantum-world-congress-302886644.html) | not benchmarked | partial continuous cryptographic visibility | not disclosed | not disclosed | not disclosed | not disclosed | not disclosed | 0 |

Items marked "secondary source" come from a third-party review dated 8 December 2026, as noted on the comparison.

## How KalPQC differs on each element

### 1. Detection recall

In the lab benchmark KalPQC found 20 of 21 planted weaknesses (0.952 overall recall) with 0 false positives, across TLS, SSH, files and code. Its one miss was a password-protected JKS key store. The next best overall recall was pqready at 0.476, then testssl.sh at 0.381, AC-Scanner at 0.333 and ssh-audit at 0.095. Those tools scored 1.0 or 0.7 within their own area, but overall recall counts the file and code weaknesses they do not scan. CBOMkit with sonar-cryptography has not been run, and the other tools were not benchmarked. See [benchmark.md](benchmark.md).

### 2. Breadth of surfaces

KalPQC scans live TLS and SSH endpoints, certificate and key files and key stores (PEM, PKCS#12, JKS), and source code in one run, with one inventory. Most open tools cover one or two of these: testssl.sh and SSLyze cover TLS, ssh-audit covers SSH, and Sonar Cryptography covers source code. pqready covers TLS, SSH and files but not source code. PQ Crypta, SandboxAQ and Keyfactor also cover a wide range of surfaces, and PQ Crypta, CBOMkit and cdxgen also scan binaries or containers, which KalPQC does not.

### 3. CBOM output

KalPQC writes a CycloneDX 1.6 CBOM on every scan, and a CERT-In CSV that uses the CERT-In Table 9 fields and the RBI Q-SAFE Annex III fields a read-only scan can fill. Many tools write a CycloneDX CBOM, including pqready, cdxgen, CBOMkit, QCI, CipherIQ and PQ Crypta. testssl.sh, SSLyze, ssh-audit and nmap do not write a CBOM. The benchmark records that the other tools in that run do not emit the CERT-In mapping.

### 4. Regulatory mapping

Each KalPQC finding carries references to NIST, RBI, CERT-In, DST and CCA clauses, marked binding, advisory or planning, and `kalpqc regulator-draft --regulator rbi-qsafe` writes a local draft for review. No other tool reviewed says it maps findings to RBI, CERT-In or DST rules. Several map to NIST IR 8547, CNSA 2.0 or US rules, and QNu Labs publishes an RBI SETU migration guide, though it does not say it maps findings to RBI or CERT-In clauses.

### 5. Safety: read-only, offline, no telemetry

KalPQC is read-only: it does not exploit, brute-force or send credentials. It sends no telemetry, and every scan writes `egress-proof.json`, which compares the connections made with the target allowlist. pqready and PQ Crypta also state that they send no telemetry and run offline, and pqready lists its connections per endpoint. For most other tools, telemetry is not stated, and AC-Scanner's discovery step queries public sources.

### 6. Deployment: single binary, no runtime

KalPQC ships as a static binary for Linux x86_64 and aarch64 (musl), with native builds for macOS Intel, Apple silicon and universal, and Windows x86_64. Nothing else needs to be installed, and a container is only an optional wrapper for the strict no-network proof. pqready (Go) and PQ Crypta (Rust) also ship single binaries. cdxgen's standalone executable bundles a JavaScript runtime. SSLyze and ssh-audit ship a Windows executable but need Python elsewhere; CBOMkit and Sonar Cryptography need Java; and the commercial platforms are servers or hosted services.

### 7. Licence, openness and language

KalPQC is Apache-2.0 and written in Rust, so a bank can review the code itself. Most open tools reviewed are free under an open-source licence, but five of the twelve open-source tools are written in Python and need a Python runtime. PQ Crypta is written in Rust but is closed source and runs behind a licence. The commercial suites are quote-only and do not disclose their language.

## Where KalPQC is behind

- **Maturity.** KalPQC is new and its repository is private, while tools such as testssl.sh, ssh-audit and SSLyze have years of use.
- **Code analysis.** KalPQC matches patterns in source code. Sonar Cryptography and CBOMkit parse code properly.
- **Containers, binaries and hosts.** KalPQC does not scan container images, binaries or host library readiness, which CBOMkit, cdxgen, pqc-readiness and PQ Crypta do.
- **Appliances and traffic.** Commercial tools and PQ Crypta reach appliances, HSMs, databases or network traffic.
- **Benchmark gap.** CBOMkit with sonar-cryptography has not been run yet.

## See also

- [Benchmark](benchmark.md)
- [Sample bank report (SAMPLE DATA)](sample-report/README.md)
