# KalPQC

Find your weak crypto today, plan your quantum migration tomorrow.

KalPQC is a defensive verification harness from Kalmantic AI Labs. It helps banks and other regulated enterprises inventory cryptographic assets, find weak points that matter today, and plan a post-quantum migration.

Engineers run the command. CXOs read the HTML report.

It is built like a verification harness: a runner collects evidence, then declarative checks decide whether each control passed or failed. The first modules cover TLS, certificates, SSH, certificate and key files, and crypto usage in code. A small set of read-only hygiene checks covers HTTP headers, exposed admin paths, and DNS email posture.

## What it checks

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

Dates live in `kalpqc/data/deadlines.yaml`, not in code. The CXO summary highlights deadlines in the next 90 days. As verified on 20 December 2026:

- 1 January 2027: Indian certifying authorities stop issuing new RSA-2048 and P-256 digital signature certificates. Existing certificates stay valid until expiry.
- 23 February 2027: Windows removes trust in ECDSA P-256 roots.
- 15 March 2027: Chrome, Edge, Apple, and Firefox stop trusting public chains whose issuing CA or root uses a P-256 key. A P-256 key on the website certificate itself is not what those browser changes block.
- NIST IR 8547 is final (October 2026): RSA, ECDSA, EdDSA, Diffie-Hellman, and MQV are deprecated after 2030 and disallowed after 2035.
- 31 December 2027: DST roadmap foundations for banking and other critical sectors, and the RBI Q-SAFE recommendation for a baseline inventory of critical systems. Both are advisory. The Q-SAFE report is under consultation.
- 31 December 2028 and 31 December 2029: DST high-priority migration and full adoption for those sectors. Advisory.

## Install

```bash
pip install .
kalpqc --help
```

A container image is in the `Dockerfile`. A single binary can be built with PyInstaller:

```bash
pip install pyinstaller
pyinstaller --onefile --name kalpqc kalpqc/__main__.py
```

The scan host needs Python 3.10 or later. `openssl` on the PATH lets KalPQC read the full certificate chain. Post-quantum group detection does not need OpenSSL 3.5; KalPQC sends its own TLS ClientHello.

## Run

Scan only systems you are authorized to test. KalPQC is read-only. It does not exploit, brute-force, or send credentials. It makes no telemetry or update calls.

```bash
kalpqc scan www.example.com --profile bank-baseline --out kalpqc-out
kalpqc scan --targets-file examples/targets.csv --profile tls-hygiene
kalpqc scan --path ./certs --path ./src --no-dns
kalpqc checks
kalpqc profiles
```

`examples/kalpqc.yaml` records the same settings for operators who keep a run sheet. The command line is the interface that executes a scan.

Profiles:

- `bank-baseline` — weak-today crypto, quantum risk, deadlines, and hygiene
- `tls-hygiene` — TLS certificates, protocols, ciphers, and HSTS
- `pqc-readiness` — quantum risk, deadlines, and the crypto inventory
- `rbi-qsafe` — inventory, deprecated algorithms and protocols, certificate renewal, post-quantum key exchange, and crypto-agility. The HTML report opens with a one-page board summary.

Outputs in the `--out` directory:

- `report.html` — executive summary, deadlines, controls verified versus failed, migration plan
- `report.json` — full machine-readable result
- `cbom.json` — CycloneDX 1.6 cryptographic bill of materials
- `cbom-certin.csv` — CERT-In Table 9 fields and the RBI Q-SAFE Annex III fields the scan can fill
- `findings.jsonl` and `findings.syslog` — SIEM-friendly events
- `findings.sarif` — SARIF 2.1.0

Run history is stored locally in `kalpqc-history.db`.

```bash
kalpqc scan --targets-file examples/targets.txt --baseline latest
```

The second run records what improved or regressed. If a new critical finding appears, the command exits with status 2.

## Offline check packs

```bash
kalpqc packs checksum ./my-pack
kalpqc packs verify ./my-pack
kalpqc packs import ./my-pack --dest ./kalpqc-packs
kalpqc scan example.com --packs-dir ./kalpqc-packs
```

Version 1 verifies a SHA-256 checksum file. That is an integrity check, not a public-key signature.

## Regulatory mappings

Each finding carries references from `kalpqc/data/mappings.yaml`: framework, clause, title, URL, and whether the clause is binding, advisory, or a NIST planning schedule. The HTML report shows those references on each failed control and groups them under NIST, RBI, CERT-In, DST, and CCA. The same references are in `report.json`, `findings.jsonl`, SARIF rule properties, and syslog lines.

A check with no clause in that file has an explicit unmapped note. `kalpqc checks` still lists the control. The mapping file is data. Update it when a direction or guideline changes.

## For banks

Use profile `rbi-qsafe` for a review aimed at the RBI Q-SAFE recommendations and the 2026 bank directions on strong, current cryptography and certificate renewal.

```bash
kalpqc scan --targets-file cmdb.csv --profile rbi-qsafe --out kalpqc-out
```

The board summary at the top of `report.html` states the readiness score, how many systems still use older public-key protection, how many certificates expire soon, how many items fall short of the directions' strong and not-deprecated clauses, and the next 90-day actions. It avoids protocol jargon. The detailed tables stay below for engineers.

`cbom-certin.csv` is the inventory extract for CERT-In Table 9 and the Q-SAFE Annex III fields. Blank columns are fields the scan cannot see, such as business criticality and the accountable owner. Field sources are in [docs/cbom.md](docs/cbom.md).

The Q-SAFE committee report of 9 December 2026 is under consultation. KalPQC treats its recommendations as advisory. The Commercial Banks cyber and digital-payment directions cited in the mapping file are binding.

## How this sits next to other tools

testssl.sh and SSLyze go deeper on TLS protocol testing. CBOMkit inventories cryptography in source code and container filesystems. KalPQC is the bank-facing harness around those jobs: one authorized target list, separate scores for weak-today and quantum risk, dated deadline checks, a CXO report, CBOM export, local history, and SIEM output. It can sit beside those tools.

## Safety and deployment

Read [docs/deploying-regulated-enterprise.md](docs/deploying-regulated-enterprise.md) before a production scan. To add a check, read [docs/writing-checks.md](docs/writing-checks.md).

A sample report from public endpoints is in [samples/demo/report.html](samples/demo/report.html).

## License

Apache-2.0. See [LICENSE](LICENSE).
