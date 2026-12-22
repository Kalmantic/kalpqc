# Developer workflows

Recipes for the things engineers do with KalPQC, a Post-Quantum Cryptography (PQC) readiness scanner. Every command here was run. Lines that name a lab host or a lab path are marked; replace them with your own. The behaviours were checked against KalPQC 0.4.6 on 22 December 2026.

Scan only systems you are authorized to test.

- [First result in two minutes](#first-result-in-two-minutes)
- [Check one listener](#check-one-listener)
- [Check a proxy fleet](#check-a-proxy-fleet)
- [Gate a pull request](#gate-a-pull-request)
- [Watch certificates and listeners](#watch-certificates-and-listeners)
- [Fix, rescan, and prove it](#fix-rescan-and-prove-it)
- [Give the findings to a coding agent](#give-the-findings-to-a-coding-agent)
- [Inventory the cryptography of a service](#inventory-the-cryptography-of-a-service)
- [Answer a question about the estate](#answer-a-question-about-the-estate)
- [Prove that a scan made no connection](#prove-that-a-scan-made-no-connection)

Background is in [how-it-works.md](how-it-works.md). File formats are in [outputs-and-automation.md](outputs-and-automation.md).

## First result in two minutes

No configuration, no database, and no network are needed. Build once, then scan the sample set that ships with the repository.

```bash
cargo build --release -p kalpqc
./target/release/kalpqc scan --path samples/local --profile bank-baseline --no-dns --no-monitor --out kalpqc-out
```

```text
monitoring off
history commit: skipped
readiness 42  verified 23  failed 44
report: kalpqc-out/report.html
```

That is the whole loop: one command, one output directory, one line of summary. The sample set holds short RSA keys, a SHA-1 certificate, and source that names weak algorithms. `kalpqc-out/findings.json` lists what was wrong, where, and the fix hint. Open `kalpqc-out/report.html` for the same thing as a report.

On an Apple-silicon laptop this scan takes about 0.08 seconds. It opens no connection.

## Check one listener

Before or after a TLS change, point the scan at the name a client uses.

```bash
./target/release/kalpqc scan www.example.com --profile tls-hygiene --no-dns --no-monitor --out kalpqc-out
jq -r '.findings[] | "\(.severity)\t\(.check_id)\t\(.fix_hint)"' kalpqc-out/findings.json
```

`tls-hygiene` is the profile for "is this listener sound today". It leaves out the hygiene paths and the agility checks. For a proxy, scan every hostname it serves. See [reverse-proxies.md](reverse-proxies.md).

## Check a proxy fleet

Write the listeners into a CSV. The `kind` column is needed only where a port breaks the default rule: port 22 is SSH, port 80 is plain HTTP, and every other port is TLS with HTTP.

```csv
host,ports,kind,label
www.example.com,443,tls,public site
www.example.com,80,http,redirect
www.example.com,8080,http,intranet redirect
api.example.com,443,tls,public api
git.example.com,22,ssh,git shell
```

```bash
./target/release/kalpqc scan --targets-file targets.csv --no-dns --no-monitor --out kalpqc-out
```

One scan, one `report.json`, every listener as a separate asset. The commands in [Answer a question about the estate](#answer-a-question-about-the-estate) then work across the whole file.

KalPQC does not expand a CIDR range. List each host.

## Gate a pull request

A pipeline can ask either of two questions.

**"Does this tree hold anything at or above a severity?"** needs one scan and `--fail-on`:

```bash
./target/release/kalpqc scan --path . --no-dns --no-monitor --fail-on high --sarif --out kalpqc-out
echo "exit code $?"
```

| Exit code | Meaning |
| --- | --- |
| 0 | no failed finding at or above the level named. |
| 2 | at least one. The line `fail-on high: 3 finding(s) at or above high` says how many. |

`info` never fails a run, so the inventory row that always fails with `--no-monitor` does not count. `--fail-on info` is refused.

**"Did this change add weak cryptography?"** needs a baseline:

```bash
# On the main branch, once:
./target/release/kalpqc scan --path . --no-dns --no-monitor --out kalpqc-baseline

# On the pull request:
./target/release/kalpqc scan --path . --no-dns --no-monitor \
  --baseline kalpqc-baseline/report.json --out kalpqc-out
echo "exit code $?"
```

| Exit code | Meaning |
| --- | --- |
| 0 | no new critical finding. |
| 2 | a new critical finding. The pull request added a world-readable private key or a short RSA key. |

Three things make a baseline work in CI:

- **Use the same checkout path.** Asset ids contain the absolute path. A baseline made at one path and a run at another do not match.
- **Turn monitoring off.** `--no-monitor` keeps the run from writing `.kalpqc/history.db` and a rescan schedule into the working directory.
- **Filter `info` rows.** `HISTORY-DIFF` always fails with monitoring off. It is `info` severity.

`diff.md` in the output directory lists the change in plain text. From a run that added `RSA.generate(1024)` to a Python file:

```text
monitoring: 2 new weak crypto, 0 fixed, 0 certificates nearing expiry, 0 newly hit by a deadline

## new_weak_crypto

- {"asset_id":"code:/src/rsa.py:2:RSA-1024","asset_name":"/src/rsa.py:2","category":"weak-today","check_id":"KQ-CODE-001","plain":"Source or config mentions a broken algorithm such as MD5, SHA-1, RC4, or legacy TLS.","severity":"high"}
- {"asset_id":"code:/src/rsa.py:2:RSA-1024","asset_name":"/src/rsa.py:2","category":"quantum-risk","check_id":"KQ-CODE-002","plain":"Source or config uses RSA or ECDSA, which will need a post-quantum migration plan.","severity":"medium"}
```

A new `high` finding does not change the exit code of a baseline scan. It is in `diff.md` under "new weak crypto". To fail on it too, add `--fail-on` to the same command, or read `diff.json`.

### A check that is noise on your estate

Leave it out by id. It is reported as skipped, which keeps it out of the score and out of `findings.json`, and a diff lists it as skipped, never as fixed:

```bash
./target/release/kalpqc scan --path . --no-dns --no-monitor \
  --skip-check KQ-AGI-001 --skip-check KQ-TLS-008 --out kalpqc-out
```

An unknown id stops the scan with `unknown check KQ-FILE-999; run \`kalpqc checks\` for the ids`. A monitored scan remembers the list for its rescans.

### A listener with a private certificate authority

`KQ-TLS-008` fails for every chain that does not end in a public root. For an internal CA, pass its certificate, and the check judges the chain you meant:

```bash
./target/release/kalpqc scan intranet.example.com --ca internal-ca.pem --no-dns --no-monitor --out kalpqc-out
jq -r '.assets[] | select(.kind=="tls") | .facts["tls.trust_store"]' kalpqc-out/report.json
```

```text
public+bundle
```

### SARIF for a code-scanning viewer

`--sarif` writes `findings.sarif` beside the other outputs. It is a SARIF 2.1.0 log file with one rule per check and one result per failed finding. A source line is located by a path relative to the directory the scan ran from, so the file is the same across checkouts. Every result carries `partialFingerprints`, `check_id` and `asset_id` joined, which a viewer uses to match it across runs. The schema is the OASIS one, and the test suite validates a fresh file against it offline.

### A minimal workflow

```yaml
name: crypto-scan
on: [pull_request, push]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo build --release -p kalpqc
      - run: ./target/release/kalpqc scan --path . --no-dns --no-monitor --fail-on high --sarif --out kalpqc-out
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: kalpqc-report
          path: kalpqc-out
```

A directory walk skips `.git`, `node_modules`, `target`, `dist`, `build`, and `samples`. It reads source files, configuration files, a `Caddyfile`, the files in a `sites-enabled` or `sites-available` directory, `.sql`, `.tf`, `.ps1`, and `.sh` files, and it follows a symbolic link to a file. Narrow the scan with `--path src --path deploy` if the repository holds generated files or documentation that name algorithms, because the config scan is a text search and reports a sentence that names one.

## Watch certificates and listeners

Monitoring is on by default. A monitored scan records the targets and a schedule in `.kalpqc/history.db` under the current directory.

```bash
./target/release/kalpqc scan --targets-file targets.csv --no-dns --out kalpqc-out
./target/release/kalpqc monitor --force     # rescan now
./target/release/kalpqc monitor --watch     # rescan on the saved interval, by default 24 hours
```

A rescan rewrites the reports and the CBOM, writes `diff.md`, and appends one line to `alerts.jsonl`:

```json
{"local_only":true,"message":"monitoring: 2 new weak crypto, 0 fixed, 0 certificates nearing expiry, 1 newly hit by a deadline"}
```

Two dates matter for a certificate: 30 days and 60 days. At 30 days `KQ-TLS-007` fails. At 60 days `KQ-TLS-015` fails and the diff lists the certificate under "certs nearing expiry". Run the schedule with an interval that leaves time to act. `--config` sets it:

```yaml
monitoring:
  enabled: true
  interval_hours: 6
  data_dir: .kalpqc
```

Only the `monitoring:` block is read from this file.

## Fix, rescan, and prove it

The same loop works for a listener and for source code.

1. Scan and keep the report: `kalpqc scan ... --out before`.
2. Change the configuration or the code.
3. Scan again with `--baseline before/report.json`.
4. Read `diff.md`. The "fixed" section lists every check that failed before and passes now.

Measured on a lab nginx listener with a legacy policy: the first scan failed 12 checks. After the `server` block was replaced and nginx reloaded, the rescan reported `8 fixed` and readiness moved from 60 to 90.

## Give the findings to a coding agent

`findings.json` is written for this. Every row has a stable `check_id`, the file and line, and a `fix_hint`. The repository ships a skill for coding agents at `agents/kalpqc/SKILL.md` and a worked example in `examples/agent-fix/`: scan `bench/code`, apply the hints, rescan, confirm the findings are gone.

For an agent that speaks MCP, start the server on standard input and output:

```bash
./target/release/kalpqc mcp
```

Messages are newline-delimited JSON-RPC. The tools are `scan_code`, `scan_files`, `read_report`, `explain_finding`, and `scan_network`.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"explain_finding","arguments":{"check_id":"KQ-TLS-013"}}}
```

```json
{"check_id":"KQ-TLS-013","fix_hint":"Enable X25519MLKEM768 or another ML-KEM hybrid group on TLS 1.3.", ...}
```

`scan_network` is refused unless an `allowlist` is passed. The server opens no port and makes no call of its own. It is off unless `kalpqc mcp` is run. Read [AGENTS.md](../AGENTS.md) before you point an agent at it.

## Inventory the cryptography of a service

Every scan writes a CycloneDX 1.6 cryptographic bill of materials.

```bash
./target/release/kalpqc scan --path deploy --path src --path certs --no-dns --no-monitor --out kalpqc-out
jq -c '.components[] | {type: .cryptoProperties.assetType, name: .name}' kalpqc-out/cbom.json
```

One component per certificate, TLS or SSH protocol, stored private key, and algorithm named in source. Attach `cbom.json` to the release. `cbom-certin.csv` holds the same inventory in the columns of the CERT-In CBOM guideline. Details are in [docs/cbom.md](../docs/cbom.md).

## Answer a question about the estate

`report.json` keeps every fact the collectors gathered. `jq` turns them into answers.

```bash
# Which listeners still accept TLS 1.0 or TLS 1.1?
jq -r '.assets[] | select(.kind=="tls")
  | select(any(.facts["tls.versions"][]; . == "TLSv1" or . == "TLSv1.1")) | .name' kalpqc-out/report.json

# Which reachable listeners have no hybrid key-exchange group?
jq -r '.assets[] | select(.kind=="tls")
  | select(.facts["tls.reachable"]==true and .facts["tls.pq_hybrid"]==false) | .name' kalpqc-out/report.json

# Which certificates expire first?
jq -r '.assets[] | select(.kind=="tls" and .facts["cert.days_remaining"]!=null)
  | "\(.facts["cert.days_remaining"])\t\(.name)"' kalpqc-out/report.json | sort -n

# How many failed findings per check?
jq -r '.findings | group_by(.check_id)[] | "\(.[0].check_id)\t\(length)"' kalpqc-out/findings.json

# Did anything fail to read?
jq -c '.scan_errors' kalpqc-out/report.json
```

Run against the sixteen lab listeners of the proxy lab, the first query returned one nginx and one HAProxy listener, and the second returned one nginx, one Caddy, and two Envoy listeners.

## Prove that a scan made no connection

Every scan writes `egress-proof.json`. For a file and code scan it records no connection:

```json
{
  "allowed_ips": [],
  "allowlist": [],
  "connections": [],
  "pcap": null,
  "run_id": "...",
  "sandbox": false,
  "telemetry": false,
  "unexpected": 0
}
```

On Linux, `--sandbox` runs the file scan a second time inside a container with `--network none` and writes a proof for that run as well. It needs Docker.

```bash
./target/release/kalpqc scan --path ./src --sandbox --out kalpqc-out
```

On macOS and Windows the command stops with a message that says it is Linux only. The normal scan still writes its proof. `cargo test` fails if a file and code scan opens a socket.
