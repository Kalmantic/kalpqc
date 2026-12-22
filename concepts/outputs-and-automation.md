# Outputs and automation

What a KalPQC scan writes, the shape of each file, and how to consume it. KalPQC is a Post-Quantum Cryptography (PQC) readiness scanner, and these files are how its findings reach pipelines and inventories. Checked against KalPQC 0.4.5 on 22 December 2026.

## Files

Everything a scan produces goes into the `--out` directory.

| File | Written | Content |
| --- | --- | --- |
| `report.html` | always | the summary for executives and control owners: readiness, deadlines, failed controls, regulatory coverage, agility |
| `report.json` | always | the full result: every asset with its facts, every check result, scores, deadlines, `scan_errors` |
| `findings.json` | always | the failed results only, in the versioned findings schema |
| `cbom.json` | always | a CycloneDX 1.6 cryptographic bill of materials |
| `cbom-certin.csv` | always | the same inventory, one row per asset, in CERT-In Table 9 columns |
| `egress-proof.json` | always | every connection the scan opened, compared with the allowlist |
| `diff.json`, `diff.md` | with a baseline, or with monitoring on | the change against the previous run |
| `alerts.jsonl` | with a baseline, or with monitoring on | one line per comparison |
| `scan-<run-id>.pcap` | on Linux when `tcpdump` can run | a packet capture of the scan |

Two other commands add files:

| Command | File |
| --- | --- |
| `kalpqc regulator-draft --regulator rbi-qsafe` | `rbi-qsafe-draft.md`, `rbi-qsafe-draft.html` |
| `kalpqc report --format pdf-data` | `pdf-data.json` |

Monitoring keeps its history outside the output directory, in `.kalpqc/history.db` under the current directory unless `--history` or `monitoring.data_dir` says otherwise.

Every file of one run carries the same `run_id`.

## findings.json

The integration format. It holds only results with status `failed`. Its schema is [schema/findings.schema.json](../schema/findings.schema.json), currently version `1.1.0`. `check_id` values are stable, so automation can key on them.

```json
{
  "schema_version": "1.1.0",
  "tool": "kalpqc",
  "tool_version": "0.4.5",
  "profile": "bank-baseline",
  "sites": [],
  "run_id": "21ff1c3d6176",
  "findings": [
    {
      "check_id": "KQ-FILE-001",
      "title": "Private key file is encrypted or not world-readable",
      "severity": "critical",
      "status": "failed",
      "category": "weak-today",
      "asset": "samples/local/certs/rsa1024.key",
      "reason": "A private key is stored unencrypted and can be read by other users on the machine. Observed: See the check condition and the asset facts.",
      "fix_hint": "Encrypt the key, restrict file permissions, and move it into a managed key store.",
      "references": [
        {
          "framework": "RBI",
          "source": "rbi_cb_dpsc_2026",
          "clause": "Card/HSM key-management clauses (secure key management for HSMs incl. LMKs)",
          "title": "RBI (Commercial Banks - Digital Payment Security Controls) Directions, 2026",
          "url": "https://rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=13642",
          "status": "binding",
          "strength": "supporting"
        }
      ],
      "site": null,
      "location_source": "none",
      "confidence": "unknown"
    }
  ]
}
```

| Field | Use |
| --- | --- |
| `check_id` | the key. Stable across releases. |
| `severity` | `critical`, `high`, `medium`, `low`, or `info` |
| `category` | `weak-today`, `quantum-risk`, `deadline`, `hygiene`, or `agility` |
| `asset` | host and port, or path and line |
| `reason` | the check's sentence, then the observed fact value |
| `fix_hint` | the remediation for the check |
| `references[]` | the regulatory mapping from `data/mappings.yaml`, with `status` of `binding`, `advisory`, or `planning` |
| `site`, `location_source`, `confidence` | physical location, when a `sites.yaml` catalogue is given |

Useful filters:

```bash
# Only what needs action this week.
jq -r '.findings[] | select(.severity == "critical" or .severity == "high") | "\(.check_id)\t\(.asset)"' kalpqc-out/findings.json

# Count per check.
jq -r '.findings | group_by(.check_id)[] | "\(.[0].check_id)\t\(length)"' kalpqc-out/findings.json

# Everything known about one check id.
jq -r '.findings[] | select(.check_id == "KQ-TLS-013") | "\(.asset)\t\(.fix_hint)"' kalpqc-out/findings.json

# Fail a pipeline on critical or high.
jq -e '[.findings[] | select(.severity == "critical" or .severity == "high")] | length == 0' kalpqc-out/findings.json
```

`HISTORY-DIFF` appears at `info` severity in every scan made with `--no-monitor`. Filter it out where it is noise.

## report.json

The record behind everything else. Top-level keys:

| Key | Content |
| --- | --- |
| `tool`, `tool_version`, `profile`, `profile_title`, `run_id`, `generated_at`, `scan_cwd` | what ran, how, and where from |
| `assets` | every asset with its `facts` |
| `results` | one row per check per asset, all three statuses |
| `scores` | `readiness`, `weak_today`, `quantum_risk`, `verified`, `failed`, `skipped`, `empty` |
| `deadlines_soon`, `deadlines_overdue`, `planning_milestones`, `deadline_notes`, `deadline_verified_on` | the dated items from `data/deadlines.yaml` and the assets each one hits |
| `executive` | the counts and sentences the HTML summary opens with |
| `regulatory_coverage` | failed and verified results grouped by framework |
| `agility` | the count of failed agility checks |
| `sites` | the site catalogue, when one was given |
| `scan_errors` | files that could not be read during a walk |

A row in `results`:

```json
{
  "check_id": "KQ-TLS-002",
  "title": "TLS 1.0 is not accepted",
  "severity": "high",
  "category": "weak-today",
  "status": "failed",
  "asset_id": "tls:www.example.com:443",
  "asset_name": "www.example.com:443",
  "reason": "The server still accepts TLS 1.0, which is obsolete and unsafe for banking traffic. Observed: tls.versions=[\"TLSv1\",\"TLSv1.2\"]",
  "remediation": "Disable TLS 1.0. Serve TLS 1.2 and TLS 1.3 only.",
  "plain": "The server still accepts TLS 1.0, which is obsolete and unsafe for banking traffic.",
  "standards": ["NIST SP 800-52 Rev. 2", "PCI DSS 4.0"],
  "deadline_date": null,
  "references": [],
  "mapping_note": "",
  "fingerprint": "KQ-TLS-002|tls:www.example.com:443"
}
```

`fingerprint` is `check_id` and `asset_id` joined. It is the unit a diff compares.

An asset:

```json
{
  "asset_id": "tls:www.example.com:443",
  "kind": "tls",
  "name": "www.example.com:443",
  "facts": {
    "tls.versions": ["TLSv1", "TLSv1.2"],
    "tls.groups": [],
    "tls.pq_hybrid": false,
    "cert.key_type": "RSA",
    "cert.key_bits": 2048,
    "cert.days_remaining": 74
  },
  "evidence": {},
  "error": null,
  "site": null,
  "location_source": "none",
  "confidence": "unknown"
}
```

The fact names are the same ones checks are written against. The full list is in [extending-kalpqc.md](extending-kalpqc.md#fact-reference).

## cbom.json

A CycloneDX 1.6 document. One component per cryptographic asset the scan observed:

| `bom-ref` prefix | Component | From |
| --- | --- | --- |
| `cert:` | `assetType: certificate` | a TLS chain or a certificate file |
| `proto:` | `assetType: protocol` | a reachable TLS or SSH endpoint |
| `key:` | `assetType: related-crypto-material` | a stored private key |
| `alg:` | `assetType: algorithm` | a line of source or config |

Each component carries the site properties as `properties` when a site catalogue is used. CI in this repository validates a fresh export against the official CycloneDX 1.6 JSON schema. Column-level detail for the CSV is in [docs/cbom.md](../docs/cbom.md).

A live listener yields two components, one certificate and one protocol. A source-code hit yields one algorithm component with the label the text scan gave it, so a false positive in the config scan is a false row in the CBOM. See [reverse-proxies.md](reverse-proxies.md#the-config-scan).

## egress-proof.json

```json
{
  "allowlist": ["www.example.com"],
  "allowed_ips": ["203.0.113.10"],
  "connections": [
    { "ip": "203.0.113.10", "port": 443, "allowed": true }
  ],
  "unexpected": 0,
  "pcap": null,
  "run_id": "918c7dc0e939",
  "sandbox": false,
  "telemetry": false
}
```

| Field | Meaning |
| --- | --- |
| `allowlist`, `allowed_ips` | the targets, and the addresses they resolved to |
| `connections` | one row per TCP connection the process opened |
| `unexpected` | connections to an address outside `allowed_ips`. A value above 0 is also printed to stderr. |
| `pcap` | `null` when capture ran, or a sentence saying why it did not |
| `telemetry` | always `false` |

A file and code scan has empty lists. A network scan lists about 25 to 30 connections per HTTPS listener.

## diff.json

Seven lists, defined in [how-it-works.md](how-it-works.md#diffs), plus `run_id`. Each item carries `check_id`, `asset_id`, `asset_name`, `severity`, `category`, and `plain`. `diff.md` renders the same lists for reading.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | the scan ran |
| 1 | the scan failed |
| 2 | a new critical finding against a baseline |

Only exit code 2 says anything about findings. A pipeline that should fail on findings needs either a baseline or a threshold on `findings.json`. Recipes are in [developer-workflows.md](developer-workflows.md).

## Use KalPQC as a Rust library

The scanner is also a library crate. `run_scan` returns the same `report.json` value the CLI writes, and the exporters are functions over it.

```toml
[dependencies]
kalpqc = { path = "crates/kalpqc" }
serde_json = "1"
```

```rust
use kalpqc::engine::{run_scan, ScanOptions};

fn main() {
    let path = std::env::args().nth(1).expect("usage: libcheck <path>");
    let options = ScanOptions {
        profile: "bank-baseline".into(),
        paths: vec![path],
        timeout: 4.0,
        dns: false,
        sites: None,
        geoip: None,
        history_recorded: false,
        today: None,
        path_spellings: Vec::new(),
        path_map: Vec::new(),
    };
    let report = run_scan(&[], &options).expect("scan");
    for finding in kalpqc::export::findings(&report)["findings"].as_array().unwrap() {
        println!("{} {} {}", finding["severity"], finding["check_id"], finding["asset"]);
    }
}
```

`history_recorded` sets the `HISTORY-DIFF` result. It does not write history. `today` fixes the date used for deadline checks, which makes tests repeatable. Network targets are built with `kalpqc::targets::parse_token`, the same parser the CLI uses.

## Formats that are not produced

The 0.4.x binary writes no SARIF, JSONL, or syslog output. `samples/demo/` contains `findings.sarif`, `findings.jsonl`, and `findings.syslog` from an earlier implementation. For a system that needs one of those formats, convert `findings.json`. Its stable `check_id` is the right key for a SARIF rule id.
