# Deploying KalPQC in a regulated enterprise

KalPQC is meant to run inside the bank, on a jump host, with no dependency on an outside KalPQC service.

## What the tool does on the network

- It connects only to the hosts and ports in the target list, plus DNS lookups for those domain names when DNS checks are enabled.
- TLS probes are handshakes and ClientHello messages. SSH probes read the banner and algorithm list, then disconnect. HTTP probes are GET requests. DNS probes read SPF, DKIM selectors, DMARC, CAA, and DNSSEC records.
- It does not exploit vulnerabilities, guess passwords, or submit credentials.
- It does not check for updates, send telemetry, or upload results.

Use `--no-dns` if the jump host must not resolve names. Use `--path` for offline file and code inventory.

## Jump host per network zone

1. Place one scan host in each network zone that can reach the assets in that zone.
2. Give the scan host read access only. Do not give it application credentials.
3. Feed targets from a CMDB export: a CSV with `host`, `ports`, `kind`, and `label`, or a plain list.
4. Pass an explicit target list. KalPQC does not expand a CIDR range.
5. Store `.kalpqc/history.db` and the report directory on that jump host or on an internal share. A monitored scan upgrades a 0.4.0, 0.4.1, 0.4.2, 0.4.4, or 0.4.5 history database in place after writing `history.db.bak-<old-version>-<timestamp>` next to it. Keep that backup until the new release has completed a rescan. To return to the previous release, stop KalPQC and copy the backup over `history.db`. `--baseline latest` does not perform the upgrade.

## Change approval

A scan is read-only, but it still creates connections and log entries. Record the approval, the target list, the profile, and the time window. Tell the operations team before scanning production listeners. Start with `tls-hygiene` or a short host list, then run `bank-baseline`.

## Repeated runs

```bash
kalpqc scan --targets-file cmdb.csv --profile bank-baseline --baseline latest --out /var/lib/kalpqc/latest
kalpqc monitor --history /var/lib/kalpqc/history.db --force
```

`--baseline latest` needs a stored run. With no history it exits non-zero and reports initialisation. It opens history read-only and does not create or migrate the database. An explicit baseline file is parsed and validated before history is opened. An invalid file exits non-zero, leaves `history.db` unchanged, and creates no backup. Exit status 2 means a new critical finding appeared since the baseline. Keep `findings.json` for the SIEM and the HTML report for the control owners and the CXO summary. Monitoring is on by default. `kalpqc monitor` rescans when the configured interval is due, writes the local diff, and rewrites the living CBOM. The run and the schedule are saved together. If that save fails, the exported reports say history was not recorded. Each run stores a terminal export status and alert status. A status write that fails or updates no row exits non-zero. The egress proof is written even when an export fails, and a rewrite keeps the connections recorded earlier in the run. If the saved output directory cannot be recreated, reports go to `kalpqc-fallback-<run-id>` beside the history database when possible, and the proof is written beside the history database as `egress-proof-<run-id>.json`. A relative schedule path is resolved against the stored original scan directory. If that directory is unknown, the rescan stops and does not open a same-named file in the current directory. A failed rescan replaces the previous egress proof so the old proof is not shown as the current run. Alerts stay on the jump host unless the bank sets a local webhook. A webhook failure is stored as `failed` with the HTTP or connection reason.

## Air gap

Copy the static binary or the distroless image. Deadline dates are in `data/deadlines.yaml`; update that file through the normal change process when a regulator or browser vendor changes a date.

## Authorization

Scan only systems the organization owns or is contracted to assess. The command prints that notice on every scan.
