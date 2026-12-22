# KalPQC concepts

Long-form explanations of KalPQC, a Post-Quantum Cryptography (PQC) readiness scanner, for engineers who run it, wire it into automation, or extend it. The main [README](../README.md) is the summary. This folder is the detail.

Everything here was checked on 22 December 2026 by running the commands against a local lab with real nginx, HAProxy, Caddy, and Envoy containers: the file and configuration behaviour against the 0.4.5 binary, and the proxy listener tables against 0.4.5. Pages name the versions they were checked against. When you upgrade, re-run the commands.

## Read in this order

| Page | Read it when |
| --- | --- |
| [how-it-works.md](how-it-works.md) | You want to predict what a scan will report. Targets, profiles, checks, scores, exit codes, what the scan does on the wire, and the known limits of this release. |
| [developer-workflows.md](developer-workflows.md) | You want a recipe: first scan, CI gate, certificate watch, fix and verify, coding agents, inventory, fleet queries. |
| [outputs-and-automation.md](outputs-and-automation.md) | You are consuming a scan. Every output file, the `findings.json` and `report.json` shapes, the CBOM, `egress-proof.json`, and the Rust library. |
| [extending-kalpqc.md](extending-kalpqc.md) | You are adding a check, a profile, a deadline, or a mapping, or writing one against the fact reference. |

## Reverse proxies and load balancers

The proxy that terminates TLS is the asset your clients see. These pages explain how to scan it, what each finding means for that proxy's configuration, and how hybrid key exchange behaves on it.

| Page | Checked against |
| --- | --- |
| [reverse-proxies.md](reverse-proxies.md): the shared method, addressing, client certificates, the config scan | all four |
| [proxies/nginx.md](proxies/nginx.md) | 1.30.9, 1.31.11, OpenSSL 3.5.10 |
| [proxies/haproxy.md](proxies/haproxy.md) | 3.5.1, 3.4.10, OpenSSL 3.5.10 |
| [proxies/caddy.md](proxies/caddy.md) | 2.11.9, Go 1.24.4 |
| [proxies/envoy.md](proxies/envoy.md) | 1.36.13, BoringSSL |

One result from that lab is worth knowing before you read the rest. Whether a listener offers the hybrid group `X25519MLKEM768` is a property of the TLS library in the proxy's image, not of a line in its configuration. nginx and HAProxy on OpenSSL 3.5 and Caddy on Go 1.24 offered it with no setting. Envoy 1.36.13 offered it only when `ecdh_curves` named it. Scan the listener after every image upgrade.

## Also in this repository

| Document | Content |
| --- | --- |
| [AGENTS.md](../AGENTS.md) | The rules for coding agents, and the build, test, and run commands |
| [docs/writing-checks.md](../docs/writing-checks.md) | The fields and conditions of a check |
| [docs/deploying-regulated-enterprise.md](../docs/deploying-regulated-enterprise.md) | Jump hosts, change approval, air gap, authorization |
| [docs/cbom.md](../docs/cbom.md) | Column-level detail of the CBOM and the CERT-In CSV |
| [docs/benchmark.md](../docs/benchmark.md) and [bench/RESULTS.md](../bench/RESULTS.md) | How the benchmark is run and what it measured |
| [docs/comparison.md](../docs/comparison.md) | The ranked comparison with 22 other tools |
| [docs/sample-report](../docs/sample-report/README.md) | The sample bank report (sample data) |
| [CHANGELOG.md](../CHANGELOG.md) | What changed in each release |

## A rule that runs through all of it

KalPQC is read-only. It does not exploit, brute-force, guess passwords, or send credentials. It adds no telemetry. Scan only systems you are authorized to test.
