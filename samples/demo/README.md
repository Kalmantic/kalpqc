# Sample scan

This directory holds a KalPQC run against public endpoints, including several badssl.com hosts.

The scan used profile `rbi-qsafe` and `--no-dns`. DNS posture checks are part of the product, but this profile leaves DNS out, and the environment that generated earlier samples did not return TXT, CAA, or DNSSEC answers.

Targets are listed in `examples/targets.txt`. Scan only systems you are authorized to test.

This run scored overall readiness 68, weak-today 74, and quantum risk 24. It verified 123 controls and failed 80. The board summary counts 8 systems still using older protection, 3 certificates expiring soon, and 22 items below the bank directions for strong protection.

Notable results: `expired.badssl.com` presented an expired certificate; `self-signed.badssl.com` and `wrong.host.badssl.com` failed trust or name checks; `rc4.badssl.com` selected RC4-SHA; `tls-v1-0.badssl.com:1010` accepted only TLS 1.0; `github.com` did not accept X25519MLKEM768; `cloudflare.com` and `github.com` chains include a P-256 CA key, which the 15 March 2027 browser deadline flags. `www.google.com` and `cloudflare.com` accepted X25519MLKEM768.

Open `report.html` for the board summary, regulatory coverage, and agility section. `report.json`, `cbom.json`, `cbom-certin.csv`, `findings.jsonl`, `findings.syslog`, and `findings.sarif` are the machine-readable outputs.
