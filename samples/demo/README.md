# Sample scan

This directory holds a kalqscan run against public endpoints, including several badssl.com hosts.

The scan used profile `bank-baseline` and `--no-dns`. DNS posture checks are part of the product, but the environment that generated this sample did not return TXT, CAA, or DNSSEC answers, so DNS was left out rather than recorded as false failures.

Targets are listed in `examples/targets.txt`. Scan only systems you are authorized to test.

This run scored overall readiness 72, weak-today 74, and quantum risk 24. It verified 116 controls and failed 72. Notable results: `expired.badssl.com` presented an expired certificate; `self-signed.badssl.com` and `wrong.host.badssl.com` failed trust or name checks; `rc4.badssl.com` selected RC4-SHA; `tls-v1-0.badssl.com:1010` accepted only TLS 1.0; `github.com` did not accept X25519MLKEM768 and still offered the `ssh-rsa` host key; `cloudflare.com` and `github.com` chains include a P-256 CA key, which the 15 March 2027 browser deadline flags. `www.google.com` and `cloudflare.com` accepted X25519MLKEM768. From this scan vantage, Google and Cloudflare also completed TLS 1.0 and TLS 1.1 handshakes.

Open `report.html` for the executive summary. `report.json`, `cbom.json`, `findings.jsonl`, `findings.syslog`, and `findings.sarif` are the machine-readable outputs.
