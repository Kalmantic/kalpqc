# Local samples

These files are the offline parity set. They include short RSA keys, a SHA-1 certificate, and source that names weak algorithms. Scan them with:

```bash
kalpqc scan --path samples/local --profile bank-baseline --no-dns --no-monitor --out kalpqc-out
```

The golden outputs from the previous implementation are in `tests/fixtures/`. Rust tests compare failed check IDs and asset names with those fixtures.
