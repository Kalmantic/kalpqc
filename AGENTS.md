# KalPQC for coding agents

KalPQC is a read-only cryptographic verification harness. Use it to find weak crypto and to plan a post-quantum migration. Do not use it to attack a system.

## Rules

- Scan only systems the operator is authorized to test.
- Stay read-only. Do not exploit, brute-force, guess passwords, or send credentials.
- Do not add telemetry, update checks, crash reports, or analytics.
- Network scans need an explicit target list. The optional MCP server refuses a network scan unless an allowlist is passed.
- File and code scans can run with no network.

## Build

```bash
cargo build --release -p kalpqc
./target/release/kalpqc --version
```

## Test

```bash
cargo test -p kalpqc
cargo deny check licenses advisories
```

## Run

```bash
kalpqc scan --path ./src --path ./certs --no-dns --no-monitor --out kalpqc-out
kalpqc scan host.example:443 --profile bank-baseline --out kalpqc-out
kalpqc checks
```

Machine-readable findings are in `findings.json`. The schema is `schema/findings.schema.json`. Each finding has a stable `check_id` and a `fix_hint`.

## Optional MCP server

```bash
kalpqc mcp
```

The server speaks MCP on standard input and output only. It is off unless this command is run. It is not part of the bank deployment. Tools: `scan_code`, `scan_files`, `read_report`, `explain_finding`. `scan_network` is refused unless `allowlist` is passed.

## Lab

```bash
cargo run --release -p kalpqc-bench
```

The lab is local. Do not point comparison tools at public hosts.
