# Agent fix example

This example shows a coding agent using KalPQC findings to repair the planted code in `bench/code`.

1. Scan the weak files:

```bash
kalpqc scan --path bench/code --no-dns --out /tmp/kalpqc-code
```

2. Read `/tmp/kalpqc-code/findings.json`. Each row has a stable `check_id` and a `fix_hint`.

3. Apply the hints. The repaired files are in `examples/agent-fix/fixed/`.

4. Scan the repaired files. The MD5, SHA-1, DES, ECB, RSA, and ECDSA findings should be gone.

The agent does not scan a network host unless an allowlist is given.
