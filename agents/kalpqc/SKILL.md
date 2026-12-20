# KalPQC scan skill

Use this skill when asked to find weak cryptography or to review a post-quantum migration.

## Steps

1. Read `AGENTS.md`. Stay read-only.
2. For source or certificates, run `kalpqc scan --path <dir> --no-dns --no-monitor --out kalpqc-out`.
3. Read `kalpqc-out/findings.json`.
4. For each finding, apply the `fix_hint`. Do not change a check ID.
5. Re-run the scan and confirm the finding is gone.

## Do not

- Scan a host that is not on the operator's allowlist.
- Guess keystore passwords.
- Send credentials or exploit a service.
