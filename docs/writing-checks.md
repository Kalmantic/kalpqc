# Writing a KalPQC check

A check is a YAML document. The runner collects facts. The check says when the control passes.

Save community checks as `*.yaml` in a pack directory. Each file may contain one check, a list, or a `checks:` list.

```yaml
id: KQ-TLS-020
title: TLS 1.3 is available
severity: medium
category: weak-today
applies_to: [tls]
requires:
  fact: tls.reachable
  equals: true
plain: The server does not offer TLS 1.3.
pass_if:
  fact: tls.versions
  contains: TLSv1.3
standards:
  - NIST SP 800-52 Rev. 2
remediation: Enable TLS 1.3.
```

## Fields

| Field | Meaning |
| --- | --- |
| `id` | Stable identifier. Diff and SARIF use it. |
| `title` | Short name for engineers. |
| `severity` | `critical`, `high`, `medium`, or `low`. |
| `category` | `weak-today`, `quantum-risk`, `deadline`, `hygiene`, `agility`, or `inventory`. |
| `applies_to` | Asset kinds: `tls`, `ssh`, `http`, `dns`, `file`, `code`. |
| `requires` | If this is false, the result is `skipped`. |
| `pass_if` | If this is true, the control is `verified`. Otherwise it `failed`. |
| `plain` | One sentence a CXO can read. |
| `remediation` | What to do next. |
| `standards` | Control or standard names. |

## Conditions

A condition names a `fact` and one test:

- `equals`, `in`
- `contains`, `contains_any`, `contains_none`
- `lt`, `lte`, `gt`, `gte`
- `exists`, `truthy`
- `all`, `any`, `not`

Facts are flat names such as `tls.versions`, `cert.key_bits`, `cert.sig_hash`, `chain.has_p256_ca`, `ssh.pq_hybrid`, and `dns.dmarc`.

## Deadlines

Do not hardcode dates in a check. Add or edit an entry in `data/deadlines.yaml`. KalPQC turns each deadline into a control and lists those inside the next 90 days in the CXO summary.

## Where checks live

Built-in checks are the YAML files in `checks/`. The binary embeds those files. Change a check by editing the YAML and rebuilding.
