# Extending KalPQC

How to add a check, a profile, a deadline, or a mapping to KalPQC, a Post-Quantum Cryptography (PQC) readiness scanner, and what facts you can write checks against. Checked against KalPQC 0.4.5 on 22 December 2026.

The field reference for a check is in [docs/writing-checks.md](../docs/writing-checks.md). This page adds what that one leaves out: where checks live, how registration works, and the complete fact list.

## Where things live

| What | File | Compiled into the binary? |
| --- | --- | --- |
| TLS, agility, SSH, HTTP, DNS, file, and code checks | `checks/tls.yaml`, `checks/ssh.yaml`, `checks/surface.yaml`, `checks/agility.yaml`, `checks/inventory.yaml` | yes |
| Profiles | `profiles/bank-baseline.yaml`, `profiles/tls-hygiene.yaml`, `profiles/pqc-readiness.yaml`, `profiles/rbi-qsafe.yaml` | yes |
| Dated deadlines | `data/deadlines.yaml` | yes |
| Regulatory mappings | `data/mappings.yaml` | yes |

`crates/kalpqc/src/catalog.rs` embeds each file with `include_str!`. There is no check pack directory and no profile directory at run time. To change any of them, edit the file and rebuild:

```bash
cargo build --release -p kalpqc
./target/release/kalpqc checks
```

## Adding a check

Append the check to one of the five files in `checks/`. This one was added to `checks/tls.yaml` in a copy of the repository and tested:

```yaml
  - id: KQ-TLS-090
    title: TLS 1.3 is offered
    severity: medium
    category: weak-today
    applies_to: [tls]
    requires: {fact: tls.reachable, equals: true}
    plain: The server does not offer TLS 1.3, so hybrid key exchange cannot be negotiated.
    pass_if: {fact: tls.versions, contains: TLSv1.3}
    standards: [NIST SP 800-52 Rev. 2]
    remediation: Enable TLS 1.3 on the listener.
```

The rebuild took 50 seconds on a laptop. `kalpqc checks` then listed the new row, and a scan of two lab listeners gave:

```text
legacy listener   failed    ... Observed: tls.versions=["TLSv1","TLSv1.1","TLSv1.2"]
modern listener   verified  Control verified. tls.versions=["TLSv1.2","TLSv1.3"]
```

| Field | Meaning |
| --- | --- |
| `id` | Stable. Must match `^(KQ|CBOM|HISTORY)-[A-Za-z0-9-]+$`, the rule in the findings schema. Do not renumber an id that has shipped. |
| `title` | Short name for engineers. |
| `severity` | `critical`, `high`, `medium`, `low`, or `info` |
| `category` | `weak-today`, `quantum-risk`, `deadline`, `hygiene`, `agility`, or `inventory`. A profile selects checks by this. |
| `applies_to` | Asset kinds: `tls`, `ssh`, `http`, `dns`, `file`, `code`, `inventory` |
| `requires` | If false, the result is `skipped`. Use it so that a check does not fail on missing evidence. |
| `pass_if` | If true, the result is `verified`. Otherwise `failed`. |
| `plain` | One sentence that goes into reports and diffs. |
| `remediation` | The `fix_hint` in `findings.json`. |
| `standards` | Control or standard names shown with the result. |

The id prefixes in use are `KQ-TLS`, `KQ-SSH`, `KQ-HTTP`, `KQ-DNS`, `KQ-FILE`, `KQ-CODE`, `KQ-AGI`, and `KQ-DL` for the checks generated from deadlines. `CBOM-OUTPUT` and `HISTORY-DIFF` are the two inventory ids.

To put checks in a new file instead, register it in `catalog.rs`: add an `include_str!` constant and add it to the list in `load_checks`.

### Conditions

A condition is an object with `fact` and one test, or one of `all`, `any`, `not` with a nested list.

| Test | True when |
| --- | --- |
| `equals` | the fact equals the value. Numbers compare numerically. |
| `in` | the fact equals one of the listed values |
| `contains` | for a list, the value is an element. For a string, a case-insensitive substring. |
| `contains_any`, `contains_none` | any of the values is contained, or none is |
| `lt`, `lte`, `gt`, `gte` | numeric comparison |
| `exists` | the fact is present and not null, or is not, as the boolean says |
| `truthy` | the fact is truthy or falsy, as the boolean says |

A positive test on a missing fact is false. A check without `requires` fails on an asset that lacks the fact, which is why most built-in checks carry a `requires`.

### Categories have consequences

- Only `weak-today` and `quantum-risk` failures count as "new weak crypto" in a diff.
- A failure's category decides which sub-score it lowers.
- The two built-in `inventory` checks have severity `info`, and most automation filters that severity.

Put a check in `weak-today` if a failure means "fix this now". Put it in `quantum-risk` if it means "plan for this".

## Adding a profile

```yaml
id: internal-edge
title: Internal edge baseline
description: TLS hygiene and hybrid key exchange for internal listeners.
categories: [weak-today, quantum-risk, deadline, agility]
collectors: [tls, http]
```

`categories` selects checks by category. `collectors` selects which collectors run: `tls`, `ssh`, `http`, `dns`, `files`, `code`. Register the file in `catalog.rs` in `profiles()`, the function that holds the list of the four built-in profiles. `kalpqc profiles` then lists it.

## Adding a deadline

Do not put a date in a check. Add an entry to `data/deadlines.yaml`:

```yaml
  - id: example-cutoff-2028
    date: "2028-06-30"
    title: A dated requirement that affects listed assets
    severity: high
    source: Who published it, and when
    source_url: https://example.invalid/source
    scope: >
      What the date applies to.
    plain: >
      One sentence on what changes on that date.
    applies_to: [tls, file]
    match:
      fact: cert.key_type
      in: [RSA, EC]
    standards:
      - The standard or direction
    remediation: >
      What to do before the date.
```

| Field | Meaning |
| --- | --- |
| `id` | becomes the check id `KQ-DL-<id>` |
| `date` | `YYYY-MM-DD` |
| `match` | a condition. The generated check passes when the condition is false. |
| `applies_to` | asset kinds the condition is evaluated against |
| `milestone` | `true` for a planning date. It is listed in the report and not scored. |

Deadlines inside `horizon_days` (90) of today appear in `deadlines_soon` with the assets they hit. Dates that passed appear in `deadlines_overdue`. Update `verified_on` when you check the entries against their sources.

## Adding a mapping

`data/mappings.yaml` has three parts:

| Part | Content |
| --- | --- |
| `sources` | each document with a title, date, and URL |
| `mappings` | one row per check: `check`, `finding_type`, and `maps_to`, a list of `{source, clause, status, strength}` |
| `unmapped` | a note for a check that maps to nothing |

`status` is `binding`, `advisory`, or `planning`. `strength` is `direct` or `supporting`. Each result row carries its `references`, and `report.json` groups them by framework in `regulatory_coverage`. A check with no row gets an empty list and, if listed under `unmapped`, a note.

## Fact reference

Every fact a built-in collector records. Use these names in `requires`, `pass_if`, and `match`.

### `tls` assets

| Fact | Type | Example |
| --- | --- | --- |
| `tls.host`, `tls.port` | string, number | `www.example.com`, `443` |
| `tls.reachable` | boolean | a handshake completed |
| `tls.versions` | list of strings | `["TLSv1.2","TLSv1.3"]` |
| `tls.negotiated_version`, `tls.negotiated_cipher` | string | `TLSv1.3`, `TLS_AES_256_GCM_SHA384` |
| `tls.weak_ciphers` | list of strings | `[]` |
| `tls.trusted` | boolean | the chain verified against the public roots, and against the `--ca` bundle when one was given |
| `tls.trust_store` | string | `public`, or `public+bundle` when `--ca` was given |
| `tls.groups` | list of strings | groups that answered: `["x25519","secp384r1","X25519MLKEM768"]` |
| `tls.group_status` | object | per group probed: `supported`, `unsupported`, or `unknown` |
| `tls.pq_probe` | string | `checked` or `unavailable` |
| `tls.pq_hybrid` | boolean | a hybrid ML-KEM group answered |
| `tls.kex_families` | list of strings | `["hybrid-mlkem","nist-ecdh","x25519"]` |
| `tls.single_algorithm` | boolean | one key-exchange family or fewer |
| `tls.hsts` | boolean | `Strict-Transport-Security` on `GET /` |

The groups probed are `x25519`, `secp384r1`, `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`. Each is offered alone.

### Certificate facts, on `tls` and `file` assets

| Fact | Type | Example |
| --- | --- | --- |
| `cert.subject`, `cert.issuer` | string | `CN=www.example.com` |
| `cert.locality`, `cert.state`, `cert.country` | string | subject `L`, `ST`, `C`, when present |
| `cert.not_before`, `cert.not_after` | RFC 3339 string | `2027-03-22T07:07:33Z` |
| `cert.days_remaining` | number, negative when expired | `89`, `-21` |
| `cert.validity_days` | number | `90` |
| `cert.expired`, `cert.not_yet_valid` | boolean | |
| `cert.key_type` | string | `RSA`, `EC`, `DSA`, `Ed25519`, `Ed448`, `ML-DSA`, `SLH-DSA`, or the OID of another key |
| `cert.key_bits` | number or null | `2048`. Absent for ML-DSA and SLH-DSA, which have parameter sets |
| `cert.key_param` | string | on an ML-DSA or SLH-DSA key: `ML-DSA-65`, `SLH-DSA-SHA2-128s` |
| `cert.curve` | string or null | `secp256r1`, `secp384r1`, `secp521r1`, or `secp256k1`, and `ed25519` or `ed448` for an EdDSA key. Another curve is its OID. Null for RSA, DSA, ML-DSA, and SLH-DSA keys |
| `cert.sig_alg` | string | `sha256WithRSAEncryption`, `ecdsa-with-SHA256`, `rsassaPss`, `ed25519`, `ML-DSA-65`. An algorithm this release does not recognise is its OID |
| `cert.sig_hash` | string | `sha256`. A pure scheme is named by its family: `ed25519`, `ed448`, `ml-dsa`, `slh-dsa`. RSASSA-PSS reads the hash from its parameters, and empty parameters mean SHA-1` |
| `cert.self_signed` | boolean | |
| `cert.sans` | list of strings | `["www.example.com"]` |
| `cert.serial`, `cert.is_ca`, `cert.p256` | string, boolean, boolean | |

`cert.p256` is true when the key is on P-256, however the certificate names it: `secp256r1`, `prime256v1`, or the OID `1.2.840.10045.3.1.7`. A check that needs the curve can test either fact. `cert.curve` tells a P-256 key from a P-384 key, and `cert.p256` answers the one question the deadlines ask.

### Chain facts, on `tls` assets

| Fact | Type | Example |
| --- | --- | --- |
| `chain.length` | number | certificates the server sent |
| `chain.complete` | boolean | more than one certificate |
| `chain.ca_key_types` | list of strings | `["RSA","EC"]` |
| `chain.ca_curves` | list of strings | the curves of the issuing certificates with an EC key, nearest first: `["secp256r1"]` |
| `chain.has_p256_ca` | boolean | an issuing certificate is on P-256 |
| `chain.has_p256_root` | boolean | the last certificate sent, or a self-signed one, is on P-256 |

### `ssh` assets

| Fact | Type | Example |
| --- | --- | --- |
| `ssh.host`, `ssh.port` | string, number | |
| `ssh.reachable` | boolean | |
| `ssh.banner` | string | `SSH-2.0-OpenSSH_9.9` |
| `ssh.kex`, `ssh.host_keys`, `ssh.ciphers`, `ssh.macs` | list of strings | the advertised name lists |
| `ssh.pq_hybrid` | boolean | a key exchange containing `sntrup761`, `mlkem`, or `kyber` |
| `ssh.weak_kex`, `ssh.weak_host_keys`, `ssh.weak_ciphers` | list of strings | empty when none |
| `ssh.host_key_families` | list of strings | `["ed25519","rsa"]` |
| `ssh.single_host_key` | boolean | |

### `http` assets

| Fact | Type | Example |
| --- | --- | --- |
| `http.host`, `http.port` | string, number | |
| `http.reachable`, `http.tls` | boolean | |
| `http.status` | number | `200` |
| `http.header.<name>` | boolean | names: `strict-transport-security`, `content-security-policy`, `x-frame-options`, `x-content-type-options`, `referrer-policy`, `permissions-policy` |
| `http.exposed_paths` | list of strings | `["/login"]` |
| `http.git_exposed` | boolean | |

### `dns` assets

| Fact | Type | Example |
| --- | --- | --- |
| `dns.domain` | string | `example.com` |
| `dns.reachable` | boolean | |
| `dns.spf`, `dns.spf_records` | boolean, list of strings | |
| `dns.dmarc`, `dns.dmarc_policy` | boolean, string | |
| `dns.dkim_present`, `dns.dkim_selectors` | boolean, list of strings | selectors found among `default`, `google`, `selector1`, `selector2`, `k1`, `s1`, `dkim`, `mail` |
| `dns.caa`, `dns.dnssec` | boolean | |

### `file` assets

| Fact | Type | Example |
| --- | --- | --- |
| `file.path` | string | the path as the scan named it |
| `file.canonical` | string | resolved absolute path |
| `file.kind` | string | `certificate`, `private_key`, `pkcs12`, or `jks` |
| `file.kind_detail` | string | `jks` or `pkcs12-protected` |
| `file.encrypted` | boolean | a key or store is encrypted |
| `file.unencrypted_private_key` | boolean | |
| `file.world_readable` | boolean | other users can read the file |
| `file.jks` | boolean | |

Certificate facts are present on certificate files and on private key files.

A PEM that holds a certificate and its key together, as HAProxy and nginx accept, is one `private_key` asset. The certificate adds its subject, validity, and signature facts. The stored key decides `cert.key_type`, `cert.key_bits`, `cert.curve`, and `cert.p256`, so a short key is not hidden by a full-size certificate in front of it. An encrypted key in the same file leaves the certificate's key facts in place and sets `cert.key_type` to `unknown` when the file holds no certificate.

### `code` assets

| Fact | Type | Example |
| --- | --- | --- |
| `code.path`, `code.line` | string, number | |
| `code.algorithm` | string | the label: `MD5`, `SHA-1`, `RC4`, `3DES`, `DES`, `ECB`, `legacy-TLS`, `RSA-512`, `RSA-1024`, `RSA`, `SHA1-RSA`, `ECDSA`, `certificate-pin` |
| `code.snippet` | string | the line, up to 180 characters |
| `code.weak_today` | boolean | the label is a broken algorithm |
| `code.quantum_vulnerable` | boolean | the label is `RSA`, `RSA-512`, `RSA-1024`, `ECDSA`, or `SHA1-RSA` |
| `code.hardcoded_algorithm` | boolean | true for every non-pin match |
| `code.pinned_cert` | boolean | a certificate pin pattern matched |

### `inventory` asset

| Fact | Type | Example |
| --- | --- | --- |
| `inventory.cbom` | boolean | always `true` |
| `history.enabled` | boolean | whether the run records history |

## Extending the collectors

| To change | Where |
| --- | --- |
| the algorithm patterns and their labels | `patterns()` in `crates/kalpqc/src/code.rs` |
| the certificate-pin patterns | `pin_patterns()` in the same file |
| the suffixes the code collector reads | `SUFFIXES` in `code.rs` |
| the files read by name, without a suffix | `NAMED_FILES`, `NAMED_SUFFIX`, and `CONFIG_PARENTS` in `code.rs` |
| the comment that ends a line | `HASH_COMMENT` and `SLASH_COMMENT` in `code.rs` |
| what reads as an exclusion and not as a use | `NEGATING_PARTS`, `REFUSING_KEY`, `EXCLUDED_BY_DASH`, and `EXCLUDED_BY_BANG` in `code.rs` |
| the suffixes the file collector reads | `SUFFIXES` in `crates/kalpqc/src/files.rs` |
| the directories a walk skips | `SKIP` in both files: `.git`, `node_modules`, `target`, `dist`, `build`, and for the code scan `samples` |
| the key-exchange groups probed | the list in `collect_tls` in `crates/kalpqc/src/tls.rs` |
| the HTTP paths requested | `PATHS` in `crates/kalpqc/src/http.rs` |
| the DKIM selectors tried | `DKIM` in `crates/kalpqc/src/dns.rs` |

A walk reads a file by its suffix, and three kinds of file by name when they have none: a `Caddyfile` or a `*.caddyfile`, and any file inside a `sites-enabled` or `sites-available` directory. Another file with no suffix is read only when it is named on the command line with `--path`. A symbolic link to a file is followed and read once, and its asset id is the resolved path.

The benchmark corpus in `bench/` and the golden fixtures in `tests/fixtures/` encode the current labels. A new label changes them.

## Testing

```bash
cargo test -p kalpqc
cargo deny check licenses advisories
```

The test suite covers more than the checks. It compares a scan of `samples/local` with the golden fixtures, validates a fresh CBOM against the CycloneDX schema, and fails if a file and code scan opens a socket. Keep that last property: a collector that needs a network call does not belong in the offline path. Do not add telemetry, update checks, crash reports, or analytics.
