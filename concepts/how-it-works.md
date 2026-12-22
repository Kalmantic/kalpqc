# How KalPQC works

This page explains the model behind KalPQC, a Post-Quantum Cryptography (PQC) readiness scanner, so you can predict what a scan will report and write your own automation around it. It was checked against KalPQC 0.4.5 on 22 December 2026.

## The pipeline

```text
targets and paths
   │
   ▼
collectors ──► assets ──► facts ──► checks ──► results ──► exports
   │                                          (verified /      (report.json,
   │                                           failed /        findings.json,
   │                                           skipped)        cbom.json, ...)
   ├── network: tls, ssh, http, dns
   └── local:   files, code
```

1. **Collectors** observe one thing each and record plain *facts* about it: `tls.versions`, `cert.days_remaining`, `file.world_readable`, `code.algorithm`, and so on.
2. **Checks** are declarative conditions over those facts. A check never runs code. `KQ-TLS-002` is literally "the list `tls.versions` contains none of `TLSv1`".
3. **Results** are one row per check per asset, with a status of `verified`, `failed`, or `skipped`. A result is `skipped` when the check's `requires` fact is missing, for example certificate checks on a host that never completed a handshake.
4. **Exports** are files written from the results.

Because facts are kept in `report.json`, you can answer questions the built-in checks do not ask. See [outputs-and-automation.md](outputs-and-automation.md).

## Three kinds of input

| Input | Flag | What it does |
| --- | --- | --- |
| Network target | positional, or `--targets-file` | Opens connections to that host and port. |
| Local path | `--path`, repeatable, or a positional token that names an existing file or directory | Walks the tree offline. No connection is opened. |
| Target file | `--targets-file` | A CSV (`host,ports,kind,label`) or a plain list. May mix hosts and paths. |

### How a target token is read

| You write | Kind | Ports scanned |
| --- | --- | --- |
| `www.example.com` | `auto` | 443 and 22 |
| `www.example.com:8443` | `tls` | 8443 |
| `host.example:22` | `ssh` | 22 |
| `www.example.com:80` | `http` | 80, as plain HTTP |
| `[2001:db8::1]:8443` | `tls` | 8443 |
| `2001:db8::1` or `10.0.0.5` | `auto` | 443 and 22 |
| `./certs` or `nginx.conf` that exists | path | none |

`kind` can only be declared in a CSV. The values are `tls`, `ssh`, `http`, and `auto`.

| Kind | Collectors used |
| --- | --- |
| `tls` | TLS and HTTP |
| `http` | HTTP, plus TLS unless the port is 80 |
| `ssh` | SSH only |
| `auto` | SSH on port 22, TLS and HTTP on any other port |

Two consequences matter in practice:

- **A port implies its protocol.** `host:80` is plain HTTP and `host:22` is SSH. Every other port is scanned as TLS with HTTP. A listener that breaks this rule is declared in a CSV: port 80 with TLS, or plain HTTP on another port.
- **The hostname is the server name (SNI).** There is no separate flag. A hostname selects the virtual host on a proxy. An IP address is scanned without a server name and reaches the default virtual host. See [reverse-proxies.md](reverse-proxies.md).

KalPQC connects to the first address the system resolver returns for a name. `localhost` resolves to both `127.0.0.1` and `::1` on many systems, and the first answer may be the IPv6 one.

## Assets and stable ids

Every observed thing becomes one asset with an id that stays the same across runs, which is what makes diffs meaningful.

| Kind | Asset id | Example |
| --- | --- | --- |
| `tls` | `tls:<host>:<port>` | `tls:www.example.com:443` |
| `ssh` | `ssh:<host>:<port>` | `ssh:host.example:22` |
| `http` | `http:<host>:<port>` | `http:www.example.com:443` |
| `dns` | `dns:<domain>` | `dns:example.com` |
| `file` | `file:<absolute path>` | `file:/etc/ssl/private/site.key` |
| `code` | `code:<absolute path>:<line>:<label>` | `code:/src/app.py:12:MD5` |
| `inventory` | `inventory:scan` | one per scan |

Path ids use the resolved absolute path. A baseline made on a laptop and a run made in a CI runner with a different checkout path do not match, and every code finding appears as new. Compare runs made from the same path.

## Profiles

A profile selects two things: which **categories** of checks run, and which **collectors** run.

| Profile | Categories | Collectors | Answers |
| --- | --- | --- | --- |
| `bank-baseline` (default) | weak-today, quantum-risk, deadline, hygiene, agility, inventory | tls, ssh, http, dns, files, code | everything |
| `tls-hygiene` | weak-today, deadline | tls, http | is this listener sound today? |
| `pqc-readiness` | quantum-risk, deadline | tls, ssh, files, code | what is exposed to a future quantum computer? |
| `rbi-qsafe` | weak-today, quantum-risk, deadline, agility, inventory | tls, ssh, files, code | `bank-baseline` without the hygiene checks |

The same nginx listener under each profile, as measured in the lab described in [reverse-proxies.md](reverse-proxies.md):

| Profile | Legacy listener: readiness, failed checks | Modern listener: readiness, failed checks |
| --- | --- | --- |
| `bank-baseline` | 60, 13 | 90, 5 |
| `tls-hygiene` | 67, 7 | 90, 3 |
| `pqc-readiness` | 66, 4 | 81, 3 |
| `rbi-qsafe` | 59, 12 | 89, 5 |

`pqc-readiness` reports a `weak_today` score of 100 on the legacy listener because no weak-today check is in that profile. A category with no applicable result scores 100. Ignore sub-scores for categories a profile does not run.

## Checks

Each check has a stable id, a severity, and a category. `kalpqc checks` prints the full list as `id`, `severity`, `category`, `title`.

### TLS (`checks/tls.yaml`, `checks/agility.yaml`)

| Check | Severity | Passes when |
| --- | --- | --- |
| `KQ-TLS-001` | high | the endpoint completed a handshake |
| `KQ-TLS-002` | high | TLS 1.0 is not accepted |
| `KQ-TLS-003` | high | TLS 1.1 is not accepted |
| `KQ-TLS-004` | medium | TLS 1.2 or TLS 1.3 is accepted |
| `KQ-TLS-005` | high | none of RC4-SHA, RC4-MD5, or DES-CBC3-SHA is accepted |
| `KQ-TLS-006` | critical | the certificate is inside its validity dates |
| `KQ-TLS-007` | medium | more than 30 days remain |
| `KQ-TLS-015` | medium | more than 60 days remain |
| `KQ-TLS-008` | high | the chain is trusted by the public roots, or by the CA bundle given with `--ca` |
| `KQ-TLS-009` | high | a subject alternative name matches the scanned name |
| `KQ-TLS-010` | critical | the signature is made with SHA-224 or a stronger SHA-2 or SHA-3 hash, or is EdDSA, ML-DSA, or SLH-DSA |
| `KQ-TLS-011` | critical | an RSA key is at least 2048 bits |
| `KQ-TLS-012` | medium | the HTTPS response carries `Strict-Transport-Security` |
| `KQ-TLS-013` | high | a hybrid ML-KEM group was negotiated |
| `KQ-TLS-014` | medium | the certificate key is ML-DSA or SLH-DSA |
| `KQ-AGI-003` | medium | more than one key-exchange family answered |
| `KQ-AGI-005` | high | a hybrid ML-KEM group was negotiated |
| `KQ-AGI-007` | medium | the certificate lifetime is 366 days or less |

`KQ-TLS-010`, `KQ-TLS-011`, `KQ-TLS-014`, and `KQ-AGI-007` also run on certificate files.

Two of these need a sentence each:

- **`KQ-TLS-008` fails for a private CA unless the CA is named.** Trust means "chains to a root in Mozilla's store, or to a certificate in the file given with `--ca`". For a listener with an internal CA, pass that CA: `kalpqc scan intranet.example.com --ca internal-ca.pem`. The public roots stay trusted. `tls.trust_store` records which store decided, `public` or `public+bundle`. `--ca` cannot be combined with `--sandbox`, because the container cannot open the file.
- **`KQ-TLS-010` judges the hash the certificate really uses.** RSASSA-PSS reads its hash from the signature parameters, and empty parameters mean SHA-1. Ed25519, Ed448, ML-DSA, and SLH-DSA take no separate hash and pass. A signature algorithm this release does not recognise fails, and the observed value shows its OID.
- **`KQ-TLS-014` fails for every RSA and EC certificate.** It passes only with a post-quantum signature. It is an inventory signal for the signature migration, not a defect to fix this quarter. The same is true of the two NIST IR 8547 deadline rows, which fail on every RSA or EC certificate and on every listener without a hybrid group.
- **A migrated certificate clears the signature rows.** A listener or a file with an ML-DSA or SLH-DSA key passes `KQ-TLS-014` and the two NIST IR 8547 rows. `cert.key_type` reads `ML-DSA` or `SLH-DSA`, and `cert.key_param` names the parameter set, as `ML-DSA-65`. The listener still fails the NIST rows until it also negotiates a hybrid key-exchange group, because the rows match on either.

### SSH (`checks/ssh.yaml`)

| Check | Severity | Passes when |
| --- | --- | --- |
| `KQ-SSH-001` | medium | the server sent its algorithm lists |
| `KQ-SSH-002` | high | no SHA-1 key exchange is offered |
| `KQ-SSH-003` | high | no `ssh-rsa` or `ssh-dss` host key is offered |
| `KQ-SSH-004` | high | no CBC, 3DES, RC4, or other weak cipher is offered |
| `KQ-SSH-005` | high | a hybrid key exchange such as `mlkem768x25519-sha256` is offered |
| `KQ-AGI-004` | low | more than one host-key family is offered |

### HTTP (`checks/surface.yaml`)

| Check | Severity | Passes when |
| --- | --- | --- |
| `KQ-HTTP-001` | low | both `X-Content-Type-Options` and `X-Frame-Options` are present |
| `KQ-HTTP-002` | high | `/.git/HEAD` does not answer with a ref |
| `KQ-HTTP-003` | low | none of the common admin paths answers with 200, 401, or 403 |

CSP, `Referrer-Policy`, and `Permissions-Policy` are recorded as facts but are not required.

### DNS (`checks/surface.yaml`)

| Check | Severity | Passes when |
| --- | --- | --- |
| `KQ-DNS-001` | medium | an SPF record is published |
| `KQ-DNS-002` | medium | a DMARC record is published |
| `KQ-DNS-003` | low | one of eight common DKIM selectors is published |
| `KQ-DNS-004` | low | a CAA record is published |
| `KQ-DNS-005` | low | a DNSKEY or DS record is found |

DNS checks run only for a hostname, never for an IP address, and only when `--no-dns` is absent. `bank-baseline` is the only built-in profile that includes them. `--no-dns` turns off these checks. It does not stop the scan from resolving the hostnames it connects to.

### Files and code (`checks/surface.yaml`)

| Check | Severity | Applies to | Passes when |
| --- | --- | --- | --- |
| `KQ-FILE-001` | critical | private key or PKCS#12 file | the key is encrypted, or the file is not world-readable |
| `KQ-FILE-002` | critical | stored RSA key | the key is at least 2048 bits |
| `KQ-CODE-001` | high | a line of source or config | no broken algorithm is named |
| `KQ-CODE-002` | medium | a line of source or config | RSA or ECDSA is not named |
| `KQ-AGI-001` | medium | a line of source or config | no algorithm is named at all |
| `KQ-AGI-002` | medium | a line of source or config | no certificate pin is named |

A PEM file that holds a certificate and its key together is read as both. The key decides the kind, so the key checks apply, and the certificate adds its subject, dates, and signature hash. An EC key or certificate names its curve in `cert.curve`, and a P-256 one sets `cert.p256`.

The code collector is a line-by-line regular-expression search, not a parser. It labels the first pattern that matches a line. Comment lines starting with `#` or `//` are skipped, and so is a comment at the end of a line. The labels are `MD5`, `SHA-1`, `RC4`, `3DES`, `DES`, `ECB`, `legacy-TLS`, `RSA-512`, `RSA-1024`, `RSA`, `SHA1-RSA`, `ECDSA`, and `certificate-pin`. Every match is an inventory row. The `weak-today` and `quantum-risk` rows are the ones `KQ-CODE-001` and `KQ-CODE-002` fail on.

Before the patterns run, a line is read the way its file means it:

| The line says | Read as |
| --- | --- |
| `ssl_ciphers HIGH:!aNULL:!MD5;` or `SSLProtocol all -SSLv3` | an exclusion. `!MD5` and `-SSLv3` are not uses. |
| `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` | a list of curves. A curve name is not an ECDSA key. |
| `ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:...` or `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` | a cipher-suite name, not a signature algorithm. |
| `jdk.tls.disabledAlgorithms=SSLv3, TLSv1, RC4`, `SSL_OP_NO_SSLv3` | a list of what a system refuses. |
| `java -Djdk.tls.client.protocols=SSLv3`, `openssl s_client -tls1` | a command option that selects the version. It is a use. |

What it still gets wrong: prose that names an algorithm, a spelling none of the patterns know, and an algorithm reached through a variable or a helper function. Read every hit before acting on it. [reverse-proxies.md](reverse-proxies.md#the-config-scan) shows the results for nginx, HAProxy, Caddy, and Envoy configuration.

A check can be left out by id with `--skip-check`. Its results are `skipped`, which keeps them out of the score and out of `findings.json`, and a diff lists them as skipped, never as fixed. An unknown id stops the scan before anything is written.

### Deadlines and inventory

Every dated entry in `data/deadlines.yaml` becomes a check with the id `KQ-DL-<entry id>` and the category `deadline`. It fails for each asset that matches the entry's condition. Entries marked `milestone: true` are listed in the report and not scored.

`CBOM-OUTPUT` and `HISTORY-DIFF` are `info` inventory checks. `HISTORY-DIFF` fails whenever the run did not record history, which is always the case with `--no-monitor`. Filter `info` findings in automation.

## Scores

`readiness` in `report.json` is a weighted pass rate:

| Severity | Weight |
| --- | --- |
| critical | 12 |
| high | 7 |
| medium | 3 |
| low | 1 |

Skipped and info results are excluded, which includes the results of a check left out with `--skip-check`. A scan that observed nothing has a `null` readiness and `scores.empty` is `true`. `weak_today` and `quantum_risk` are the same calculation restricted to that category.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | the scan ran. Findings may be present. |
| 1 | the scan failed: bad arguments, an unreadable path, an invalid baseline, a failed export. |
| 2 | a **new critical** finding appeared against a baseline, or a failed finding is at or above the severity named with `--fail-on`. |

Two ways to reach exit code 2:

- **`--fail-on <severity>`** needs no baseline. The run exits 2 when at least one failed finding is `low`, `medium`, `high`, or `critical`, at or above the level named. `info` never fails a run and `--fail-on info` is refused. `kalpqc scan --path . --no-dns --no-monitor --fail-on high` fails on what this scan found, old or new.
- **A baseline** (`--baseline <report.json>`, `--baseline latest`, or monitoring history) exits 2 only on a *new* critical finding. Without `--fail-on`, a scan that finds a world-readable private key and has no baseline exits 0.

A new `high` finding does not change the exit code against a baseline. It appears in `diff.md` under "new weak crypto". To gate on new findings below critical, read `diff.json`.

## What a scan looks like to the target

Tell the operations team before scanning a production listener. A scan is read-only, but it is visible.

| Collector | Traffic |
| --- | --- |
| TLS | about 25 to 30 TCP connections per listener: one per protocol and cipher probe, one per key-exchange group, two full handshakes, one for the header request |
| HTTP | `GET` requests over HTTP/1.1 with `User-Agent: kalpqc` to `/` and nine paths: `/admin`, `/administrator`, `/login`, `/wp-login.php`, `/manager/html`, `/phpmyadmin`, `/console`, `/.git/HEAD`, `/server-status` |
| SSH | reads the banner and the algorithm list, then disconnects. No username or key is sent. |
| DNS | UDP queries to the first nameserver in `/etc/resolv.conf`, for the scanned name only: TXT for the domain, `_dmarc`, and eight DKIM selectors, then CAA, DNSKEY, and DS |
| files, code | none |

KalPQC presents no client certificate, so a listener that requires one is scanned without it (see [reverse-proxies.md](reverse-proxies.md#client-certificates)). Only TCP is scanned. A QUIC or HTTP/3 listener is not checked.

Each probe waits up to `--timeout` seconds (default 8). An unreachable host costs several timeouts and results in `KQ-TLS-001` or `KQ-SSH-001` failing, with the remaining checks skipped. The process still exits 0.

## Diffs

With a baseline, KalPQC compares failed results by check id and asset id and writes `diff.json` and `diff.md`:

| Section | Contains |
| --- | --- |
| `new_weak_crypto` | results failed now that were not failed before, in the `weak-today` or `quantum-risk` category only |
| `fixed` | results failed before that are `verified` now |
| `skipped` | results failed before that are `skipped` now, for example a host that went offline, or a check left out with `--skip-check` |
| `missing` | results failed before whose asset is no longer in the scan |
| `certs_nearing_expiry` | certificates with 60 days or less remaining |
| `certs_expired` | certificates past their end date |
| `newly_hit_deadlines` | assets that now match a dated deadline |

A new hygiene or agility failure is not listed under "new weak crypto". Read `findings.json` for the complete list.

## Known limits in 0.4.5

These were verified on 22 December 2026 and are listed so you can plan around them.

- **The code collector is a text search.** It now reads exclusions, curve lists, cipher-suite names, disabled lists, and command options correctly, and it skips comments at the end of a line. It still reports prose that names an algorithm and a spelling it does not know, and it cannot follow a variable. [reverse-proxies.md](reverse-proxies.md#the-config-scan) shows what it catches and what it misses.
- **There is no SNI or resolve override.** The scanned name is the server name.
- **Only three weak cipher suites are probed.** RC4 and 3DES are not compiled into the OpenSSL shipped with current proxy images, so `KQ-TLS-005` mostly matters for old appliances.
- **Unreachable is not an error.** The exit code is 0.
- **A composite or hybrid certificate is not recognised.** A certificate signed with a composite scheme, or holding a hybrid key, carries an OID this release does not know. Its signature fails `KQ-TLS-010` with the OID in the observed value, and its key type is the OID, so `KQ-TLS-014` fails too. Read the OID and judge it by hand until the scheme is added to `cert.rs`. ML-DSA and SLH-DSA on their own are recognised.
- **A check left out with `--skip-check` is still listed in the deadline summary.** The check's results are skipped. `deadlines_soon` and `deadlines_overdue` are built from the dates and the facts, not from the check results, so an asset a skipped deadline covers still appears there.
- **`--ca` cannot be combined with `--sandbox`.** The container sees only the scanned paths. Run the same file scan without `--sandbox` to use a CA bundle.
- **`findings.sarif` holds the failed results only.** Verified and skipped results are in `report.json`.
- **Checks and profiles are embedded at build time.** There is no check pack directory at run time. See [extending-kalpqc.md](extending-kalpqc.md).
- **The config file only configures monitoring.** `--config` reads the `monitoring:` block. The other keys in `examples/kalpqc.yaml` are not read by `scan`.
