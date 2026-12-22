# Scanning reverse proxies and load balancers

nginx, HAProxy, Caddy, and Envoy all terminate TLS for the services behind them. Clients see the proxy's certificate, protocol versions, cipher suites, and key-exchange groups. The backend's TLS settings are invisible to them. So the proxy is the asset to verify for Post-Quantum Cryptography (PQC) readiness, and its listeners are what KalPQC scans.

The listener results were measured with KalPQC 0.4.5 on 22 December 2026, with real proxy containers, and the file and configuration behaviour was checked against 0.4.6 the same day. Versions and results are listed below. Each proxy has its own page:

- [proxies/nginx.md](proxies/nginx.md)
- [proxies/haproxy.md](proxies/haproxy.md)
- [proxies/caddy.md](proxies/caddy.md)
- [proxies/envoy.md](proxies/envoy.md)

## Two scans, two answers

Scan the proxy twice. The two scans answer different questions.

| Scan | Command | Answers |
| --- | --- | --- |
| The listener | `kalpqc scan www.example.com:443` | What does this proxy serve to a client right now? Protocols, certificate, groups, headers. |
| The files | `kalpqc scan --path /etc/nginx --path /etc/ssl` | What is on disk? Private key permissions, key sizes, certificate expiry dates, lines that name an algorithm. |

The listener scan is the authority for what is served. The file scan is an inventory, and on configuration files it is a text search (see [below](#the-config-scan)). When they disagree, believe the listener.

## The workflow

1. **List every listener.** Each hostname the proxy serves is a separate target, because the proxy picks the certificate by the server name.
2. **Scan them by hostname.**
   ```bash
   kalpqc scan www.example.com api.example.com --profile bank-baseline --no-dns --no-monitor --out kalpqc-out
   ```
3. **Read `findings.json`.** Each row has a stable `check_id` and a `fix_hint`.
4. **Change the proxy configuration** using the tables on the proxy pages.
5. **Rescan with a baseline.** Fixed items appear in `diff.md`.
   ```bash
   kalpqc scan www.example.com api.example.com --no-dns --no-monitor \
     --baseline kalpqc-out/report.json --out kalpqc-out-after
   ```

Measured in the lab: a legacy nginx listener had 12 failed checks. After changing its `server` block to the configuration on the nginx page and reloading, the rescan reported `8 fixed`, and the listener's readiness went from 60 to 90.

## Addressing a proxy

### By hostname or by address

| Target | Server name sent | Certificate name check | Reaches |
| --- | --- | --- | --- |
| `www.example.com` | `www.example.com` | compared with the certificate | the virtual host for that name |
| `203.0.113.10` | none | passes for an IP | the default virtual host |

Scan by hostname. Scanning by address verifies one default virtual host and tells you nothing about the others.

Measured with one nginx port serving two virtual hosts:

| Target | Certificate seen | Result |
| --- | --- | --- |
| `127.0.0.1:18444` | RSA-2048, signed with SHA-1 | `KQ-TLS-010` failed (the default virtual host) |
| `app.127.0.0.1.nip.io:18444` | RSA-2048, signed with SHA-256, 4 days left | `KQ-TLS-007` and `KQ-TLS-015` failed (the named virtual host) |

### A proxy that has no public name

KalPQC has no flag to set the server name separately from the address. For an internal proxy, add a line to the hosts file on the machine that runs the scan, mapping the service name to the proxy's address. For a lab, a wildcard DNS name works: `app.127.0.0.1.nip.io` resolves to `127.0.0.1`.

### A listener that insists on a server name

HAProxy's `strict-sni` option and nginx's `ssl_reject_handshake` make the handshake fail when the client sends no server name or an unknown one. Such a listener scanned by address reports `KQ-TLS-001` as failed. Scan it by name.

### The plain HTTP listener on port 80

`host:80` on the command line is scanned as plain HTTP. Declare a listener in a CSV only when a port breaks that rule, such as TLS on 80 or plain HTTP on another port:

```csv
host,ports,kind,label
www.example.com,8080,http,intranet redirect
www.example.com,443,tls,public site
```

```bash
kalpqc scan --targets-file targets.csv --no-dns --no-monitor --out kalpqc-out
```

### `localhost`

`localhost` resolves to both `127.0.0.1` and `::1` on many systems. KalPQC connects to the first address returned, which may be the IPv6 one where nothing listens. Use `127.0.0.1` for a lab.

## Catch-all responses

`KQ-HTTP-002` and `KQ-HTTP-003` record any probed path that answers with 200, 401, or 403. A route that answers 200 to everything makes all nine paths look exposed: a single-page application fallback, an nginx `location / { return 200 ...; }`, a HAProxy `http-request return` with no condition. The same proxy proxying to an origin that answers 404 for unknown paths passes both checks. When either check fails, request the path yourself before acting on it.

## What a scan cannot see

- **Virtual hosts you did not name.** The certificate and protocol policy of each host are checked only when that host is scanned.
- **The proxy's own client settings.** Whether the proxy verifies the backend certificate, which CA it trusts, and which client certificate it sends are not visible to a scan of the proxy's listener. Scan the backend's listener directly to see what it offers.
- **TLS passthrough.** When the proxy routes by server name and passes the connection through, the scan sees the backend's TLS. That is correct: the backend is the terminator.
- **QUIC and HTTP/3.** Only TCP is scanned. Caddy, Envoy, HAProxy, and nginx can all serve HTTP/3 on UDP 443, and that path is not checked.
- **Session ticket keys, OCSP stapling, and certificate transparency.**
- **Keys held in an HSM or a provider store**, such as an nginx `store:` URI or an Envoy SDS secret. The listener scan sees the certificate and key size. The file scan sees nothing.
- **Dynamic configuration.** Envoy configuration delivered by a control plane is not a file. Scan the listeners.

## Client certificates

KalPQC presents no client certificate. On a listener that requires one, the TLS handshake still completes, so protocol, certificate, and key-exchange facts are collected. The HTTP request is then refused, and the header and path results come from the proxy's error page.

Measured on nginx with `ssl_verify_client on`:

| Check | Result | Why |
| --- | --- | --- |
| `KQ-TLS-013` | verified | the group probe does not send an HTTP request |
| `KQ-TLS-012` | failed | the `400 No required SSL certificate was sent` page has no HSTS header |
| `KQ-HTTP-001` | failed | the error page has no security headers |

Expect `KQ-TLS-012` and `KQ-HTTP-001` to fail on a mutual TLS listener whatever the application sends. To have HSTS verified there too, set the header at the server level so that it is also sent on error responses (`add_header ... always` in nginx).

## What a healthy proxy still reports

After the configuration is right, four rows remain. None of them is a defect in the proxy.

| Check | Why it stays |
| --- | --- |
| `KQ-TLS-014` | the certificate key is RSA or EC. It passes only with ML-DSA or SLH-DSA. |
| `KQ-DL-nist-ir8547-deprecate` | same condition, dated 2031 |
| `KQ-DL-nist-ir8547-disallow` | same condition, dated 2036 |
| `KQ-TLS-008` | the chain is not trusted by the public roots or by the `--ca` bundle. It fails for every private CA whose certificate was not passed with `--ca`. |

Every modern listener in the lab, on all four proxies, ended with exactly these rows. An ECDSA P-256 certificate changes `KQ-TLS-014`'s observed value from `RSA` to `EC` and nothing else. A listener that presents an ML-DSA or SLH-DSA certificate passes `KQ-TLS-014`, and passes the two NIST rows once it also negotiates a hybrid group. That was checked with a local test listener, not in the lab: no lab CA issues a post-quantum certificate.

`HISTORY-DIFF` also fails, at `info` severity, whenever `--no-monitor` is used.

## Hybrid key exchange, proxy by proxy

Hybrid key exchange protects recorded traffic against a future quantum computer. It is a TLS 1.3 group, `X25519MLKEM768`, that combines X25519 with ML-KEM-768. The proxy does not implement it. The TLS library the proxy is built against does. That makes it a property of the image, not of the configuration file, and it can change in either direction:

- a base image upgrade can turn it on;
- pinning a curve or group list can turn it off.

| Proxy | Version in the lab | TLS library | Hybrid negotiated with no explicit setting | Setting that names it |
| --- | --- | --- | --- | --- |
| nginx | 1.30.9 (stable), 1.31.11 (mainline) | OpenSSL 3.5.10 | yes | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` |
| HAProxy | 3.5.1, 3.4.10 (LTS) | OpenSSL 3.5.10 | yes | `curves X25519MLKEM768:X25519:secp256r1` |
| Caddy | 2.11.9 | Go 1.24.4 | yes | `curves x25519mlkem768 x25519` |
| Envoy | 1.36.13 | BoringSSL | **no** | `tls_params.ecdh_curves: [X25519MLKEM768, X25519, P-256]` |

Sources for the defaults:

- OpenSSL 3.5 set its default TLS group list to `?*X25519MLKEM768 / ?*X25519:?secp256r1 / ...`, so nginx and HAProxy builds linked against OpenSSL 3.5 or later offer the group with no configuration.
- Caddy's `tls` documentation lists `x25519mlkem768` among its curves and recommends not changing the defaults.
- Envoy's API reference for the latest release lists `X25519MLKEM768` first among the default curves. The 1.36.13 image did not negotiate it. Treat the Envoy default as version-dependent and set the list explicitly.

The lesson from the Envoy row is general: do not infer the hybrid group from a version number or a document. Scan the listener.

## The config scan

The file scan reads configuration files as text and labels lines that match a known algorithm name. Before a line is read, the scan removes what the file means by it: `!MD5` and `-SSLv3` are exclusions, a `curves` line is a list of groups, `ECDHE-ECDSA-AES128-GCM-SHA256` and `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` are cipher-suite names, `jdk.tls.disabledAlgorithms=...` is a list of what a system refuses, and a comment at the end of a line is a comment.

A walk also reads a file named `Caddyfile`, the files in a `sites-enabled` or `sites-available` directory, and `.sql`, `.tf`, `.ps1`, `.config`, and `.sh` files. It follows a symbolic link to a file, which is how `/etc/nginx/sites-enabled/` and `/etc/ssl/certs/` are laid out.

### Caught

| Line | Label | Checks that fail |
| --- | --- | --- |
| `ssl_protocols TLSv1 SSLv3;` and `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` (nginx) | `legacy-TLS` | `KQ-CODE-001` |
| `ssl-min-ver TLSv1.0` and `ssl-min-ver TLSv1.1` (HAProxy) | `legacy-TLS` | `KQ-CODE-001` |
| `tls_minimum_protocol_version: TLSv1_0` (Envoy) | `legacy-TLS` | `KQ-CODE-001` |
| `protocols tls1.0 tls1.2` (Caddy) | `legacy-TLS` | `KQ-CODE-001` |
| `ciphers RC4-SHA:DES-CBC3-SHA` (HAProxy `bind`) | `RC4` | `KQ-CODE-001` |
| `cipher_suites: - TLS_RSA_WITH_RC4_128_SHA` (Envoy) | `RC4` | `KQ-CODE-001` |
| `openssl genrsa -out key.pem 1024` | `RSA-1024` | `KQ-CODE-001`, `KQ-CODE-002` |
| `SELECT md5(password) FROM users` | `MD5` | `KQ-CODE-001` |
| `ssl_certificate /etc/nginx/certs/sha1.crt;` | `SHA-1` | `KQ-CODE-001`. Useful when the file name says what the certificate is. |
| `java -Djdk.tls.client.protocols=SSLv3`, `openssl s_client -tls1`, `curl --tlsv1.0` | `legacy-TLS` | `KQ-CODE-001`. A command option selects a version. It is not an exclusion. |

### Not reported

| Line | Why |
| --- | --- |
| `ssl_ciphers HIGH:!aNULL:!MD5;` | `!MD5` removes MD5. This is nginx's default cipher string. |
| `ssl_ciphers HIGH:!aNULL:!3DES;` | `!3DES` removes 3DES. |
| `SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1` | each `-` token removes a version. |
| `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` and `curves X25519MLKEM768:X25519:secp256r1` | a list of groups. This is the line that turns the hybrid group on. |
| `ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;` | cipher-suite names, not keys. |
| `jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RC4, DES, MD5withRSA` | what Java refuses. |
| `secureOptions: constants.SSL_OP_NO_SSLv3` | what Node turns off. |
| `ssl_protocols TLSv1.2 TLSv1.3;  # TLSv1 and TLSv1.1 removed in 2023` | current versions, with a comment. |

### Still missed

| Line | Why |
| --- | --- |
| `ssl_certificate_key /etc/nginx/certs/app.key;` | the key is checked by the file scan, not by this line. |
| `MessageDigest.getInstance(digestName)` | the algorithm is held in a variable. |
| `We still support sha1 for legacy partners.` | prose. The scan cannot tell a sentence from a setting. |
| A spelling none of the patterns know | see `patterns()` in `crates/kalpqc/src/code.rs` for the list, and add to it. |

### Two things to check before trusting a config scan

- **An empty assessment is not a clean result.** A directory with no file the collector reads gives `scores.empty: true` and a `null` readiness.
- **`KQ-AGI-001` fails on every labelled line.** It says the line names an algorithm. That is true by construction. Treat it as a count, not as a finding. Leave it out with `--skip-check KQ-AGI-001` when it is noise.

## Files on disk

| File | What the file scan reports |
| --- | --- |
| `.crt`, `.pem` (certificate only), `.cer`, `.der` | subject, issuer, validity, key type and size, signature hash. `KQ-TLS-010`, `KQ-TLS-011`, `KQ-TLS-014`, `KQ-AGI-007`, and the file deadlines apply. |
| `.key`, `.pem` with a key | `KQ-FILE-001` fails with severity critical when the key is unencrypted and world-readable. An RSA key's size is checked by `KQ-FILE-002`. |
| `.p12`, `.pfx` | listed. A password-protected store is inventoried and not opened. |
| `.jks` | listed as present. Not opened. |
| `.pem` with a certificate **and** a key | read as both. The key decides the kind and its size is checked. The certificate adds its dates and signature hash. An EC key names its curve. See [proxies/haproxy.md](proxies/haproxy.md). |

Run the file scan as a user that can read the key files. A key the scan cannot read is listed in `scan_errors` in `report.json`:

```text
cannot read /etc/ssl/private/site.key: Permission denied (os error 13)
```

The scan still exits 0. Check `scan_errors` in automation.

## A checklist before a proxy change goes live

1. Every hostname the proxy serves has been scanned by name.
2. Under `tls-hygiene`, no check fails except `KQ-TLS-008` on a private CA that was not passed with `--ca`.
3. `tls.groups` in `report.json` contains `X25519MLKEM768` for each public listener.
4. The certificate lifetime is 366 days or less and more than 60 days remain.
5. No private key file under the configuration tree is world-readable.
6. `diff.md` against the previous release shows no new weak crypto.

## How the lab results were produced

Six containers on a private Docker network, with ports published on `127.0.0.1` only: `nginx:stable`, `nginx:mainline`, `haproxy:3.5`, `haproxy:3.4`, `caddy:2`, and `envoyproxy/envoy:v1.36-latest`, all proxying to one plain HTTP origin. Each proxy was configured with a legacy listener, a listener with no explicit key-exchange setting, and a listener with an explicit hybrid group. Certificates were generated for the lab: RSA-2048, RSA-1024, ECDSA P-256, a SHA-1 signed one, an expiring one, and an expired one. Every listener was scanned by hostname with `bank-baseline`, and the key-exchange result was confirmed independently with `openssl s_client`.

The same test against your own images takes about ten minutes and answers the only question that matters: what do your listeners serve?

Scan only systems you are authorized to test.
