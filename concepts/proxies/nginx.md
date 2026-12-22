# nginx

Checked against `nginx:stable` (1.30.9) and `nginx:mainline` (1.31.11), both on Debian 13 with OpenSSL 3.5.10, using KalPQC 0.4.5 for the listener results on 22 December 2026. The file and configuration behaviour on this page was checked against 0.4.6. The two images gave identical results.

Start with [../reverse-proxies.md](../reverse-proxies.md) for the method. This page covers what is specific to nginx when you verify it for Post-Quantum Cryptography (PQC) readiness.

## Where TLS is configured

| File | Read by a directory walk? |
| --- | --- |
| `nginx.conf`, `conf.d/*.conf`, `snippets/*.conf` | yes, `.conf` is a scanned suffix |
| `sites-enabled/*` | yes. The directory is recognised by name, and the links to `sites-available` are followed. |
| certificates and keys named by `ssl_certificate` and `ssl_certificate_key` | yes where they live, if the scan user can read them |

## Scan

```bash
# The listeners. One target per server_name.
kalpqc scan www.example.com api.example.com --profile bank-baseline --no-dns --no-monitor --out kalpqc-out

# The configuration tree and the certificate directories.
kalpqc scan --path /etc/nginx --path /etc/ssl/certs --path /etc/ssl/private --no-dns --no-monitor --out kalpqc-files

# One vhost file on its own, as when a change is about to go live.
kalpqc scan --path /etc/nginx/sites-enabled/legacy-site --no-dns --no-monitor --out kalpqc-legacy
```

## From a finding to the directive

| Check | Fails when | Directive or action |
| --- | --- | --- |
| `KQ-TLS-002`, `KQ-TLS-003` | TLS 1.0 or TLS 1.1 is accepted | `ssl_protocols TLSv1.2 TLSv1.3;` This is the default since 1.27.3. An older line such as `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` is the usual cause. |
| `KQ-TLS-005` | RC4 or 3DES is accepted | `ssl_ciphers`. The default is `HIGH:!aNULL:!MD5`. TLS 1.3 suites are set with `ssl_conf_command Ciphersuites`. |
| `KQ-TLS-006`, `KQ-TLS-007`, `KQ-TLS-015` | the certificate is expired, or has 30 or 60 days left | `ssl_certificate`. Renew and reload. |
| `KQ-AGI-007` | the certificate lifetime is over 366 days | Ask the CA for a shorter lifetime at the next renewal. |
| `KQ-TLS-008` | the chain is not trusted by the public roots or by the `--ca` bundle | The `ssl_certificate` file must hold the leaf first and then each intermediate. A private CA fails this check unless its certificate is passed with `--ca`. |
| `KQ-TLS-009` | no name on the certificate matches | `server_name` and the scanned name must agree with a subject alternative name. |
| `KQ-TLS-010`, `KQ-TLS-011` | the certificate is signed with SHA-1, or the RSA key is under 2048 bits | Reissue the certificate. |
| `KQ-TLS-012` | no HSTS header on `GET /` | `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;` |
| `KQ-TLS-013`, `KQ-AGI-005`, `KQ-AGI-003` | no hybrid key-exchange group | `ssl_ecdh_curve`. See below. |
| `KQ-HTTP-001` | `X-Content-Type-Options` or `X-Frame-Options` is missing | `add_header X-Content-Type-Options nosniff always;` and `add_header X-Frame-Options DENY always;` |
| `KQ-HTTP-002` | `/.git/HEAD` answers with 200, 401, or 403 | `location ^~ /.git { return 404; }`. A `deny all` answers 403 and still fails the check. |
| `KQ-HTTP-003` | an admin path answers with 200, 401, or 403 | Confirm each path is meant to exist. A 401 or 403 behind authentication is expected. |
| `KQ-FILE-001` | a private key is unencrypted and world-readable | Remove the other-users read bit: `chmod 640 site.key`. The master process reads the key as root. |

`KQ-TLS-014` and the two NIST IR 8547 rows fail on every RSA or EC certificate. They are migration inventory. See [../reverse-proxies.md](../reverse-proxies.md#what-a-healthy-proxy-still-reports).

### Headers on paths other than `/`

KalPQC reads headers only from `GET /`. nginx inherits `add_header` from the `server` block into a `location` only when that `location` has no `add_header` of its own. A `location` that sets one header loses all the others. The scan does not visit those paths.

## Hybrid key exchange

nginx does not implement key exchange. It uses the groups of the OpenSSL it was built against.

- `ssl_ecdh_curve` defaults to `auto`, which nginx documents as "a list built into the OpenSSL library".
- OpenSSL 3.5 changed that built-in list to start with `X25519MLKEM768`. An nginx on OpenSSL 3.5 or later offers the hybrid group with no configuration.
- An nginx linked against an older OpenSSL cannot offer it, whatever the directive says.

To pin the list, name the hybrid group first. This form was tested in the lab and negotiated `X25519MLKEM768`:

```nginx
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

The nginx documentation also shows a tuple form for OpenSSL 3.5 or later, where the hybrid group sits in its own tuple so that it can be requested through HelloRetryRequest:

```nginx
ssl_ecdh_curve "X25519MLKEM768 / X25519:prime256v1";
```

Do not pin a classic-only list such as `ssl_ecdh_curve X25519;`. It removes the hybrid group.

Hybrid key exchange needs TLS 1.3. A listener with `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` has no group to negotiate.

## Results from the lab

One nginx, seven listeners, each with one policy. Scanned by hostname with `bank-baseline`.

| Listener | What it tests | Versions accepted | Hybrid group | Certificate | Failed checks |
| --- | --- | --- | --- | --- | --- |
| A | legacy policy | TLS 1.0, 1.1, 1.2 | none | RSA-1024 | `KQ-HTTP-001`, `KQ-AGI-003`, `KQ-AGI-005`, `KQ-TLS-002`, `003`, `008`, `011`, `012`, `013`, `014`, and the two NIST rows |
| B | modern, no explicit group | TLS 1.2, 1.3 | `X25519MLKEM768` | RSA-2048 | `KQ-TLS-008`, `KQ-TLS-014`, and the two NIST rows |
| C | modern, explicit hybrid list | TLS 1.2, 1.3 | `X25519MLKEM768` | RSA-2048 | same as B |
| D | two virtual hosts on one port | TLS 1.2, 1.3 | `X25519MLKEM768` | RSA-2048, 4 days left | `KQ-HTTP-001`, `KQ-TLS-007`, `008`, `012`, `014`, `015`, and the two NIST rows |
| E | client certificate required | TLS 1.2, 1.3 | `X25519MLKEM768` | RSA-2048 | `KQ-HTTP-001`, `KQ-TLS-008`, `012`, `014`, and the two NIST rows |
| F | expired certificate | TLS 1.2, 1.3 | `X25519MLKEM768` | RSA-2048, expired | `KQ-HTTP-001`, `KQ-TLS-006`, `007`, `008`, `012`, `014`, `015`, and the two NIST rows |
| G | ECDSA certificate, modern | TLS 1.3 | `X25519MLKEM768` | EC P-256 | `KQ-TLS-008`, `KQ-TLS-014`, and the two NIST rows |

Listener B's groups were `x25519`, `secp384r1`, and `X25519MLKEM768`. Listener C's were `x25519` and `X25519MLKEM768`, because its list names `prime256v1` and not `secp384r1`.

## A `server` block that passes

Listener B, with the lab paths replaced by conventional ones:

```nginx
server {
    listen 443 ssl;
    server_name www.example.com;

    ssl_certificate     /etc/nginx/certs/www.example.com.crt;
    ssl_certificate_key /etc/nginx/certs/www.example.com.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_session_tickets off;
    ssl_session_timeout 1d;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;

    location / { proxy_pass http://127.0.0.1:8080; }
}
```

With a certificate from a public CA, this block leaves `KQ-TLS-014` and the two NIST rows. Add `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` to pin the hybrid group instead of relying on the OpenSSL default.

## Caveats

- **`ssl_protocols` in a virtual host was ignored before 1.29.2.** The 1.29.2 changelog says the directive now "works in a virtual server different from the default server". On older nginx, each `server` block could state its own protocols and the default server's line applied. Scan every virtual host by name. The configuration alone does not tell you what is served.
- **RSA-1024 does not load on a current image.** nginx stopped at start with `SSL_CTX_use_certificate(...) failed (SSL: ... ee key too small)`. A short key is therefore a file-scan finding on a modern host, not a live one. `ssl_conf_command CipherString DEFAULT:@SECLEVEL=0` did not help, placed before or after the certificate lines. The lab served one only by lowering the system-wide OpenSSL security level in `openssl.cnf`, as an unpatched host would have it.
- **The config scan is a text search.** It reports `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` and `openssl genrsa -out key.pem 1024`. It leaves `ssl_ciphers HIGH:!aNULL:!MD5`, a curve list such as `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1`, and a comment at the end of a line alone. It still reports prose that names an algorithm. See [../reverse-proxies.md](../reverse-proxies.md#the-config-scan).
- **A mutual TLS listener fails `KQ-TLS-012` and `KQ-HTTP-001` on its error page.** Add the headers with `always` at the `server` level if you want them verified there.
- **Keys held in a provider store** (`ssl_certificate_key store:pkcs11:...`) are not seen by the file scan.

Sources: the nginx `ngx_http_ssl_module` documentation and the nginx changelog at nginx.org, and the OpenSSL 3.5 change log.
