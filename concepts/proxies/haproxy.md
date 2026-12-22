# HAProxy

Checked against `haproxy:3.5` (3.5.1) and `haproxy:3.4` (3.4.10, LTS), both on Debian 13 with OpenSSL 3.5.10, using KalPQC 0.4.5 for the listener results on 22 December 2026. The file and configuration behaviour on this page was checked against 0.4.5. The two images gave identical results.

Start with [../reverse-proxies.md](../reverse-proxies.md) for the method. This page covers what is specific to HAProxy when you verify it for Post-Quantum Cryptography (PQC) readiness.

## Where TLS is configured

| File | Read by a directory walk? |
| --- | --- |
| `haproxy.cfg`, at `/usr/local/etc/haproxy/haproxy.cfg` in the official image | yes, `.cfg` is a scanned suffix |
| The PEM bundle named by `crt` on a `bind` line | yes. The file scan reports the key. See [below](#combined-pem-files-what-the-file-scan-reports). |
| A `crt-list` file | only if it has a scanned suffix or you pass it with `--path`. A `certs.lst` has none. |

The HAProxy 3.5 manual describes the `crt` file as "a PEM file containing both the required certificates and any associated private keys", built by concatenating the certificate, any intermediates, and the key. A `crt-list` line is `<crtfile> [[<sslbindconf> ...]] [[!]<snifilter> ...]`, which attaches TLS options and a server-name filter to each certificate.

## Scan

```bash
# The listeners. One target per name the frontends serve.
kalpqc scan www.example.com api.example.com --profile bank-baseline --no-dns --no-monitor --out kalpqc-out

# The configuration tree, bundles included.
kalpqc scan --path /etc/haproxy --no-dns --no-monitor --out kalpqc-files
```

## From a finding to the directive

| Check | Fails when | Directive or action |
| --- | --- | --- |
| `KQ-TLS-002`, `KQ-TLS-003` | TLS 1.0 or TLS 1.1 is accepted | `ssl-min-ver TLSv1.2` on the `bind`, or `ssl-default-bind-options ssl-min-ver TLSv1.2` in `global`. The manual gives the default as `TLSv1.2`. The legacy cause is `ssl-min-ver TLSv1.0`. |
| `KQ-TLS-005` | RC4 or 3DES is accepted | `ciphers <list>` for TLS 1.2 and earlier, in OpenSSL cipher-string form. `ciphersuites <list>` for TLS 1.3. |
| `KQ-TLS-006`, `KQ-TLS-007`, `KQ-TLS-015` | the certificate is expired, or has 30 or 60 days left | Replace the bundle. "The crt-list can be manipulated dynamically over the stats socket." |
| `KQ-AGI-007` | the certificate lifetime is over 366 days | Ask the CA for a shorter lifetime at the next renewal. |
| `KQ-TLS-008` | the chain is not trusted by the public roots or by the `--ca` bundle | Concatenate each intermediate into the bundle after the leaf. A private CA fails this check unless its certificate is passed with `--ca`. |
| `KQ-TLS-009` | no name on the certificate matches | The server-name filter on the `crt-list` line, the scanned name, and a subject alternative name must agree. |
| `KQ-TLS-010`, `KQ-TLS-011` | the certificate is signed with SHA-1, or the RSA key is under 2048 bits | Reissue the certificate. |
| `KQ-TLS-012` | no HSTS header on `GET /` | `http-response set-header Strict-Transport-Security "max-age=31536000; includeSubDomains"` |
| `KQ-TLS-013`, `KQ-AGI-005`, `KQ-AGI-003` | no hybrid key-exchange group | `curves` on the `bind`, or `ssl-default-bind-curves` in `global`. See below. |
| `KQ-HTTP-001` | `X-Content-Type-Options` or `X-Frame-Options` is missing | `http-response set-header X-Content-Type-Options nosniff` and `http-response set-header X-Frame-Options DENY` |
| `KQ-FILE-001` | the bundle is unencrypted and world-readable | `chmod 640 site.pem` with a group HAProxy can read. |

`http-response` rules change responses that come back from a backend. A frontend that answers by itself with `http-request return` never reaches them. In the lab, HSTS set only with `http-response set-header` was not sent on such a frontend and `KQ-TLS-012` failed. Put the headers on the `return` line there. This line was tested in the lab:

```haproxy
http-request return status 200 content-type text/plain lf-string "ok\n" hdr Strict-Transport-Security "max-age=31536000; includeSubDomains" hdr X-Content-Type-Options nosniff hdr X-Frame-Options DENY
```

Such a frontend answers 200 to every path, so `KQ-HTTP-002` and `KQ-HTTP-003` fail on it. See [catch-all responses](../reverse-proxies.md#catch-all-responses).

`KQ-TLS-014` and the two NIST IR 8547 rows fail on every RSA or EC certificate. They are migration inventory. See [../reverse-proxies.md](../reverse-proxies.md#what-a-healthy-proxy-still-reports).

## Hybrid key exchange

The HAProxy 3.5 manual does not mention ML-KEM. The key-exchange groups are those of the OpenSSL that HAProxy was built against.

- Both lab images link OpenSSL 3.5.10. With no `curves` setting, each negotiated `X25519MLKEM768`, confirmed with `openssl s_client` and by the scan.
- A `curves` list replaces the OpenSSL default. The manual's own example, `"X25519:P-256"`, removes the hybrid group. In the lab, a `bind` with `curves X25519:P-256` negotiated X25519 only and failed `KQ-TLS-013`, `KQ-AGI-003`, and `KQ-AGI-005`.
- HAProxy linked against an OpenSSL older than 3.5 cannot offer the group, whatever the setting says.

To pin the list, name the hybrid group first. This line was tested in the lab:

```haproxy
bind :443 ssl crt /usr/local/etc/haproxy/site.pem curves X25519MLKEM768:X25519:secp256r1 alpn h2,http/1.1
```

## Results from the lab

Five frontends on one HAProxy, each proxying to the same origin or answering directly. The three main policies are listed here. The other two are described in the text above. All were scanned by hostname with `bank-baseline`.

| Listener | Policy | Versions accepted | Hybrid group | Certificate | Failed checks |
| --- | --- | --- | --- | --- | --- |
| A | legacy: `ssl-min-ver TLSv1.0 ciphers ALL:@SECLEVEL=0`, no HSTS | TLS 1.0, 1.1, 1.2, 1.3 | `X25519MLKEM768` | RSA-2048 | `KQ-HTTP-001`, `KQ-TLS-002`, `003`, `008`, `012`, `014`, and the two NIST rows |
| B | library defaults, HSTS and headers added | TLS 1.3 | `X25519MLKEM768` | RSA-2048 | `KQ-TLS-008`, `KQ-TLS-014`, and the two NIST rows |
| C | explicit hybrid list | TLS 1.3 | `X25519MLKEM768` | RSA-2048 | same as B |

Listener A enabled 83 TLS 1.2 cipher suites and `KQ-TLS-005` still passed, because current OpenSSL builds do not include RC4 or 3DES. That check is for old appliances.

## Combined PEM files: what the file scan reports

HAProxy's standard layout puts the certificate and the key in one file. KalPQC 0.4.5 reads such a file as both. The key decides the kind, so the key checks apply, and the certificate adds its subject, dates, and signature hash. Measured on a lab set:

| Bundle content | `file.kind` | `cert.key_type` | `cert.key_bits` | `cert.curve` | Checks that fail |
| --- | --- | --- | --- | --- | --- |
| certificate, then an RSA-2048 key in PKCS#8 form | `private_key` | `RSA` | `2048` | `null` | none of the key or certificate checks |
| Ed25519 key, then its certificate | `private_key` | `Ed25519` | `256` | `ed25519` | none of the key or certificate checks |
| certificate, then an RSA-1024 key in PKCS#1 form | `private_key` | `RSA` | `1024` | `null` | `KQ-FILE-002`, `KQ-TLS-011` |
| RSA-2048 certificate, then an RSA-1024 key in PKCS#8 form | `private_key` | `RSA` | `1024` | `null` | `KQ-FILE-002`, `KQ-TLS-011`. The stored key is the authority on the size. |
| certificate, then an EC key on P-256 | `private_key` | `EC` | `256` | `secp256r1` | `KQ-DL-in-cca-dsc-2027` |
| certificate signed with SHA-1, then its key | `private_key` | `RSA` | `2048` | `null` | `KQ-TLS-010` |
| certificate, then an encrypted key | `private_key` | from the certificate | from the certificate | `null` | none of the key checks. `KQ-FILE-001` passes. |

What this means for a bundle:

- `KQ-FILE-001` applies. A world-readable bundle with an unencrypted key is a critical finding.
- The key size is checked. A 1024-bit RSA key inside a bundle fails `KQ-FILE-002` and `KQ-TLS-011`, the same as a separate `.key` file.
- The expiry date, lifetime, and signature hash of the embedded certificate are reported. `KQ-TLS-010`, `KQ-TLS-015`, and `KQ-AGI-007` run on it.
- The CBOM lists two components for a bundle, the certificate and the key.

Before 0.4.5 a bundle was read as a key only, its PKCS#8 RSA key was labelled `EC` with 0 bits, and the certificate inside was not read.

What to do:

1. Scan the bundle as it is. No change to the layout is needed.
2. For the served chain, the listener scan is still the source. It reads what the proxy sends to a client, including intermediates.

## A frontend that passes

Listener B, with conventional paths:

```haproxy
frontend https-in
    bind :443 ssl crt /usr/local/etc/haproxy/site.pem alpn h2,http/1.1
    http-response set-header Strict-Transport-Security "max-age=31536000; includeSubDomains"
    http-response set-header X-Content-Type-Options nosniff
    http-response set-header X-Frame-Options DENY
    default_backend app
```

With a certificate from a public CA, this frontend leaves `KQ-TLS-014` and the two NIST rows. On an image linked against OpenSSL 3.5 or later it offers the hybrid group by default. Add `curves X25519MLKEM768:X25519:secp256r1` to the `bind` line to pin it instead.

## Caveats

- **`strict-sni` refuses a client that sends no server name.** The manual: "The SSL/TLS negotiation is allowed only if the client provided an SNI that matches a certificate." Scan such a bind by hostname. An address gets a failed handshake.
- **One line, two false positives.** A `bind` line that names `secp256r1` in `curves` is labelled ECDSA, and a `ciphers` list that ends in `:!3DES:!MD5` is labelled MD5. See [../reverse-proxies.md](../reverse-proxies.md#the-config-scan).
- **`ssl-min-ver TLSv1.1` is not matched in the config scan.** The `TLSv1.0` spelling is. The listener scan catches both.
- **Server-line TLS settings are invisible.** Whether a backend server line uses `ssl verify required` with a CA file is not something a scan of the frontend can see. Scan the backend's listener directly.

Sources: the HAProxy 3.5 configuration manual at docs.haproxy.org, and the OpenSSL 3.5 change log.
