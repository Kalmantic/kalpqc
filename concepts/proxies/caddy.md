# Caddy

Checked against `caddy:2` (v2.11.9, built with Go 1.24.4), using KalPQC 0.4.5 for the listener results on 22 December 2026. The file and configuration behaviour on this page was checked against 0.4.6.

Start with [../reverse-proxies.md](../reverse-proxies.md) for the method. This page covers what is specific to Caddy when you verify it for Post-Quantum Cryptography (PQC) readiness.

## Where TLS is configured

| File | Read by a directory walk? |
| --- | --- |
| `Caddyfile`, at `/etc/caddy/Caddyfile` in the official image | yes. A walk reads a file named `Caddyfile` or `*.Caddyfile`, with no suffix. |
| `caddy.json` | yes, `.json` is a scanned suffix |
| Issued certificates, under Caddy's data directory (`/data` in the official image) as `<domain>.crt` and `<domain>.key` | yes. Both suffixes are scanned. |

## Scan

```bash
# The site address is the target. Caddy chooses the certificate by server name.
kalpqc scan www.example.com --profile bank-baseline --no-dns --no-monitor --out kalpqc-out

# The Caddyfile, named explicitly.
kalpqc scan --path /etc/caddy/Caddyfile --no-dns --no-monitor --out kalpqc-caddyfile

# Or the whole directory, which includes the Caddyfile.
kalpqc scan --path /etc/caddy --no-dns --no-monitor --out kalpqc-caddy
```

`kalpqc scan --path /etc/caddy` reads no file and reports an empty assessment: `scores.empty` is `true` and readiness is `null`. That is "not assessed", not "clean".

## Scan Caddy by its site address

Caddy matches an incoming connection to a site block by server name. With no server name, or one that matches no block, the handshake does not complete.

Measured on the same listener:

| Target | Certificate facts | Hybrid group | Failed checks |
| --- | --- | --- | --- |
| `app.127.0.0.1.nip.io:8462` (the site address) | collected | `X25519MLKEM768` | `KQ-TLS-008`, `KQ-TLS-014`, and the two NIST rows |
| `127.0.0.1:8462` (the address) | none. Key type, expiry date, and signature hash are all absent. | shown as supported | `KQ-TLS-008` only |

An address scan of Caddy looks better than the site is. The certificate checks are skipped, because there is no certificate to check them against, and nothing reports that.

## From a finding to the directive

| Check | Fails when | Directive or action |
| --- | --- | --- |
| `KQ-TLS-002`, `KQ-TLS-003` | TLS 1.0 or TLS 1.1 is accepted | `protocols tls1.2 tls1.3` inside the `tls` block. The documented default is a minimum of `tls1.2`, so these pass unless the line says otherwise. |
| `KQ-TLS-005` | RC4 or 3DES is accepted | `ciphers <cipher_suites...>`. The documentation says cipher suites "are not customizable for TLS 1.3". |
| `KQ-TLS-006`, `KQ-TLS-007`, `KQ-TLS-015` | the certificate is expired, or has 30 or 60 days left | Caddy renews managed certificates in a renewal window set by `renewal_window_ratio`. For a loaded certificate, replace the file and reload. |
| `KQ-AGI-007` | the certificate lifetime is over 366 days | Set by the CA for managed certificates. |
| `KQ-TLS-008` | the chain is not trusted by the public roots or by the `--ca` bundle | Managed certificates from a public ACME CA chain correctly. A `tls internal` certificate fails this check unless its issuer is passed with `--ca`. |
| `KQ-TLS-009` | no name on the certificate matches | The site address, the scanned name, and a subject alternative name must agree. |
| `KQ-TLS-010`, `KQ-TLS-011` | the certificate is signed with SHA-1, or the RSA key is under 2048 bits | `key_type` for managed keys. Reissue a loaded certificate. |
| `KQ-TLS-012` | no HSTS header on `GET /` | `header Strict-Transport-Security "max-age=31536000; includeSubDomains"`. Caddy does not send it by default. |
| `KQ-TLS-013`, `KQ-AGI-005`, `KQ-AGI-003` | no hybrid key-exchange group | `curves <groups...>` inside the `tls` block. See below. |
| `KQ-HTTP-001` | `X-Content-Type-Options` or `X-Frame-Options` is missing | `header X-Content-Type-Options nosniff` and `header X-Frame-Options DENY` |

`key_type` accepts `ed25519`, `p256`, `p384`, `rsa2048`, and `rsa4096`. None is post-quantum, so `KQ-TLS-014` and the two NIST IR 8547 rows fail on every Caddy-managed certificate. See [../reverse-proxies.md](../reverse-proxies.md#what-a-healthy-proxy-still-reports).

## Hybrid key exchange

Caddy's TLS is Go's `crypto/tls`. Go 1.24 enabled `X25519MLKEM768` by default.

- The lab server, v2.11.9 on Go 1.24.4, negotiated `X25519MLKEM768` with no `curves` setting. Its groups were `x25519` and `X25519MLKEM768`.
- The `tls` documentation lists the supported groups as `x25519mlkem768` (marked PQC), `x25519`, `secp256r1`, `secp384r1`, and `secp521r1`, and says "It is recommended to not change the defaults."
- A `curves` line replaces the defaults. In the lab, `curves secp256r1` removed the hybrid group and failed `KQ-TLS-013`, `KQ-AGI-003`, and `KQ-AGI-005`.

To name it explicitly, as tested:

```caddyfile
tls /etc/caddy/certs/site.crt /etc/caddy/certs/site.key {
	protocols tls1.2 tls1.3
	curves x25519mlkem768 x25519
}
```

A Caddy built with a Go release before 1.24 cannot offer the group. Check `caddy version` and the Go release it was built with, then scan.

## Results from the lab

Three site blocks on one Caddy, each proxying to the same origin. Scanned by site address with `bank-baseline`.

| Listener | What it tests | Versions reported | Hybrid group | Certificate | Failed checks |
| --- | --- | --- | --- | --- | --- |
| A | `curves secp256r1`, RSA-1024 certificate, no HSTS | TLS 1.3 | none | RSA-1024 | `KQ-HTTP-001`, `KQ-AGI-003`, `KQ-AGI-005`, `KQ-TLS-008`, `011`, `012`, `013`, `014`, and the two NIST rows |
| B | defaults only | TLS 1.3 | `X25519MLKEM768` | RSA-2048 | `KQ-TLS-008`, `KQ-TLS-014`, and the two NIST rows |
| C | explicit hybrid list | TLS 1.3 | `X25519MLKEM768` | RSA-2048 | same as B |

Listener C allows TLS 1.2 and the scan still reported TLS 1.3 only. KalPQC's TLS 1.2 probe offers CBC-SHA and RSA key-exchange suites. Go enables AES-GCM and ChaCha20 with ECDHE for TLS 1.2 and rejects the probe. Read `tls.versions` as "the versions that answered these probes", not as the full protocol range.

## A site block that passes

Listener B, with conventional paths:

```caddyfile
www.example.com {
	tls /etc/caddy/certs/www.example.com.crt /etc/caddy/certs/www.example.com.key
	header {
		Strict-Transport-Security "max-age=31536000; includeSubDomains"
		X-Content-Type-Options nosniff
		X-Frame-Options DENY
	}
	reverse_proxy 127.0.0.1:8080
}
```

With a certificate from a public CA, this block leaves `KQ-TLS-014` and the two NIST rows. On a current Caddy it offers the hybrid group by default.

## Caveats

- **A `Caddyfile` with another name is not read by a walk.** Pass it by name, or end the name with `.Caddyfile`.
- **Scan by the site address.** An address scan collects no certificate facts and reports nothing wrong.
- **The config scan reads Caddy's spellings.** `protocols tls1.0 tls1.2` is reported as legacy TLS. A `curves` line is a list of groups and is not reported. Before 0.4.6 the reverse was true.
- **HTTP/3 is not scanned.** Caddy serves HTTP/3 on UDP 443 by default. KalPQC uses TCP.
- **A `tls` setting in a snippet** applies to every site that imports it. Scan each site address separately.

Sources: the Caddyfile `tls` directive documentation at caddyserver.com, and the Go blog post on X25519MLKEM768 in Go 1.24.
