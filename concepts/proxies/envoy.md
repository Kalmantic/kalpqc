# Envoy

Checked against `envoyproxy/envoy:v1.36-latest` (1.36.13, built with BoringSSL), using KalPQC 0.4.5 for the listener results on 22 December 2026. The file and configuration behaviour on this page was checked against 0.4.6.

Start with [../reverse-proxies.md](../reverse-proxies.md) for the method. This page covers what is specific to Envoy when you verify it for Post-Quantum Cryptography (PQC) readiness.

## Where TLS is configured

| Source | Read by a directory walk? |
| --- | --- |
| A static bootstrap file such as `envoy.yaml` | yes, `.yaml` is a scanned suffix |
| Configuration delivered by a control plane over xDS | no. There is no file to read. Scan the listeners. |
| Certificate and key files named by `tls_certificates` | yes where they live, if the scan user can read them |
| Certificates delivered by SDS | no. Scan the listeners. |

The TLS settings of a listener live in a `DownstreamTlsContext` attached to the filter chain through the `envoy.transport_sockets.tls` transport socket. The fields that matter to a scan are in `common_tls_context`:

| Field | Meaning |
| --- | --- |
| `tls_certificates` | certificate chain and private key, each a `DataSource` such as `{ filename: ... }` |
| `tls_certificate_sds_secret_configs` | the same, fetched over SDS |
| `validation_context` | how peer certificates are validated. Used on a listener only with client certificates. |
| `alpn_protocols` | the ALPN list, for example `h2,http/1.1` |
| `tls_params.tls_minimum_protocol_version` | default `TLSv1_2` |
| `tls_params.tls_maximum_protocol_version` | default `TLSv1_3` |
| `tls_params.cipher_suites` | TLS 1.0 to 1.2 only. "This setting has no effect when negotiating TLS 1.3." |
| `tls_params.ecdh_curves` | "If specified, the TLS connection will only support the specified ECDH curves." |
| `tls_params.signature_algorithms` | an optional allow list |

HSTS and the other headers are set with `response_headers_to_add` on a route or a virtual host, not in the TLS context.

## Scan

```bash
# The listeners. One target per host the filter chains match.
kalpqc scan www.example.com --profile bank-baseline --no-dns --no-monitor --out kalpqc-out

# A static configuration file and the certificate directory.
kalpqc scan --path /etc/envoy --no-dns --no-monitor --out kalpqc-files
```

A filter chain can carry a list of `server_names`, so that it is used only for connections with that server name. Scan each of those names. An address scan reaches whichever filter chain has no name filter.

## From a finding to the directive

| Check | Fails when | Field or action |
| --- | --- | --- |
| `KQ-TLS-002`, `KQ-TLS-003` | TLS 1.0 or TLS 1.1 is accepted | `tls_params.tls_minimum_protocol_version: TLSv1_2`. The legacy cause is `TLSv1_0` or `TLSv1_1`. |
| `KQ-TLS-005` | RC4 or 3DES is accepted | `tls_params.cipher_suites`, for TLS 1.2 and earlier. |
| `KQ-TLS-006`, `KQ-TLS-007`, `KQ-TLS-015` | the certificate is expired, or has 30 or 60 days left | Replace the files and drain, or push a new SDS secret. |
| `KQ-AGI-007` | the certificate lifetime is over 366 days | Ask the CA for a shorter lifetime at the next renewal. |
| `KQ-TLS-008` | the chain is not trusted by the public roots or by the `--ca` bundle | The chain file must hold the leaf and each intermediate. A private CA fails this check unless its certificate is passed with `--ca`. |
| `KQ-TLS-009` | no name on the certificate matches | The route's domain, the scanned name, and a subject alternative name must agree. |
| `KQ-TLS-010`, `KQ-TLS-011` | the certificate is signed with SHA-1, or the RSA key is under 2048 bits | Reissue the certificate. |
| `KQ-TLS-012` | no HSTS header on `GET /` | `response_headers_to_add` with `Strict-Transport-Security: max-age=31536000; includeSubDomains` |
| `KQ-TLS-013`, `KQ-AGI-005`, `KQ-AGI-003` | no hybrid key-exchange group | `tls_params.ecdh_curves`. See below. |
| `KQ-HTTP-001` | `X-Content-Type-Options` or `X-Frame-Options` is missing | `response_headers_to_add` with `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY` |
| `KQ-FILE-001` | a private key is unencrypted and world-readable | Remove the other-users read bit. |

`KQ-TLS-014` and the two NIST IR 8547 rows fail on every RSA or EC certificate. They are migration inventory. See [../reverse-proxies.md](../reverse-proxies.md#what-a-healthy-proxy-still-reports).

## Hybrid key exchange

Envoy's TLS is BoringSSL, and the `X25519MLKEM768` group is present in the 1.36.13 binary. Whether a listener offers it depends on `ecdh_curves`:

- **With no `tls_params` at all, the lab listener did not negotiate the hybrid group.** It answered X25519. Offered only `X25519MLKEM768`, it sent a handshake failure. It also rejected P-384 and accepted P-256. The scan reported groups `x25519` and failed `KQ-TLS-013`, `KQ-AGI-003`, and `KQ-AGI-005`.
- **With the hybrid named in `ecdh_curves`, the listener negotiated `X25519MLKEM768`.** This was confirmed with `openssl s_client`.

The API reference for the latest Envoy release lists the default curves for non-FIPS builds as `X25519MLKEM768`, `X25519`, `P-256`, and `P-384`. The 1.36.13 image behaved differently. The default is version-dependent, so name the group explicitly:

```yaml
transport_socket:
  name: envoy.transport_sockets.tls
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
    common_tls_context:
      tls_certificates:
        - certificate_chain: { filename: /etc/envoy/certs/site.crt }
          private_key: { filename: /etc/envoy/certs/site.key }
      tls_params:
        tls_minimum_protocol_version: TLSv1_2
        ecdh_curves: [X25519MLKEM768, X25519, P-256]
```

Write the list in full. `ecdh_curves` is an allow list: any group you leave out is refused.

## Results from the lab

Three listeners on one Envoy, each proxying to the same origin. Scanned by hostname with `bank-baseline`.

| Listener | What it tests | Versions reported | Hybrid group | Certificate | Failed checks |
| --- | --- | --- | --- | --- | --- |
| A | SHA-1 certificate, `ecdh_curves: [X25519, P-256]`, no HSTS | TLS 1.3 | none | RSA-2048, SHA-1 | `KQ-HTTP-001`, `KQ-AGI-003`, `KQ-AGI-005`, `KQ-TLS-008`, `010`, `012`, `013`, `014`, and the two NIST rows |
| B | no `tls_params` | TLS 1.3 | none | RSA-2048 | `KQ-AGI-003`, `KQ-AGI-005`, `KQ-TLS-008`, `013`, `014`, and the two NIST rows |
| C | explicit hybrid list | TLS 1.3 | `X25519MLKEM768` | RSA-2048 | `KQ-TLS-008`, `KQ-TLS-014`, and the two NIST rows |

Listener B is the one to remember. It is a correct, unremarkable configuration that serves HSTS and modern protocol versions, and it has no hybrid key exchange on this Envoy version.

## Caveats

- **Envoy refuses to load an RSA key under 2048 bits.** The lab listener stopped at start with "Failed to load certificate chain ... only RSA certificates with 2048-bit or larger keys are supported". A short key is a file-scan finding here, not a live one. That is why listener A tests a SHA-1 certificate instead.
- **The config scan reads IANA names.** `cipher_suites: - TLS_RSA_WITH_RC4_128_SHA` and `tls_minimum_protocol_version: TLSv1_0` are caught. `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` is a suite name and `ecdh_curves: [X25519, P-256]` is a curve list, and neither is reported. Before 0.4.6 the first was missed and the last two were reported.
- **Upstream TLS is not the proxy's listener.** Whether Envoy verifies a backend certificate is set in an `UpstreamTlsContext` and is not visible from the front. Scan the backend's listener to see what it offers.
- **Client certificate settings are not assessed.** `require_client_certificate` and `validation_context` on a listener decide who may connect. KalPQC presents no certificate and does not evaluate the trust bundle.

Sources: the Envoy API reference for `envoy.extensions.transport_sockets.tls.v3` (common.proto and tls.proto), and checks against the 1.36.13 image.
