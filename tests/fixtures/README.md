# Test fixtures

## Golden files

These JSON, CBOM, and CSV files were produced by the previous KalPQC implementation scanning `samples/local`. They are plain data. Rust tests compare against them. The tests do not run that previous implementation.

## `crypto/`

Certificates and private keys for the file scan and the `--ca` option. All of them are test material and protect nothing. Every certificate is valid for ten years, so no check on them depends on the date of the scan.

| Directory | Holds | Used by |
| --- | --- | --- |
| `bundles/` | a certificate and its private key in one PEM file, in several key encodings | `crypto_files.rs` |
| `curves/` | a P-256 CA, a P-384 CA, and an RSA leaf signed by each | `crypto_files.rs` |
| `signatures/` | one certificate per signature scheme, and two stored ML-DSA and SLH-DSA keys | `crypto_files.rs` |
| `trust/` | an internal CA and a site certificate it signed | the `--ca` tests in `cli_options.rs` |

Regenerate all of them from the repository root with:

```bash
bash tests/fixtures/generate-crypto
```

The script replaces the whole directory. It needs OpenSSL 3.5 or later, for the ML-DSA and SLH-DSA keys. Run the test suite afterwards.
