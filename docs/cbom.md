# Cryptographic inventory exports

KalPQC writes two inventory files on every scan:

- `cbom.json` — CycloneDX 1.6 cryptographic bill of materials
- `cbom-certin.csv` — one row per observed cryptographic asset, using the minimum fields in CERT-In's Technical Guidelines on SBOM, QBOM and CBOM, Version 2.0 (9 July 2025), Table 9, plus the RBI Q-SAFE Annex III template fields that a read-only scan can fill

The Q-SAFE report says entities should follow the CERT-In guidelines. Annex III is an illustrative template. KalPQC fills what it observed and leaves the rest blank.

## CERT-In Table 9 fields

| CSV column | CERT-In element | Source |
| --- | --- | --- |
| `name` | Name | Certificate subject, protocol label, key path, or algorithm label found in source |
| `asset_type` | Asset Type | `algorithm`, `key`, `protocol`, or `certificate` |
| `primitive` | Primitive (algorithms) | **Inferred** from how the asset was observed. A certificate is recorded as a digital signature. A TLS or SSH row is recorded as key establishment. |
| `mode` | Mode | Left blank. The scan does not always see the mode separately from the cipher suite name. |
| `crypto_functions` | Crypto Functions | Left blank. Not observed. |
| `classical_security_level` | Classical security level | **Inferred** from RSA or EC key size. This is not a FIPS validation result. |
| `oid` | OID | Left blank unless a later collector records it. The current scan stores the algorithm name, not the OID. |
| `algorithm_list` | List | TLS groups or SSH key-exchange names that answered |
| `key_id` | Key id | KalPQC asset id. The scan does not see an HSM key label. |
| `key_state` | Key state | **Inferred**: `protected` if the file is encrypted, `active` if an unencrypted private key was readable, otherwise `unknown`. |
| `key_size` | Key size | Certificate or key size in bits. For ML-DSA and SLH-DSA, which have no bit length, the parameter set, as `ML-DSA-65` |
| `creation_date` | Creation Date | Left blank. A live certificate shows validity dates, not the key creation date. |
| `activation_date` | Activation Date | Left blank. Not observed. |
| `protocol_version` | Protocol version | Negotiated TLS version, or the SSH banner |
| `cipher_suites` | Cipher suites | Negotiated TLS cipher, or the SSH cipher list |
| `subject_name` | Subject Name | Certificate subject |
| `issuer_name` | Issuer Name | Certificate issuer |
| `not_valid_before` | Not Valid Before | Certificate |
| `not_valid_after` | Not Valid After | Certificate |
| `signature_algorithm` | Signature Algorithm Reference | Certificate signature algorithm name. The OID is not stored separately. |
| `subject_public_key` | Subject Public Key Reference | Key type, size, and curve |
| `certificate_format` | Certificate Format | `X.509` |
| `certificate_extension` | Certificate Extension | File suffix when the asset came from a file. Blank for a live TLS certificate. |

## RBI Q-SAFE Annex III fields

Annex III also asks for governance metadata and business context. A scanner does not know the legal entity name, the accountable owner, data classification, or the migration date. Those columns stay blank for the bank to complete.

| CSV column | Annex III field | Source |
| --- | --- | --- |
| `asset_id` | Domain A, Asset ID | KalPQC asset id. Map it to the CMDB id. |
| `system_name` | Domain A, System / Application Name | Host and port, or file path. **Inferred** as the system name until the bank renames it. |
| `asset_layer` | Domain A, Asset Type / Layer | **Inferred**: `network`, `file`, or `application` |
| `business_criticality` | Domain A | Blank. Not observed. |
| `data_classification` | Domain A | Blank. Not observed. |
| `hosting_exposure` | Domain A | Blank. Not observed. |
| `system_owner` | Domain A | Blank. Not observed. |
| `algorithm_variant` | Domain B, Algorithm and Variant | Key type and size, or the source-code label |
| `usage_context` | Domain C | **Inferred**: `authentication` for a certificate, `data-in-transit` for TLS or SSH, `source code` for a code hit |
| `quantum_vulnerability_status` | Domain D | **Inferred** from the key type or from whether hybrid key exchange answered. Values follow Annex III: quantum-vulnerable, quantum-weakened, quantum-resistant, or yet to be assessed. A hybrid handshake is marked quantum-weakened because the classical half is still present. |
| `hndl_risk` | Domain D | **Inferred** for TLS and SSH only: `present` when no hybrid group answered, `lower` when one did. Data shelf-life is unknown, so this is not a full HNDL assessment. |
| `crypto_agility` | Domain D | **Inferred** from hybrid support, certificate lifetime, hardcoded algorithms, or pins |
| `pqc_hybrid_compatibility` | Domain D | `yes` or `no` from the hybrid probe |
| `migration_status` | Domain E | Always `Discovered`. Later Annex III states are for the bank's programme. |

Governance fields from Annex III section (i) — CBOM reference id, entity name, inventory scope, discovery method, review frequency, and accountable owner — are not columns in the CSV. The scan time is in `report.json`. The discovery method is a read-only automated scan.

## What this file is not

The CSV is an inventory extract. It is not a signed CBOM, and it does not replace the bank's own register. Complete the blank Annex III fields before using the file as a regulatory submission.
