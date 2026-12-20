# Benchmark results

Measured on the local lab only. Overall recall is planted failures found divided by all planted failures, including file and code rows that a TLS-only or SSH-only tool cannot see.
In-scope recall counts only the planted failures in the areas that tool covers.
False positives are negative controls that the tool flagged.
Lab certificates are self-signed. Trust and HSTS findings are lab artefacts and are not scored as planted weaknesses.

| Tool | Status | Overall recall | In-scope recall | False positives | Coverage | CBOM | Mapping | Runtime s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| kalpqc | ran | 0.952 | 0.952 | 0 | tls, ssh, file, code | pass | NIST, RBI, CERT-In | 49.98 |
| testssl.sh | ran | 0.381 | 1.0 | 0 | tls | n/a | none | 681.03 |
| ssh-audit | ran | 0.095 | 1.0 | 0 | ssh | n/a | none | 5.6 |
| pqready | ran | 0.476 | 1.0 | 0 | tls, ssh | present | none | 0.53 |
| qubitac-ac-scanner | ran | 0.333 | 0.7 | 0 | tls, ssh | present | none | 43.13 |
| cbomkit-sonar-cryptography | not run | null | n/a | null |  | n/a | n/a | 0 |

- kalpqc: JKS stores are recorded but not opened, so a password-protected JKS key can be missed.
- kalpqc misses: bench/files/rsa1024.jks|KQ-FILE-002|JKS holding an RSA-1024 key
- testssl.sh misses: ssh-weak-kex:22|KQ-SSH-002|diffie-hellman-group1-sha1; ssh-rsa-hostkey:22|KQ-SSH-003|ssh-rsa SHA-1 host key; bench/files/rsa1024.pem|KQ-FILE-002|RSA-1024 private key; bench/files/rsa1024.p12|KQ-FILE-002|PKCS12 holding an RSA-1024 key; bench/files/dsa1024.pem|KQ-TLS-014|DSA key is quantum-vulnerable; bench/files/sha1.crt|KQ-TLS-010|SHA-1 certificate file; bench/files/rsa1024.jks|KQ-FILE-002|JKS holding an RSA-1024 key; bench/code/WeakCrypto.java|KQ-CODE-001|MD5
- ssh-audit misses: tls-rsa1024:443|KQ-TLS-011|RSA-1024 certificate; tls-rsa2048:443|KQ-TLS-013|RSA-2048 classical key exchange, no hybrid; tls-sha1:443|KQ-TLS-010|SHA-1 signed certificate; tls-legacy:443|KQ-TLS-002|TLS 1.0 accepted; tls-legacy:443|KQ-TLS-003|TLS 1.1 accepted; tls-weak-cipher:443|KQ-TLS-005|RC4 or 3DES accepted; tls-expiring:443|KQ-TLS-007|certificate expires within 30 days; tls-p256:443|KQ-TLS-013|P-256-only endpoint, no hybrid key exchange
- pqready misses: bench/files/rsa1024.pem|KQ-FILE-002|RSA-1024 private key; bench/files/rsa1024.p12|KQ-FILE-002|PKCS12 holding an RSA-1024 key; bench/files/dsa1024.pem|KQ-TLS-014|DSA key is quantum-vulnerable; bench/files/sha1.crt|KQ-TLS-010|SHA-1 certificate file; bench/files/rsa1024.jks|KQ-FILE-002|JKS holding an RSA-1024 key; bench/code/WeakCrypto.java|KQ-CODE-001|MD5; bench/code/WeakCrypto.java|KQ-CODE-001|SHA-1; bench/code/WeakCrypto.java|KQ-CODE-002|hard-coded RSA
- qubitac-ac-scanner: subfinder was stubbed so discovery could not query public sources. dnsx used the lab resolver.
- qubitac-ac-scanner misses: tls-legacy:443|KQ-TLS-002|TLS 1.0 accepted; tls-legacy:443|KQ-TLS-003|TLS 1.1 accepted; tls-weak-cipher:443|KQ-TLS-005|RC4 or 3DES accepted; bench/files/rsa1024.pem|KQ-FILE-002|RSA-1024 private key; bench/files/rsa1024.p12|KQ-FILE-002|PKCS12 holding an RSA-1024 key; bench/files/dsa1024.pem|KQ-TLS-014|DSA key is quantum-vulnerable; bench/files/sha1.crt|KQ-TLS-010|SHA-1 certificate file; bench/files/rsa1024.jks|KQ-FILE-002|JKS holding an RSA-1024 key
- cbomkit-sonar-cryptography: SonarQube plus the sonar-cryptography plugin was not started in this run.

Sample scan of samples/local, file and code only: Rust 0.131 s, previous implementation 0.389 s. Lab runtimes are wall clock and include container start.

CBOMkit with the sonar-cryptography plugin was not run. KalPQC writes a CycloneDX 1.6 CBOM and a CERT-In CSV. The other tools in this run do not emit that CERT-In mapping.
