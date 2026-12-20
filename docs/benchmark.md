# Benchmark

KalPQC is measured against other crypto scanners on a local lab with planted weaknesses. This page explains the method, the corpus, the results, how to reproduce the run and what the numbers do not show.

Source of the numbers: [bench/RESULTS.md](../bench/RESULTS.md), written by the benchmark runner [`kalpqc-bench`](../crates/kalpqc-bench/src/main.rs). All tools were run against lab hosts only.

## Result

**KalPQC found 20 of the 21 planted weaknesses (0.952) with 0 false positives.** It was the only tool in the run that scans TLS, SSH, files and code in one pass.

| Tool | Overall recall | In-scope recall | False positives | Areas the tool covers | Notes |
| --- | --- | --- | --- | --- | --- |
| **KalPQC** | **0.952** | 0.952 | 0 | TLS, SSH, files, code | Missed the password-protected JKS key store |
| pqready (Hopline-AI) | 0.476 | 1.0 | 0 | TLS, SSH | |
| testssl.sh | 0.381 | 1.0 | 0 | TLS | |
| Qubitac AC-Scanner | 0.333 | 0.7 | 0 | TLS, SSH | Missed TLS 1.0, TLS 1.1 and the weak-cipher host |
| ssh-audit | 0.095 | 1.0 | 0 | SSH | |
| CBOMkit + sonar-cryptography | not run | not run | not run | not run | SonarQube plus the sonar-cryptography plugin was not started in this run |

- **Overall recall** is planted weaknesses found divided by all planted weaknesses, including the file and code rows that a TLS-only or SSH-only tool cannot see.
- **In-scope recall** counts only the planted weaknesses in the areas that tool covers. testssl.sh, ssh-audit and pqready found every planted weakness in their own area.
- **False positives** are negative controls that the tool flagged.
- Lab certificates are self-signed. Trust and HSTS findings are lab artefacts and are not scored as planted weaknesses.

## Method

1. The lab starts TLS and SSH servers from [`bench/docker-compose.yml`](../bench/docker-compose.yml) on an internal Docker network, so runtime traffic stays on the lab network. Each server carries one planted weakness or acts as a clean control.
2. The runner creates the key, certificate and key-store files, and uses the source files in [`bench/code/`](../bench/code/).
3. Each tool runs in its own container against the same lab hosts and files. Rival tools' containers may use any language; the KalPQC repository itself contains no Python.
4. The runner reads each tool's own output and checks it against the answer key [`bench/answer-key.yaml`](../bench/answer-key.yaml), then writes `bench/RESULTS.md` and `bench/out/scores.json`.
5. For AC-Scanner, subfinder was stubbed so discovery could not query public sources, and dnsx used the lab resolver.

## Corpus

The answer key has 21 planted weaknesses and 6 negative controls.

| Area | Planted weaknesses | What was planted |
| --- | --- | --- |
| TLS | 8 | RSA-1024 certificate; RSA-2048 classical key exchange with no hybrid; SHA-1 signed certificate; TLS 1.0 accepted; TLS 1.1 accepted; RC4 or 3DES accepted; certificate expiring within 30 days; P-256-only endpoint with no hybrid key exchange |
| SSH | 2 | `diffie-hellman-group1-sha1` key exchange; `ssh-rsa` SHA-1 host key |
| Files and key stores | 5 | RSA-1024 private key (PEM); PKCS#12 holding an RSA-1024 key; DSA-1024 key; SHA-1 certificate file; JKS holding an RSA-1024 key |
| Source code | 6 | MD5, SHA-1 and hard-coded RSA in `WeakCrypto.java`; hard-coded ECDSA in `JavaWeak.java`; DES in `go_weak.go`; ECB in `js_weak.js` |
| Negative controls | 6 | Hybrid X25519MLKEM768 TLS endpoint; clean modern TLS endpoint (TLS 1.0 and weak cipher); SSH server with mlkem768x25519 and sntrup761; ML-KEM and ML-DSA use in clean Java files |

## Per-category coverage

`bench/RESULTS.md` does not give recall per area, and it lists at most eight misses per tool, so a full per-area table cannot be rebuilt from it. What the recorded results do show:

- **KalPQC** missed one planted weakness: the JKS holding an RSA-1024 key. JKS stores are recorded but not opened, so a password-protected JKS key can be missed.
- **testssl.sh** found every planted TLS weakness (in-scope recall 1.0). Its recorded misses are the two SSH weaknesses, the five file and key-store weaknesses and the MD5 code weakness.
- **ssh-audit** found both planted SSH weaknesses (in-scope recall 1.0). Its recorded misses are TLS weaknesses.
- **pqready** found the planted TLS and SSH weaknesses (in-scope recall 1.0). Its recorded misses are file, key-store and code weaknesses.
- **AC-Scanner** missed TLS 1.0, TLS 1.1 and the weak-cipher host, which is why its in-scope recall is 0.7, and missed the file and key-store weaknesses.

## Other recorded figures

| Tool | CBOM | Regulatory mapping | Runtime s |
| --- | --- | --- | --- |
| KalPQC | pass | NIST, RBI, CERT-In | 49.98 |
| pqready | present | none | 0.53 |
| testssl.sh | n/a | none | 681.03 |
| Qubitac AC-Scanner | present | none | 43.13 |
| ssh-audit | n/a | none | 5.6 |

Lab runtimes are wall clock and include container start, so they are not a like-for-like speed comparison. On a file-and-code-only scan of `samples/local`, the Rust build took 0.131 s and the previous implementation took 0.389 s.

KalPQC writes a CycloneDX 1.6 CBOM and a CERT-In CSV. The other tools in this run do not emit that CERT-In mapping.

## Reproduce

The lab needs Docker (with Compose) and the rival tools' container images. Run it from the repository root:

```bash
cargo build --release -p kalpqc
cargo run --release -p kalpqc-bench
```

To rescore saved outputs without starting the lab again:

```bash
cargo run --release -p kalpqc-bench -- --score-only
```

Do not point the comparison tools at public hosts.

## Limits

- The corpus is small: 21 planted weaknesses and 6 negative controls on one lab. It is not a measure of performance on a real bank estate.
- Overall recall favours tools that cover more areas. In-scope recall shows how well each tool does within its own area.
- CBOMkit with sonar-cryptography has not been run yet, so code and container inventory from that reference tool is not compared.
- SSLyze and cdxgen were not part of this run.
- Runtimes include container start and are not comparable between tools.
- The benchmark is run by the KalPQC project itself.

## See also

- [Comparison with other tools](comparison.md)
- [Sample bank report (SAMPLE DATA)](sample-report/README.md)
