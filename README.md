<p align="left">
  <img src="assets/logo.svg" alt="zencrypt" width="64" height="64" />
</p>

# zencrypt

Deterministic verification for post-quantum cryptography across compiled binaries, live TLS endpoints, and cryptographic inventories. Zero external Python dependencies (`Apache-2.0`).

## Capabilities

- **`zencrypt ct`** — Intra-procedural CFG fixpoint constant-time verifier for `arm64`, `x86_64`, `armv7`, and `i586` (ELF/Mach-O binaries via `--auto-pqc` or `--symbol`, or C source across compiler flags). Emits **OASIS SARIF 2.1.0** for GitHub Code Scanning.
- **`zencrypt tls`** — Live TLS 1.3 wire-flight probe measuring negotiated PQC key-exchange groups (`X25519MLKEM768`, `MLKEM1024`), TLS 1.3 `HelloRetryRequest` and PQC ClientHello intolerance, exact Flight 1 / Flight 2 byte sizes, Ethernet MSS segmentation, and RFC 6928 `IW10` (`14,600 B`) overflow under CNSA 2.0 `ML-DSA-87` vs. IETF PLANTS Merkle Tree Certificates.
- **`zencrypt cbom`** — Scans compiled binaries (`nm` symbol tables + OpenSSL 3.5+ provider strings), X.509 certificates, and source code to generate a **CycloneDX 1.7** Cryptographic Bill of Materials classified against NSA CNSA 2.0 and NIST IR 8547.
- **`zencrypt scan` / `report`** — Turnkey single-command CNSA 2.0 Readiness Assessment (`cbom` + binary `ct` + live `tls` -> dark/light-adaptive, print-ready HTML Dossier + SARIF 2.1.0 + CycloneDX 1.7).

## Quick Start

```bash
# 1. Verify local toolchain & OpenSSL PQC support
python3 -m zencrypt doctor

# 2. Audit a C primitive across 4 ISAs and emit SARIF 2.1.0
python3 -m zencrypt ct examples/pqc_primitives.c \
  --symbol mlkem_fo_cmov32_arm3_asmbar \
  --arch arm64,x86_64,armv7,i586 --opt=-O2,-O3 \
  --secret-args 2 --secret-derefs 0,1 \
  --sarif ct.sarif

# 3. Audit a batch policy manifest
python3 -m zencrypt ct --config examples/zencrypt.toml --sarif ct.sarif

# 4. Probe a live TLS endpoint (or local OpenSSL 3.6 ML-KEM-1024 + ML-DSA-87 selftest)
python3 -m zencrypt tls --selftest
python3 -m zencrypt tls cloudflare.com:443

# 5. Generate a CycloneDX 1.7 CBOM for a binary or repository
python3 -m zencrypt cbom /opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib --cyclonedx cbom.cdx.json

# 6. Turnkey single-command CNSA 2.0 Readiness Dossier (CBOM + auto-PQC CT + Live TLS)
python3 -m zencrypt scan \
  --target /opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib --auto-pqc \
  --host cloudflare.com --host github.com \
  --org-name "Production Gateway" \
  --cyclonedx cbom.cdx.json --sarif ct.sarif --out cnsa2_dossier.html
```

## GitHub Actions CI

```yaml
- uses: zenusers-org/zencrypt@v0.2.0
  with:
    config: zencrypt.toml
    sarif: zencrypt-ct.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: zencrypt-ct.sarif
```

## Contact & Commercial Assurance

For continuous multi-compiler fleet CI, automated register-barrier patching, or CNSA 2.0 / FIPS 140-3 / EU DORA readiness assessments: `hello@zenusers.com`.
