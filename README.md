<p align="left">
  <img src="assets/logo.svg" alt="zencrypt" width="64" height="64" />
</p>

# zencrypt

Deterministic post-quantum verification across compiled binaries, live TLS 1.3 fleets, and cryptographic inventories. Zero external Python dependencies (`Apache-2.0`).

## Capabilities

- **`zencrypt ct`** — Intra-procedural CFG fixpoint constant-time verifier across **five ISAs** (`arm64`, `x86_64`, `armv7`, `i586`, `riscv64` RV64GC + Zicond). Supports C/C++ cross-compilation (`--compiler clang,gcc` with zero-codegen-diff DWARF `.loc` exact `file:line:col` attribution) and compiled ELF/Mach-O binaries (`--arch auto` header detection, `--auto-pqc` with `nm -D` stripped-`.so` fallback). Emits **OASIS SARIF 2.1.0** with exact source coordinates and ISA-aware remediation text.
- **`zencrypt barriers`** — Emits a portable, zero-overhead C11/C99 register-barrier header (`zencrypt_ct.h`) verified constant-time across `arm64`, `x86_64`, `armv7`, `i586`, and `riscv64`.
- **`zencrypt tls`** — Concurrent live TLS 1.3 fleet probe (`--hosts-file`, `--concurrency`) measuring negotiated PQC KEMs (`X25519MLKEM768`, `MLKEM1024`), PQC ClientHello middlebox intolerance, live leaf X.509 certificate key/expiry compliance, exact Flight 1 / Flight 2 byte sizes, RFC 6928 `IW10` (`14,600 B`) overflow under CNSA 2.0 `ML-DSA-87`, and IETF PLANTS Merkle Tree Certificate savings — plus CI policy gates (`--fail-on no-pqc|iw10-breach|intolerant`).
- **`zencrypt cbom`** — Scans compiled binaries (`nm` + linked crypto libraries via `otool -L`/`ldd`), X.509 certificates, TLS/infra configs (`.conf/.yaml/.tf`), package manifests (`Cargo.toml`, `go.mod`, `package.json`, `requirements.txt`), and source code (`C/C++/Rust/Go/Python/Java/JS/TS`) to generate a **CycloneDX 1.7** CBOM with NSA CNSA 2.0 & NIST IR 8547 deadlines (`--fail-on broken|quantum-vulnerable`).
- **`zencrypt scan` / `report`** — Single-command CNSA 2.0 Readiness Assessment (`cbom` + binary `ct` + concurrent `tls` → dark/light-adaptive, print-ready HTML Dossier with executive readiness score, inline pure-SVG charts, prioritized remediation roadmap, SARIF 2.1.0, and CycloneDX 1.7).

## Quick Start

```bash
# 1. Verify local toolchain, ISAs, and OpenSSL PQC support
python3 -m zencrypt doctor

# 2. Audit a C primitive across ISAs with exact DWARF line attribution + SARIF 2.1.0
python3 -m zencrypt ct examples/pqc_primitives.c \
  --symbol mlkem_fo_cmov32_arm3_asmbar \
  --arch arm64,x86_64,armv7,i586 --opt=-O2,-O3 \
  --secret-args 2 --secret-derefs 0,1 \
  --sarif ct.sarif

# 3. Export the verified portable C11 constant-time register-barrier header
python3 -m zencrypt barriers --out zencrypt_ct.h

# 4. Audit a compiled ELF/Mach-O binary automatically (auto-detects ISA)
python3 -m zencrypt ct /opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib --auto-pqc

# 5. Concurrently probe live TLS endpoints (or run the live CNSA 2.0 ML-KEM-1024 + ML-DSA-87 selftest)
python3 -m zencrypt tls --selftest
python3 -m zencrypt tls cloudflare.com github.com --concurrency 8

# 6. Generate a CycloneDX 1.7 CBOM for a repo, config directory, or binary
python3 -m zencrypt cbom . --cyclonedx cbom.cdx.json --fail-on broken

# 7. Turnkey CNSA 2.0 Readiness Dossier (CBOM + binary CT + concurrent TLS + SVG charts)
python3 -m zencrypt scan \
  --target /opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib --auto-pqc \
  --host cloudflare.com --host github.com \
  --org-name "Production Gateway" \
  --cyclonedx cbom.cdx.json --sarif ct.sarif --out cnsa2_dossier.html
```

## GitHub Actions CI

```yaml
- uses: zenusers-org/zencrypt@v0.3.0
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
