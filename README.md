<p align="left">
  <img src="assets/logo.svg" alt="zencrypt" width="64" height="64" />
</p>

# zencrypt

Deterministic post-quantum verification across compiled binaries, live TLS 1.3 fleets, and cryptographic inventories. Zero external Python dependencies (`Apache-2.0`).

## Capabilities

- **`zencrypt ct`** — Whole-binary inter-procedural CFG fixpoint constant-time verifier across **five ISAs** (`arm64`, `x86_64`, `armv7`, `i586`, `riscv64` RV64GC + Zicond), covering C, C++, **Rust (`rustc --emit=asm`)**, and compiled ELF/Mach-O binaries. Detects secret-dependent branches (`CT-BRANCH`), integer and floating-point variable-latency division/square-root (`CT-DIV`, including `fdiv`/`fsqrt`/`divsd`/`vdivpd`/`vsqrtpd`), secret memory addresses (`CT-MEM`), and unresolved indirect/vtable calls (`--strict-indirect-calls` → `CT-CALL`), with explicit stripped-binary/missing-symbol diagnostics (`exit 2`), DWARF `.loc` `file:line:col` attribution, automatic `--taint-sources auto`, and **OASIS SARIF 2.1.0** emission.
- **`zencrypt erase`** — Deterministic **CWE-14** secret-erasure and compiler stack-spill verifier. Tracks secret buffer byte liveness through function exit to catch both Dead Store Elimination (`CT-ERASE-DSE`, e.g., optimized-out `memset`/`for`-loop zeroization) and compiler-inserted secret register stack spills outside the scrubbed buffer (`CT-ERASE-SPILL`, e.g., `push %edx` alignment spills).
- **`zencrypt diff` / `init` / `barriers`** — CI regression diff gate (`diff baseline.json current.json`), zero-config repo scaffolding (`init --workflow`), and portable C11 register-barrier header emission (`barriers --out zencrypt_ct.h`).
- **`zencrypt tls`** — Concurrent live TLS 1.3 fleet probe (`--hosts-file`, `--concurrency`) measuring negotiated PQC KEMs (`X25519MLKEM768`, `MLKEM1024`), PQC ClientHello middlebox intolerance, live leaf X.509 certificate key/expiry compliance, exact Flight 1 / Flight 2 byte sizes, RFC 6928 `IW10` (`14,600 B`) overflow under CNSA 2.0 `ML-DSA-87`, and IETF PLANTS Merkle Tree Certificate savings — plus CI policy gates (`--fail-on no-pqc|iw10-breach|intolerant`).
- **`zencrypt cbom`** — Scans compiled binaries (`nm` + linked crypto libraries via `otool -L`/`ldd`), X.509 certificates, TLS/infra configs (`.conf/.yaml/.tf`), package manifests (`Cargo.toml`, `go.mod`, `package.json`, `requirements.txt`), and source code (`C/C++/Rust/Go/Python/Java/JS/TS`) to generate a **CycloneDX 1.7** CBOM with NSA CNSA 2.0 & NIST IR 8547 deadlines (`--fail-on broken|quantum-vulnerable`).
- **`zencrypt scan` / `report`** — Single-command CNSA 2.0 Readiness Assessment (`cbom` + binary `ct` + concurrent `tls` → dark/light-adaptive, print-ready HTML Dossier with executive readiness score, inline pure-SVG charts, prioritized remediation roadmap, SARIF 2.1.0, and CycloneDX 1.7).

## Benchmarks vs. Baselines

Evaluated against external, peer-reviewed ground truth from `binsec/rel_bench` (Daniel et al., *IEEE S&P 2020*), post-quantum `KyberSlash1/2` (*CHES 2025*), and the hardened `PQCA mlkem-native` FIPS 203 implementation.

![zencrypt v0.6.0 Time-to-Resolution and Compiler Leak Discovery Benchmarks](assets/benchmarks.png)

### Production Cryptography (`16` Precompiled ELFs: BearSSL, Curve25519-donna, HACL\*, Libsodium, OpenSSL Lucky13)

| Tool / Baseline | Paradigm | Resolved | 1-Hr Timeouts | Confusion (`TP/TN/FP/FN`) | Recall | Total Serial Time | Max Per-Binary |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Mnemonic Heuristic *(local)* | Syntactic disassembly scan | `10/16` | `0` | `3 / 7 / 6 / 0` | `100.0%` (`46.2%` FPR) | `0.34 s` | `0.03 s` |
| Self-Composition SE *(IEEE S&P '20)* | Relational SE (`Boolector`) | `5/16` | `11` | `3 / 2 / 0 / 0` | — *(69% timeout)* | `45,019 s` (`12.5 h`) | `3,600 s` (TO) |
| RelSE Shadow-Std *(IEEE S&P '20)* | Relational SE (`std` mem) | `7/16` | `9` | `3 / 4 / 0 / 0` | — *(56% timeout)* | `39,668 s` (`11.0 h`) | `3,600 s` (TO) |
| BINSEC/Rel Instr *(IEEE S&P '20)* | Relational SE (`row-map`) | `16/16` | `0` | `3 / 13 / 0 / 0` | `100.0%` (`0.0%` FPR) | `5,128 s` (`85.5 m`) | `1,652 s` (`27.5 m`) |
| BINSEC/Rel Block *(IEEE S&P '20)* | Relational SE (`row-map`) | `16/16` | `0` | `3 / 13 / 0 / 0` | `100.0%` (`0.0%` FPR) | `3,634 s` (`60.6 m`) | `1,008 s` (`16.8 m`) |
| **`zencrypt v0.7.0`** *(local)* | Whole-binary CFG fixpoint | **`15/16`** | **`0`** | **`3 / 12 / 1* / 0`** | **`100.0%`** (`7.7%` FPR) | **`1.51 s`** (`2,400×` faster) | **`0.33 s`** |

### Compiler-Introduced Constant-Time Leaks (`3,808` Compiled ELFs across 11 Clang/GCC Versions, `431` Ground-Truth Leaks)

| Tool / Baseline | Paradigm | Coverage | Confusion (`TP/TN/FP/FN`) | Recall | FPR | E2E-F1 | Serial CPU Time | 8-Core CI Wall |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Mnemonic Heuristic *(local)* | Syntactic disassembly scan | `100.0%` | `243 / 2,784 / 593 / 188` | `56.4%` | `17.56%` | `38.36%` | `119.8 s` (`36.0 ms` med) | `15.3 s` |
| Intra-Proc Taint *(v0.4.0, local)* | Single-function static taint | `54.8%` | `225 / 1,744 / 5 / 112` | `52.2%` | `0.29%` | `68.08%` | `99.5 s` (`47.0 ms` med) | `14.3 s` |
| BINSEC/Rel *(IEEE S&P '20, ref)* | Relational SE (`Boolector`) | `100.0%` | `431 / 3,377 / 0 / 0` | `100.0%` | `0.00%` | `100.00%` | `2,133.5 s` (`35.6 m`; `154 s` max) | — |
| **`zencrypt v0.7.0`** *(local)* | Whole-binary CFG fixpoint | **`100.0%`** | **`431 / 3,374 / 3† / 0`** | **`100.0%`** | **`0.09%`** | **`99.65%`** | **`146.4 s`** (`38.4 ms` med) | **`18.6 s`** |

### CWE-14 Secret Erasure & Compiler Stack Spills (`680` Compiled ELFs across 10 Compilers × 17 Scrubbers)

| Tool / Baseline | Paradigm | Accuracy | Confusion (`TP/TN/FP/FN`) | Precision | Recall | F1 | Wall Time |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| BINSEC/Rel *(ref logs, `679` ELFs)* | Relational SE (`Boolector`) | `100.00%` | `123 / 557 / 0 / 0` | `100.0%` | `100.0%` | `100.0%` | `59.04 s` serial |
| **`zencrypt erase v0.7.0`** | Static byte-liveness + spill CFG | **`100.00%`** | **`123 / 557 / 0 / 0`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`1.17 s`** (16-core, `113` DSE + `10` stack-spill) |

Additional verified suites: **`68/68` (`100.0%` F1, `12 TP / 56 TN / 0 FP / 0 FN`)** across `KyberSlash1/2` and `PQCA mlkem-native` (`4` ISAs × `-O2/-O3`, `1.5 ms` median), **`10/10`** on `rustc 1.101.0 --emit=asm`, **`0` false positives across `14,764` instructions** of `LTO=fat` RustCrypto (`ml-kem 0.2`, `k256 0.13`, `p256 0.13`, `curve25519-dalek 4.1`, `ed25519-dalek 2.2`, `subtle 2.6`), **`0` CycloneDX 1.7 schema errors**, and **`20/20` live TLS 1.3 endpoints** probed concurrently in `2.86 s`.

<sub>*Methodology & trade-off disclosure:* `zencrypt` and Mnemonic Heuristic were measured on identical local hardware (Apple Silicon; serial CPU time + 8-core wall time). `Self-Comp SE`, `RelSE`, and `BINSEC/Rel` timings are verbatim primary-source IEEE S&P 2020 `rel_bench` measurements (Intel Xeon, `3,600 s` per-target timeout). `BINSEC/Rel` proves semantic non-interference via SMT (`Boolector`); `zencrypt` runs zero-dependency static CFG taint fixpoint analysis for CI gating, catching `100%` of leaks (`0 FN`) across all `3,824` ELFs. \*The single Production-16 false positive is GCC's algebraic `-s + s = 0` induction-variable strength reduction in `tls1_cbc_remove_padding_patch` (where `BINSEC/Rel` required `438 s` of SMT solving; fresh Clang `-O2` builds pass cleanly). †All `3` Track 1 disagreements (`0.09%` FPR) are ARMv7 `ct-sort/sort_negative_O1/O2/O3` where `gcc 10.3` emits secret-predicated stores (`strlt`/`strle`/`strgt`) to distinct offsets; x86 agreement is `3,604/3,604` (`100.00%`).</sub>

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

# 8. Scaffold zencrypt.toml + GitHub Actions CI for any C/C++ repository
python3 -m zencrypt init . --workflow

# 9. Verify CWE-14 secret buffer zeroization and compiler stack spills
python3 -m zencrypt erase path/to/binary --symbol decrypt_key

# 10. Diff two CT / TLS / CBOM snapshots in CI (exits 1 strictly on regressions)
python3 -m zencrypt diff baseline.json current.json
```

## GitHub Actions CI

```yaml
- uses: zenusers-org/zencrypt@v0.7.0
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
