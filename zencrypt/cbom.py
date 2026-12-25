"""CycloneDX 1.7 (ECMA-424) Cryptographic Bill of Materials (CBOM) Scanner.

Inspects compiled Mach-O/ELF binaries (via nm/otool symbol tables), X.509 certificates
(via OpenSSL), and C/Rust/Go/Python source files, classifying every discovered primitive
against NSA CNSA 2.0 (Jan 1, 2027) and NIST IR 8547 (2030 deprecation / 2035 disallow).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
import subprocess
from typing import Any
import uuid

from zencrypt import __version__
from zencrypt.tls_probe import find_openssl


@dataclass(frozen=True)
class CryptoRule:
    name: str
    primitive: str        # kem | signature | key-agree | pke | ae | hash | mac | kdf
    oid: str
    quantum_level: int    # NIST security category (0 = broken/classical, 1/3/5 = PQC)
    cnsa2_status: str     # cnsa2-approved | pqc-nist-non-cnsa2 | symmetric-cnsa2 | quantum-vulnerable-2030 | broken-legacy
    remediation: str
    symbol_re: re.Pattern[str]
    source_re: re.Pattern[str]


CRYPTO_RULES: list[CryptoRule] = [
    CryptoRule(
        name="ML-KEM-1024", primitive="kem", oid="2.16.840.1.101.3.4.4.3",
        quantum_level=5, cnsa2_status="cnsa2-approved",
        remediation="Verify binary constant-time lowering with zencrypt ct across target ISAs.",
        symbol_re=re.compile(r"\b(?:ml_?kem_?1024|kyber1024|oqs_kem_ml_kem_1024)\b", re.I),
        source_re=re.compile(r"\b(?:ML-KEM-1024|MLKEM1024|mlkem1024|OQS_KEM_alg_ml_kem_1024)\b"),
    ),
    CryptoRule(
        name="ML-KEM-768", primitive="kem", oid="2.16.840.1.101.3.4.4.2",
        quantum_level=3, cnsa2_status="pqc-nist-non-cnsa2",
        remediation="NIST FIPS 203 Category 3; upgrade to ML-KEM-1024 if NSA CNSA 2.0 NSS compliance is required.",
        symbol_re=re.compile(r"\b(?:ml_?kem_?768|kyber768|x25519mlkem768)\b", re.I),
        source_re=re.compile(r"\b(?:ML-KEM-768|MLKEM768|X25519MLKEM768|mlkem768)\b"),
    ),
    CryptoRule(
        name="ML-DSA-87", primitive="signature", oid="2.16.840.1.101.3.4.3.19",
        quantum_level=5, cnsa2_status="cnsa2-approved",
        remediation="Verify binary constant-time signing (decompose/caddq) with zencrypt ct and audit TLS IW10 flight size.",
        symbol_re=re.compile(r"\b(?:ml_?dsa_?87|dilithium5|pqclean_mldsa87)\b", re.I),
        source_re=re.compile(r"\b(?:ML-DSA-87|MLDSA87|mldsa87|PQCLEAN_MLDSA87)\b"),
    ),
    CryptoRule(
        name="ML-DSA-65", primitive="signature", oid="2.16.840.1.101.3.4.3.18",
        quantum_level=3, cnsa2_status="pqc-nist-non-cnsa2",
        remediation="NIST FIPS 204 Category 3; upgrade to ML-DSA-87 for CNSA 2.0 NSS compliance.",
        symbol_re=re.compile(r"\b(?:ml_?dsa_?65|dilithium3)\b", re.I),
        source_re=re.compile(r"\b(?:ML-DSA-65|MLDSA65|mldsa65)\b"),
    ),
    CryptoRule(
        name="SLH-DSA", primitive="signature", oid="2.16.840.1.101.3.4.3.20",
        quantum_level=5, cnsa2_status="pqc-nist-non-cnsa2",
        remediation="FIPS 205 stateless hash-based signature; check signature size budget in network protocols.",
        symbol_re=re.compile(r"\b(?:slh_?dsa|sphincs)\b", re.I),
        source_re=re.compile(r"\b(?:SLH-DSA|SLHDSA|SPHINCS)\b"),
    ),
    CryptoRule(
        name="RSA", primitive="pke", oid="1.2.840.113549.1.1.1",
        quantum_level=0, cnsa2_status="quantum-vulnerable-2030",
        remediation="Deprecated after 2030 / disallowed after 2035 (NIST IR 8547). Migrate key exchange to ML-KEM-1024 and signatures to ML-DSA-87 / LMS.",
        symbol_re=re.compile(r"\b(?:rsa_public_encrypt|rsa_private_decrypt|rsa_sign|rsa_verify|evp_pkey_rsa|mbedtls_rsa_|wc_rsa)\b", re.I),
        source_re=re.compile(r"\b(?:RSA_generate_key|EVP_PKEY_RSA|mbedtls_rsa_init|wc_Rsa|rsa\.GenerateKey)\b"),
    ),
    CryptoRule(
        name="ECDSA / ECDH", primitive="key-agree", oid="1.2.840.10045.2.1",
        quantum_level=0, cnsa2_status="quantum-vulnerable-2030",
        remediation="Quantum-vulnerable elliptic curve primitive (NIST IR 8547). Transition to hybrid X25519MLKEM768 or CNSA 2.0 ML-KEM-1024 / ML-DSA-87.",
        symbol_re=re.compile(r"\b(?:ecdsa_sign|ecdsa_verify|ecdh_compute_key|evp_pkey_ec|mbedtls_ecdsa_|wc_ecc_)\b", re.I),
        source_re=re.compile(r"\b(?:ECDSA_sign|ECDH_compute_key|EVP_PKEY_EC|secp256r1|secp384r1|elliptic\.P256|elliptic\.P384)\b"),
    ),
    CryptoRule(
        name="X25519 / Ed25519", primitive="key-agree", oid="1.3.101.110",
        quantum_level=0, cnsa2_status="quantum-vulnerable-2030",
        remediation="Quantum-vulnerable curve25519 primitive. Pair with ML-KEM (X25519MLKEM768) or migrate to ML-KEM-1024 / ML-DSA-87.",
        symbol_re=re.compile(r"\b(?:x25519|ed25519|curve25519)\b", re.I),
        source_re=re.compile(r"\b(?:X25519|Ed25519|ED25519|EVP_PKEY_X25519|EVP_PKEY_ED25519)\b"),
    ),
    CryptoRule(
        name="AES-256", primitive="ae", oid="2.16.840.1.101.3.4.1.46",
        quantum_level=5, cnsa2_status="symmetric-cnsa2",
        remediation="CNSA 2.0 compliant symmetric cipher (verify AES-256 key size; avoid AES-128 for NSS).",
        symbol_re=re.compile(r"\b(?:aes_?256|evp_aes_256_gcm)\b", re.I),
        source_re=re.compile(r"\b(?:EVP_aes_256_gcm|AES-256|AES_256|aes256)\b"),
    ),
    CryptoRule(
        name="SHA-384 / SHA-512", primitive="hash", oid="2.16.840.1.101.3.4.2.2",
        quantum_level=5, cnsa2_status="symmetric-cnsa2",
        remediation="CNSA 2.0 compliant hash family.",
        symbol_re=re.compile(r"\b(?:sha384|sha512|evp_sha384|evp_sha512)\b", re.I),
        source_re=re.compile(r"\b(?:EVP_sha384|EVP_sha512|SHA384|SHA512|sha384|sha512)\b"),
    ),
    CryptoRule(
        name="SHA-1 / MD5", primitive="hash", oid="1.3.14.3.2.26",
        quantum_level=0, cnsa2_status="broken-legacy",
        remediation="Cryptographically broken legacy hash. Replace immediately with SHA-384 or SHA-512.",
        symbol_re=re.compile(r"\b(?:md5_init|md5_update|evp_md5|sha1_init|evp_sha1|cc_md5|cc_sha1)\b", re.I),
        source_re=re.compile(r"\b(?:EVP_md5|EVP_sha1|MD5_Init|SHA1_Init|hashlib\.md5|hashlib\.sha1)\b"),
    ),
]

BINARY_SUFFIXES = {".dylib", ".so", ".o", ".a", ".bin", ".out", ".exe"}
CERT_SUFFIXES = {".pem", ".crt", ".cer", ".der"}
SOURCE_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".hpp", ".rs", ".go", ".py", ".java", ".ts", ".js", ".mjs", ".tsx", ".jsx"}
CONFIG_SUFFIXES = {".conf", ".cfg", ".yaml", ".yml", ".tf", ".toml", ".nginx"}
MANIFEST_NAMES = {"cargo.toml", "go.mod", "package.json", "requirements.txt", "pyproject.toml", "pom.xml"}

STATUS_DEADLINES: dict[str, str] = {
    "broken-legacy": "Immediate",
    "quantum-vulnerable-2030": "2027-01-01 (CNSA 2.0) / 2030-01-01 (NIST IR 8547)",
    "pqc-nist-non-cnsa2": "2027-01-01 (CNSA 2.0 NSS upgrade if applicable)",
    "cnsa2-approved": "Compliant",
    "symmetric-cnsa2": "Compliant",
}

CONFIG_RULES: list[tuple[str, str, str, int, str, str, re.Pattern[str]]] = [
    (
        "Legacy TLS/SSL (< TLS 1.2)", "protocol", "1.3.6.1.5.5.7.6", 0, "broken-legacy",
        "Disable SSLv3 / TLS 1.0 / TLS 1.1 immediately; enforce TLS 1.3 with PQC key exchange.",
        re.compile(r"\b(?:SSLv2|SSLv3|TLSv1(?:\.0|\.1)?|TLS_1_0|TLS_1_1|min_version\s*=\s*['\"]?1\.[01])\b"),
    ),
    (
        "TLS RSA Key Exchange", "protocol", "1.2.840.113549.1.1.1", 0, "quantum-vulnerable-2030",
        "Remove static RSA cipher suites (no forward secrecy, quantum-vulnerable); migrate to TLS 1.3 + ML-KEM.",
        re.compile(r"\b(?:TLS_RSA_WITH_|ECDHE-RSA-AES|rsa_bits\s*=\s*\d+)\b"),
    ),
    (
        "TLS X25519MLKEM768 Hybrid Group", "kem", "2.16.840.1.101.3.4.4.2", 3, "pqc-nist-non-cnsa2",
        "Hybrid NIST Category 3 TLS group configured; add MLKEM1024 for CNSA 2.0 NSS compliance.",
        re.compile(r"\b(?:X25519MLKEM768|SecP256r1MLKEM768)\b"),
    ),
    (
        "TLS ML-KEM-1024 Group", "kem", "2.16.840.1.101.3.4.4.3", 5, "cnsa2-approved",
        "CNSA 2.0 compliant TLS key-exchange group configured; verify live wire flights with `zencrypt tls`.",
        re.compile(r"\b(?:MLKEM1024|ML-KEM-1024|SecP384r1MLKEM1024)\b"),
    ),
]

MANIFEST_RULES: list[tuple[str, str, str, int, str, str, re.Pattern[str]]] = [
    (
        "libcrux (PQC Crypto Crate)", "kem", "2.16.840.1.101.3.4.4.3", 5, "cnsa2-approved",
        "Formally verified PQC library; audit extracted C/Rust ML-DSA lowering across target ISAs with `zencrypt ct`.",
        re.compile(r"\blibcrux(?:-ml-kem|-ml-dsa)?\b", re.I),
    ),
    (
        "RustCrypto ml-kem / ml-dsa", "kem", "2.16.840.1.101.3.4.4.3", 5, "cnsa2-approved",
        "FIPS 203/204 Rust dependency detected; verify compiled release symbols with `zencrypt ct`.",
        re.compile(r"(?<!libcrux-)\b(?:ml-kem|ml-dsa|pqcrypto-mlkem|pqcrypto-mldsa|aws-lc-rs|oqs)\b", re.I),
    ),
    (
        "Classical Crypto Dependency", "pke", "1.2.840.113549.1.1.1", 0, "quantum-vulnerable-2030",
        "Audit usage of RSA/ECDSA/ECDH within this dependency and plan PQC upgrade path (OpenSSL 3.5+, AWS-LC, libcrux).",
        re.compile(r"\b(?:pycryptodome|node-forge|crypto-js|ed25519-dalek|bouncycastle)\b|\b(?:rsa|ecdsa|ring)\s*=", re.I),
    ),
]

LINKED_LIB_RE = re.compile(r"(libcrypto|libssl|libmbedcrypto|libwolfssl|liboqs|libgnutls|libboringssl)[^\s]*", re.I)


def _is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_SUFFIXES:
        return True
    try:
        hdr = path.read_bytes()[:4]
        # Mach-O (64/fat) or ELF magic
        return hdr in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\x7fELF")
    except OSError:
        return False


def _scan_binary_symbols(path: Path) -> list[dict[str, Any]]:
    """Extract exported/imported symbols via `nm` (stripping Mach-O leading '_') plus exact PQC provider strings."""
    res = subprocess.run(["nm", "-g", str(path)], capture_output=True, text=True)
    if res.returncode != 0:
        res = subprocess.run(["nm", str(path)], capture_output=True, text=True)
    # Strip leading Mach-O underscore from each symbol token so \b word boundaries work uniformly on macOS & Linux
    sym_tokens: list[str] = []
    for ln in (res.stdout or "").splitlines():
        parts = ln.split()
        if parts:
            sym_tokens.append(parts[-1].lstrip("_"))
    sym_text = "\n".join(sym_tokens)

    # Also extract exact provider algorithm registry strings (e.g. OpenSSL 3.5+ ML-KEM-1024 / ML-DSA-87 providers)
    str_res = subprocess.run(["strings", "-n", "6", str(path)], capture_output=True, text=True)
    exact_strings = {ln.strip() for ln in (str_res.stdout or "").splitlines() if 6 <= len(ln.strip()) <= 48}
    provider_text = "\n".join(sorted(exact_strings))

    findings: list[dict[str, Any]] = []
    for rule in CRYPTO_RULES:
        m_sym = set(rule.symbol_re.findall(sym_text))
        m_prov = set(rule.source_re.findall(provider_text)) if rule.primitive in ("kem", "signature") else set()
        matches = sorted(m_sym | m_prov)
        if matches:
            findings.append(
                {
                    "algorithm": rule.name,
                    "primitive": rule.primitive,
                    "oid": rule.oid,
                    "quantum_level": rule.quantum_level,
                    "cnsa2_status": rule.cnsa2_status,
                    "source_type": "compiled-binary",
                    "location": str(path),
                    "evidence_count": len(matches),
                    "sample_evidence": matches[:5],
                    "remediation": rule.remediation,
                }
            )
    return findings


def _scan_certificate(path: Path, ossl: str) -> list[dict[str, Any]]:
    """Inspect X.509 certificate public key and signature algorithm via OpenSSL."""
    res = subprocess.run([ossl, "x509", "-in", str(path), "-noout", "-text"], capture_output=True, text=True)
    if res.returncode != 0:
        res = subprocess.run([ossl, "x509", "-inform", "DER", "-in", str(path), "-noout", "-text"], capture_output=True, text=True)
    if res.returncode != 0:
        return []
    txt = res.stdout
    sig_m = re.search(r"Signature Algorithm:\s*(.+)", txt)
    pk_m = re.search(r"Public Key Algorithm:\s*(.+)", txt)
    subj_m = re.search(r"Subject:\s*(.+)", txt)
    not_after_m = re.search(r"Not After\s*:\s*(.+)", txt)
    sig = sig_m.group(1).strip() if sig_m else "unknown"
    pk = pk_m.group(1).strip() if pk_m else "unknown"
    combined = f"{pk} / {sig}".upper()
    if "ML-DSA-87" in combined or "MLDSA87" in combined:
        status, q_lvl, rem = "cnsa2-approved", 5, "CNSA 2.0 compliant X.509 signature."
    elif "ML-DSA" in combined or "SLH-DSA" in combined:
        status, q_lvl, rem = "pqc-nist-non-cnsa2", 3, "NIST PQC certificate; verify CNSA 2.0 parameter level."
    elif "SHA1" in combined or "MD5" in combined:
        status, q_lvl, rem = "broken-legacy", 0, "Re-issue immediately; legacy hash in certificate signature."
    else:
        status, q_lvl, rem = "quantum-vulnerable-2030", 0, "Classical X.509 certificate; plan transition to ML-DSA-87 or PLANTS MTC."
    return [
        {
            "algorithm": f"X.509 ({pk}; sig={sig})",
            "primitive": "certificate",
            "oid": "2.5.4.3",
            "quantum_level": q_lvl,
            "cnsa2_status": status,
            "source_type": "x509-certificate",
            "location": str(path),
            "subject": subj_m.group(1).strip() if subj_m else "",
            "not_after": not_after_m.group(1).strip() if not_after_m else "",
            "evidence_count": 1,
            "sample_evidence": [pk, sig],
            "remediation": rem,
        }
    ]


def _scan_source_file(path: Path) -> list[dict[str, Any]]:
    try:
        txt = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    findings: list[dict[str, Any]] = []
    for rule in CRYPTO_RULES:
        matches = sorted(set(rule.source_re.findall(txt)))
        if matches:
            findings.append(
                {
                    "algorithm": rule.name,
                    "primitive": rule.primitive,
                    "oid": rule.oid,
                    "quantum_level": rule.quantum_level,
                    "cnsa2_status": rule.cnsa2_status,
                    "source_type": "source-code",
                    "location": str(path),
                    "evidence_count": len(matches),
                    "sample_evidence": matches[:5],
                    "remediation": rule.remediation,
                }
            )
    return findings


def _scan_linked_libraries(path: Path) -> list[str]:
    """Discover dynamically linked cryptographic shared libraries via otool -L (macOS) or ldd (Linux)."""
    libs: list[str] = []
    for cmd in (["otool", "-L", str(path)], ["ldd", str(path)]):
        try:
            res = subprocess.run(cmd, capture_output=True, text=True)
        except FileNotFoundError:
            continue
        if res.returncode == 0 and res.stdout:
            for m in LINKED_LIB_RE.finditer(res.stdout):
                tok = m.group(0).strip()
                if tok not in libs:
                    libs.append(tok)
            break
    return libs


def _scan_config_or_manifest(path: Path) -> list[dict[str, Any]]:
    """Scan TLS/infrastructure configs and dependency manifests for cryptographic inventory."""
    try:
        txt = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    is_manifest = path.name.lower() in MANIFEST_NAMES
    rules = MANIFEST_RULES if is_manifest else CONFIG_RULES
    src_type = "dependency-manifest" if is_manifest else "infra-config"
    findings: list[dict[str, Any]] = []
    for name, prim, oid, q_lvl, status, rem, pat in rules:
        matches = sorted(set(pat.findall(txt)))
        if matches:
            findings.append(
                {
                    "algorithm": name,
                    "primitive": prim,
                    "oid": oid,
                    "quantum_level": q_lvl,
                    "cnsa2_status": status,
                    "source_type": src_type,
                    "location": str(path),
                    "evidence_count": len(matches),
                    "sample_evidence": matches[:5],
                    "remediation": rem,
                }
            )
    # Also run standard algorithm source rules on configs/manifests (e.g. ML-KEM-1024, secp256r1)
    if not is_manifest:
        for rule in CRYPTO_RULES:
            matches = sorted(set(rule.source_re.findall(txt)))
            if matches:
                findings.append(
                    {
                        "algorithm": rule.name,
                        "primitive": rule.primitive,
                        "oid": rule.oid,
                        "quantum_level": rule.quantum_level,
                        "cnsa2_status": rule.cnsa2_status,
                        "source_type": src_type,
                        "location": str(path),
                        "evidence_count": len(matches),
                        "sample_evidence": matches[:5],
                        "remediation": rule.remediation,
                    }
                )
    return findings


def scan_target_cbom(target: Path, *, max_files: int = 2000) -> dict[str, Any]:
    """Scan a binary, certificate, config, or directory and return structured CycloneDX 1.7 CBOM + summary."""
    ossl = find_openssl()
    all_findings: list[dict[str, Any]] = []
    linked_crypto_libs: list[str] = []
    scanned_counts = {"binaries": 0, "certificates": 0, "sources": 0, "configs": 0}

    paths = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file() and ".git" not in p.parts)[:max_files]
    for p in paths:
        lname = p.name.lower()
        suf = p.suffix.lower()
        if suf in CERT_SUFFIXES:
            scanned_counts["certificates"] += 1
            all_findings.extend(_scan_certificate(p, ossl))
        elif _is_binary_file(p):
            scanned_counts["binaries"] += 1
            all_findings.extend(_scan_binary_symbols(p))
            for lib in _scan_linked_libraries(p):
                if lib not in linked_crypto_libs:
                    linked_crypto_libs.append(lib)
        elif lname in MANIFEST_NAMES or suf in CONFIG_SUFFIXES:
            scanned_counts["configs"] += 1
            all_findings.extend(_scan_config_or_manifest(p))
        elif suf in SOURCE_SUFFIXES:
            scanned_counts["sources"] += 1
            all_findings.extend(_scan_source_file(p))

    # Deduplicate by (algorithm, source_type) while retaining locations
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for f in all_findings:
        key = (f["algorithm"], f["source_type"])
        if key not in grouped:
            grouped[key] = {**f, "locations": [f["location"]]}
        else:
            grouped[key]["evidence_count"] += f["evidence_count"]
            if f["location"] not in grouped[key]["locations"] and len(grouped[key]["locations"]) < 10:
                grouped[key]["locations"].append(f["location"])

    components: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {
        "cnsa2-approved": 0,
        "pqc-nist-non-cnsa2": 0,
        "symmetric-cnsa2": 0,
        "quantum-vulnerable-2030": 0,
        "broken-legacy": 0,
    }
    for idx, item in enumerate(sorted(grouped.values(), key=lambda x: (x["cnsa2_status"], x["algorithm"])), start=1):
        status_counts[item["cnsa2_status"]] = status_counts.get(item["cnsa2_status"], 0) + 1
        deadline = STATUS_DEADLINES.get(item["cnsa2_status"], "Review")
        item["deadline"] = deadline
        comp: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{idx:03d}",
            "name": item["algorithm"],
            "cryptoProperties": {
                "assetType": "certificate" if item["primitive"] == "certificate" else "algorithm",
                "oid": item["oid"],
                "algorithmProperties": {
                    "primitive": item["primitive"],
                    "nistQuantumSecurityLevel": item["quantum_level"],
                },
            },
            "properties": [
                {"name": "zenusers:cnsa2_status", "value": item["cnsa2_status"]},
                {"name": "zenusers:deadline", "value": deadline},
                {"name": "zenusers:source_type", "value": item["source_type"]},
                {"name": "zenusers:locations", "value": ", ".join(item["locations"][:5])},
                {"name": "zenusers:remediation", "value": item["remediation"]},
            ],
        }
        components.append(comp)

    has_broken = status_counts["broken-legacy"] > 0
    has_qv = status_counts["quantum-vulnerable-2030"] > 0
    has_cnsa2 = status_counts["cnsa2-approved"] > 0
    if has_broken:
        grade = "FAIL (Broken Legacy Cryptography Present)"
    elif has_qv and not has_cnsa2:
        grade = "ACTION REQUIRED (Quantum-Vulnerable Only; No CNSA 2.0 Primitives Detected)"
    elif has_qv and has_cnsa2:
        grade = "TRANSITIONAL (CNSA 2.0 Present Alongside Classical Primitives)"
    elif has_cnsa2:
        grade = "READY (CNSA 2.0 Compliant Primitives Only)"
    else:
        grade = "NO CRYPTOGRAPHIC ASSETS DETECTED"

    cyclonedx = {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {"type": "application", "author": "zenusers", "name": "zencrypt", "version": __version__}
                ]
            },
            "component": {"type": "application", "name": target.name, "description": str(target)},
        },
        "components": components,
    }

    return {
        "target": str(target),
        "scanned_files": scanned_counts,
        "linked_crypto_libraries": linked_crypto_libs,
        "status_counts": status_counts,
        "readiness_grade": grade,
        "assets": list(grouped.values()),
        "cyclonedx_1_7": cyclonedx,
    }
