"""Unified command-line interface for zencrypt (Apache-2.0)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib
from typing import Any

from zencrypt import __version__
from zencrypt.cbom import scan_target_cbom
from zencrypt.ct_analyzer import (
    AnalysisResult,
    SecretSpec,
    analyze_function,
    compile_to_asm,
    discover_pqc_binary_symbols,
    parse_functions_from_asm,
    scan_binary_symbol,
)
from zencrypt.report import render_readiness_dossier
from zencrypt.sarif import build_sarif
from zencrypt.tls_probe import find_openssl, openssl_version_info, probe_endpoint, run_selftest


def _parse_int_set(csv_str: str) -> frozenset[int]:
    if not csv_str.strip():
        return frozenset()
    return frozenset(int(x.strip()) for x in csv_str.split(",") if x.strip())


def _run_ct_job(
    target: Path,
    symbol: str,
    archs: list[str],
    opts: list[str],
    spec: SecretSpec,
    compiler: str,
    extra_flags: list[str],
) -> list[AnalysisResult]:
    results: list[AnalysisResult] = []
    if target.suffix in (".c", ".cc", ".cpp"):
        for arch in archs:
            for opt in opts:
                asm = compile_to_asm(target, arch, opt, compiler=compiler, extra_flags=extra_flags)
                funcs = parse_functions_from_asm(asm, arch)
                if symbol not in funcs:
                    raise KeyError(f"Symbol {symbol!r} not found in {target} ({arch} {opt})")
                ins, bar = funcs[symbol]
                results.append(analyze_function(f"{symbol}[{opt}]", ins, arch, spec, inline_asm_barriers=bar))
    else:
        results.append(scan_binary_symbol(target, symbol, archs[0], spec))
    return results


def cmd_ct(args: argparse.Namespace) -> int:
    results: list[AnalysisResult] = []
    uri_map: dict[str, str] = {}

    if args.config:
        cfg_path = Path(args.config)
        cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        base_dir = cfg_path.parent
        defaults = cfg.get("defaults", {})
        def_archs = defaults.get("arch", ["arm64", "x86_64", "armv7", "i586"])
        def_opts = defaults.get("opt", ["-O2", "-O3"])
        def_compiler = defaults.get("compiler", "clang")
        for entry in cfg.get("target", []):
            t_path = (base_dir / entry["file"]).resolve()
            archs = entry.get("arch", def_archs)
            opts = entry.get("opt", def_opts)
            compiler = entry.get("compiler", def_compiler)
            extra = list(entry.get("flags", []))
            for inc in entry.get("include_dirs", []):
                extra.extend(["-I", str((base_dir / inc).resolve())])
            spec = SecretSpec(
                secret_args=frozenset(entry.get("secret_args", [])),
                secret_deref_args=frozenset(entry.get("secret_derefs", [])),
            )
            batch = _run_ct_job(t_path, entry["symbol"], archs, opts, spec, compiler, extra)
            for ar in batch:
                uri_map[ar.symbol] = entry["file"]
            results.extend(batch)
    elif args.auto_pqc:
        if not args.target:
            print("zencrypt ct --auto-pqc: pass <binary-path>", file=sys.stderr)
            return 2
        t_path = Path(args.target)
        if not t_path.exists():
            print(f"zencrypt ct: file not found: {t_path}", file=sys.stderr)
            return 2
        archs = [a.strip() for a in args.arch.split(",") if a.strip()]
        discovered = discover_pqc_binary_symbols(t_path, limit=args.limit)
        if not discovered:
            print(f"zencrypt ct --auto-pqc: no PQC/CT text symbols discovered in {t_path}", file=sys.stderr)
            return 2
        for sym, spec in discovered:
            ar = scan_binary_symbol(t_path, sym, archs[0], spec)
            uri_map[ar.symbol] = str(t_path)
            results.append(ar)
    else:
        if not args.target or not args.symbol:
            print("zencrypt ct: pass <target> --symbol <sym>, --auto-pqc, or --config <zencrypt.toml>", file=sys.stderr)
            return 2
        t_path = Path(args.target)
        if not t_path.exists():
            print(f"zencrypt ct: file not found: {t_path}", file=sys.stderr)
            return 2
        spec = SecretSpec(_parse_int_set(args.secret_args), _parse_int_set(args.secret_derefs))
        archs = [a.strip() for a in args.arch.split(",") if a.strip()]
        opts = [o if o.startswith("-") else f"-{o}" for o in (x.strip() for x in args.opt.split(",") if x.strip())]
        extra = [x for inc in (args.include or []) for x in ("-I", inc)] + [f"-D{d}" for d in (args.define or [])]
        results = _run_ct_job(t_path, args.symbol, archs, opts, spec, args.compiler, extra)
        for ar in results:
            uri_map[ar.symbol] = str(t_path)

    if args.sarif:
        Path(args.sarif).write_text(json.dumps(build_sarif(results, uri_map), indent=2) + "\n", encoding="utf-8")

    payload = [r.to_dict() for r in results]
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    any_fail = any(not r.is_constant_time for r in results)
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for r in results:
            status = "PASS" if r.is_constant_time else f"FAIL ({len(r.violations)} violation(s))"
            print(f"[zencrypt ct] {r.symbol:38s} arch={r.arch:6s} insns={r.instruction_count:4d} -> {status}")
            for v in r.violations[:3]:
                print(f"    ! {v.kind:9s} {v.instruction}  ({v.reason})")
    return 1 if any_fail else 0


def cmd_tls(args: argparse.Namespace) -> int:
    reports: list[dict[str, Any]] = []
    if args.selftest:
        reports.append(run_selftest())
    elif args.endpoints:
        for ep in args.endpoints:
            host, port = (ep.rsplit(":", 1)[0], int(ep.rsplit(":", 1)[1])) if ":" in ep else (ep, 443)
            reports.append(probe_endpoint(host, port, groups=args.groups or None, timeout=args.timeout))
    else:
        print("zencrypt tls: specify one or more <host[:port]> endpoints or --selftest", file=sys.stderr)
        return 2

    if args.out:
        Path(args.out).write_text(json.dumps(reports, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(reports if len(reports) > 1 else reports[0], indent=2))
    else:
        for rep in reports:
            proj = rep["cnsa2_projection"]
            pqc_tag = "PQC-KEM" if rep["is_pqc_key_exchange"] else "CLASSICAL"
            iw_tag = "BREACHES IW10" if proj["breaches_iw10"] else "FITS IW10"
            print(
                f"[zencrypt tls] {rep['endpoint']:28s} group={str(rep['negotiated_group']):18s} [{pqc_tag:9s}] "
                f"certs={rep['cert_chain_depth']} F2={rep['flight2_server_auth_bytes']:5,d}B -> "
                f"CNSA2={proj['projected_server_flight2_bytes']:6,d}B ({iw_tag})"
            )
    return 0


def cmd_cbom(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.exists():
        print(f"zencrypt cbom: path not found: {target}", file=sys.stderr)
        return 2
    res = scan_target_cbom(target)
    if args.cyclonedx:
        Path(args.cyclonedx).write_text(json.dumps(res["cyclonedx_1_7"], indent=2) + "\n", encoding="utf-8")
    if args.out:
        Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[zencrypt cbom] Target: {res['target']}  Grade: {res['readiness_grade']}")
        print(f"  Scanned: {res['scanned_files']['binaries']} binaries, {res['scanned_files']['certificates']} certs, {res['scanned_files']['sources']} source files")
        for a in res["assets"]:
            print(f"  - {a['algorithm']:26s} [{a['source_type']:16s}] L{a['quantum_level']} -> {a['cnsa2_status']}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    ct_data = json.loads(Path(args.ct).read_text(encoding="utf-8")) if args.ct else []
    tls_data = json.loads(Path(args.tls).read_text(encoding="utf-8")) if args.tls else []
    if isinstance(tls_data, dict):
        tls_data = [tls_data]
    cbom_data = json.loads(Path(args.cbom).read_text(encoding="utf-8")) if args.cbom else None
    doc = render_readiness_dossier(
        org_name=args.org_name,
        ct_results=ct_data,
        tls_results=tls_data,
        cbom_result=cbom_data,
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(doc, encoding="utf-8")
    print(f"[zencrypt report] Wrote CNSA 2.0 readiness dossier -> {out} ({len(doc):,} bytes)")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    """Turnkey CNSA 2.0 Readiness Assessment: CBOM + CT + Live TLS -> HTML Dossier (+ SARIF/CycloneDX)."""
    ct_results: list[AnalysisResult] = []
    uri_map: dict[str, str] = {}
    cbom_res: dict[str, Any] | None = None
    tls_reports: list[dict[str, Any]] = []

    if args.target:
        t_path = Path(args.target)
        if not t_path.exists():
            print(f"zencrypt scan: target not found: {t_path}", file=sys.stderr)
            return 2
        cbom_res = scan_target_cbom(t_path)
        if args.cyclonedx:
            Path(args.cyclonedx).write_text(json.dumps(cbom_res["cyclonedx_1_7"], indent=2) + "\n", encoding="utf-8")
        if args.auto_pqc and t_path.is_file():
            for sym, spec in discover_pqc_binary_symbols(t_path, limit=args.limit):
                ar = scan_binary_symbol(t_path, sym, args.arch, spec)
                uri_map[ar.symbol] = str(t_path)
                ct_results.append(ar)

    if args.ct_config:
        cfg_path = Path(args.ct_config)
        cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        base_dir = cfg_path.parent
        defaults = cfg.get("defaults", {})
        def_archs = defaults.get("arch", ["arm64", "x86_64", "armv7", "i586"])
        def_opts = defaults.get("opt", ["-O2", "-O3"])
        def_compiler = defaults.get("compiler", "clang")
        for entry in cfg.get("target", []):
            t_p = (base_dir / entry["file"]).resolve()
            extra = list(entry.get("flags", []))
            for inc in entry.get("include_dirs", []):
                extra.extend(["-I", str((base_dir / inc).resolve())])
            spec = SecretSpec(
                secret_args=frozenset(entry.get("secret_args", [])),
                secret_deref_args=frozenset(entry.get("secret_derefs", [])),
            )
            batch = _run_ct_job(t_p, entry["symbol"], entry.get("arch", def_archs), entry.get("opt", def_opts), spec, entry.get("compiler", def_compiler), extra)
            for ar in batch:
                uri_map[ar.symbol] = entry["file"]
            ct_results.extend(batch)

    if args.sarif and ct_results:
        Path(args.sarif).write_text(json.dumps(build_sarif(ct_results, uri_map), indent=2) + "\n", encoding="utf-8")

    for ep in (args.host or []):
        host, port = (ep.rsplit(":", 1)[0], int(ep.rsplit(":", 1)[1])) if ":" in ep else (ep, 443)
        tls_reports.append(probe_endpoint(host, port, timeout=args.timeout))

    doc = render_readiness_dossier(
        org_name=args.org_name,
        ct_results=[r.to_dict() for r in ct_results],
        tls_results=tls_reports,
        cbom_result=cbom_res,
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(doc, encoding="utf-8")
    ct_fail = sum(1 for r in ct_results if not r.is_constant_time)
    print(
        f"[zencrypt scan] Wrote dossier -> {out} ({len(doc):,} B) | "
        f"CT: {len(ct_results) - ct_fail}/{len(ct_results)} clean | "
        f"TLS: {len(tls_reports)} probed | CBOM: {len(cbom_res['assets']) if cbom_res else 0} assets"
    )
    return 1 if ct_fail > 0 else 0


def cmd_doctor(_args: argparse.Namespace) -> int:
    ossl_info = openssl_version_info(find_openssl())
    checks = {
        "zencrypt_version": __version__,
        "clang": shutil.which("clang"),
        "gcc": shutil.which("gcc"),
        "objdump": shutil.which("objdump"),
        "nm": shutil.which("nm"),
        "openssl": ossl_info,
    }
    print(json.dumps(checks, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="zencrypt", description="Deterministic post-quantum binary, TLS, and CBOM verifier (Apache-2.0)")
    p.add_argument("--version", action="version", version=f"zencrypt {__version__}")
    sub = p.add_subparsers(dest="subcmd", required=True)

    p_ct = sub.add_parser("ct", help="Audit compiled binary (.o/.so/.dylib) or C source across ISAs for constant-time violations")
    p_ct.add_argument("target", nargs="?", default="", help="Path to ELF/Mach-O binary or C source file")
    p_ct.add_argument("--config", default="", help="Path to zencrypt.toml batch manifest")
    p_ct.add_argument("--auto-pqc", action="store_true", help="Auto-discover PQC/CT symbols in a compiled ELF/Mach-O binary via nm")
    p_ct.add_argument("--limit", type=int, default=20, help="Max symbols to audit under --auto-pqc")
    p_ct.add_argument("--symbol", default="", help="Function symbol to audit")
    p_ct.add_argument("--arch", default="arm64", help="Comma-separated ISAs: arm64,x86_64,armv7,i586")
    p_ct.add_argument("--opt", default="-O2,-O3", help="Comma-separated optimization flags")
    p_ct.add_argument("--compiler", default="clang", help="Compiler executable (clang, gcc)")
    p_ct.add_argument("-I", "--include", action="append", help="Include directory for C compilation")
    p_ct.add_argument("-D", "--define", action="append", help="Preprocessor macro definition")
    p_ct.add_argument("--secret-args", default="", help="0-indexed secret scalar parameter indices")
    p_ct.add_argument("--secret-derefs", default="", help="0-indexed secret pointer-deref parameter indices")
    p_ct.add_argument("--sarif", default="", help="Write OASIS SARIF 2.1.0 report")
    p_ct.add_argument("--out", default="", help="Write JSON results to file")
    p_ct.add_argument("--json", action="store_true", help="Print JSON to stdout")
    p_ct.set_defaults(func=cmd_ct)

    p_tls = sub.add_parser("tls", help="Probe live TLS 1.3 endpoints for PQC KEMs, wire flights, and CNSA 2.0 IW10 cliff")
    p_tls.add_argument("endpoints", nargs="*", help="Target host[:port] endpoint(s)")
    p_tls.add_argument("--groups", default="", help="Explicit OpenSSL -groups list")
    p_tls.add_argument("--timeout", type=float, default=10.0, help="Per-host socket timeout in seconds")
    p_tls.add_argument("--selftest", action="store_true", help="Run live local OpenSSL CNSA 2.0 (ML-KEM-1024 + ML-DSA-87) selftest")
    p_tls.add_argument("--out", default="", help="Write JSON results to file")
    p_tls.add_argument("--json", action="store_true", help="Print JSON to stdout")
    p_tls.set_defaults(func=cmd_tls)

    p_cbom = sub.add_parser("cbom", help="Scan binaries, certificates, and sources to generate a CycloneDX 1.7 CBOM")
    p_cbom.add_argument("target", help="Path to binary, certificate, or project directory")
    p_cbom.add_argument("--cyclonedx", default="", help="Write standards-compliant CycloneDX 1.7 JSON file")
    p_cbom.add_argument("--out", default="", help="Write full assessment JSON to file")
    p_cbom.add_argument("--json", action="store_true", help="Print JSON to stdout")
    p_cbom.set_defaults(func=cmd_cbom)

    p_rep = sub.add_parser("report", help="Generate a print-ready HTML CNSA 2.0 Readiness Assessment Dossier")
    p_rep.add_argument("--org-name", default="Target Organization", help="Organization or system name")
    p_rep.add_argument("--ct", default="", help="Path to JSON from `zencrypt ct --out`")
    p_rep.add_argument("--tls", default="", help="Path to JSON from `zencrypt tls --out`")
    p_rep.add_argument("--cbom", default="", help="Path to JSON from `zencrypt cbom --out`")
    p_rep.add_argument("--out", required=True, help="Output HTML path")
    p_rep.set_defaults(func=cmd_report)

    p_scan = sub.add_parser("scan", help="Turnkey CNSA 2.0 audit: CBOM + binary CT + live TLS -> HTML dossier")
    p_scan.add_argument("--target", default="", help="Binary, certificate, or directory to scan for CBOM (and --auto-pqc CT)")
    p_scan.add_argument("--ct-config", default="", help="Optional zencrypt.toml manifest for cross-ISA CT verification")
    p_scan.add_argument("--auto-pqc", action="store_true", help="Auto-audit discovered PQC/CT symbols if --target is a binary")
    p_scan.add_argument("--arch", default="arm64", help="Target ISA for --auto-pqc binary disassembly")
    p_scan.add_argument("--limit", type=int, default=16, help="Max auto-discovered binary symbols")
    p_scan.add_argument("--host", action="append", help="Live TLS endpoint host[:port] (repeatable)")
    p_scan.add_argument("--timeout", type=float, default=10.0, help="Per-host TLS probe timeout")
    p_scan.add_argument("--org-name", default="Target Organization", help="Organization or system name for the dossier")
    p_scan.add_argument("--sarif", default="", help="Optional OASIS SARIF 2.1.0 output path")
    p_scan.add_argument("--cyclonedx", default="", help="Optional CycloneDX 1.7 CBOM JSON output path")
    p_scan.add_argument("--out", required=True, help="Output HTML dossier path")
    p_scan.set_defaults(func=cmd_scan)

    p_doc = sub.add_parser("doctor", help="Inspect local compiler, objdump, nm, and OpenSSL PQC capabilities")
    p_doc.set_defaults(func=cmd_doctor)
    return p


def _normalize_argv(argv: list[str]) -> list[str]:
    """Allow `--opt -O3` without Python argparse mistaking `-O3` for a separate flag."""
    out: list[str] = []
    i = 0
    while i < len(argv):
        if argv[i] == "--opt" and i + 1 < len(argv):
            out.append(f"--opt={argv[i + 1]}")
            i += 2
        else:
            out.append(argv[i])
            i += 1
    return out


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    raw = sys.argv[1:] if argv is None else list(argv)
    args = parser.parse_args(_normalize_argv(raw))
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
