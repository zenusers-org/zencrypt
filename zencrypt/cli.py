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
from zencrypt.barriers import ZCT_BARRIER_HEADER
from zencrypt.cbom import scan_target_cbom
from zencrypt.ct_analyzer import (
    DEFAULT_TAINT_SOURCES,
    AnalysisResult,
    SecretSpec,
    analyze_function,
    compile_rust_to_asm,
    compile_to_asm,
    detect_binary_arch,
    discover_pqc_binary_symbols,
    parse_functions_from_asm,
    scan_binary_symbol,
)
from zencrypt.diff import auto_diff
from zencrypt.erasure import scan_binary_erasure
from zencrypt.init_repo import GITHUB_WORKFLOW_TEMPLATE, discover_repo_targets, render_zencrypt_toml
from zencrypt.report import render_readiness_dossier
from zencrypt.sarif import build_sarif
from zencrypt.tls_probe import find_openssl, openssl_version_info, probe_fleet, run_selftest


def _parse_int_set(csv_str: str) -> frozenset[int]:
    if not csv_str.strip():
        return frozenset()
    return frozenset(int(x.strip()) for x in csv_str.split(",") if x.strip())


def _parse_field_set(csv_str: str) -> frozenset[tuple[int, int]]:
    out: set[tuple[int, int]] = set()
    for tok in csv_str.split(","):
        tok = tok.strip()
        if ":" in tok:
            a, off = tok.split(":", 1)
            out.add((int(a.strip()), int(off.strip(), 0)))
    return frozenset(out)


def _load_hosts(cli_hosts: list[str], hosts_file: str) -> list[str]:
    eps = [h.strip() for h in cli_hosts if h.strip()]
    if hosts_file:
        for ln in Path(hosts_file).read_text(encoding="utf-8").splitlines():
            s = ln.split("#", 1)[0].strip()
            if s:
                eps.append(s)
    return eps


def _run_ct_job(
    target: Path,
    symbol: str,
    archs: list[str],
    opts: list[str],
    spec: SecretSpec,
    compilers: list[str],
    extra_flags: list[str],
    strict_indirect_calls: bool = False,
) -> list[AnalysisResult]:
    results: list[AnalysisResult] = []
    if target.suffix == ".rs":
        rs_comps = [c if "rustc" in Path(c).name else "rustc" for c in compilers] or ["rustc"]
        for comp in dict.fromkeys(rs_comps):
            for arch in archs:
                for opt in opts:
                    asm = compile_rust_to_asm(target, arch, opt, compiler=comp, extra_flags=extra_flags)
                    funcs = parse_functions_from_asm(asm, arch)
                    matched_sym = symbol if symbol in funcs else next((k for k in funcs if symbol in k), None)
                    if not matched_sym:
                        raise KeyError(f"Symbol {symbol!r} not found in {target} ({comp} {arch} {opt})")
                    ins, bar = funcs[matched_sym]
                    results.append(
                        analyze_function(
                            f"{symbol}[rustc:{opt}]",
                            ins,
                            arch,
                            spec,
                            inline_asm_barriers=bar,
                            callee_table=funcs,
                            strict_indirect_calls=strict_indirect_calls,
                        )
                    )
    elif target.suffix in (".c", ".cc", ".cpp"):
        for comp in compilers:
            comp_tag = f"{Path(comp).name}:" if len(compilers) > 1 else ""
            for arch in archs:
                for opt in opts:
                    asm = compile_to_asm(target, arch, opt, compiler=comp, extra_flags=extra_flags)
                    funcs = parse_functions_from_asm(asm, arch)
                    if symbol not in funcs:
                        raise KeyError(f"Symbol {symbol!r} not found in {target} ({comp} {arch} {opt})")
                    ins, bar = funcs[symbol]
                    results.append(
                        analyze_function(
                            f"{symbol}[{comp_tag}{opt}]",
                            ins,
                            arch,
                            spec,
                            inline_asm_barriers=bar,
                            callee_table=funcs,
                            strict_indirect_calls=strict_indirect_calls,
                        )
                    )
    else:
        arch = archs[0] if archs else "auto"
        results.append(scan_binary_symbol(target, symbol, arch, spec, strict_indirect_calls=strict_indirect_calls))
    return results


def _normalize_compilers(val: str | list[str]) -> list[str]:
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    return [x.strip() for x in str(val).split(",") if x.strip()]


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
        def_compilers = _normalize_compilers(defaults.get("compiler", "clang"))
        for entry in cfg.get("target", []):
            t_path = (base_dir / entry["file"]).resolve()
            archs = entry.get("arch", def_archs)
            opts = entry.get("opt", def_opts)
            compilers = _normalize_compilers(entry.get("compiler", def_compilers))
            extra = list(entry.get("flags", []))
            for inc in entry.get("include_dirs", []):
                extra.extend(["-I", str((base_dir / inc).resolve())])
            spec = SecretSpec(
                secret_args=frozenset(entry.get("secret_args", [])),
                secret_deref_args=frozenset(entry.get("secret_derefs", [])),
            )
            batch = _run_ct_job(t_path, entry["symbol"], archs, opts, spec, compilers, extra)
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
        arch = [a.strip() for a in args.arch.split(",") if a.strip()][0]
        if arch == "auto":
            arch = detect_binary_arch(t_path) or "arm64"
        discovered = discover_pqc_binary_symbols(t_path, limit=args.limit)
        if not discovered:
            print(f"zencrypt ct --auto-pqc: no PQC/CT text symbols discovered in {t_path}", file=sys.stderr)
            return 2
        for sym, spec in discovered:
            ar = scan_binary_symbol(t_path, sym, arch, spec)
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
        raw_ts = args.taint_sources.strip()
        if raw_ts.lower() == "auto":
            taint_srcs = DEFAULT_TAINT_SOURCES
        else:
            taint_srcs = frozenset(x.strip() for x in raw_ts.split(",") if x.strip())
        sec_fields = _parse_field_set(args.secret_fields)
        spec = SecretSpec(_parse_int_set(args.secret_args), _parse_int_set(args.secret_derefs), taint_srcs, sec_fields)
        archs = [a.strip() for a in args.arch.split(",") if a.strip()]
        if archs == ["auto"]:
            archs = ["arm64"] if t_path.suffix in (".c", ".cc", ".cpp", ".rs") else [detect_binary_arch(t_path) or "arm64"]
        opts = [o if o.startswith("-") else f"-{o}" for o in (x.strip() for x in args.opt.split(",") if x.strip())]
        compilers = _normalize_compilers(args.compiler)
        extra = [x for inc in (args.include or []) for x in ("-I", inc)] + [f"-D{d}" for d in (args.define or [])]
        results = _run_ct_job(t_path, args.symbol, archs, opts, spec, compilers, extra, strict_indirect_calls=getattr(args, "strict_indirect_calls", False))
        for ar in results:
            uri_map[ar.symbol] = str(t_path)

    if args.sarif:
        Path(args.sarif).write_text(json.dumps(build_sarif(results, uri_map), indent=2) + "\n", encoding="utf-8")

    payload = [r.to_dict() for r in results]
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    any_missing = any(not r.symbol_found for r in results)
    any_fail = any(not r.is_constant_time for r in results)
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for r in results:
            if not r.symbol_found:
                print(
                    f"[zencrypt ct] ERROR: symbol {r.symbol!r} not found or stripped binary (0 instructions disassembled; check `nm` / `-g` / unstripped build)",
                    file=sys.stderr,
                )
                continue
            status = "PASS" if r.is_constant_time else f"FAIL ({len(r.violations)} violation(s))"
            note = f"  [note: {r.indirect_calls_with_secret} indirect call(s) with secret args]" if (r.indirect_calls_with_secret and r.is_constant_time) else ""
            print(f"[zencrypt ct] {r.symbol:38s} arch={r.arch:7s} insns={r.instruction_count:4d} -> {status}{note}")
            for v in r.violations[:3]:
                loc = f" [{v.source_file}:{v.source_line}]" if v.source_line > 0 else ""
                print(f"    ! {v.kind:9s} {v.instruction}{loc}  ({v.reason})")
                if v.remediation:
                    print(f"      Fix: {v.remediation}")
    if any_missing:
        return 2
    return 1 if any_fail else 0


def cmd_tls(args: argparse.Namespace) -> int:
    reports: list[dict[str, Any]] = []
    endpoints = _load_hosts(args.endpoints, args.hosts_file)
    if args.selftest:
        reports.append(run_selftest())
    elif endpoints:
        reports = probe_fleet(
            endpoints,
            groups=args.groups or None,
            timeout=args.timeout,
            concurrency=args.concurrency,
        )
    else:
        print("zencrypt tls: specify one or more <host[:port]> endpoints, --hosts-file, or --selftest", file=sys.stderr)
        return 2

    if args.out:
        Path(args.out).write_text(json.dumps(reports, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(reports if len(reports) > 1 else reports[0], indent=2))
    else:
        for rep in reports:
            proj = rep["cnsa2_projection"]
            pqc_tag = "PQC-KEM" if rep["is_pqc_key_exchange"] else ("INTOLERANT" if rep.get("pqc_client_hello_intolerant") else "CLASSICAL")
            iw_tag = "BREACHES IW10" if proj["breaches_iw10"] else "FITS IW10"
            leaf = rep.get("leaf_certificate") or {}
            cert_tag = f" cert={leaf.get('key_algorithm', 'n/a')}" if leaf.get("key_algorithm") else ""
            print(
                f"[zencrypt tls] {rep['endpoint']:28s} group={str(rep['negotiated_group']):18s} [{pqc_tag:10s}] "
                f"F2={rep['flight2_server_auth_bytes']:5,d}B -> "
                f"CNSA2={proj['projected_server_flight2_bytes']:6,d}B ({iw_tag}){cert_tag}"
            )

    if args.fail_on:
        policy = args.fail_on
        if policy == "no-pqc" and any(not r.get("is_pqc_key_exchange") for r in reports):
            return 1
        if policy == "iw10-breach" and any(r.get("cnsa2_projection", {}).get("breaches_iw10") for r in reports):
            return 1
        if policy == "intolerant" and any(r.get("pqc_client_hello_intolerant") for r in reports):
            return 1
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
        sf = res["scanned_files"]
        print(f"[zencrypt cbom] Target: {res['target']}  Grade: {res['readiness_grade']}")
        print(
            f"  Scanned: {sf['binaries']} binaries, {sf['certificates']} certs, "
            f"{sf['sources']} sources, {sf.get('configs', 0)} configs/manifests"
        )
        if res.get("linked_crypto_libraries"):
            print(f"  Linked crypto libraries: {', '.join(res['linked_crypto_libraries'])}")
        for a in res["assets"]:
            print(f"  - {a['algorithm']:28s} [{a['source_type']:19s}] L{a['quantum_level']} -> {a['cnsa2_status']}")

    if args.fail_on == "broken" and res["status_counts"].get("broken-legacy", 0) > 0:
        return 1
    if args.fail_on == "quantum-vulnerable" and (
        res["status_counts"].get("broken-legacy", 0) + res["status_counts"].get("quantum-vulnerable-2030", 0) > 0
    ):
        return 1
    return 0


def cmd_barriers(args: argparse.Namespace) -> int:
    """Emit the portable C11/C99 constant-time register-barrier header (zencrypt_ct.h)."""
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(ZCT_BARRIER_HEADER, encoding="utf-8")
        print(f"[zencrypt barriers] Wrote portable C11 constant-time barrier header -> {out_p}")
    else:
        sys.stdout.write(ZCT_BARRIER_HEADER)
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    """Compare baseline vs current CT, TLS, or CBOM JSON snapshots and fail on regressions."""
    base_obj = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    curr_obj = json.loads(Path(args.current).read_text(encoding="utf-8"))
    res = auto_diff(base_obj, curr_obj)
    if args.out:
        Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        s = res["summary"]
        print(f"[zencrypt diff] kind={res['kind']} regressions={s['regressions']} improvements/fixes={s.get('fixes', s.get('improvements', 0))}")
        for r in res.get("regressions", []):
            print(f"    ! REGRESSION {r['kind']}: {r}")
        for f in res.get("fixes", res.get("improvements", [])):
            print(f"    + IMPROVED   {f['kind']}: {f}")
    return 1 if res["has_regressions"] else 0


def cmd_init(args: argparse.Namespace) -> int:
    """Auto-discover C/C++ crypto targets in a repository and scaffold zencrypt.toml (+ GitHub Actions CI)."""
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"zencrypt init: directory not found: {root}", file=sys.stderr)
        return 2
    targets = discover_repo_targets(root, max_targets=args.limit)
    toml_path = Path(args.out) if args.out else (root / "zencrypt.toml")
    toml_path.write_text(render_zencrypt_toml(targets), encoding="utf-8")
    print(f"[zencrypt init] Discovered {len(targets)} secret-path C symbol(s) -> {toml_path}")
    if args.workflow:
        wf_path = root / ".github" / "workflows" / "zencrypt.yml"
        wf_path.parent.mkdir(parents=True, exist_ok=True)
        wf_path.write_text(GITHUB_WORKFLOW_TEMPLATE, encoding="utf-8")
        print(f"[zencrypt init] Wrote GitHub Actions workflow -> {wf_path}")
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
            resolved_arch = detect_binary_arch(t_path) if args.arch == "auto" else args.arch
            resolved_arch = resolved_arch or "arm64"
            for sym, spec in discover_pqc_binary_symbols(t_path, limit=args.limit):
                ar = scan_binary_symbol(t_path, sym, resolved_arch, spec)
                uri_map[ar.symbol] = str(t_path)
                ct_results.append(ar)

    if args.ct_config:
        cfg_path = Path(args.ct_config)
        cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        base_dir = cfg_path.parent
        defaults = cfg.get("defaults", {})
        def_archs = defaults.get("arch", ["arm64", "x86_64", "armv7", "i586"])
        def_opts = defaults.get("opt", ["-O2", "-O3"])
        def_compilers = _normalize_compilers(defaults.get("compiler", "clang"))
        for entry in cfg.get("target", []):
            t_p = (base_dir / entry["file"]).resolve()
            extra = list(entry.get("flags", []))
            for inc in entry.get("include_dirs", []):
                extra.extend(["-I", str((base_dir / inc).resolve())])
            spec = SecretSpec(
                secret_args=frozenset(entry.get("secret_args", [])),
                secret_deref_args=frozenset(entry.get("secret_derefs", [])),
            )
            batch = _run_ct_job(
                t_p,
                entry["symbol"],
                entry.get("arch", def_archs),
                entry.get("opt", def_opts),
                spec,
                _normalize_compilers(entry.get("compiler", def_compilers)),
                extra,
            )
            for ar in batch:
                uri_map[ar.symbol] = entry["file"]
            ct_results.extend(batch)

    if args.sarif and ct_results:
        Path(args.sarif).write_text(json.dumps(build_sarif(ct_results, uri_map), indent=2) + "\n", encoding="utf-8")

    endpoints = _load_hosts(args.host or [], args.hosts_file)
    if endpoints:
        tls_reports = probe_fleet(endpoints, timeout=args.timeout, concurrency=args.concurrency)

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
    clang_bin = shutil.which("clang")
    riscv_ok = False
    if clang_bin:
        r = subprocess.run(
            [clang_bin, "-target", "riscv64-unknown-linux-gnu", "-x", "c", "-S", "-o", "-", "-"],
            input="int f(int x){return x;}\n",
            capture_output=True,
            text=True,
        )
        riscv_ok = r.returncode == 0
    checks = {
        "zencrypt_version": __version__,
        "clang": clang_bin,
        "gcc": shutil.which("gcc"),
        "rustc": shutil.which("rustc"),
        "objdump": shutil.which("objdump"),
        "nm": shutil.which("nm"),
        "otool": shutil.which("otool"),
        "ldd": shutil.which("ldd"),
        "supported_isas": ["arm64", "x86_64", "armv7", "i586", "riscv64"],
        "clang_cross_riscv64": riscv_ok,
        "openssl": ossl_info,
    }
    print(json.dumps(checks, indent=2))
    return 0



def cmd_erase(args: argparse.Namespace) -> int:
    t_path = Path(args.target)
    if not t_path.exists():
        print(f"zencrypt erase: file not found: {t_path}", file=sys.stderr)
        return 2
    raw_ts = args.taint_sources.strip()
    taint_srcs = (
        DEFAULT_TAINT_SOURCES | frozenset({"high_input", "get_secret"})
        if raw_ts.lower() == "auto"
        else frozenset(x.strip() for x in raw_ts.split(",") if x.strip())
    )
    res = scan_binary_erasure(t_path, args.symbol, args.arch, taint_source_prefixes=taint_srcs)
    if args.out:
        Path(args.out).write_text(json.dumps(res.to_dict(), indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    elif not res.symbol_found:
        print(
            f"[zencrypt erase] ERROR: symbol {args.symbol!r} not found or stripped binary ({t_path})",
            file=sys.stderr,
        )
        return 2
    else:
        status = "PASS (ERASED)" if res.is_erased else f"FAIL ({len(res.violations)} violation(s))"
        print(
            f"[zencrypt erase] {res.symbol:34s} arch={res.arch:7s} "
            f"tracked={res.secret_bytes_tracked}B erased={res.secret_bytes_erased}B -> {status}"
        )
        for v in res.violations:
            print(f"    ! {v.kind:14s} @ {v.address} {v.instruction}  ({v.reason})")
    if not res.symbol_found:
        return 2
    return 0 if res.is_erased else 1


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
    p_ct.add_argument("--arch", default="auto", help="ISA(s): auto, arm64, x86_64, armv7, i586, riscv64 (comma-separated for C)")
    p_ct.add_argument("--opt", default="-O2,-O3", help="Comma-separated optimization flags")
    p_ct.add_argument("--compiler", default="clang", help="Compiler executable(s), comma-separated (e.g. clang,gcc)")
    p_ct.add_argument("-I", "--include", action="append", help="Include directory for C compilation")
    p_ct.add_argument("-D", "--define", action="append", help="Preprocessor macro definition")
    p_ct.add_argument("--secret-args", default="", help="0-indexed secret scalar parameter indices")
    p_ct.add_argument("--secret-derefs", default="", help="0-indexed secret pointer-deref parameter indices")
    p_ct.add_argument("--secret-fields", default="", help="Struct pointer-to-secret fields as arg:offset (e.g. 1:8)")
    p_ct.add_argument("--strict-indirect-calls", action="store_true", help="Fail with CT-CALL when secret arguments cross unresolved indirect/vtable calls")
    p_ct.add_argument("--taint-sources", default="", help="Comma-separated secret-producing function prefixes (e.g. RAND_bytes,getrandom)")
    p_ct.add_argument("--sarif", default="", help="Write OASIS SARIF 2.1.0 report with DWARF line attribution")
    p_ct.add_argument("--out", default="", help="Write JSON results to file")
    p_ct.add_argument("--json", action="store_true", help="Print JSON to stdout")
    p_ct.set_defaults(func=cmd_ct)

    p_er = sub.add_parser("erase", help="Verify secret buffers & stack spills are erased before return (CWE-14)")
    p_er.add_argument("target", help="ELF or Mach-O binary to verify")
    p_er.add_argument("--symbol", required=True, help="Target function symbol")
    p_er.add_argument("--arch", default="auto", choices=("auto", "arm64", "x86_64", "armv7", "i586", "riscv64"))
    p_er.add_argument("--taint-sources", default="auto", help="Comma-separated secret-source prefixes or auto")
    p_er.add_argument("--out", default="", help="Write JSON report")
    p_er.add_argument("--json", action="store_true")
    p_er.set_defaults(func=cmd_erase)

    p_tls = sub.add_parser("tls", help="Concurrently probe live TLS 1.3 endpoints for PQC KEMs, leaf certs, and CNSA 2.0 IW10 cliff")
    p_tls.add_argument("endpoints", nargs="*", help="Target host[:port] endpoint(s)")
    p_tls.add_argument("--hosts-file", default="", help="Newline-delimited file of host[:port] endpoints")
    p_tls.add_argument("--concurrency", type=int, default=8, help="Max concurrent TLS probes")
    p_tls.add_argument("--groups", default="", help="Explicit OpenSSL -groups list")
    p_tls.add_argument("--timeout", type=float, default=10.0, help="Per-host socket timeout in seconds")
    p_tls.add_argument("--selftest", action="store_true", help="Run live local OpenSSL CNSA 2.0 (ML-KEM-1024 + ML-DSA-87) selftest")
    p_tls.add_argument("--fail-on", choices=("", "no-pqc", "iw10-breach", "intolerant"), default="", help="CI gate exit-1 policy")
    p_tls.add_argument("--out", default="", help="Write JSON results to file")
    p_tls.add_argument("--json", action="store_true", help="Print JSON to stdout")
    p_tls.set_defaults(func=cmd_tls)

    p_cbom = sub.add_parser("cbom", help="Scan binaries, certs, configs, and manifests to generate a CycloneDX 1.7 CBOM")
    p_cbom.add_argument("target", help="Path to binary, certificate, config, or project directory")
    p_cbom.add_argument("--cyclonedx", default="", help="Write standards-compliant CycloneDX 1.7 JSON file")
    p_cbom.add_argument("--fail-on", choices=("", "broken", "quantum-vulnerable"), default="", help="CI gate exit-1 policy")
    p_cbom.add_argument("--out", default="", help="Write full assessment JSON to file")
    p_cbom.add_argument("--json", action="store_true", help="Print JSON to stdout")
    p_cbom.set_defaults(func=cmd_cbom)

    p_bar = sub.add_parser("barriers", help="Emit portable C11 constant-time register-barrier header (zencrypt_ct.h)")
    p_bar.add_argument("--out", default="", help="Output header path (defaults to stdout)")
    p_bar.set_defaults(func=cmd_barriers)

    p_diff = sub.add_parser("diff", help="Diff baseline vs current CT, TLS, or CBOM JSON outputs and exit 1 on regressions")
    p_diff.add_argument("baseline", help="Path to baseline JSON snapshot")
    p_diff.add_argument("current", help="Path to current JSON snapshot")
    p_diff.add_argument("--out", default="", help="Optional JSON diff output path")
    p_diff.add_argument("--json", action="store_true", help="Print JSON diff to stdout")
    p_diff.set_defaults(func=cmd_diff)

    p_init = sub.add_parser("init", help="Auto-discover C/C++ crypto symbols in a repo and generate zencrypt.toml (+ CI workflow)")
    p_init.add_argument("path", nargs="?", default=".", help="Repository root directory")
    p_init.add_argument("--out", default="", help="Output zencrypt.toml path (default: <path>/zencrypt.toml)")
    p_init.add_argument("--limit", type=int, default=24, help="Max auto-discovered functions")
    p_init.add_argument("--workflow", action="store_true", help="Also scaffold .github/workflows/zencrypt.yml")
    p_init.set_defaults(func=cmd_init)

    p_rep = sub.add_parser("report", help="Generate a print-ready HTML CNSA 2.0 Readiness Assessment Dossier")
    p_rep.add_argument("--org-name", default="Target Organization", help="Organization or system name")
    p_rep.add_argument("--ct", default="", help="Path to JSON from `zencrypt ct --out`")
    p_rep.add_argument("--tls", default="", help="Path to JSON from `zencrypt tls --out`")
    p_rep.add_argument("--cbom", default="", help="Path to JSON from `zencrypt cbom --out`")
    p_rep.add_argument("--out", required=True, help="Output HTML path")
    p_rep.set_defaults(func=cmd_report)

    p_scan = sub.add_parser("scan", help="Turnkey CNSA 2.0 audit: CBOM + binary CT + concurrent live TLS -> HTML dossier")
    p_scan.add_argument("--target", default="", help="Binary, certificate, config, or directory to scan for CBOM (and --auto-pqc CT)")
    p_scan.add_argument("--ct-config", default="", help="Optional zencrypt.toml manifest for cross-ISA CT verification")
    p_scan.add_argument("--auto-pqc", action="store_true", help="Auto-audit discovered PQC/CT symbols if --target is a binary")
    p_scan.add_argument("--arch", default="auto", help="Target ISA for --auto-pqc binary disassembly (default: auto-detect)")
    p_scan.add_argument("--limit", type=int, default=16, help="Max auto-discovered binary symbols")
    p_scan.add_argument("--host", action="append", help="Live TLS endpoint host[:port] (repeatable)")
    p_scan.add_argument("--hosts-file", default="", help="Newline-delimited file of host[:port] endpoints")
    p_scan.add_argument("--concurrency", type=int, default=8, help="Max concurrent TLS probes")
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
