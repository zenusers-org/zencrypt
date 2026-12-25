"""Deterministic unit and integration tests for zencrypt v0.3.0."""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from zencrypt.barriers import ZCT_BARRIER_HEADER
from zencrypt.cbom import scan_target_cbom
from zencrypt.cli import main as cli_main
from zencrypt.ct_analyzer import (
    SecretSpec,
    analyze_function,
    compile_to_asm,
    detect_binary_arch,
    parse_functions_from_asm,
    split_operands,
)
from zencrypt.report import render_readiness_dossier
from zencrypt.sarif import build_sarif
from zencrypt.tls_probe import find_openssl, openssl_version_info, run_selftest

REPO_ROOT = Path(__file__).resolve().parent.parent
PQC_C = REPO_ROOT / "examples" / "pqc_primitives.c"
TOML_CFG = REPO_ROOT / "examples" / "zencrypt.toml"


class TestCTAnalyzer(unittest.TestCase):
    def test_neon_brace_operand_splitting(self) -> None:
        ops = split_operands("{ v3, v4 }, [x9], #32")
        self.assertEqual(ops, ["{ v3, v4 }", "[x9]", "#32"])

    def test_arm1_bitmask_fails_with_dwarf_line_and_arm3_passes(self) -> None:
        spec = SecretSpec(secret_args=frozenset({2}), secret_deref_args=frozenset({0, 1}))
        asm = compile_to_asm(PQC_C, "arm64", "-O3")
        funcs = parse_functions_from_asm(asm, "arm64")

        ins_bad, bar_bad = funcs["mlkem_fo_cmov32_arm1_bitmask"]
        res_bad = analyze_function("mlkem_fo_cmov32_arm1_bitmask", ins_bad, "arm64", spec, inline_asm_barriers=bar_bad)
        self.assertFalse(res_bad.is_constant_time, "Expected LLVM -O3 to lower arm1_bitmask to a secret branch on arm64")
        v0 = res_bad.violations[0]
        self.assertGreater(v0.source_line, 1, f"Expected DWARF .loc line > 1, got {v0}")
        self.assertIn("pqc_primitives.c", v0.source_file)
        self.assertIn("zct_barrier_u32", v0.remediation)

        ins_ok, bar_ok = funcs["mlkem_fo_cmov32_arm3_asmbar"]
        res_ok = analyze_function("mlkem_fo_cmov32_arm3_asmbar", ins_ok, "arm64", spec, inline_asm_barriers=bar_ok)
        self.assertTrue(res_ok.is_constant_time, f"Expected arm3_asmbar clean, got: {res_ok.violations}")
        self.assertGreater(res_ok.inline_asm_barriers, 0)

    def test_riscv64_branch_div_mem_and_zicond_ct(self) -> None:
        rv_asm = """
.text
.globl rv_leaky_branch
rv_leaky_branch:
    beqz a0, .L1
    mv a0, a1
    ret
.L1:
    mv a0, a2
    ret

.globl rv_leaky_div
rv_leaky_div:
    divu a0, a0, a1
    ret

.globl rv_leaky_lut
rv_leaky_lut:
    slli t0, a0, 2
    add t1, a1, t0
    lw a0, 0(t1)
    ret

.globl rv_zicond_ct
rv_zicond_ct:
    czero.eqz t0, a1, a0
    czero.nez t1, a2, a0
    or a0, t0, t1
    ret
"""
        funcs = parse_functions_from_asm(rv_asm, "riscv64")
        spec = SecretSpec(secret_args=frozenset({0}))

        r_br = analyze_function("rv_leaky_branch", funcs["rv_leaky_branch"][0], "riscv64", spec)
        self.assertFalse(r_br.is_constant_time)
        self.assertEqual(r_br.violations[0].kind, "CT-BRANCH")

        r_div = analyze_function("rv_leaky_div", funcs["rv_leaky_div"][0], "riscv64", spec)
        self.assertFalse(r_div.is_constant_time)
        self.assertEqual(r_div.violations[0].kind, "CT-DIV")

        r_mem = analyze_function("rv_leaky_lut", funcs["rv_leaky_lut"][0], "riscv64", spec)
        self.assertFalse(r_mem.is_constant_time)
        self.assertEqual(r_mem.violations[0].kind, "CT-MEM")

        r_ok = analyze_function("rv_zicond_ct", funcs["rv_zicond_ct"][0], "riscv64", spec)
        self.assertTrue(r_ok.is_constant_time, f"Expected Zicond select CT-clean, got: {r_ok.violations}")
        self.assertEqual(r_ok.ct_select_count, 2)

    def test_detect_binary_arch_elf_and_macho(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            for e_mach, expected in [(183, "arm64"), (62, "x86_64"), (40, "armv7"), (3, "i586"), (243, "riscv64")]:
                hdr = bytearray(64)
                hdr[0:4] = b"\x7fELF"
                hdr[4] = 2  # 64-bit
                hdr[5] = 1  # little-endian
                struct.pack_into("<H", hdr, 18, e_mach)
                p = d / f"test_{expected}.elf"
                p.write_bytes(bytes(hdr))
                self.assertEqual(detect_binary_arch(p), expected)

            # Mach-O 64 little-endian arm64
            m_hdr = bytearray(64)
            m_hdr[0:4] = b"\xcf\xfa\xed\xfe"
            struct.pack_into("<I", m_hdr, 4, 0x0100000C)
            mp = d / "test_arm64.macho"
            mp.write_bytes(bytes(m_hdr))
            self.assertEqual(detect_binary_arch(mp), "arm64")

    def test_portable_barriers_header_is_ct_clean_across_4_isas(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            hdr_p = d / "zencrypt_ct.h"
            rc = cli_main(["barriers", "--out", str(hdr_p)])
            self.assertEqual(rc, 0)
            self.assertIn("zct_barrier_u32", hdr_p.read_text(encoding="utf-8"))

            harness = d / "harness.c"
            harness.write_text(
                '#include "zencrypt_ct.h"\n'
                "uint32_t t_nz(uint32_t a) { return zct_nonzero_mask_u32(a); }\n"
                "uint32_t t_lt(uint32_t a, uint32_t b) { return zct_lt_mask_u32(a, b); }\n"
                "uint32_t t_sel(uint32_t m, uint32_t a, uint32_t b) { return zct_select_u32(m, a, b); }\n"
                "int32_t  t_caddq(int32_t x) { return zct_caddq_i32(x, 8380417); }\n"
                "void     t_cmov(uint8_t *dst, const uint8_t *src, uint32_t c) { zct_cmov_bytes(dst, src, 32, c); }\n",
                encoding="utf-8",
            )
            cases = [
                ("t_nz", SecretSpec(secret_args=frozenset({0}))),
                ("t_lt", SecretSpec(secret_args=frozenset({0, 1}))),
                ("t_sel", SecretSpec(secret_args=frozenset({0, 1, 2}))),
                ("t_caddq", SecretSpec(secret_args=frozenset({0}))),
                ("t_cmov", SecretSpec(secret_args=frozenset({2}), secret_deref_args=frozenset({0, 1}))),
            ]
            for arch in ("arm64", "x86_64", "armv7", "i586"):
                for opt in ("-O2", "-O3"):
                    asm = compile_to_asm(harness, arch, opt, extra_flags=["-I", str(d)])
                    funcs = parse_functions_from_asm(asm, arch)
                    for sym, spec in cases:
                        ins, bars = funcs[sym]
                        res = analyze_function(sym, ins, arch, spec, inline_asm_barriers=bars)
                        self.assertTrue(
                            res.is_constant_time,
                            f"Barrier primitive {sym} leaked on {arch} {opt}: {res.violations}",
                        )

    def test_sarif_v210_emission_with_exact_source_line_and_cli_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sarif_p = Path(td) / "out.sarif"
            out_p = Path(td) / "out.json"
            rc = cli_main(["ct", "--config", str(TOML_CFG), "--sarif", str(sarif_p), "--out", str(out_p)])
            self.assertEqual(rc, 0)
            sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "zencrypt")
            self.assertEqual(len(sarif["runs"][0]["results"]), 0)

            sarif_bad = Path(td) / "bad.sarif"
            rc_bad = cli_main([
                "ct", str(PQC_C), "--symbol", "mlkem_fo_cmov32_arm1_bitmask",
                "--arch", "arm64", "--opt", "-O3", "--secret-args", "2", "--secret-derefs", "0,1",
                "--sarif", str(sarif_bad),
            ])
            self.assertEqual(rc_bad, 1)
            sarif_b = json.loads(sarif_bad.read_text(encoding="utf-8"))
            first_res = sarif_b["runs"][0]["results"][0]
            self.assertGreater(first_res["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
            self.assertIn("Fix:", first_res["message"]["text"])


class TestCBOMAndDossier(unittest.TestCase):
    def test_cbom_source_cert_config_manifest_and_fail_on(self) -> None:
        ossl = find_openssl()
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "sample.c").write_text("/* Uses EVP_PKEY_RSA and ML-KEM-1024 and EVP_md5 */\n", encoding="utf-8")
            (d / "nginx.conf").write_text("ssl_protocols TLSv1.1 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n", encoding="utf-8")
            (d / "Cargo.toml").write_text('[dependencies]\nlibcrux-ml-kem = "0.0.2"\nring = "0.17"\n', encoding="utf-8")
            cnf = d / "mini.cnf"
            cnf.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=cbom-test\n", encoding="utf-8")
            subprocess.run([ossl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(d / "k.key")], check=True, capture_output=True)
            subprocess.run([ossl, "req", "-config", str(cnf), "-x509", "-new", "-key", str(d / "k.key"), "-days", "1", "-out", str(d / "cert.pem")], check=True, capture_output=True)

            res = scan_target_cbom(d)
            cdx = res["cyclonedx_1_7"]
            self.assertEqual(cdx["bomFormat"], "CycloneDX")
            self.assertEqual(cdx["specVersion"], "1.7")
            self.assertEqual(res["scanned_files"]["configs"], 2)
            algos = {a["algorithm"] for a in res["assets"]}
            self.assertIn("ML-KEM-1024", algos)
            self.assertIn("Legacy TLS/SSL (< TLS 1.2)", algos)
            self.assertIn("TLS X25519MLKEM768 Hybrid Group", algos)
            self.assertIn("libcrux (PQC Crypto Crate)", algos)
            self.assertTrue(any(a["source_type"] == "x509-certificate" for a in res["assets"]))
            self.assertTrue(all("deadline" in a for a in res["assets"]))
            self.assertIn("FAIL", res["readiness_grade"])

            rc_gate = cli_main(["cbom", str(d), "--fail-on", "broken"])
            self.assertEqual(rc_gate, 1)

            html_doc = render_readiness_dossier(org_name="Test Corp", cbom_result=res)
            self.assertIn("CNSA 2.0", html_doc)
            self.assertIn("ML-KEM-1024", html_doc)
            self.assertIn("Prioritized Remediation Roadmap", html_doc)
            self.assertIn("Cryptographic Inventory Posture Breakdown", html_doc)

    def test_cbom_real_compiled_binary(self) -> None:
        lib = Path("/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib")
        if not lib.exists():
            self.skipTest("Homebrew OpenSSL libcrypto.3.dylib not present")
        res = scan_target_cbom(lib)
        algos = {a["algorithm"] for a in res["assets"]}
        self.assertIn("ML-KEM-1024", algos)
        self.assertIn("ML-DSA-87", algos)
        self.assertIn("RSA", algos)
        self.assertIn("AES-256", algos)

    def test_auto_pqc_auto_arch_and_turnkey_scan_dossier(self) -> None:
        lib = Path("/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib")
        if not lib.exists():
            self.skipTest("Homebrew OpenSSL libcrypto.3.dylib not present")
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            out_html = d / "dossier.html"
            cdx_p = d / "cbom.cdx.json"
            sarif_p = d / "ct.sarif"
            rc = cli_main([
                "scan", "--target", str(lib), "--auto-pqc", "--limit", "6",
                "--org-name", "OpenSSL AutoScan",
                "--cyclonedx", str(cdx_p), "--sarif", str(sarif_p),
                "--out", str(out_html),
            ])
            self.assertEqual(rc, 0)
            html_txt = out_html.read_text(encoding="utf-8")
            self.assertIn("prefers-color-scheme: light", html_txt)
            self.assertIn("zr_gh", html_txt)  # Machined 3D Hexagonal emblem embedded
            self.assertIn("/100 READY", html_txt)
            self.assertIn("ML-KEM-1024", html_txt)
            self.assertEqual(json.loads(cdx_p.read_text(encoding="utf-8"))["specVersion"], "1.7")
            self.assertEqual(json.loads(sarif_p.read_text(encoding="utf-8"))["version"], "2.1.0")


class TestTLSProbe(unittest.TestCase):
    def test_live_cnsa2_selftest_with_leaf_cert_audit_and_svg_chart(self) -> None:
        info = openssl_version_info()
        if not info["supports_native_pqc"]:
            self.skipTest(f"OpenSSL lacks native PQC ({info['version']})")
        rep = run_selftest()
        self.assertTrue(rep["ok"])
        self.assertTrue(rep["is_pqc_key_exchange"])
        self.assertGreater(rep["flight2_server_auth_bytes"], 20000)
        self.assertFalse(rep["fits_rfc6928_iw10"])
        self.assertEqual(rep["leaf_certificate"]["cnsa2_status"], "cnsa2-approved")
        self.assertGreaterEqual(rep["leaf_certificate"]["days_until_expiry"], 1)
        self.assertGreater(rep["cnsa2_projection"]["plants_mtc_savings_bytes"], 10000)

        # Verify SVG Flight 2 vs IW10 chart renders in dossier
        doc = render_readiness_dossier(org_name="Live CNSA2 Selftest", tls_results=[rep])
        self.assertIn("IW10 14.6 KB", doc)
        self.assertIn("PLANTS MTC 10.0 KB", doc)

        # Verify CLI --fail-on iw10-breach policy gate returns 1
        rc = cli_main(["tls", "--selftest", "--fail-on", "iw10-breach"])
        self.assertEqual(rc, 1)


class TestV040InterprocDiffInit(unittest.TestCase):
    def test_interprocedural_call_graph_catches_leaky_noinline_callee(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "interproc.c"
            src.write_text(
                "#include <stdint.h>\n"
                "__attribute__((noinline)) uint32_t leaky_helper(uint32_t s, const uint32_t *tbl) {\n"
                "    return tbl[s & 15u] + (1000003u / (s | 1u));\n"
                "}\n"
                "uint32_t outer_entry(uint32_t secret, const uint32_t *tbl) {\n"
                "    return leaky_helper(secret, tbl) ^ 0x55u;\n"
                "}\n",
                encoding="utf-8",
            )
            asm = compile_to_asm(src, "arm64", "-O2")
            funcs = parse_functions_from_asm(asm, "arm64")
            ins, bar = funcs["outer_entry"]
            res = analyze_function(
                "outer_entry",
                ins,
                "arm64",
                SecretSpec(secret_args=frozenset({0})),
                inline_asm_barriers=bar,
                callee_table=funcs,
            )
            self.assertFalse(res.is_constant_time, "Inter-procedural CT must catch leak inside noinline callee")
            self.assertIn("via leaky_helper", res.violations[0].reason)

    def test_diff_regression_and_fix_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            base_p = d / "base.json"
            curr_p = d / "curr.json"
            base_p.write_text(json.dumps([
                {"symbol": "f_ok", "arch": "arm64", "is_constant_time": True, "violations": [], "instruction_count": 10},
                {"symbol": "f_bad", "arch": "i586", "is_constant_time": False, "violations": [{"kind": "CT-BRANCH", "instruction": "jl .L1"}], "instruction_count": 12},
            ]), encoding="utf-8")
            curr_p.write_text(json.dumps([
                {"symbol": "f_ok", "arch": "arm64", "is_constant_time": False, "violations": [{"kind": "CT-BRANCH", "instruction": "cbz w0, L1"}], "instruction_count": 11},
                {"symbol": "f_bad", "arch": "i586", "is_constant_time": True, "violations": [], "instruction_count": 14},
            ]), encoding="utf-8")
            out_p = d / "diff.json"
            rc = cli_main(["diff", str(base_p), str(curr_p), "--out", str(out_p)])
            self.assertEqual(rc, 1)
            diff_res = json.loads(out_p.read_text(encoding="utf-8"))
            self.assertEqual(diff_res["summary"]["regressions"], 1)
            self.assertEqual(diff_res["summary"]["fixes"], 1)

    def test_init_discovers_repo_targets_and_writes_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "kem.c").write_text(
                "#include <stdint.h>\n"
                "uint32_t mlkem_csubq_demo(uint32_t a) { return a; }\n",
                encoding="utf-8",
            )
            rc = cli_main(["init", str(d), "--workflow"])
            self.assertEqual(rc, 0)
            toml_txt = (d / "zencrypt.toml").read_text(encoding="utf-8")
            self.assertIn("mlkem_csubq_demo", toml_txt)
            self.assertTrue((d / ".github" / "workflows" / "zencrypt.yml").exists())

    def test_struct_field_secret_tracking_separates_public_length_from_secret_data(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "record.c"
            src.write_text(
                "#include <stdint.h>\n"
                "typedef struct { unsigned int length; uint8_t *data; } Rec;\n"
                "int ct_check(const Rec *r) {\n"
                "    if (r->length < 16u) return 0;\n"
                "    uint32_t pad = r->data[r->length - 1u];\n"
                "    return (int)(pad ^ 0x5Au);\n"
                "}\n"
                "int leaky_check(const Rec *r) {\n"
                "    if (r->length < 16u) return 0;\n"
                "    uint32_t pad = r->data[r->length - 1u];\n"
                "    return (int)r->data[pad & 15u];\n"
                "}\n",
                encoding="utf-8",
            )
            spec = SecretSpec(secret_field_derefs=frozenset({(0, 8)}))
            for arch in ("arm64", "x86_64"):
                asm = compile_to_asm(src, arch, "-O2")
                funcs = parse_functions_from_asm(asm, arch)
                r_ok = analyze_function("ct_check", funcs["ct_check"][0], arch, spec)
                self.assertTrue(r_ok.is_constant_time, f"Expected public r->length branch clean on {arch}: {r_ok.violations}")
                r_bad = analyze_function("leaky_check", funcs["leaky_check"][0], arch, spec)
                self.assertFalse(r_bad.is_constant_time, f"Expected secret r->data branch caught on {arch}")

    def test_armv7_ldm_does_not_taint_base_pointer_and_taint_source_seeding(self) -> None:
        armv7_asm = """
.text
.globl ldm_ct
ldm_ct:
    ldm r0, {r2, r3}
    eor r2, r2, r3
    ldr r1, [r0, #8]
    eor r0, r2, r1
    bx lr
"""
        funcs = parse_functions_from_asm(armv7_asm, "armv7")
        res = analyze_function("ldm_ct", funcs["ldm_ct"][0], "armv7", SecretSpec(secret_deref_args=frozenset({0})))
        self.assertTrue(res.is_constant_time, f"ldm must not taint base pointer r0: {res.violations}")

        x86_src_asm = """
.text
.globl entry_taint_source
entry_taint_source:
    subl $16, %esp
    leal 8(%esp), %eax
    movl %eax, (%esp)
    calll RAND_bytes
    movl 8(%esp), %ecx
    testl %ecx, %ecx
    je .L0
    movl $1, %eax
    addl $16, %esp
    retl
.L0:
    xorl %eax, %eax
    addl $16, %esp
    retl
"""
        f2 = parse_functions_from_asm(x86_src_asm, "i586")
        r2 = analyze_function(
            "entry_taint_source",
            f2["entry_taint_source"][0],
            "i586",
            SecretSpec(taint_source_prefixes=frozenset({"rand_bytes"})),
        )
        self.assertFalse(r2.is_constant_time, "Expected taint-source seeding from RAND_bytes to catch secret je")
        self.assertEqual(r2.violations[0].kind, "CT-BRANCH")

    def test_i386_sret_callee_pop_and_interproc_struct_inline_secret(self) -> None:
        # 1. Verify i386 SysV struct-return callee (`retl $4`) does not drift caller esp_delta
        asm_sret = """
.text
.globl make_pair
make_pair:
    movl 4(%esp), %eax
    movl $0, (%eax)
    retl $4
.globl caller_sret
caller_sret:
    subl $32, %esp
    movl 36(%esp), %edx
    movl %edx, 24(%esp)
    movl 40(%esp), %ecx
    movl (%ecx), %esi
    movl %esi, 20(%esp)
    subl $4, %esp
    leal 12(%esp), %eax
    pushl %eax
    calll make_pair
    addl $4, %esp
    movl 24(%esp), %ebp
    movl (%ebp), %eax
    addl $32, %esp
    retl
"""
        f_sret = parse_functions_from_asm(asm_sret, "i586")
        r_sret = analyze_function(
            "caller_sret",
            f_sret["caller_sret"][0],
            "i586",
            SecretSpec(secret_deref_args=frozenset({1})),
            callee_table=f_sret,
        )
        self.assertTrue(r_sret.is_constant_time, f"retl $4 sret pop must preserve stack slot alignment: {r_sret.violations}")

        # 2. Verify caller filling struct inline secret buffer (+4) propagates through callee ctx+4
        asm_ctx = """
.text
.globl inner_lookup
inner_lookup:
    pushl %ebp
    movl %esp, %ebp
    movl 8(%ebp), %eax
    addl $4, %eax
    movl (%eax), %ecx
    movl (%edx,%ecx,4), %eax
    popl %ebp
    retl
.globl outer_ctx
outer_ctx:
    pushl %ebp
    movl %esp, %ebp
    subl $48, %esp
    leal -32(%ebp), %eax
    addl $4, %eax
    pushl %eax
    calll RAND_bytes
    addl $4, %esp
    leal -32(%ebp), %eax
    pushl %eax
    calll inner_lookup
    addl $4, %esp
    leave
    retl
"""
        f_ctx = parse_functions_from_asm(asm_ctx, "i586")
        r_ctx = analyze_function(
            "outer_ctx",
            f_ctx["outer_ctx"][0],
            "i586",
            SecretSpec(taint_source_prefixes=frozenset({"rand_bytes"})),
            callee_table=f_ctx,
        )
        self.assertFalse(r_ctx.is_constant_time, "Expected inline secret struct field (+4) to propagate into callee")
        self.assertEqual(r_ctx.violations[0].kind, "CT-MEM")

    def test_fp_variable_latency_div_caught_on_arm64_and_x86_64(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "fp_div.c"
            src.write_text(
                "#include <stdint.h>\n"
                "double fp_secret_div(uint32_t s) { return 1000003.0 / (double)(s | 1u); }\n"
                "double fp_public_div(uint32_t pub, uint32_t s) { return (1000003.0 / (double)(pub | 1u)) + (double)(s & 1u); }\n",
                encoding="utf-8",
            )
            for arch in ("arm64", "x86_64"):
                asm = compile_to_asm(src, arch, "-O2")
                funcs = parse_functions_from_asm(asm, arch)
                r_bad = analyze_function("fp_secret_div", funcs["fp_secret_div"][0], arch, SecretSpec(secret_args=frozenset({0})))
                self.assertFalse(r_bad.is_constant_time, f"Expected FP variable-latency div caught on {arch}")
                self.assertEqual(r_bad.violations[0].kind, "CT-DIV")
                r_ok = analyze_function("fp_public_div", funcs["fp_public_div"][0], arch, SecretSpec(secret_args=frozenset({1})))
                self.assertTrue(r_ok.is_constant_time, f"Public FP div must pass on {arch}: {r_ok.violations}")



    def test_strict_indirect_call_and_stripped_binary_diagnostic(self) -> None:
        from zencrypt.ct_analyzer import SecretSpec, analyze_function, parse_functions_from_asm, scan_binary_symbol
        from zencrypt.cli import main as cli_main

        asm = """
.globl vtable_call_secret
vtable_call_secret:
    callq *%rsi
    retq
"""
        funcs = parse_functions_from_asm(asm, "x86_64")
        ins, bar = funcs["vtable_call_secret"]
        res_default = analyze_function("vtable_call_secret", ins, "x86_64", SecretSpec(secret_args=frozenset({0})))
        self.assertTrue(res_default.is_constant_time)
        self.assertEqual(res_default.indirect_calls_with_secret, 1)

        res_strict = analyze_function(
            "vtable_call_secret", ins, "x86_64", SecretSpec(secret_args=frozenset({0})), strict_indirect_calls=True
        )
        self.assertFalse(res_strict.is_constant_time)
        self.assertTrue(any(v.kind == "CT-CALL" for v in res_strict.violations))

        # Missing symbol / stripped binary must return symbol_found=False & CLI exit code 2 (never silent PASS)
        with tempfile.TemporaryDirectory() as td:
            cfile = Path(td) / "tiny.c"
            obj = Path(td) / "tiny.o"
            cfile.write_text("int foo(int x) { return x + 1; }\n", encoding="utf-8")
            subprocess.run(["clang", "-c", str(cfile), "-o", str(obj)], check=True)
            res_miss = scan_binary_symbol(obj, "does_not_exist_sym", "auto", SecretSpec(secret_args=frozenset({0})))
            self.assertFalse(res_miss.symbol_found)
            self.assertFalse(res_miss.is_constant_time)
            rc = cli_main(["ct", str(obj), "--symbol", "does_not_exist_sym", "--secret-args", "0"])
            self.assertEqual(rc, 2)

    def test_cwe14_secret_erasure_detects_dse_and_passes_explicit_zeroize(self) -> None:
        from zencrypt.erasure import analyze_secret_erasure
        from zencrypt.ct_analyzer import parse_functions_from_asm

        dse_asm = """
.globl check_pw_dse
check_pw_dse:
    pushq %rbp
    movq %rsp, %rbp
    subq $48, %rsp
    leaq -32(%rbp), %rdi
    callq high_input_32
    leaveq
    retq
"""
        clean_asm = """
.globl check_pw_clean
check_pw_clean:
    pushq %rbp
    movq %rsp, %rbp
    subq $48, %rsp
    leaq -32(%rbp), %rdi
    callq high_input_32
    leaq -32(%rbp), %rdi
    movl $32, %esi
    callq explicit_bzero
    leaveq
    retq
"""
        f_dse = parse_functions_from_asm(dse_asm, "x86_64")["check_pw_dse"][0]
        r_dse = analyze_secret_erasure("check_pw_dse", f_dse, "x86_64")
        self.assertFalse(r_dse.is_erased)
        self.assertEqual(r_dse.unerased_buffer_bytes, 32)
        self.assertTrue(any(v.kind == "CT-ERASE-DSE" for v in r_dse.violations))

        f_clean = parse_functions_from_asm(clean_asm, "x86_64")["check_pw_clean"][0]
        r_clean = analyze_secret_erasure("check_pw_clean", f_clean, "x86_64")
        self.assertTrue(r_clean.is_erased)
        self.assertEqual(r_clean.secret_bytes_erased, 32)

    def test_rustc_emit_asm_catches_div_and_fp_div_when_installed(self) -> None:
        if not shutil.which("rustc"):
            self.skipTest("rustc not installed")
        from zencrypt.cli import main as cli_main
        with tempfile.TemporaryDirectory() as td:
            rs = Path(td) / "probe.rs"
            rs.write_text(
                "#[no_mangle]\npub extern \"C\" fn rs_fp_leak(s: u32) -> f64 { 7.0f64 / ((s | 1) as f64) }\n"
                "#[no_mangle]\npub extern \"C\" fn rs_ct_add(a: u32, b: u32) -> u32 { a.wrapping_add(b) }\n",
                encoding="utf-8",
            )
            arch = "arm64" if platform.machine() in ("arm64", "aarch64") else "x86_64"
            rc_bad = cli_main(["ct", str(rs), "--symbol", "rs_fp_leak", "--arch", arch, "--opt", "-O3", "--secret-args", "0"])
            self.assertEqual(rc_bad, 1)
            rc_ok = cli_main(["ct", str(rs), "--symbol", "rs_ct_add", "--arch", arch, "--opt", "-O3", "--secret-args", "0"])
            self.assertEqual(rc_ok, 0)


if __name__ == "__main__":
    unittest.main()
