"""Deterministic unit and integration tests for zencrypt."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from zencrypt.cbom import scan_target_cbom
from zencrypt.cli import main as cli_main
from zencrypt.ct_analyzer import SecretSpec, analyze_function, compile_to_asm, parse_functions_from_asm, split_operands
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

    def test_arm1_bitmask_fails_and_arm3_asmbar_passes(self) -> None:
        spec = SecretSpec(secret_args=frozenset({2}), secret_deref_args=frozenset({0, 1}))
        asm = compile_to_asm(PQC_C, "arm64", "-O3")
        funcs = parse_functions_from_asm(asm, "arm64")

        ins_bad, bar_bad = funcs["mlkem_fo_cmov32_arm1_bitmask"]
        res_bad = analyze_function("mlkem_fo_cmov32_arm1_bitmask", ins_bad, "arm64", spec, inline_asm_barriers=bar_bad)
        self.assertFalse(res_bad.is_constant_time, "Expected LLVM -O3 to lower arm1_bitmask to a secret branch on arm64")

        ins_ok, bar_ok = funcs["mlkem_fo_cmov32_arm3_asmbar"]
        res_ok = analyze_function("mlkem_fo_cmov32_arm3_asmbar", ins_ok, "arm64", spec, inline_asm_barriers=bar_ok)
        self.assertTrue(res_ok.is_constant_time, f"Expected arm3_asmbar clean, got: {res_ok.violations}")
        self.assertGreater(res_ok.inline_asm_barriers, 0)

    def test_sarif_v210_emission_and_cli_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sarif_p = Path(td) / "out.sarif"
            out_p = Path(td) / "out.json"
            rc = cli_main(["ct", "--config", str(TOML_CFG), "--sarif", str(sarif_p), "--out", str(out_p)])
            self.assertEqual(rc, 0)
            sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "zencrypt")
            self.assertEqual(len(sarif["runs"][0]["results"]), 0)

            # Verify non-zero exit + populated SARIF on known leaky symbol
            sarif_bad = Path(td) / "bad.sarif"
            rc_bad = cli_main([
                "ct", str(PQC_C), "--symbol", "mlkem_fo_cmov32_arm1_bitmask",
                "--arch", "arm64", "--opt", "-O3", "--secret-args", "2", "--secret-derefs", "0,1",
                "--sarif", str(sarif_bad),
            ])
            self.assertEqual(rc_bad, 1)
            sarif_b = json.loads(sarif_bad.read_text(encoding="utf-8"))
            self.assertGreater(len(sarif_b["runs"][0]["results"]), 0)


class TestCBOMAndDossier(unittest.TestCase):
    def test_cbom_source_and_cert_and_cyclonedx_1_7(self) -> None:
        ossl = find_openssl()
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "sample.c").write_text("/* Uses EVP_PKEY_RSA and ML-KEM-1024 and EVP_md5 */\n", encoding="utf-8")
            # Generate a real classical P-256 self-signed cert
            cnf = d / "mini.cnf"
            cnf.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=cbom-test\n", encoding="utf-8")
            subprocess.run([ossl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(d / "k.key")], check=True, capture_output=True)
            subprocess.run([ossl, "req", "-config", str(cnf), "-x509", "-new", "-key", str(d / "k.key"), "-days", "1", "-out", str(d / "cert.pem")], check=True, capture_output=True)

            res = scan_target_cbom(d)
            cdx = res["cyclonedx_1_7"]
            self.assertEqual(cdx["bomFormat"], "CycloneDX")
            self.assertEqual(cdx["specVersion"], "1.7")
            algos = {a["algorithm"] for a in res["assets"]}
            self.assertIn("ML-KEM-1024", algos)
            self.assertIn("RSA", algos)
            self.assertIn("SHA-1 / MD5", algos)
            self.assertTrue(any(a["source_type"] == "x509-certificate" for a in res["assets"]))
            self.assertIn("FAIL", res["readiness_grade"])

            html_doc = render_readiness_dossier(org_name="Test Corp", cbom_result=res)
            self.assertIn("CNSA 2.0", html_doc)
            self.assertIn("ML-KEM-1024", html_doc)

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

    def test_auto_pqc_and_turnkey_scan_dossier(self) -> None:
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
            self.assertIn("prefers-color-scheme: dark", html_txt)
            self.assertIn("ML-KEM-1024", html_txt)
            self.assertEqual(json.loads(cdx_p.read_text(encoding="utf-8"))["specVersion"], "1.7")
            self.assertEqual(json.loads(sarif_p.read_text(encoding="utf-8"))["version"], "2.1.0")


class TestTLSProbe(unittest.TestCase):
    def test_live_cnsa2_selftest(self) -> None:
        info = openssl_version_info()
        if not info["supports_native_pqc"]:
            self.skipTest(f"OpenSSL lacks native PQC ({info['version']})")
        rep = run_selftest()
        self.assertTrue(rep["ok"])
        self.assertTrue(rep["is_pqc_key_exchange"])
        self.assertGreater(rep["flight2_server_auth_bytes"], 20000)
        self.assertFalse(rep["fits_rfc6928_iw10"])


if __name__ == "__main__":
    unittest.main()
