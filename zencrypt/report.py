"""Print-ready Executive & Compliance CNSA 2.0 Readiness Assessment Dossier generator."""

from __future__ import annotations

from datetime import datetime, timezone
import html
from typing import Any

from zencrypt import __version__

DOSSIER_CSS = """
:root {
  --bg: #f7f9fb;
  --surface: #ffffff;
  --subtle: #eef3f7;
  --ink: #0e1f2f;
  --body: #2c4356;
  --muted: #5d7488;
  --accent: #2b5876;
  --pass: #1c6b47;
  --pass-bg: #e6f4ec;
  --warn: #9a6700;
  --warn-bg: #fdf4dc;
  --fail: #a62b2b;
  --fail-bg: #fbe9e9;
  --rule: #d9e3ec;
  --sans: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Inter", "Segoe UI", sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #081018;
    --surface: #0e1a26;
    --subtle: #132333;
    --ink: #edf4fb;
    --body: #b8cadb;
    --muted: #7f98b0;
    --accent: #5cb3e8;
    --pass: #3fc380;
    --pass-bg: rgba(63, 195, 128, 0.14);
    --warn: #e0b354;
    --warn-bg: rgba(224, 179, 84, 0.14);
    --fail: #e86b58;
    --fail-bg: rgba(232, 107, 88, 0.16);
    --rule: #1c2f42;
  }
}
:root[data-theme="dark"] {
  --bg: #081018;
  --surface: #0e1a26;
  --subtle: #132333;
  --ink: #edf4fb;
  --body: #b8cadb;
  --muted: #7f98b0;
  --accent: #5cb3e8;
  --pass: #3fc380;
  --pass-bg: rgba(63, 195, 128, 0.14);
  --warn: #e0b354;
  --warn-bg: rgba(224, 179, 84, 0.14);
  --fail: #e86b58;
  --fail-bg: rgba(232, 107, 88, 0.16);
  --rule: #1c2f42;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--body);
  font-family: var(--sans); font-size: 14.5px; line-height: 1.6;
}
.page { max-width: 960px; margin: 28px auto; background: var(--surface); border: 1px solid var(--rule); padding: 40px 44px; border-radius: 6px; }
.head {
  display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 16px;
  border-bottom: 2px solid var(--ink); padding-bottom: 18px; margin-bottom: 28px;
}
.brand-box { display: flex; align-items: center; gap: 12px; }
.brand { display: inline-flex; align-items: center; gap: 7px; font-size: 1.05rem; font-weight: 600; letter-spacing: 0.03em; color: var(--ink); }
.brand svg { width: 22px; height: 22px; display: block; }
.theme-btn {
  font-family: var(--sans); font-size: 0.76rem; font-weight: 500;
  color: var(--muted); background: transparent; border: 1px solid var(--rule);
  border-radius: 4px; padding: 3px 9px; cursor: pointer;
}
.theme-btn:hover { color: var(--ink); border-color: var(--accent); }
.doc-type { font-family: var(--mono); font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.1em; color: var(--accent); margin-bottom: 6px; }
h1 { font-size: 1.72rem; line-height: 1.18; letter-spacing: -0.025em; margin: 0 0 6px; color: var(--ink); }
.meta { font-family: var(--mono); font-size: 0.76rem; color: var(--muted); }
.kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 22px 0 32px; }
.kpi { border: 1px solid var(--rule); padding: 14px 16px; background: var(--bg); border-radius: 4px; }
.kpi-val { font-family: var(--mono); font-size: 1.28rem; font-weight: 600; color: var(--ink); }
.kpi-lbl { font-size: 0.76rem; color: var(--muted); margin-top: 3px; }
h2 {
  font-family: var(--mono); font-size: 0.78rem; font-weight: 600; text-transform: uppercase;
  letter-spacing: 0.1em; color: var(--accent); border-top: 1px solid var(--ink);
  padding-top: 10px; margin: 32px 0 14px;
}
table { width: 100%; border-collapse: collapse; font-size: 0.84rem; margin-bottom: 18px; }
th { text-align: left; padding: 8px 8px; border-top: 1.5px solid var(--ink); border-bottom: 1px solid var(--ink); background: var(--subtle); color: var(--ink); font-weight: 600; }
td { padding: 8px 8px; border-bottom: 1px solid var(--rule); vertical-align: top; }
code { font-family: var(--mono); font-size: 0.84em; background: var(--subtle); padding: 1px 4px; border-radius: 2px; color: var(--ink); }
.badge { display: inline-block; font-family: var(--mono); font-size: 0.72rem; font-weight: 600; padding: 2px 7px; border-radius: 2px; }
.b-pass { background: var(--pass-bg); color: var(--pass); }
.b-warn { background: var(--warn-bg); color: var(--warn); }
.b-fail { background: var(--fail-bg); color: var(--fail); }
.foot { margin-top: 34px; padding-top: 14px; border-top: 1px solid var(--rule); font-size: 0.77rem; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px; }
@media print {
  :root, :root[data-theme="dark"] {
    --bg: #ffffff; --surface: #ffffff; --subtle: #eef3f7; --ink: #0e1f2f; --body: #2c4356;
    --muted: #5d7488; --accent: #2b5876; --pass: #1c6b47; --pass-bg: #e6f4ec;
    --warn: #9a6700; --warn-bg: #fdf4dc; --fail: #a62b2b; --fail-bg: #fbe9e9; --rule: #d9e3ec;
  }
  body { background: #ffffff; }
  .page { border: none; margin: 0; padding: 12px 0; max-width: 100%; }
  .theme-btn { display: none; }
}
@media (max-width: 720px) {
  .page { padding: 20px 16px; margin: 0; border: none; }
  .kpi-grid { grid-template-columns: repeat(2, 1fr); }
}
""".strip()


def _badge(status: str) -> str:
    s = status.lower()
    if any(k in s for k in ("pass", "approved", "symmetric-cnsa2", "ready", "fits")):
        cls = "b-pass"
    elif any(k in s for k in ("fail", "broken", "breach", "leak")):
        cls = "b-fail"
    else:
        cls = "b-warn"
    return f'<span class="badge {cls}">{html.escape(status)}</span>'


def render_readiness_dossier(
    *,
    org_name: str,
    ct_results: list[dict[str, Any]] | None = None,
    tls_results: list[dict[str, Any]] | None = None,
    cbom_result: dict[str, Any] | None = None,
) -> str:
    """Render a standalone HTML CNSA 2.0 & Binary Constant-Time Readiness Assessment Dossier."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    ct_list = ct_results or []
    tls_list = tls_results or []

    ct_pass = sum(1 for r in ct_list if r.get("is_constant_time"))
    ct_fail = len(ct_list) - ct_pass
    tls_pqc = sum(1 for r in tls_list if r.get("is_pqc_key_exchange"))
    tls_iw10_breach = sum(1 for r in tls_list if r.get("cnsa2_projection", {}).get("breaches_iw10"))
    cbom_assets = len(cbom_result.get("assets", [])) if cbom_result else 0
    cbom_qv = (
        cbom_result.get("status_counts", {}).get("quantum-vulnerable-2030", 0)
        + cbom_result.get("status_counts", {}).get("broken-legacy", 0)
    ) if cbom_result else 0

    ct_rows = []
    for r in ct_list:
        ok = r.get("is_constant_time", False)
        viols = r.get("violations", [])
        witness = f"<code>{html.escape(viols[0]['instruction'])}</code> ({html.escape(viols[0]['kind'])})" if viols else "None"
        ct_rows.append(
            f"<tr><td><code>{html.escape(str(r.get('symbol', '')))}</code></td>"
            f"<td><code>{html.escape(str(r.get('arch', '')))}</code></td>"
            f"<td>{r.get('instruction_count', 0)}</td>"
            f"<td>{_badge('PASS' if ok else 'FAIL')}</td>"
            f"<td>{witness}</td></tr>"
        )

    tls_rows = []
    for r in tls_list:
        proj = r.get("cnsa2_projection", {})
        grp = r.get("negotiated_group") or "n/a"
        c2_bytes = proj.get("projected_server_flight2_bytes", 0)
        c2_status = "BREACHES IW10" if proj.get("breaches_iw10") else "FITS IW10"
        tls_rows.append(
            f"<tr><td><code>{html.escape(str(r.get('endpoint', '')))}</code></td>"
            f"<td><code>{html.escape(str(grp))}</code></td>"
            f"<td>{r.get('cert_chain_depth', 0)}</td>"
            f"<td>{r.get('flight2_server_auth_bytes', 0):,} B</td>"
            f"<td>{c2_bytes:,} B {_badge(c2_status)}</td></tr>"
        )

    cbom_rows = []
    if cbom_result:
        for a in cbom_result.get("assets", []):
            cbom_rows.append(
                f"<tr><td><strong>{html.escape(a['algorithm'])}</strong></td>"
                f"<td><code>{html.escape(a['source_type'])}</code></td>"
                f"<td>L{a['quantum_level']}</td>"
                f"<td>{_badge(a['cnsa2_status'])}</td>"
                f"<td>{html.escape(a['remediation'])}</td></tr>"
            )

    sections = []
    if ct_rows:
        sections.append(
            "<h2>1. Compiled Binary Constant-Time Verification (zencrypt ct)</h2>"
            "<table><thead><tr><th>Symbol</th><th>ISA</th><th>Insns</th><th>Status</th><th>First Witness</th></tr></thead>"
            f"<tbody>{''.join(ct_rows)}</tbody></table>"
        )
    if tls_rows:
        sections.append(
            "<h2>2. Live TLS 1.3 Wire Flights &amp; CNSA 2.0 IW10 Projection (zencrypt tls)</h2>"
            "<table><thead><tr><th>Endpoint</th><th>Live Group</th><th>Certs</th><th>Live Flight 2</th><th>Projected ML-DSA-87 Flight 2</th></tr></thead>"
            f"<tbody>{''.join(tls_rows)}</tbody></table>"
        )
    if cbom_rows:
        grade = html.escape(cbom_result.get("readiness_grade", "")) if cbom_result else ""
        sections.append(
            f"<h2>3. CycloneDX 1.7 Cryptographic Bill of Materials (zencrypt cbom)</h2>"
            f"<p><strong>Assessment Grade:</strong> {_badge(grade)}</p>"
            "<table><thead><tr><th>Asset</th><th>Surface</th><th>NIST Level</th><th>CNSA 2.0 Status</th><th>Required Action</th></tr></thead>"
            f"<tbody>{''.join(cbom_rows)}</tbody></table>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>CNSA 2.0 Readiness Dossier — {html.escape(org_name)}</title>
<script>(function() {{ try {{ var t = localStorage.getItem("zu-theme"); if (t === "dark" || t === "light") document.documentElement.setAttribute("data-theme", t); }} catch (e) {{ /* noop */ }} }})();</script>
<style>{DOSSIER_CSS}</style>
</head>
<body>
<div class="page">
  <div class="head">
    <div>
      <div class="doc-type">ZenCrypt &middot; Deterministic Verification Dossier</div>
      <h1>CNSA 2.0 &amp; Binary Security Readiness Assessment</h1>
      <div class="meta">Target: {html.escape(org_name)} &middot; Generated: {ts} &middot; Engine: zencrypt v{__version__}</div>
    </div>
    <div class="brand-box">
      <div class="brand">
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" aria-hidden="true">
          <circle cx="50" cy="50" r="46" fill="var(--bg)" stroke="var(--accent)" stroke-width="2.4"/>
          <g fill="none" stroke="var(--accent)" stroke-linecap="round" stroke-linejoin="round">
            <path d="M50 12 L61 23 L77 23 L77 39 L88 50 L77 61 L77 77 L61 77 L50 88 L39 77 L23 77 L23 61 L12 50 L23 39 L23 23 L39 23 Z" stroke-width="3"/>
            <polygon points="50,26 74,50 50,74 26,50" stroke-width="2.4"/>
            <circle cx="50" cy="50" r="11" stroke-width="2.4"/>
          </g>
          <circle cx="50" cy="50" r="4.5" fill="var(--accent)"/>
        </svg>
        <span>zenusers</span>
      </div>
      <button type="button" class="theme-btn" id="zu-theme-toggle">Theme</button>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-val">{ct_pass}/{len(ct_list)}</div><div class="kpi-lbl">Compiled symbols CT-clean ({ct_fail} failed)</div></div>
    <div class="kpi"><div class="kpi-val">{tls_pqc}/{len(tls_list)}</div><div class="kpi-lbl">Endpoints negotiating live PQC KEM</div></div>
    <div class="kpi"><div class="kpi-val">{tls_iw10_breach}/{len(tls_list)}</div><div class="kpi-lbl">Endpoints breaching IW10 under ML-DSA-87</div></div>
    <div class="kpi"><div class="kpi-val">{cbom_qv}/{cbom_assets}</div><div class="kpi-lbl">CBOM assets requiring PQC migration</div></div>
  </div>

  {"".join(sections)}

  <div class="foot">
    <div>Generated deterministically by <strong>zencrypt v{__version__}</strong> (Apache-2.0) &middot; Zero heuristic alerts.</div>
    <div>zenusers &middot; hello@zenusers.com &middot; https://zenusers.com</div>
  </div>
</div>
<script>(function() {{
  var b = document.getElementById("zu-theme-toggle");
  if (!b) return;
  function cur() {{
    var a = document.documentElement.getAttribute("data-theme");
    if (a === "dark" || a === "light") return a;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }}
  function sync() {{ var d = cur() === "dark"; b.textContent = d ? "Light" : "Dark"; }}
  b.addEventListener("click", function() {{
    var n = cur() === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", n);
    try {{ localStorage.setItem("zu-theme", n); }} catch (e) {{ /* noop */ }}
    sync();
  }});
  sync();
}})();</script>
</body>
</html>
"""
