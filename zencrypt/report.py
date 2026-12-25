"""Boardroom-grade, print-ready CNSA 2.0 & Binary Security Readiness Dossier generator."""

from __future__ import annotations

from datetime import datetime, timezone
import html
from typing import Any

from zencrypt import __version__

ZENCRYPT_HEX_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 240 240" aria-hidden="true">
  <defs>
    <linearGradient id="zr_bg" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#0e1a29"/><stop offset="100%" stop-color="#04080e"/></linearGradient>
    <linearGradient id="zr_c1" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#93e2ff"/><stop offset="100%" stop-color="#29b3f0"/></linearGradient>
    <linearGradient id="zr_c2" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#4cc6fb"/><stop offset="100%" stop-color="#147db5"/></linearGradient>
    <linearGradient id="zr_c3" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="#1b8bc7"/><stop offset="100%" stop-color="#0d4f7c"/></linearGradient>
    <linearGradient id="zr_c4" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="#116799"/><stop offset="100%" stop-color="#083657"/></linearGradient>
    <linearGradient id="zr_c5" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#0d507d"/><stop offset="100%" stop-color="#072c47"/></linearGradient>
    <linearGradient id="zr_c6" x1="100%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="#0a3e63"/><stop offset="100%" stop-color="#062138"/></linearGradient>
    <linearGradient id="zr_gh" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#ffeaad"/><stop offset="55%" stop-color="#e5b04d"/><stop offset="100%" stop-color="#ba8022"/></linearGradient>
    <linearGradient id="zr_gs" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#cb922f"/><stop offset="100%" stop-color="#7c5112"/></linearGradient>
  </defs>
  <rect width="240" height="240" rx="52" fill="url(#zr_bg)"/>
  <polygon points="120,58 173.69,89 173.69,151 120,182 66.31,151 66.31,89" fill="#060e18"/>
  <polygon points="120,38 120,58 66.31,89 48.99,79" fill="url(#zr_c1)"/>
  <polygon points="120,38 191.01,79 173.69,89 120,58" fill="url(#zr_c2)"/>
  <polygon points="48.99,79 66.31,89 66.31,151 48.99,161" fill="url(#zr_c3)"/>
  <polygon points="191.01,79 191.01,161 173.69,151 173.69,89" fill="url(#zr_c4)"/>
  <polygon points="48.99,161 66.31,151 120,182 120,202" fill="url(#zr_c5)"/>
  <polygon points="191.01,161 120,202 120,182 173.69,151" fill="url(#zr_c6)"/>
  <polygon points="120,76 98,89 98,114 111,121 104,160 120,165" fill="url(#zr_gh)"/>
  <polygon points="120,76 142,89 142,114 129,121 136,160 120,165" fill="url(#zr_gs)"/>
  <polygon points="120,91.5 129.09,96.75 129.09,107.25 120,112.5 110.91,107.25 110.91,96.75" fill="#060e18"/>
</svg>"""

DOSSIER_CSS = """
:root {
  --bg: #050a10;
  --surface: #0b1420;
  --subtle: #111e2e;
  --ink: #eff6ff;
  --body: #b8cbe0;
  --muted: #7b94ae;
  --accent: #38bdf8;
  --brass: #e5b04d;
  --pass: #34d399;
  --pass-bg: rgba(52, 211, 153, 0.14);
  --warn: #f0be5b;
  --warn-bg: rgba(240, 190, 91, 0.14);
  --fail: #f87171;
  --fail-bg: rgba(248, 113, 113, 0.16);
  --rule: #1a2d42;
  --sans: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Inter", "Segoe UI", sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) {
    --bg: #f5f8fb;
    --surface: #ffffff;
    --subtle: #edf2f7;
    --ink: #0c1b2a;
    --body: #2c4356;
    --muted: #5a7186;
    --accent: #0284c7;
    --brass: #a8751d;
    --pass: #146c43;
    --pass-bg: #e5f5ec;
    --warn: #946200;
    --warn-bg: #fdf3d8;
    --fail: #b42318;
    --fail-bg: #fdecec;
    --rule: #d8e2ec;
  }
}
:root[data-theme="light"] {
  --bg: #f5f8fb;
  --surface: #ffffff;
  --subtle: #edf2f7;
  --ink: #0c1b2a;
  --body: #2c4356;
  --muted: #5a7186;
  --accent: #0284c7;
  --brass: #a8751d;
  --pass: #146c43;
  --pass-bg: #e5f5ec;
  --warn: #946200;
  --warn-bg: #fdf3d8;
  --fail: #b42318;
  --fail-bg: #fdecec;
  --rule: #d8e2ec;
}
* { box-sizing: border-box; }
html, body {
  width: 100%; max-width: 100%; overflow-x: hidden;
  margin: 0; background: var(--bg); color: var(--body);
  font-family: var(--sans); font-size: 14.5px; line-height: 1.58;
}
.page {
  max-width: 1020px; margin: 28px auto; background: var(--surface);
  border: 1px solid var(--rule); padding: 40px 44px; border-radius: 10px;
}
.head {
  display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px;
  border-bottom: 1.5px solid var(--rule); padding-bottom: 22px; margin-bottom: 26px;
}
.brand-left { display: flex; align-items: center; gap: 15px; flex: 1 1 420px; min-width: 0; }
.brand-left > div { min-width: 0; }
.emblem { width: 52px; height: 52px; flex-shrink: 0; }
.emblem svg { width: 100%; height: 100%; display: block; }
.doc-type { font-family: var(--mono); font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.13em; color: var(--brass); margin-bottom: 4px; }
h1 { font-size: 1.42rem; line-height: 1.18; letter-spacing: -0.025em; margin: 0 0 5px; color: var(--ink); }
.meta { font-family: var(--mono); font-size: 0.72rem; color: var(--muted); word-break: break-word; }
.head-right { display: flex; align-items: center; gap: 10px; flex-shrink: 0; }
.score-pill {
  display: flex; align-items: baseline; gap: 6px; padding: 8px 14px;
  border-radius: 8px; border: 1px solid var(--rule); background: var(--subtle);
  font-family: var(--mono);
}
.score-num { font-size: 1.35rem; font-weight: 700; color: var(--ink); }
.score-sub { font-size: 0.72rem; color: var(--muted); }
.theme-btn {
  font-family: var(--mono); font-size: 0.74rem; color: var(--muted);
  background: transparent; border: 1px solid var(--rule); border-radius: 6px;
  padding: 6px 11px; cursor: pointer;
}
.theme-btn:hover { color: var(--ink); border-color: var(--accent); }
.kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 0 0 28px; }
.kpi { border: 1px solid var(--rule); padding: 14px 16px; background: var(--bg); border-radius: 8px; }
.kpi-val { font-family: var(--mono); font-size: 1.28rem; font-weight: 700; color: var(--ink); }
.kpi-lbl { font-size: 0.75rem; color: var(--muted); margin-top: 3px; }
h2 {
  font-family: var(--mono); font-size: 0.78rem; font-weight: 600; text-transform: uppercase;
  letter-spacing: 0.11em; color: var(--accent); border-top: 1px solid var(--rule);
  padding-top: 16px; margin: 32px 0 14px;
}
.chart-box {
  background: var(--bg); border: 1px solid var(--rule); border-radius: 8px;
  padding: 16px 18px; margin-bottom: 18px;
}
.chart-title { font-family: var(--mono); font-size: 0.75rem; color: var(--ink); font-weight: 600; margin-bottom: 8px; }
.legend { display: flex; flex-wrap: wrap; gap: 14px; font-family: var(--mono); font-size: 0.72rem; color: var(--muted); margin-bottom: 10px; }
.legend span { display: inline-flex; align-items: center; gap: 6px; }
.sw { width: 10px; height: 10px; border-radius: 2px; display: inline-block; }
.chart-box svg { width: 100%; height: auto; display: block; }
.tbl-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; margin-bottom: 18px; }
table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
th { text-align: left; padding: 9px 8px; border-top: 1.5px solid var(--rule); border-bottom: 1.5px solid var(--rule); background: var(--subtle); color: var(--ink); font-weight: 600; white-space: nowrap; }
td { padding: 8px 8px; border-bottom: 1px solid var(--rule); vertical-align: top; }
code { font-family: var(--mono); font-size: 0.84em; background: var(--subtle); padding: 1px 5px; border-radius: 3px; color: var(--ink); }
.badge { display: inline-block; font-family: var(--mono); font-size: 0.7rem; font-weight: 600; padding: 2px 7px; border-radius: 4px; white-space: nowrap; }
.b-pass { background: var(--pass-bg); color: var(--pass); }
.b-warn { background: var(--warn-bg); color: var(--warn); }
.b-fail { background: var(--fail-bg); color: var(--fail); }
.rem-list { list-style: none; padding: 0; margin: 0 0 18px; display: grid; gap: 10px; }
.rem-list li {
  border: 1px solid var(--rule); background: var(--bg); border-radius: 8px;
  padding: 12px 14px; display: flex; gap: 12px; align-items: flex-start;
}
.pri { font-family: var(--mono); font-size: 0.72rem; font-weight: 700; padding: 2px 7px; border-radius: 4px; flex-shrink: 0; }
.foot {
  margin-top: 34px; padding-top: 16px; border-top: 1px solid var(--rule);
  font-size: 0.76rem; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px;
}
@media print {
  :root, :root[data-theme="dark"] {
    --bg: #ffffff; --surface: #ffffff; --subtle: #eef3f7; --ink: #0c1b2a; --body: #2c4356;
    --muted: #5a7186; --accent: #0284c7; --brass: #a8751d; --pass: #146c43; --pass-bg: #e5f5ec;
    --warn: #946200; --warn-bg: #fdf3d8; --fail: #b42318; --fail-bg: #fdecec; --rule: #d8e2ec;
  }
  body { background: #ffffff; }
  .page { border: none; margin: 0; padding: 10px 0; max-width: 100%; border-radius: 0; }
  .theme-btn { display: none; }
}
@media (max-width: 680px) {
  .page { padding: 18px 14px; margin: 0; border: none; border-radius: 0; width: 100%; max-width: 100vw; overflow-x: hidden; }
  .brand-left { flex: 1 1 100%; }
  h1 { font-size: 1.24rem; }
  .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  table, th, td { font-size: 0.75rem; }
}
""".strip()


def _badge(status: str) -> str:
    s = status.lower()
    if any(k in s for k in ("pass", "approved", "symmetric-cnsa2", "ready", "fits", "compliant")):
        cls = "b-pass"
    elif any(k in s for k in ("fail", "broken", "breach", "leak", "intolerant")):
        cls = "b-fail"
    else:
        cls = "b-warn"
    return f'<span class="badge {cls}">{html.escape(status)}</span>'


def _compute_readiness_score(
    ct_list: list[dict[str, Any]],
    tls_list: list[dict[str, Any]],
    cbom_result: dict[str, Any] | None,
) -> tuple[int | None, str]:
    """Compute a transparent, deterministic CNSA 2.0 readiness score (0-100) across active signals."""
    dims: list[tuple[str, float]] = []
    if ct_list:
        ct_pass = sum(1 for r in ct_list if r.get("is_constant_time"))
        dims.append((f"CT {ct_pass}/{len(ct_list)}", 100.0 * ct_pass / len(ct_list)))
    if tls_list:
        ok_tls = [r for r in tls_list if r.get("ok")]
        denom = max(1, len(tls_list))
        pqc_n = sum(1 for r in ok_tls if r.get("is_pqc_key_exchange"))
        iw_ok = sum(1 for r in ok_tls if not r.get("cnsa2_projection", {}).get("breaches_iw10"))
        tls_score = 60.0 * (pqc_n / denom) + 40.0 * (iw_ok / denom)
        dims.append((f"TLS {round(tls_score)}/100", tls_score))
    if cbom_result and cbom_result.get("assets"):
        sc = cbom_result.get("status_counts", {})
        total = max(1, len(cbom_result["assets"]))
        broken = sc.get("broken-legacy", 0)
        qv = sc.get("quantum-vulnerable-2030", 0)
        cbom_score = max(0.0, 100.0 * (1.0 - (qv + 2.0 * broken) / total))
        if broken > 0:
            cbom_score = min(cbom_score, 40.0)
        dims.append((f"CBOM {round(cbom_score)}/100", cbom_score))
    if not dims:
        return None, "No scan inputs"
    avg = round(sum(v for _, v in dims) / len(dims))
    return avg, " · ".join(lbl for lbl, _ in dims)


def _render_tls_iw10_svg(tls_list: list[dict[str, Any]]) -> str:
    """Render an offline pure-SVG horizontal bar chart of Live vs CNSA 2.0 Flight 2 vs IW10 (14,600 B)."""
    rows = tls_list[:10]
    if not rows:
        return ""
    iw10 = 14600
    mtc = 10007
    max_val = max(
        [iw10 * 1.15]
        + [r.get("flight2_server_auth_bytes", 0) for r in rows]
        + [r.get("cnsa2_projection", {}).get("projected_server_flight2_bytes", 0) for r in rows]
    )
    W = 740
    left_x = 185
    right_x = W - 68
    plot_w = right_x - left_x
    row_h = 44
    top_pad = 22
    H = top_pad + len(rows) * row_h + 24

    def sx(v: float) -> float:
        return left_x + (min(v, max_val) / max_val) * plot_w

    iw_x = sx(iw10)
    mtc_x = sx(mtc)
    parts = [
        f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="TLS Flight 2 vs RFC 6928 IW10">',
        f'<line x1="{left_x}" y1="{top_pad - 6}" x2="{left_x}" y2="{H - 22}" stroke="var(--rule)" stroke-width="1"/>',
        f'<line x1="{mtc_x:.1f}" y1="{top_pad - 6}" x2="{mtc_x:.1f}" y2="{H - 22}" stroke="var(--pass)" stroke-width="1.2" stroke-dasharray="3 3" opacity="0.75"/>',
        f'<line x1="{iw_x:.1f}" y1="{top_pad - 6}" x2="{iw_x:.1f}" y2="{H - 22}" stroke="var(--fail)" stroke-width="1.6" stroke-dasharray="5 3"/>',
        f'<text x="{mtc_x - 5:.1f}" y="12" text-anchor="end" fill="var(--pass)" font-family="ui-monospace,monospace" font-size="10">PLANTS MTC 10.0 KB</text>',
        f'<text x="{iw_x + 5:.1f}" y="12" text-anchor="start" fill="var(--fail)" font-family="ui-monospace,monospace" font-size="10" font-weight="600">IW10 14.6 KB</text>',
    ]
    for idx, r in enumerate(rows):
        y = top_pad + idx * row_h
        ep = str(r.get("endpoint", ""))
        if len(ep) > 23:
            ep = ep[:21] + "…"
        live_b = r.get("flight2_server_auth_bytes", 0)
        c2_b = r.get("cnsa2_projection", {}).get("projected_server_flight2_bytes", 0)
        breach = r.get("cnsa2_projection", {}).get("breaches_iw10", False)
        w_live = max(2.0, sx(live_b) - left_x) if live_b > 0 else 0.0
        w_c2 = max(2.0, sx(c2_b) - left_x) if c2_b > 0 else 0.0
        c2_fill = "var(--fail)" if breach else "var(--brass)"
        parts.append(f'<text x="{left_x - 8}" y="{y + 20}" text-anchor="end" fill="var(--ink)" font-family="ui-monospace,monospace" font-size="11">{html.escape(ep)}</text>')
        parts.append(f'<rect x="{left_x}" y="{y + 5}" width="{w_live:.1f}" height="12" rx="2" fill="var(--accent)"/>')
        parts.append(f'<text x="{left_x + w_live + 6:.1f}" y="{y + 15}" fill="var(--muted)" font-family="ui-monospace,monospace" font-size="10">{live_b:,} B</text>')
        parts.append(f'<rect x="{left_x}" y="{y + 20}" width="{w_c2:.1f}" height="12" rx="2" fill="{c2_fill}"/>')
        parts.append(f'<text x="{left_x + w_c2 + 6:.1f}" y="{y + 30}" fill="{c2_fill}" font-family="ui-monospace,monospace" font-size="10" font-weight="600">{c2_b:,} B</text>')
    parts.append("</svg>")
    return (
        '<div class="chart-box">'
        '<div class="chart-title">Server Flight 2 Wire Budget vs. RFC 6928 IW10 (14,600 B) Cliff</div>'
        '<div class="legend">'
        '<span><i class="sw" style="background:var(--accent)"></i>Measured Live Flight 2</span>'
        '<span><i class="sw" style="background:var(--fail)"></i>Projected CNSA 2.0 ML-DSA-87 (Breaches IW10)</span>'
        '<span><i class="sw" style="background:var(--pass)"></i>IETF PLANTS MTC h=24 (10,007 B)</span>'
        '</div>'
        + "".join(parts)
        + "</div>"
    )


def _render_cbom_bar_svg(cbom_result: dict[str, Any]) -> str:
    """Render an offline stacked posture bar for CycloneDX 1.7 CBOM assets."""
    sc = cbom_result.get("status_counts", {})
    buckets = [
        ("CNSA 2.0 Approved", sc.get("cnsa2-approved", 0), "var(--pass)"),
        ("NIST PQC (Cat 3)", sc.get("pqc-nist-non-cnsa2", 0), "var(--accent)"),
        ("Symmetric CNSA 2.0", sc.get("symmetric-cnsa2", 0), "#64748b"),
        ("Quantum-Vulnerable", sc.get("quantum-vulnerable-2030", 0), "var(--warn)"),
        ("Broken Legacy", sc.get("broken-legacy", 0), "var(--fail)"),
    ]
    total = sum(c for _, c, _ in buckets)
    if total == 0:
        return ""
    W = 740
    rects = []
    cur_x = 0.0
    for _, cnt, col in buckets:
        if cnt <= 0:
            continue
        w = (cnt / total) * W
        rects.append(f'<rect x="{cur_x:.1f}" y="0" width="{w:.1f}" height="20" fill="{col}"/>')
        cur_x += w
    leg = "".join(
        f'<span><i class="sw" style="background:{col}"></i>{lbl}: <strong>{cnt}</strong></span>'
        for lbl, cnt, col in buckets if cnt > 0
    )
    libs = cbom_result.get("linked_crypto_libraries") or []
    lib_note = (
        f'<div class="meta" style="margin-top:8px">Linked shared libraries: <code>{html.escape(", ".join(libs[:6]))}</code></div>'
        if libs else ""
    )
    return (
        '<div class="chart-box">'
        '<div class="chart-title">Cryptographic Inventory Posture Breakdown</div>'
        f'<div class="legend">{leg}</div>'
        f'<svg viewBox="0 0 {W} 20" style="border-radius:5px;overflow:hidden" role="img" aria-label="CBOM Breakdown">{"".join(rects)}</svg>'
        f'{lib_note}</div>'
    )


def _build_remediation_items(
    ct_list: list[dict[str, Any]],
    tls_list: list[dict[str, Any]],
    cbom_result: dict[str, Any] | None,
) -> list[tuple[str, str, str]]:
    """Derive prioritized action items strictly from observed scan findings."""
    items: list[tuple[str, str, str]] = []
    ct_fails = [r for r in ct_list if not r.get("is_constant_time")]
    if ct_fails:
        syms = ", ".join(sorted({str(r.get("symbol", "")) for r in ct_fails})[:4])
        items.append((
            "P0", "b-fail",
            f"Eliminate {len(ct_fails)} compiled constant-time violation(s) ({syms}). "
            "Export `zencrypt barriers --out zencrypt_ct.h`, wrap secret masks and ~masks in `zct_barrier_u32()`, "
            "and gate every PR with `zenusers-org/zencrypt`.",
        ))
    if cbom_result and cbom_result.get("status_counts", {}).get("broken-legacy", 0) > 0:
        n_b = cbom_result["status_counts"]["broken-legacy"]
        items.append((
            "P0", "b-fail",
            f"Remove {n_b} broken legacy cryptographic asset(s) (MD5 / SHA-1 / TLS < 1.2) immediately and migrate to SHA-384/SHA-512 and TLS 1.3.",
        ))
    intol = [r for r in tls_list if r.get("pqc_client_hello_intolerant")]
    if intol:
        hosts = ", ".join(str(r.get("endpoint")) for r in intol[:3])
        items.append((
            "P1", "b-fail",
            f"Fix PQC ClientHello intolerance on {len(intol)} endpoint(s) ({hosts}) — middleboxes or TLS terminators are dropping >1,460 B hybrid ML-KEM ClientHellos.",
        ))
    no_pqc = [r for r in tls_list if r.get("ok") and not r.get("is_pqc_key_exchange")]
    if no_pqc:
        items.append((
            "P1", "b-warn",
            f"Enable hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768` / `MLKEM1024`) on {len(no_pqc)} classical-only endpoint(s) to close Harvest-Now-Decrypt-Later exposure.",
        ))
    breaches = [r for r in tls_list if r.get("cnsa2_projection", {}).get("breaches_iw10")]
    if breaches:
        items.append((
            "P2", "b-warn",
            f"Mitigate the RFC 6928 IW10 (14,600 B) handshake cliff on {len(breaches)} endpoint(s) before deploying ML-DSA-87 certificates: flatten chain depth, adopt IETF PLANTS Merkle Tree Certificates (10,007 B), or verify edge IW tuning.",
        ))
    if cbom_result and cbom_result.get("status_counts", {}).get("quantum-vulnerable-2030", 0) > 0:
        n_qv = cbom_result["status_counts"]["quantum-vulnerable-2030"]
        items.append((
            "P2", "b-warn",
            f"Track {n_qv} quantum-vulnerable RSA/ECDSA/ECDH asset(s) in your CycloneDX 1.7 CBOM against the Jan 1, 2027 CNSA 2.0 and 2030 NIST IR 8547 deprecation milestones.",
        ))
    if not items:
        items.append((
            "OK", "b-pass",
            "No blocking constant-time leaks or broken legacy primitives observed in this audit scope. Retain `zencrypt` in CI to guard against future compiler upgrades.",
        ))
    return items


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

    score, score_breakdown = _compute_readiness_score(ct_list, tls_list, cbom_result)
    score_html = (
        f'<div class="score-pill" title="{html.escape(score_breakdown)}">'
        f'<span class="score-num">{score}</span><span class="score-sub">/100 READY</span></div>'
        if score is not None else ""
    )

    ct_rows = []
    for r in ct_list:
        ok = r.get("is_constant_time", False)
        viols = r.get("violations", [])
        if viols:
            v0 = viols[0]
            loc = f"{v0.get('source_file', '')}:{v0.get('source_line', 0)}" if v0.get("source_line") else v0.get("address", "")
            witness = (
                f"<code>{html.escape(v0['instruction'])}</code> ({html.escape(v0['kind'])})"
                + (f"<br><span style='color:var(--muted)'>{html.escape(v0.get('remediation', ''))}</span>" if v0.get("remediation") else "")
            )
        else:
            loc = "—"
            witness = "None"
        ct_rows.append(
            f"<tr><td><code>{html.escape(str(r.get('symbol', '')))}</code></td>"
            f"<td><code>{html.escape(str(r.get('arch', '')))}</code></td>"
            f"<td>{r.get('instruction_count', 0)}</td>"
            f"<td>{_badge('PASS' if ok else 'FAIL')}</td>"
            f"<td><code>{html.escape(str(loc))}</code></td>"
            f"<td>{witness}</td></tr>"
        )

    tls_rows = []
    for r in tls_list:
        proj = r.get("cnsa2_projection", {})
        grp = r.get("negotiated_group") or "n/a"
        c2_bytes = proj.get("projected_server_flight2_bytes", 0)
        c2_status = "BREACHES IW10" if proj.get("breaches_iw10") else "FITS IW10"
        leaf = r.get("leaf_certificate") or {}
        leaf_key = leaf.get("key_algorithm") or (r.get("peer_signature_type") or "—")
        days = leaf.get("days_until_expiry")
        exp_str = f" ({days}d)" if isinstance(days, int) else ""
        intol_badge = f" {_badge('PQC-CH INTOLERANT')}" if r.get("pqc_client_hello_intolerant") else ""
        tls_rows.append(
            f"<tr><td><code>{html.escape(str(r.get('endpoint', '')))}</code>{intol_badge}</td>"
            f"<td><code>{html.escape(str(grp))}</code></td>"
            f"<td><code>{html.escape(str(leaf_key))}</code>{html.escape(exp_str)}</td>"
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
                f"<td><code>{html.escape(a.get('deadline', 'Review'))}</code></td>"
                f"<td>{html.escape(a['remediation'])}</td></tr>"
            )

    sections = []
    if ct_rows:
        sections.append(
            "<h2>1. Compiled Binary Constant-Time Verification (zencrypt ct)</h2>"
            '<div class="tbl-wrap"><table><thead><tr><th>Symbol</th><th>ISA</th><th>Insns</th><th>Status</th><th>Location</th><th>Witness &amp; Remediation</th></tr></thead>'
            f"<tbody>{''.join(ct_rows)}</tbody></table></div>"
        )
    if tls_rows:
        sections.append(
            "<h2>2. Live TLS 1.3 Wire Flights &amp; CNSA 2.0 IW10 Projection (zencrypt tls)</h2>"
            + _render_tls_iw10_svg(tls_list)
            + '<div class="tbl-wrap"><table><thead><tr><th>Endpoint</th><th>Live Group</th><th>Leaf Cert Key (Expiry)</th><th>Live Flight 2</th><th>Projected ML-DSA-87 Flight 2</th></tr></thead>'
            f"<tbody>{''.join(tls_rows)}</tbody></table></div>"
        )
    if cbom_rows:
        grade = html.escape(cbom_result.get("readiness_grade", "")) if cbom_result else ""
        sections.append(
            "<h2>3. CycloneDX 1.7 Cryptographic Bill of Materials (zencrypt cbom)</h2>"
            f"<p><strong>Assessment Grade:</strong> {_badge(grade)}</p>"
            + _render_cbom_bar_svg(cbom_result)
            + '<div class="tbl-wrap"><table><thead><tr><th>Asset</th><th>Surface</th><th>Level</th><th>CNSA 2.0 Status</th><th>Deadline</th><th>Required Action</th></tr></thead>'
            f"<tbody>{''.join(cbom_rows)}</tbody></table></div>"
        )

    rem_items = _build_remediation_items(ct_list, tls_list, cbom_result)
    rem_html = "".join(
        f'<li><span class="pri {cls}">{html.escape(pri)}</span><div>{html.escape(txt)}</div></li>'
        for pri, cls, txt in rem_items
    )
    sections.append(
        "<h2>4. Prioritized Remediation Roadmap</h2>"
        f'<ul class="rem-list">{rem_html}</ul>'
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
    <div class="brand-left">
      <div class="emblem">{ZENCRYPT_HEX_SVG}</div>
      <div>
        <div class="doc-type">zencrypt &middot; Deterministic CNSA 2.0 Verification Dossier</div>
        <h1>Post-Quantum &amp; Binary Security Readiness Assessment</h1>
        <div class="meta">Target: {html.escape(org_name)} &middot; Generated: {ts} &middot; Engine: zencrypt v{__version__}</div>
      </div>
    </div>
    <div class="head-right">
      {score_html}
      <button type="button" class="theme-btn" id="zu-theme-toggle">Light</button>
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
    <div>Generated deterministically by <strong>zencrypt v{__version__}</strong> (Apache-2.0) &middot; Score components: {html.escape(score_breakdown)}.</div>
    <div>zenusers &middot; hello@zenusers.com &middot; https://zenusers.com</div>
  </div>
</div>
<script>(function() {{
  var b = document.getElementById("zu-theme-toggle");
  if (!b) return;
  function cur() {{
    var a = document.documentElement.getAttribute("data-theme");
    if (a === "dark" || a === "light") return a;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }}
  function sync() {{ b.textContent = cur() === "dark" ? "Light" : "Dark"; }}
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
