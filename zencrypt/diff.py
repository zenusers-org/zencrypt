"""Deterministic regression diff engine for zencrypt (CT, TLS, CBOM)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def diff_ct_results(baseline: list[dict[str, Any]], current: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare baseline vs current `zencrypt ct` JSON outputs and surface regressions & fixes."""
    base_map = {(r.get("symbol", ""), r.get("arch", "")): r for r in baseline}
    curr_map = {(r.get("symbol", ""), r.get("arch", "")): r for r in current}

    regressions: list[dict[str, Any]] = []
    fixes: list[dict[str, Any]] = []
    unchanged_fail: list[dict[str, Any]] = []
    added: list[dict[str, Any]] = []

    for key, cur in sorted(curr_map.items()):
        sym, arch = key
        cur_ok = bool(cur.get("is_constant_time"))
        if key not in base_map:
            added.append({"symbol": sym, "arch": arch, "is_constant_time": cur_ok, "violations": len(cur.get("violations", []))})
            if not cur_ok:
                regressions.append({
                    "kind": "NEW_SYMBOL_LEAK",
                    "symbol": sym,
                    "arch": arch,
                    "violations": len(cur.get("violations", [])),
                    "first_witness": cur["violations"][0]["instruction"] if cur.get("violations") else "",
                })
            continue
        prev = base_map[key]
        prev_ok = bool(prev.get("is_constant_time"))
        if prev_ok and not cur_ok:
            regressions.append({
                "kind": "CT_REGRESSION",
                "symbol": sym,
                "arch": arch,
                "violations": len(cur.get("violations", [])),
                "first_witness": cur["violations"][0]["instruction"] if cur.get("violations") else "",
            })
        elif not prev_ok and cur_ok:
            fixes.append({
                "kind": "CT_FIXED",
                "symbol": sym,
                "arch": arch,
                "eliminated_violations": len(prev.get("violations", [])),
                "insn_delta": cur.get("instruction_count", 0) - prev.get("instruction_count", 0),
            })
        elif not prev_ok and not cur_ok:
            if len(cur.get("violations", [])) > len(prev.get("violations", [])):
                regressions.append({
                    "kind": "CT_VIOLATIONS_INCREASED",
                    "symbol": sym,
                    "arch": arch,
                    "prev_violations": len(prev.get("violations", [])),
                    "violations": len(cur.get("violations", [])),
                    "first_witness": cur["violations"][0]["instruction"] if cur.get("violations") else "",
                })
            else:
                unchanged_fail.append({"symbol": sym, "arch": arch, "violations": len(cur.get("violations", []))})

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "kind": "ct",
        "has_regressions": len(regressions) > 0,
        "summary": {
            "baseline_symbols": len(base_map),
            "current_symbols": len(curr_map),
            "regressions": len(regressions),
            "fixes": len(fixes),
            "unchanged_failures": len(unchanged_fail),
            "added": len(added),
        },
        "regressions": regressions,
        "fixes": fixes,
        "unchanged_failures": unchanged_fail,
        "added": added,
    }


def diff_tls_results(baseline: list[dict[str, Any]], current: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare baseline vs current `zencrypt tls` snapshots for PQC downgrades, cert drift, or IW10 growth."""
    base_map = {r.get("endpoint", ""): r for r in baseline}
    curr_map = {r.get("endpoint", ""): r for r in current}

    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []

    for ep, cur in sorted(curr_map.items()):
        if ep not in base_map:
            changes.append({"kind": "ENDPOINT_ADDED", "endpoint": ep, "group": cur.get("negotiated_group")})
            continue
        prev = base_map[ep]
        if prev.get("is_pqc_key_exchange") and not cur.get("is_pqc_key_exchange"):
            regressions.append({
                "kind": "PQC_KEM_DOWNGRADE",
                "endpoint": ep,
                "from_group": prev.get("negotiated_group"),
                "to_group": cur.get("negotiated_group"),
            })
        elif not prev.get("is_pqc_key_exchange") and cur.get("is_pqc_key_exchange"):
            improvements.append({
                "kind": "PQC_KEM_UPGRADE",
                "endpoint": ep,
                "from_group": prev.get("negotiated_group"),
                "to_group": cur.get("negotiated_group"),
            })
        if not prev.get("pqc_client_hello_intolerant") and cur.get("pqc_client_hello_intolerant"):
            regressions.append({"kind": "NEW_PQC_CH_INTOLERANCE", "endpoint": ep})
        prev_iw = prev.get("cnsa2_projection", {}).get("breaches_iw10", False)
        cur_iw = cur.get("cnsa2_projection", {}).get("breaches_iw10", False)
        if not prev_iw and cur_iw:
            regressions.append({
                "kind": "NEW_IW10_BREACH",
                "endpoint": ep,
                "projected_bytes": cur.get("cnsa2_projection", {}).get("projected_server_flight2_bytes", 0),
            })
        elif prev_iw and not cur_iw:
            improvements.append({
                "kind": "IW10_BREACH_RESOLVED",
                "endpoint": ep,
                "projected_bytes": cur.get("cnsa2_projection", {}).get("projected_server_flight2_bytes", 0),
            })
        f2_delta = cur.get("flight2_server_auth_bytes", 0) - prev.get("flight2_server_auth_bytes", 0)
        if abs(f2_delta) >= 64:
            changes.append({"kind": "FLIGHT2_SIZE_SHIFT", "endpoint": ep, "delta_bytes": f2_delta})

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "kind": "tls",
        "has_regressions": len(regressions) > 0,
        "summary": {
            "baseline_endpoints": len(base_map),
            "current_endpoints": len(curr_map),
            "regressions": len(regressions),
            "improvements": len(improvements),
            "changes": len(changes),
        },
        "regressions": regressions,
        "improvements": improvements,
        "changes": changes,
    }


def diff_cbom_results(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare baseline vs current `zencrypt cbom` JSON outputs for newly introduced vulnerable crypto."""
    base_assets = {(a["algorithm"], a["source_type"]): a for a in baseline.get("assets", [])}
    curr_assets = {(a["algorithm"], a["source_type"]): a for a in current.get("assets", [])}

    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []

    for key, item in sorted(curr_assets.items()):
        if key not in base_assets:
            st = item.get("cnsa2_status", "")
            if st in ("broken-legacy", "quantum-vulnerable-2030"):
                regressions.append({
                    "kind": "NEW_VULNERABLE_ASSET",
                    "algorithm": item["algorithm"],
                    "source_type": item["source_type"],
                    "cnsa2_status": st,
                })
            elif st in ("cnsa2-approved", "pqc-nist-non-cnsa2"):
                improvements.append({
                    "kind": "NEW_PQC_ASSET",
                    "algorithm": item["algorithm"],
                    "source_type": item["source_type"],
                    "cnsa2_status": st,
                })

    for key, item in sorted(base_assets.items()):
        if key not in curr_assets and item.get("cnsa2_status") in ("broken-legacy", "quantum-vulnerable-2030"):
            improvements.append({
                "kind": "REMOVED_VULNERABLE_ASSET",
                "algorithm": item["algorithm"],
                "source_type": item["source_type"],
                "cnsa2_status": item["cnsa2_status"],
            })

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "kind": "cbom",
        "has_regressions": len(regressions) > 0,
        "summary": {
            "baseline_assets": len(base_assets),
            "current_assets": len(curr_assets),
            "regressions": len(regressions),
            "improvements": len(improvements),
        },
        "regressions": regressions,
        "improvements": improvements,
    }


def auto_diff(baseline_obj: Any, current_obj: Any) -> dict[str, Any]:
    """Automatically detect payload type (CT, TLS, or CBOM) and compute regression diff."""
    if isinstance(baseline_obj, dict) and isinstance(current_obj, dict):
        if "assets" in baseline_obj and "assets" in current_obj:
            return diff_cbom_results(baseline_obj, current_obj)
        if "endpoint" in baseline_obj and "endpoint" in current_obj:
            return diff_tls_results([baseline_obj], [current_obj])
    if isinstance(baseline_obj, list) and isinstance(current_obj, list):
        sample = (current_obj or baseline_obj or [{}])[0]
        if isinstance(sample, dict) and "endpoint" in sample:
            return diff_tls_results(baseline_obj, current_obj)
        return diff_ct_results(baseline_obj, current_obj)
    raise ValueError("Incompatible or unrecognized baseline/current JSON formats for `zencrypt diff`.")
