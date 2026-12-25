"""OASIS SARIF 2.1.0 emitter for GitHub Code Scanning and CI security gates."""

from __future__ import annotations

from typing import Any

from zencrypt import __version__
from zencrypt.ct_analyzer import AnalysisResult

SARIF_RULES = [
    {
        "id": "CT-BRANCH",
        "name": "SecretDependentBranch",
        "shortDescription": {"text": "Secret-dependent conditional branch or return"},
        "fullDescription": {
            "text": "Compiled machine code contains a conditional branch whose condition depends on secret-tainted data, creating a timing and branch-predictor side channel."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "CT-MEM",
        "name": "SecretDependentMemoryAccess",
        "shortDescription": {"text": "Secret-dependent memory address, index, or predicated access"},
        "fullDescription": {
            "text": "Compiled machine code indexes or conditionally executes a memory load/store using secret-tainted data, creating a cache-line timing side channel."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "CT-DIV",
        "name": "SecretDependentDivision",
        "shortDescription": {"text": "Variable-latency hardware division on secret operand"},
        "fullDescription": {
            "text": "Compiled machine code executes an integer division instruction or division runtime helper on secret-tainted operands."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "CT-CALL",
        "name": "UnverifiedSecretCall",
        "shortDescription": {"text": "Unverified helper call with secret-tainted argument"},
        "fullDescription": {
            "text": "Compiled machine code invokes an external function with secret-tainted arguments without a constant-time summary."
        },
        "defaultConfiguration": {"level": "warning"},
    },
]


def build_sarif(results: list[AnalysisResult], target_uris: dict[str, str] | str) -> dict[str, Any]:
    """Build an OASIS SARIF v2.1.0 log with exact DWARF source lines & remediation guidance."""
    sarif_results: list[dict[str, Any]] = []
    for ar in results:
        default_uri = target_uris if isinstance(target_uris, str) else target_uris.get(ar.symbol, "unknown")
        for v in ar.violations:
            level = "warning" if v.kind == "CT-CALL" else "error"
            uri = v.source_file or default_uri
            region: dict[str, Any] = {"startLine": v.source_line if v.source_line > 0 else 1}
            if v.source_col > 0:
                region["startColumn"] = v.source_col
            msg = (
                f"[{ar.arch}] {ar.symbol}: {v.reason} at `{v.instruction}` "
                f"(address {v.address}; tainted inputs: {', '.join(v.tainted_inputs) or 'flags'})"
            )
            if v.remediation:
                msg += f" — Fix: {v.remediation}"
            sarif_results.append(
                {
                    "ruleId": v.kind,
                    "level": level,
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": region,
                            }
                        }
                    ],
                    "properties": {
                        "arch": ar.arch,
                        "symbol": ar.symbol,
                        "instruction": v.instruction,
                        "address": v.address,
                        "source_line": v.source_line,
                        "source_col": v.source_col,
                        "remediation": v.remediation,
                    },
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "zencrypt",
                        "version": __version__,
                        "informationUri": "https://zenusers.com",
                        "rules": SARIF_RULES,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
