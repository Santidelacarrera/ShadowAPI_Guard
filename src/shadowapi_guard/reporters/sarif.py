"""SARIF 2.1.0 output, accepted by GitHub code scanning and most CI viewers."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from shadowapi_guard import __version__
from shadowapi_guard.engine import Report
from shadowapi_guard.models import Finding, Severity
from shadowapi_guard.rules import RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/Santidelacarrera/ShadowAPI_Guard"

_LEVEL = {Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note"}
# GitHub maps security-severity to critical/high/medium/low (>=9 / >=7 / >=4 / >0).
_SECURITY_SEVERITY = {Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0", Severity.INFO: "0.0"}


def _uri(path: str) -> str:
    # Relative, forward-slash URIs let code scanning map results to repo files.
    p = Path(path)
    try:
        rel = os.path.relpath(p.resolve(), Path.cwd())
    except ValueError:  # different drive on Windows
        return p.as_posix()
    return Path(rel).as_posix() if not rel.startswith("..") else p.resolve().as_uri()


def _result(f: Finding) -> dict[str, Any]:
    region = {"startLine": f.line} if f.line else {"startLine": 1}
    return {
        "ruleId": f.rule_id,
        "ruleIndex": list(RULES).index(f.rule_id),
        "level": _LEVEL[f.severity],
        "message": {"text": f.message},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": _uri(f.file)}, "region": region}}],
        "partialFingerprints": {"shadowapiGuard/v1": f.fingerprint},
        "properties": {"severity": f.severity.label(), "method": f.method, "path": f.path},
    }


def render_sarif(report: Report) -> str:
    rules = [
        {
            "id": r.id,
            "name": r.name,
            "shortDescription": {"text": r.summary},
            "fullDescription": {"text": r.rationale},
            "help": {"text": f"{r.summary} {r.rationale}"},
            "defaultConfiguration": {"level": _LEVEL[r.severity]},
            "properties": {"tags": ["security", "api"], "security-severity": _SECURITY_SEVERITY[r.severity]},
        }
        for r in RULES.values()
    ]
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "ShadowAPI Guard", "version": __version__, "informationUri": INFORMATION_URI, "rules": rules}},
                "results": [_result(f) for f in report.findings]
                + [
                    {**_result(f), "suppressions": [{"kind": "external", "justification": "accepted in the baseline"}]}
                    for f in report.suppressed
                ],
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"
