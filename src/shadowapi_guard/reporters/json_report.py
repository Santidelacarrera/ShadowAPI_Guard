"""Stable JSON report, intended for scripts and dashboards."""

from __future__ import annotations

import json
from typing import Any

from shadowapi_guard import __version__
from shadowapi_guard.engine import Report
from shadowapi_guard.rules import RULES

SCHEMA_VERSION = 1


def report_dict(report: Report) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "shadowapi-guard", "version": __version__},
        "spec": {
            "path": report.spec.source,
            "title": report.spec.title,
            "version": report.spec.version,
            "operations": len(report.spec.operations),
        },
        "traffic": {"path": report.traffic_source, "requests": report.requests_analyzed} if report.traffic_source else None,
        "rules_run": report.rules_run,
        "rules_skipped": report.skipped_rules,
        "summary": report.count_by_severity(),
        "baseline": (
            {"path": report.baseline.source, "suppressed": len(report.suppressed), "stale": report.stale_baseline_entries}
            if report.baseline is not None
            else None
        ),
        "ignored": report.ignored,
        "findings": [
            {
                "rule_id": f.rule_id,
                "rule": RULES[f.rule_id].name,
                "severity": f.severity.label(),
                "method": f.method,
                "path": f.path,
                "message": f.message,
                "location": {"file": f.file, "line": f.line},
                "evidence": f.evidence,
            }
            for f in report.findings
        ],
    }


def render_json(report: Report) -> str:
    return json.dumps(report_dict(report), indent=2, sort_keys=False) + "\n"
