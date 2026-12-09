"""Human-readable text report."""

from __future__ import annotations

from shadowapi_guard.engine import Report
from shadowapi_guard.rules import RULES


def render_console(report: Report) -> str:
    spec = report.spec
    lines = [
        f"ShadowAPI Guard - {spec.title or spec.source} {spec.version}".rstrip(),
        f"Spec:    {spec.source} ({len(spec.operations)} operations)",
    ]
    if report.traffic_source:
        lines.append(f"Traffic: {report.traffic_source} ({report.requests_analyzed} requests)")
    else:
        lines.append("Traffic: none (static checks only; pass --traffic to detect shadow endpoints)")
    lines.append("")

    if not report.findings:
        lines.append("No findings.")
    for f in report.findings:
        name = RULES[f.rule_id].name
        lines.append(f"[{f.severity.label().upper():<6}] {f.rule_id} {name}")
        lines.append(f"         {f.message}")
    lines.append("")
    counts = report.count_by_severity()
    lines.append("Summary: " + ", ".join(f"{n} {sev}" for sev, n in counts.items()))
    if report.baseline is not None:
        lines.append(
            f"Baseline: {report.baseline.source} ({len(report.suppressed)} suppressed, {report.stale_baseline_entries} no longer found)"
        )
    if report.ignored:
        lines.append(f"Ignored by path pattern: {report.ignored}")
    if report.skipped_rules:
        lines.append(f"Skipped (need --traffic): {', '.join(report.skipped_rules)}")
    return "\n".join(lines) + "\n"
