"""GitHub-flavoured Markdown report, for pull request comments and job summaries."""

from __future__ import annotations

from shadowapi_guard.engine import Report
from shadowapi_guard.rules import RULES

# Tables get long on large captures; a summary that is too long is not read.
MAX_ROWS = 100


def _cell(text: str) -> str:
    # Pipes end a table cell and newlines end the row.
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def render_markdown(report: Report) -> str:
    spec = report.spec
    title = f"{spec.title or spec.source} {spec.version}".strip()
    counts = report.count_by_severity()
    lines = [f"## ShadowAPI Guard: {_cell(title)}", ""]
    lines.append("**" + " · ".join(f"{n} {sev}" for sev, n in counts.items()) + "**")
    lines.append("")
    inputs = f"Spec `{spec.source}` ({len(spec.operations)} operations)"
    if report.traffic_source:
        inputs += f", traffic `{report.traffic_source}` ({report.requests_analyzed} requests)"
    else:
        inputs += ", no traffic (static checks only)"
    lines += [inputs + ".", ""]

    if not report.findings:
        lines.append("No findings.")
    else:
        lines += ["| Severity | Rule | Endpoint | Finding |", "|---|---|---|---|"]
        for f in report.findings[:MAX_ROWS]:
            endpoint = "spec-wide" if f.path == "*" else f"`{_cell(f.method)} {_cell(f.path)}`"
            rule = f"{f.rule_id} {RULES[f.rule_id].name}"
            lines.append(f"| {f.severity.label()} | {rule} | {endpoint} | {_cell(f.message)} |")
        if len(report.findings) > MAX_ROWS:
            lines += ["", f"{len(report.findings) - MAX_ROWS} more finding(s) not shown; use `--format json` or `sarif` for all of them."]

    notes = []
    if report.baseline is not None:
        stale = report.stale_baseline_entries
        notes.append(f"{len(report.suppressed)} finding(s) suppressed by the baseline, {stale} baseline entry(ies) no longer found.")
    if report.ignored:
        notes.append(f"{report.ignored} finding(s) ignored by path pattern.")
    if report.skipped_rules:
        notes.append(f"Skipped without traffic: {', '.join(report.skipped_rules)}.")
    if notes:
        lines += ["", *(f"- {n}" for n in notes)]
    return "\n".join(lines) + "\n"
