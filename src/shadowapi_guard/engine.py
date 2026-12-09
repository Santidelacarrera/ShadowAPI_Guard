"""Run the enabled rules over a spec and optional traffic capture."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from shadowapi_guard.baseline import Baseline
from shadowapi_guard.matching import PathMatcher
from shadowapi_guard.models import ApiSpec, Finding, Observation, Severity
from shadowapi_guard.rules import CHECKS, RULES, Context

# SAG002 is produced by the same pass as SAG001 (both need path matching).
_PRODUCES = {"SAG001": {"SAG001", "SAG002"}}


@dataclass
class Report:
    spec: ApiSpec
    traffic_source: str | None
    requests_analyzed: int
    findings: list[Finding]
    rules_run: list[str]
    skipped_rules: list[str] = field(default_factory=list)
    # Findings accepted by a baseline: not counted, not failing, kept for SARIF suppressions.
    suppressed: list[Finding] = field(default_factory=list)
    baseline: Baseline | None = None
    # Baseline entries that no longer match a finding: fixed, or changed beyond recognition.
    stale_baseline_entries: int = 0

    def count_by_severity(self) -> dict[str, int]:
        counts = {s.label(): 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            counts[f.severity.label()] += 1
        return counts

    def failing(self, threshold: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity >= threshold]


def analyze(
    spec: ApiSpec,
    traffic: list[Observation] | None = None,
    traffic_source: str | None = None,
    disabled: Iterable[str] = (),
    baseline: Baseline | None = None,
) -> Report:
    disabled_set = {d.upper() for d in disabled}
    unknown = disabled_set - RULES.keys()
    if unknown:
        raise ValueError(f"unknown rule id(s): {', '.join(sorted(unknown))}")
    enabled = [r for r in RULES if r not in disabled_set]
    ctx = Context(spec=spec, traffic=traffic, traffic_source=traffic_source, matcher=PathMatcher(spec))

    findings: list[Finding] = []
    run: list[str] = []
    skipped: list[str] = []
    for check_id, check in CHECKS.items():
        produced = _PRODUCES.get(check_id, {check_id}) & set(enabled)
        if not produced:
            continue
        if traffic is None and all(RULES[r].needs_traffic for r in produced):
            # Without a capture these rules have nothing to compare; say so
            # instead of silently reporting "no shadow APIs".
            skipped.extend(sorted(produced))
            continue
        run.extend(sorted(produced))
        findings.extend(f for f in check(ctx) if f.rule_id in produced)

    findings.sort(key=lambda f: (-f.severity, f.rule_id, f.path, f.method))
    suppressed: list[Finding] = []
    stale = 0
    if baseline is not None:
        suppressed = [f for f in findings if f.fingerprint in baseline.fingerprints]
        findings = [f for f in findings if f.fingerprint not in baseline.fingerprints]
        stale = len(baseline.fingerprints - {f.fingerprint for f in suppressed})
    return Report(
        spec=spec,
        traffic_source=traffic_source,
        requests_analyzed=len(traffic) if traffic is not None else 0,
        findings=findings,
        rules_run=sorted(run),
        skipped_rules=sorted(skipped),
        suppressed=suppressed,
        baseline=baseline,
        stale_baseline_entries=stale,
    )
