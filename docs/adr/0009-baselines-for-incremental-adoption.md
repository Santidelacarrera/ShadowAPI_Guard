# 9. Baselines for incremental adoption

Date: 2026-12-09 · Status: Accepted

## Context

A team that adds `shadowapi-guard` to an existing API usually gets findings on the first run. If the only choices are "fix everything first" or "lower `--fail-on`", the gate is either never switched on or switched on so loosely that new problems pass too. Static-analysis tools solve this with a baseline: accept what exists today, fail only on what is new.

## Decision

- `scan --write-baseline FILE` records the fingerprints (ADR 0006) of every current finding in a JSON file (`baseline_version: 1`) and exits `0`. Rule, method and path are stored next to each fingerprint only for human review; matching uses the fingerprint alone.
- `scan --baseline FILE` moves matching findings out of the report's findings: they do not count in the summary or towards the exit code. The console and JSON reports state how many were suppressed and how many baseline entries no longer match anything (fixed, or changed beyond recognition). SARIF keeps them as results with an `external` suppression, which code-scanning tools show as suppressed instead of open.
- A malformed baseline is an input error (exit `2`), never an empty baseline.
- The GitHub Action exposes the same option as the `baseline` input.

## Consequences

- Adoption no longer requires a clean slate, and the gate can stay at `--fail-on low`.
- Because the fingerprint ignores counts and line numbers, a baselined shadow endpoint that gets more traffic stays suppressed; one that moves to a new path template is a new finding.
- The JSON report gains a `baseline` key (`null` when unused). The change is additive, so `schema_version` stays `1`.
- Stale entries are reported, not removed: regenerating the baseline is a reviewed change to a file in the repository.
