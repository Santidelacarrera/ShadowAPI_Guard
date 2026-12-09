# 12. Config file and tuning options

Date: 2026-12-09 · Status: Accepted

## Context

After the first runs, teams need to tune the scan to their API: a custom session header that carries credentials, health and metrics endpoints that are public on purpose, a rule whose default severity does not fit them. Passing these as flags works once, but CI, the GitHub Action and local runs then drift apart.

## Decision

- New flags: `--credential-header`, `--credential-query-param`, `--ignore-path` (glob on the finding's path template; `*` also matches `/`) and `--severity RULE_ID=LEVEL`. All are repeatable.
- The same options, plus `fail_on`, `baseline` and `disable`, can live in `.shadowapi-guard.yml`, found in the working directory or given with `--config`; `--no-config` skips it. The file is YAML because PyYAML is already the only runtime dependency (ADR 0003); TOML would need `tomli` on Python 3.10.
- Merge rule: flags win for single values (`fail_on`, `baseline`); list values (`disable`, credentials, ignored paths) are added together; `--severity` overrides the file rule by rule. A `baseline` path in the file is relative to the file.
- Unknown keys, wrong types and unknown rule ids are input errors (exit `2`), so a typo cannot silently turn a setting off.
- Ignored findings are dropped and counted (`ignored` in the JSON report, a line in the console and Markdown reports). Spec-wide findings (path `*`, such as SAG007) are never dropped by a path pattern.
- `--format markdown` renders a GitHub-flavoured table for pull request comments; the Action appends it to the job summary unless `summary: false`.

## Consequences

- One committed file defines the scan for every runner.
- A severity override changes the finding, not the rule catalogue: SARIF `level` follows the override, and fingerprints (ADR 0006) are unchanged, so baselines keep working.
- The GitHub Action's `fail-on` input now defaults to empty, meaning "use the config file, else `low`", instead of always passing `low`.
