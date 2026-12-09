# 4. Exit codes 0 / 1 / 2 are a public contract

Date: 2026-12-09 · Status: Accepted (recorded retroactively)

## Context

Most users run the CLI as a CI gate, where the exit code is the only signal that is always read. A crash that exits with 1 would look like "findings" and could be ignored or, worse, accepted as normal.

## Decision

- `0`: the analysis ran and nothing at or above `--fail-on` was found.
- `1`: the analysis ran and found at least one such finding.
- `2`: usage or input error, and also any unexpected internal error.

Parsers raise `InputError` for every malformed input, and `main()` maps any other exception to `2` with an "internal error" message.

## Consequences

- Changing an exit code is a breaking change and needs a major version.
- The property-based tests assert that the parsers raise nothing but `InputError` and that the CLI exits with 0, 1 or 2 for arbitrary input bytes (ADR 0008).
