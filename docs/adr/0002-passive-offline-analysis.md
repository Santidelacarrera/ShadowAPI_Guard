# 2. Passive, offline analysis only

Date: 2026-12-09 · Status: Accepted (recorded retroactively)

## Context

Finding shadow endpoints can be done actively (crawling, fuzzing or replaying requests against the API) or passively (comparing the contract with traffic that was already captured). Active scanning finds more, but it needs network access and credentials, can change data, and is often not allowed against production.

## Decision

`shadowapi-guard` reads two files, an OpenAPI contract and an optional capture, and never opens a network connection. Every rule is a pure function of those inputs.

## Consequences

- The tool can run in any CI job, in a container with no network access, and on captures taken by someone else.
- Results are only as complete as the capture: an endpoint nobody called is invisible to the traffic rules. SAG006 (`unobserved-operation`) reports the reverse gap so users can judge coverage.
- Runs are deterministic, which makes golden-file tests (ADR 0008) possible.
