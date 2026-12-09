# 5. Credential values never reach a report

Date: 2026-12-09 · Status: Accepted (recorded retroactively)

## Context

Traffic captures contain real `Authorization` headers, cookies and API keys. Reports are uploaded to code scanning, attached to pull requests and kept as CI artifacts, where many more people can read them than could read the capture.

## Decision

Parsers reduce each request to an `Observation` that keeps the method, the path, the status, the *names* of query parameters and a single boolean `has_credentials`. Header values and query values are discarded during parsing, so no later code can print them. Example paths in reports are grouped (`/users/{id}`) instead of showing concrete identifiers.

## Consequences

- Reports can be shared as widely as the contract itself.
- A rule that needs a value (for example, to check a JWT's algorithm) cannot be written on top of `Observation`; it needs a new record that says how the value stays out of reports.
- A property-based test generates captures with random secrets in headers, cookies and query strings and asserts that none of them appears in the console, JSON or SARIF output.
