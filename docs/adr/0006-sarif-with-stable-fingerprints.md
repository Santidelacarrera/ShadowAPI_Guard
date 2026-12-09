# 6. SARIF 2.1.0 with stable fingerprints

Date: 2026-12-09 · Status: Accepted (recorded retroactively)

## Context

GitHub code scanning and most CI security dashboards accept SARIF 2.1.0. They track an alert across runs by its fingerprint; if the fingerprint changes when nothing relevant changed, every run closes the old alerts and opens new ones.

## Decision

SARIF results carry `partialFingerprints["shadowapiGuard/v1"]`, a SHA-256 of rule id, method, path template and the parameter or URL that the finding is about. Messages, counts and line numbers are deliberately left out of the hash. Locations are relative, forward-slash URIs so results map to repository files. `security-severity` follows GitHub's bands.

## Consequences

- An alert survives new traffic, reworded messages and edits that move lines in the spec.
- Changing the fingerprint inputs requires a new key (`shadowapiGuard/v2`) and a release note, because it resets alert history for every user.
- The SARIF output is covered by golden files, so any change to it is visible in review.
