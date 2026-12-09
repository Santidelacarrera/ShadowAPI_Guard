# 3. One runtime dependency (PyYAML)

Date: 2026-12-09 · Status: Accepted (recorded retroactively)

## Context

A security tool installed in many CI pipelines is itself part of their supply chain. Every runtime dependency adds update work, possible vulnerabilities and install time.

## Decision

The CLI depends only on the Python standard library and PyYAML (`yaml.safe_load` / `SafeLoader` only, never the full loader). JSON, NDJSON and HAR are parsed with `json`; URLs with `urllib.parse`; the command line with `argparse`; SARIF is written as plain JSON. `$ref` is not resolved, because the parts the rules read (paths, methods, security) are not normally referenced.

## Consequences

- The installed footprint is two distributions; the release SBOM (ADR 0007) lists exactly these.
- Features that would need heavy libraries (full `$ref` resolution, JSON Schema validation of request bodies) need a new record before they are added.
