# Architecture Decision Records

Short records of the decisions that shape the `shadowapi-guard` CLI, in the format of
[Michael Nygard](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions):
context, decision, consequences. A record is never edited after it is accepted, except to
change its status; a new record supersedes it instead.

| # | Decision | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-passive-offline-analysis.md) | Passive, offline analysis only | Accepted |
| [0003](0003-minimal-runtime-dependencies.md) | One runtime dependency (PyYAML) | Accepted |
| [0004](0004-exit-codes-are-a-public-contract.md) | Exit codes 0 / 1 / 2 are a public contract | Accepted |
| [0005](0005-no-credential-values-in-reports.md) | Credential values never reach a report | Accepted |
| [0006](0006-sarif-with-stable-fingerprints.md) | SARIF 2.1.0 with stable fingerprints | Accepted |
| [0007](0007-keyless-signed-releases.md) | Keyless signed releases and pinned build inputs | Accepted |
| [0008](0008-layered-test-strategy.md) | Layered test strategy measured by mutation testing | Accepted |

Records 0002 to 0006 describe decisions taken while building v0.1.0 and were written down afterwards.
