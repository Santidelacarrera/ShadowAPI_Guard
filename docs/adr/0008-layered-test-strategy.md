# 8. Layered test strategy measured by mutation testing

Date: 2026-12-09 · Status: Accepted

## Context

Line coverage was above 90 % at v0.1.0, but coverage only says that code ran, not that a test would fail if the code were wrong. A first mutation-testing run with mutmut showed that the tests caught 68.4 % of 1,483 generated mutants: for example, no test failed when the CLI stopped passing apiKey header names from the spec to the traffic parser.

## Decision

The CLI is tested in four layers:

1. **Example tests** (`tests/test_*.py`) for each rule, parser and CLI contract.
2. **Golden files** (`tests/golden/`) that pin the full console, JSON and SARIF output for the bundled examples.
3. **Property-based tests** (`tests/test_properties.py`, Hypothesis) for invariants over generated input: parser robustness (a form of fuzzing), path matching, privacy of reports, agreement between formats, exit codes. CI runs 300 examples per property; the weekly `fuzz-and-mutation` workflow runs 5,000.
4. **Mutation testing** (mutmut), run weekly, as the measure of how good layers 1 and 2 are. Surviving mutants are reviewed; a survivor is either fixed with a test or explained as equivalent.

## Consequences

- The mutation score is reported, not enforced: a hard threshold would reward tests that assert on wording.
- Golden files must be regenerated (`UPDATE_GOLDEN=1 pytest tests/test_golden.py`) and reviewed when output changes on purpose.
