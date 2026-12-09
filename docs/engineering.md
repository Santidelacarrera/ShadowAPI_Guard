# Engineering state of the `shadowapi-guard` CLI

This page lists what is checked, how, and the last measured result, so every claim can be
reproduced. Measurements below were taken on 2026-12-09 (Python 3.13.18, Linux x86_64,
4 logical CPUs) unless a CI job is named. Decisions behind the practices are in [docs/adr/](adr/README.md).

## Supply chain

| Practice | How it is enforced or checked | State |
|---|---|---|
| Pinned build inputs | Every action in `.github/workflows/` uses a full commit SHA; the Docker base image is pinned by digest; Dependabot updates both | Done |
| Least-privilege tokens | Top-level `permissions: contents: read` (or `read-all` for Scorecard); write scopes only on the job that needs them; `persist-credentials: false` on new checkouts | Done |
| Static analysis (SAST) | CodeQL (`python`, `actions`, `security-extended`) on every PR and weekly; Bandit on all Python; Ruff with the `S` (security) rules | Done |
| OpenSSF Scorecard | `scorecard.yml` weekly and on every push to `main`; results published and in code scanning | Done; first score appears after merge (badge in the README) |
| Build provenance (SLSA) | `release.yml` signs SLSA v1 provenance for the wheel and sdist with `actions/attest-build-provenance` (Sigstore, keyless). GitHub documents artifact attestations as [SLSA Build Level 2](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds) | Done; first exercised by the next tag |
| SBOM | CycloneDX 1.6 JSON of the installed wheel (`cyclonedx-py environment`), attested with `actions/attest-sbom` and attached to the release | Done; first exercised by the next tag |
| PyPI publishing | Trusted publishing (OIDC, no token), which also uploads PEP 740 attestations | Workflow ready; needs the maintainer to configure PyPI (see below) |
| Hash-locked Python tooling | CI, the release, the GitHub Action and the Docker image install from `requirements/*.txt` with `--require-hashes`, including the build backend ([ADR 0011](adr/0011-hash-locked-ci-tooling.md)); Dependabot updates the lock files | Done for the CLI; the experimental components' jobs are not locked |

Verify an artifact: `gh attestation verify <file> --repo Santidelacarrera/ShadowAPI_Guard`.

## Quality

| Measure | Before this work (v0.1.0) | Now | How to reproduce |
|---|---|---|---|
| Tests | 66 | 188 | `pytest` |
| Python versions and platforms tested in CI | 3.10 to 3.13 on Linux | 3.10 to 3.15 on Linux; 3.12 on Windows and macOS | `ci.yml`, jobs `cli` and `cli-os` |
| Line coverage of `src/shadowapi_guard` | 94.85 % | 97 % | `pytest --cov=shadowapi_guard` |
| Mutation score (mutmut 3.10) | 68.4 % of 1,483 mutants | 85.6 % of 2,173 mutants (the code grew with baselines, streaming, the config file and Markdown output) | `mutmut run && python scripts/mutation_summary.py mutants` |
| Property-based tests (Hypothesis) | 0 | 13 properties; CI 300 examples each; 5,000 each in the weekly workflow | `HYPOTHESIS_PROFILE=fuzz pytest tests/test_properties.py` |
| Golden files | 0 | 10 (3 inputs × 3 formats, plus `rules`) | `pytest tests/test_golden.py` |

Mutation score per module at the last run:

| module | mutants | killed | survived | not covered | score |
|---|---:|---:|---:|---:|---:|
| baseline.py | 96 | 90 | 6 | 0 | 93.8 % |
| cli.py | 417 | 263 | 154 | 0 | 63.1 % |
| config.py | 128 | 116 | 12 | 0 | 90.6 % |
| engine.py | 126 | 120 | 6 | 0 | 95.2 % |
| matching.py | 144 | 122 | 22 | 0 | 84.7 % |
| models.py | 7 | 4 | 3 | 0 | 57.1 % |
| parsers/openapi.py | 290 | 269 | 21 | 0 | 92.8 % |
| parsers/traffic.py | 301 | 257 | 32 | 12 | 85.4 % |
| reporters/console.py | 40 | 38 | 2 | 0 | 95.0 % |
| reporters/json_report.py | 80 | 76 | 4 | 0 | 95.0 % |
| reporters/markdown.py | 89 | 76 | 13 | 0 | 85.4 % |
| reporters/sarif.py | 145 | 136 | 9 | 0 | 93.8 % |
| rules.py | 310 | 294 | 16 | 0 | 94.8 % |

Most survivors in `cli.py` change `--help` text and argparse metadata only. mutmut runs the example-based suite; the property-based tests, which also kill most of the remaining `matching.py` survivors, are excluded to keep a run under five minutes. The bugs mutation testing exposed as untested, now covered, included: apiKey header and query names from the spec not reaching the traffic parser, `405`/`501` responses, an empty `?token=` value, empty credential header values, the `{"requests": [...]}` capture format, nested server base paths, Swagger 2.0 server URLs and `--fail-on` at exactly the threshold.

Fuzzing is done with Hypothesis rather than a coverage-guided fuzzer: the parsers are pure Python, and the properties assert that any bytes, any JSON value and any OpenAPI-shaped document either parse or raise `InputError`, and that the CLI always exits with 0, 1 or 2.

## Performance

`python scripts/bench_cli.py` generates a synthetic spec and an NDJSON capture (90 % documented calls with random ids, 7 % shadow, 3 % credentials in the query string, fixed seed) and times each phase in-process. Median of 3 runs (1 for the last row):

| operations | requests | capture | parse spec | parse traffic | rules | SARIF | total | requests/s | peak heap |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 50 | 10,000 | 1.0 MB | 0.2 ms | 66 ms | 17 ms | 1.8 ms | 84 ms | 118,567 | 2 MB |
| 50 | 100,000 | 9.8 MB | 0.2 ms | 657 ms | 149 ms | 1.9 ms | 810 ms | 123,530 | 21 MB |
| 500 | 10,000 | 1.0 MB | 1.0 ms | 69 ms | 21 ms | 17.5 ms | 107 ms | 93,293 | 3 MB |
| 500 | 100,000 | 9.9 MB | 1.0 ms | 730 ms | 179 ms | 24.7 ms | 934 ms | 107,016 | 24 MB |
| 2,000 | 400,000 | 39.9 MB | 2.0 ms | 2,885 ms | 819 ms | 69.2 ms | 3,810 ms | 104,989 | 93 MB |
| 500 | 1,000,000 | 99.0 MB | 1.2 ms | 7,441 ms | 1,885 ms | 24.2 ms | 9,351 ms | 106,940 | 236 MB |

Two changes produced these numbers, each found by the benchmark:

1. **Template index.** Path matching tried every template for every distinct path, so the rules phase grew with operations × distinct paths (2,000 operations, 400,000 requests: 15,231 ms). Templates are now indexed by segment count and first segment: 1,154 ms on the same input with the same findings. A property-based test checks the index against a linear scan.
2. **Streaming NDJSON** ([ADR 0010](adr/0010-streaming-ndjson.md)). Captures were read and parsed whole: 441 MB peak heap for 400,000 requests, and a 50 MB limit. NDJSON is now read line by line into slotted `Observation` objects: 93 MB for the same capture, and the 99 MB / 1,000,000-request capture in the last row, which v0.1.0 rejected, now runs. JSON arrays and HAR files are still parsed whole and keep the 50 MB limit.

## Architecture

| Concern | Design | Record |
|---|---|---|
| Scope | Passive and offline: two input files, no network | [ADR 0002](adr/0002-passive-offline-analysis.md) |
| Pipeline | `parsers` reduce files to `ApiSpec` and `Observation`; `engine` runs the rule checks in `rules.py` over a shared `PathMatcher`; `reporters` render a `Report`. Each stage depends only on `models.py` and the stage before it | - |
| Finding identity | One fingerprint (`Finding.fingerprint`) used by SARIF and by baselines | [ADR 0006](adr/0006-sarif-with-stable-fingerprints.md) |
| Adoption on existing APIs | Baselines suppress accepted findings; only new ones fail | [ADR 0009](adr/0009-baselines-for-incremental-adoption.md) |
| Configuration | `.shadowapi-guard.yml` merged with flags in `config.py`; the engine receives resolved settings only | [ADR 0012](adr/0012-config-file-and-tuning-options.md) |
| Privacy | Credential values are dropped during parsing | [ADR 0005](adr/0005-no-credential-values-in-reports.md) |

## Documentation and community

| Item | State |
|---|---|
| Architecture decision records | 12 in [docs/adr/](adr/README.md) |
| Security policy, private vulnerability reporting, code of conduct, contribution guide, issue and PR templates | Done at v0.1.0 |
| GitHub Action | [`action.yml`](../action.yml), exercised by the `cli-action` CI job |
| Documentation website | Not done: the README and `docs/` are the documentation; a site needs GitHub Pages enabled |
| OpenSSF Best Practices badge | Not done: needs the maintainer to register the project at bestpractices.dev |
