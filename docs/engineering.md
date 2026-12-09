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
| Hash-pinned Python tooling in CI | Not done: `pip install` in workflows is not `--require-hashes`. Scorecard's Pinned-Dependencies check will report it | Open |

Verify an artifact: `gh attestation verify <file> --repo Santidelacarrera/ShadowAPI_Guard`.

## Quality

| Measure | Before this work (v0.1.0) | Now | How to reproduce |
|---|---|---|---|
| Tests | 66 | 134 | `pytest` |
| Line coverage of `src/shadowapi_guard` | 94.85 % | 97 % | `pytest --cov=shadowapi_guard` |
| Mutation score (mutmut 3.10, 1,483 mutants) | 68.4 % | 88.6 % | `mutmut run && python scripts/mutation_summary.py mutants` |
| Property-based tests (Hypothesis) | 0 | 12 properties; CI 300 examples each; 5,000 each passed locally in 6 min 15 s | `HYPOTHESIS_PROFILE=fuzz pytest tests/test_properties.py` |
| Golden files | 0 | 10 (3 inputs × 3 formats, plus `rules`) | `pytest tests/test_golden.py` |

Mutation score per module at the last run:

| module | mutants | killed | survived | score |
|---|---:|---:|---:|---:|
| cli.py | 225 | 142 | 83 | 63.1 % |
| engine.py | 75 | 72 | 3 | 96.0 % |
| matching.py | 99 | 85 | 14 | 85.9 % |
| models.py | 7 | 2 | 5 | 28.6 % |
| parsers/openapi.py | 290 | 269 | 21 | 92.8 % |
| parsers/traffic.py | 224 | 214 | 10 | 95.5 % |
| reporters/console.py | 37 | 34 | 3 | 91.9 % |
| reporters/json_report.py | 67 | 65 | 2 | 97.0 % |
| reporters/sarif.py | 149 | 137 | 12 | 91.9 % |
| rules.py | 310 | 294 | 16 | 94.8 % |

69 of the 83 survivors in `cli.py` change `--help` text and argparse metadata only. The bugs mutation testing exposed as untested, now covered, included: apiKey header and query names from the spec not reaching the traffic parser, `405`/`501` responses, an empty `?token=` value, empty credential header values, the `{"requests": [...]}` capture format, nested server base paths, Swagger 2.0 server URLs and `--fail-on` at exactly the threshold.

Fuzzing is done with Hypothesis rather than a coverage-guided fuzzer: the parsers are pure Python, and the properties assert that any bytes, any JSON value and any OpenAPI-shaped document either parse or raise `InputError`, and that the CLI always exits with 0, 1 or 2.

## Performance

`python scripts/bench_cli.py` generates a synthetic spec and an NDJSON capture (90 % documented calls with random ids, 7 % shadow, 3 % credentials in the query string, fixed seed) and times each phase in-process. Median of 5 runs (3 for the last row):

| operations | requests | capture | parse spec | parse traffic | rules | SARIF | total | requests/s | peak heap |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 50 | 10,000 | 1.0 MB | 0.3 ms | 75 ms | 19 ms | 2.0 ms | 96 ms | 104,595 | 11 MB |
| 50 | 100,000 | 9.8 MB | 0.2 ms | 864 ms | 191 ms | 1.9 ms | 1,062 ms | 94,129 | 109 MB |
| 500 | 10,000 | 1.0 MB | 1.1 ms | 70 ms | 25 ms | 17.5 ms | 118 ms | 84,577 | 11 MB |
| 500 | 100,000 | 9.9 MB | 1.2 ms | 815 ms | 232 ms | 32.0 ms | 1,118 ms | 89,441 | 110 MB |
| 2,000 | 400,000 | 39.9 MB | 2.1 ms | 4,514 ms | 1,154 ms | 66.8 ms | 5,792 ms | 69,066 | 441 MB |

The first benchmark run found that path matching tried every template for every distinct path, so the rules phase grew with operations × distinct paths (500 operations, 100,000 requests: 1,783 ms; 2,000 operations, 400,000 requests: 15,231 ms). Templates are now indexed by segment count and first segment (1,154 ms for the largest case, 13× faster, same findings). A property-based test checks that the index returns exactly what a linear scan returns.

Known limits: the capture is read and parsed whole, so peak memory is about 11 × the capture size, and the 50 MB capture limit applies. A streaming NDJSON reader would remove both.

## Documentation and community

| Item | State |
|---|---|
| Architecture decision records | 8 in [docs/adr/](adr/README.md) |
| Security policy, private vulnerability reporting, code of conduct, contribution guide, issue and PR templates | Done at v0.1.0 |
| GitHub Action | [`action.yml`](../action.yml), exercised by the `cli-action` CI job |
| Documentation website | Not done: the README and `docs/` are the documentation; a site needs GitHub Pages enabled |
| OpenSSF Best Practices badge | Not done: needs the maintainer to register the project at bestpractices.dev |
