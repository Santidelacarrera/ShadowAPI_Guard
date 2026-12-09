# Changelog

All notable changes to the `shadowapi-guard` CLI are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-09

### Added

- pre-commit hook (`.pre-commit-hooks.yaml`, id `shadowapi-guard`).
- CI runs the test suite on Windows and macOS as well as Linux.
- Path items that are a local `$ref` (`#/components/pathItems/...` or another path) are resolved, so SAG002 and SAG006 check their methods. Loops and missing targets are input errors; references to other files stay unresolved (ADR 0013).
- Config file `.shadowapi-guard.yml` (or `--config FILE`, `--no-config`) with `fail_on`, `baseline`, `disable`, `severity`, `credential_headers`, `credential_query_params` and `ignore_paths`; flags win for single values and add to lists; unknown keys are errors.
- `--severity RULE_ID=LEVEL`, `--ignore-path PATTERN`, `--credential-header NAME` and `--credential-query-param NAME`. The JSON report has a new `ignored` count.
- `--format markdown` for pull request comments and job summaries. The GitHub Action appends it to the job summary (`summary` input) and gains a `config` input; its `fail-on` input now defaults to the config file's value.

- Baselines: `scan --write-baseline FILE` records today's findings and `scan --baseline FILE` suppresses them, so CI fails only on new findings. Reports state how many findings were suppressed and how many baseline entries are stale; SARIF marks baselined results as suppressed; the JSON report has a new `baseline` key (`null` when unused). The GitHub Action has a `baseline` input.
- NDJSON captures are streamed line by line: no file size limit (1 MiB per line), and about 4.7× lower peak memory (93 MB instead of 441 MB for 400,000 requests).
- CI tests Python 3.14 and 3.15.

- GitHub Action (`action.yml`): `uses: Santidelacarrera/ShadowAPI_Guard@<sha>` with `spec`, `traffic`, `format`, `output`, `fail-on` (including `never`), `disable` and `python-version` inputs, and `exit-code` / `report` outputs. CI runs it on the bundled examples.
- Release supply chain: CycloneDX SBOM of the installed wheel, and SLSA build provenance and the SBOM signed with Sigstore as GitHub artifact attestations (`gh attestation verify`). The SBOM is attached to the GitHub release.
- OpenSSF Scorecard and CodeQL (Python and GitHub Actions) workflows, with results in code scanning; Scorecard badge in the README.
- Test layers: golden files for the console, JSON and SARIF output; Hypothesis property-based tests (parser robustness, path matching, credential values never in reports, report formats agree, exit codes); boundary tests found by mutation testing; a weekly `fuzz-and-mutation` workflow (5,000 examples per property, mutmut).
- `scripts/bench_cli.py` (benchmark on synthetic inputs) and `scripts/mutation_summary.py`.
- Architecture decision records in `docs/adr/`, and `docs/engineering.md` with the measured state of the project.

### Fixed

- A spec title or path that the console cannot encode (a legacy Windows code page, an ASCII-only pipe) no longer fails the scan with exit `2`; such characters are escaped on the console, and `-o` files are always UTF-8.
- On Windows, a reader that closes the pipe early (`| more`) no longer turns the exit code into `120`.

### Changed

- Path matching indexes templates by segment count and first segment: the rules phase is 13× faster on a 2,000-operation spec with a 400,000-request capture (15.2 s to 1.2 s), with identical findings.
- CI, the release workflow, the GitHub Action and the Docker image install Python tooling only from hash-locked files in `requirements/` (`--require-hashes`), including the build backend.
- Every GitHub Action in the workflows is pinned to a full commit SHA, and the Docker base image to a digest; checkouts no longer persist credentials where not needed.

## [0.1.0] - 2026-12-09

First public release of the passive CLI.

### Added

- `shadowapi-guard scan`: compares an OpenAPI 3.x or Swagger 2.0 contract (YAML or JSON) with an optional traffic capture (JSON array, NDJSON or HAR), fully offline.
- Seven rules: `SAG001` shadow-endpoint, `SAG002` undocumented-method, `SAG003` unauthenticated-operation, `SAG004` auth-not-enforced, `SAG005` credentials-in-query, `SAG006` unobserved-operation, `SAG007` insecure-server-url.
- Console, JSON (`schema_version: 1`) and SARIF 2.1.0 reports; `--output` to write to a file.
- Exit codes `0` (clean), `1` (findings at or above `--fail-on`) and `2` (usage or input error); `--disable` to skip rules.
- `shadowapi-guard rules` to list the rule catalogue; `python -m shadowapi_guard` entry point.
- Server base-path handling, so `/v1/users/7` matches the documented `/users/{userId}` when `servers` declares `/v1`.
- Synthetic examples in `examples/`, a multi-stage Docker image running as a non-root user, and a GitHub Actions job running ruff, mypy and pytest on Python 3.10 to 3.13.
- Apache-2.0 license, security policy, contribution guide, code of conduct (Contributor Covenant 2.1), issue and pull request templates, and Dependabot for pip, Docker and GitHub Actions.
- Release workflow: on a `v*` tag it checks that the tag matches the package version, builds and smoke-tests the wheel, and creates the GitHub release with notes from this file. PyPI publishing via trusted publishing is opt-in (`PYPI_PUBLISH` repository variable).

### Changed

- The previous README, which describes the experimental platform components (eBPF probe, Go detector, control plane, SaaS, edge gateway, dashboard), moved to `docs/PLATFORM.md`. Those components are not part of this release.
- The experimental edge gateway and its docs now use generic upstream names (`rag-service`, `consensus-service`) instead of internal project names.

### Removed

- A personal notes file (`docs/obsidian/`) that did not belong in the public repository.

[Unreleased]: https://github.com/Santidelacarrera/ShadowAPI_Guard/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Santidelacarrera/ShadowAPI_Guard/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Santidelacarrera/ShadowAPI_Guard/releases/tag/v0.1.0
