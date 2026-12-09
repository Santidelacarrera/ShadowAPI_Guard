# ShadowAPI Guard

[![ci](https://github.com/Santidelacarrera/ShadowAPI_Guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Santidelacarrera/ShadowAPI_Guard/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Santidelacarrera/ShadowAPI_Guard/badge)](https://scorecard.dev/viewer/?uri=github.com/Santidelacarrera/ShadowAPI_Guard)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Find the API endpoints your OpenAPI contract does not know about, and the ones that answer without authentication.**
`shadowapi-guard` compares an OpenAPI spec with captured traffic, offline, and reports shadow endpoints, missing or unenforced auth, and leaked credentials as console text, JSON or SARIF.

- **Passive and static by default.** It reads two files. It never sends a request to your API.
- **CI-friendly.** Exit codes `0` / `1` / `2`, a `--fail-on` threshold, and SARIF for GitHub code scanning.
- **Privacy-aware.** Header values and query values are never stored or printed; reports only contain methods, path templates and counts.

## Quickstart (under 2 minutes)

Requires Python 3.10+ (tested on 3.10 to 3.15).

```bash
git clone https://github.com/Santidelacarrera/ShadowAPI_Guard.git
cd ShadowAPI_Guard
python -m venv .venv && . .venv/bin/activate
pip install .
shadowapi-guard scan --spec examples/openapi.yaml --traffic examples/traffic.json
```

`examples/` contains a synthetic contract for a fictional store API and two synthetic captures. Output:

```text
ShadowAPI Guard - Example Store API 1.0.0
Spec:    examples/openapi.yaml (7 operations)
Traffic: examples/traffic.json (13 requests)

[HIGH  ] SAG001 shadow-endpoint
         GET /internal/debug/config is not documented in the OpenAPI contract (1 request(s) observed).
[HIGH  ] SAG001 shadow-endpoint
         GET /users/{id}/export is not documented in the OpenAPI contract (2 request(s) observed).
[HIGH  ] SAG004 auth-not-enforced
         GET /orders/{orderId} requires authentication but answered 200 to 1 request(s) without credentials.
[MEDIUM] SAG002 undocumented-method
         DELETE /users/{userId} was called but only GET is documented (1 request(s)).
[MEDIUM] SAG005 credentials-in-query
         GET /products was called with the credential-like query parameter 'api_key' (1 request(s)).
[INFO  ] SAG003 unauthenticated-operation
         GET /health has no authentication: explicitly marked public (`security: []` or `{}`).
[INFO  ] SAG003 unauthenticated-operation
         GET /products has no authentication: explicitly marked public (`security: []` or `{}`).

Summary: 3 high, 2 medium, 0 low, 2 info
```

The exit code is `1` because there are findings at or above `low`. The clean capture exits `0`:

```bash
shadowapi-guard scan --spec examples/openapi.yaml --traffic examples/clean-traffic.json; echo "exit=$?"
```

With Docker instead of a local Python:

```bash
docker build -t shadowapi-guard .
docker run --rm -v "$PWD/examples:/work:ro" shadowapi-guard scan --spec /work/openapi.yaml --traffic /work/traffic.json
```

The image runs as an unprivileged user (UID 10001) and needs no network access.

## Usage

```text
shadowapi-guard scan --spec SPEC [--traffic TRAFFIC] [--format {console,json,markdown,sarif}]
                     [--output FILE] [--fail-on {info,low,medium,high}] [--disable RULE_ID]
                     [--baseline FILE] [--write-baseline FILE] [--severity RULE_ID=LEVEL]
                     [--ignore-path PATTERN] [--credential-header NAME] [--credential-query-param NAME]
                     [--config FILE | --no-config]
shadowapi-guard rules
shadowapi-guard --version
```

| Option | Meaning |
|---|---|
| `--spec` | OpenAPI 3.x or Swagger 2.0 file, YAML or JSON. Required. |
| `--traffic` | Captured requests. Without it only the static rules run (SAG003, SAG005, SAG007) and the report lists the skipped ones. |
| `--format` | `console` (default), `json`, `markdown` (a table for pull request comments and job summaries) or `sarif`. |
| `--output`, `-o` | Write the report to a file instead of stdout. |
| `--fail-on` | Lowest severity that makes the exit code `1`. Default `low`, so `info` findings never fail a build. |
| `--disable` | Skip a rule by id, e.g. `--disable SAG006`. Repeatable. |
| `--baseline` | Suppress the findings recorded in this baseline file; only new findings count. |
| `--write-baseline` | Record the current findings as the accepted baseline and exit `0`. |
| `--severity` | Change a rule's severity, e.g. `--severity SAG006=low`. Repeatable. |
| `--ignore-path` | Drop findings whose path template matches a glob, e.g. `'/internal/*'` (`*` also matches `/`). Repeatable; the reports count what was ignored. |
| `--credential-header`, `--credential-query-param` | Also count this header or query parameter as credentials, for schemes the spec does not declare. Repeatable. |
| `--config`, `--no-config` | Use this config file, or none. By default `.shadowapi-guard.yml` in the working directory is used when it exists. |

### Config file

Commit a `.shadowapi-guard.yml` so CI, the GitHub Action and local runs use the same options:

```yaml
fail_on: medium
baseline: .shadowapi-baseline.json   # relative to this file
disable: [SAG006]
severity: {SAG007: low}
credential_headers: [X-Session-Token]
credential_query_params: [sig]
ignore_paths: ["/health", "/internal/metrics/*"]
```

Flags win for single values (`--fail-on`, `--baseline`); list options from flags are added to the file's. Unknown keys are errors. See [ADR 0012](docs/adr/0012-config-file-and-tuning-options.md).

### Adopting on an existing API: baselines

The first scan of an existing API usually has findings. Record them once, commit the file, and let CI fail only on new ones:

```bash
shadowapi-guard scan --spec openapi.yaml --traffic traffic.har --write-baseline .shadowapi-baseline.json
shadowapi-guard scan --spec openapi.yaml --traffic traffic.har --baseline .shadowapi-baseline.json
```

The report says how many findings were suppressed and how many baseline entries no longer match (fixed, or changed); regenerate the file to drop those. In SARIF, baselined results are marked as suppressed. Findings are matched by their fingerprint (rule, method, path template, parameter), so more traffic to an accepted shadow endpoint does not make it new. See [ADR 0009](docs/adr/0009-baselines-for-incremental-adoption.md).

`python -m shadowapi_guard` works the same as the `shadowapi-guard` command.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Analysis ran; no finding at or above `--fail-on`. |
| `1` | Analysis ran; at least one finding at or above `--fail-on`. |
| `2` | Usage or input error: unknown flag or rule id, unreadable file, malformed spec or traffic. An unexpected internal error also exits `2`, never `1`. |

### Traffic formats

The format is detected from the content:

- a JSON array of request objects, or `{"requests": [...]}`;
- NDJSON / JSON Lines, one request object per line, read as a stream: no file size limit, 1 MiB per line (other formats are parsed whole and limited to 50 MB);
- a HAR file, as exported by browser dev tools and most proxies.

A request object needs `method` and `path` (or a full `url`). Optional: `status` (or `status_code`; an integer or numeric string), `headers` (an object, or a HAR-style list of `{name, value}`), and `authenticated` (a boolean that overrides header inspection).

A request counts as authenticated when it carries a non-empty `Authorization`, `Proxy-Authorization`, `Cookie`, `X-API-Key` or `X-Auth-Token` header, or the header or query parameter named by an `apiKey` security scheme in the spec. You can replace credential values with placeholders before analysis: only their presence matters.

Server base paths are handled: with `servers: [{url: https://api.example.com/v1}]`, a captured `/v1/users/7` matches the documented `/users/{userId}`.

## Rules

| ID | Name | Default severity | Needs `--traffic` | What it flags |
|---|---|---|---|---|
| SAG001 | `shadow-endpoint` | high | yes | A request to a path the contract does not document. Paths are grouped (`/users/41/export` and `/users/42/export` become `/users/{id}/export`). Requests answered `404`, `405` or `501` are ignored, since the server itself rejected the route. |
| SAG002 | `undocumented-method` | medium | yes | A documented path called with an undocumented method, e.g. `DELETE` next to a documented `GET`. `OPTIONS` (CORS preflight) and `HEAD` on a path with `GET` are ignored. |
| SAG003 | `unauthenticated-operation` | medium | no | An operation with no security requirement. `high` for `POST`/`PUT`/`PATCH`/`DELETE`. When the spec marks it public on purpose (`security: []`), it drops to `info` (`low` for write methods). |
| SAG004 | `auth-not-enforced` | high | yes | An operation that requires authentication answered `2xx` to a request without credentials. |
| SAG005 | `credentials-in-query` | medium | no | An `apiKey` scheme with `in: query`, or observed query parameters such as `token`, `api_key`, `access_token` or `password`. |
| SAG006 | `unobserved-operation` | info | yes | A documented operation that never appears in the capture: a possible dead (zombie) endpoint, or one the capture did not exercise. |
| SAG007 | `insecure-server-url` | low | no | A `servers` URL using plain `http://` for a host other than localhost. |

Severity scale: **high** means likely exploitable now, **medium** a likely weakness that needs human confirmation, **low** hygiene, **info** context only.

## Output formats

- **console**: the human-readable report shown above.
- **json**: a stable document (`schema_version: 1`) with `tool`, `spec`, `traffic`, `rules_run`, `rules_skipped`, `summary` (counts by severity) and `findings`. Each finding has `rule_id`, `rule`, `severity`, `method`, `path`, `message`, `location` (`file`, `line`) and `evidence` (counts, grouped example paths, status codes).
- **markdown**: a GitHub-flavoured summary and table (first 100 findings), for pull request comments and `$GITHUB_STEP_SUMMARY`.
- **sarif**: SARIF 2.1.0 with the full rule catalogue, `security-severity` scores and stable fingerprints. Results point at the operation's line in the spec, or at the `paths:` key for shadow endpoints, so code scanning can annotate the contract where the fix belongs. Run the scan from the repository root so the URI is relative; a spec outside the working directory is referenced by its absolute `file://` path.

## GitHub Actions integration

The repository is also a GitHub Action ([`action.yml`](action.yml)). It installs the CLI from the action's own revision, runs the scan and fails the step on findings at or above `fail-on`:

```yaml
name: api-contract
on: [pull_request]
permissions:
  contents: read
  security-events: write   # upload SARIF to code scanning
jobs:
  shadowapi-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # Pin to a full commit SHA (or, from v0.2.0 on, a release tag); v0.1.0 predates the action.
      - uses: Santidelacarrera/ShadowAPI_Guard@<commit-sha>
        with:
          spec: openapi.yaml
          traffic: traffic.har        # for example a HAR recorded by your e2e tests
          fail-on: high
          output: shadowapi.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with: {sarif_file: shadowapi.sarif}
```

Inputs: `spec` (required), `traffic`, `format` (`sarif` by default), `output` (`shadowapi-guard.sarif`), `fail-on` (`info`, `low`, `medium`, `high` or `never`; empty uses the config file, else `low`), `disable` (space-separated rule ids), `baseline`, `config` (default: `.shadowapi-guard.yml` when present), `summary` (`true` appends a Markdown report to the job summary) and `python-version`. The action installs only hash-locked dependencies (`requirements/action.txt`). Outputs: `exit-code` and `report`. `if: always()` uploads the report even when the scan step fails the job.

Without the action, install the CLI with `pip install "git+https://github.com/Santidelacarrera/ShadowAPI_Guard@v0.2.0"` and call `shadowapi-guard scan` directly; the exit codes are the same.

With [pre-commit](https://pre-commit.com), add the hook and give it the same arguments as the command:

```yaml
- repo: https://github.com/Santidelacarrera/ShadowAPI_Guard
  rev: v0.2.0
  hooks:
    - id: shadowapi-guard
      args: [--spec, openapi.yaml, --traffic, captures/staging.ndjson]
```

The hook runs when a spec or capture file (`.yaml`, `.yml`, `.json`, `.ndjson`, `.jsonl`, `.har`) changes.

## Verifying a release

Release artifacts carry signed [SLSA build provenance](https://slsa.dev/spec/v1.0/provenance) and a CycloneDX SBOM as GitHub artifact attestations, signed keylessly with Sigstore by the release workflow (releases after v0.1.0). To check that a wheel was built from this repository by that workflow:

```bash
gh attestation verify shadowapi_guard-X.Y.Z-py3-none-any.whl --repo Santidelacarrera/ShadowAPI_Guard
```

How the project is built, tested and secured, with measured results, is in [docs/engineering.md](docs/engineering.md); design decisions are in [docs/adr/](docs/adr/README.md).

## Development

```bash
pip install -e '.[dev]'
ruff check src tests && ruff format --check src tests
mypy
pytest --cov=shadowapi_guard
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Project layout

```text
src/shadowapi_guard/
  cli.py              argument parsing and exit codes
  engine.py           runs the enabled rules and builds the report
  rules.py            rule catalogue and checks
  matching.py         OpenAPI path templates and base paths
  parsers/            openapi.py (OpenAPI 3.x / Swagger 2.0), traffic.py (JSON, NDJSON, HAR)
  reporters/          console, json, sarif
examples/             synthetic spec and captures used by the quickstart and tests
tests/                pytest suite: examples, golden files (tests/golden/), Hypothesis properties
docs/adr/             architecture decision records
action.yml            the GitHub Action
```

The repository also contains **experimental** components that are not part of the `v0.1.0` release: an eBPF probe, a Go detector, a FastAPI control plane with multi-tenant SaaS features, an edge gateway and a dashboard. They are documented, in Spanish, in [docs/PLATFORM.md](docs/PLATFORM.md). Unlike the CLI, some of them act on live systems: the red-team scanner sends requests (only to hosts in `REDTEAM_ALLOWED_HOSTS`, read-only unless `allow_unsafe` is set) and the Go agent can run as an opt-in inline enforcement proxy.

## Limitations

- Results depend on the capture: an endpoint that was never called cannot be reported as shadow, and SAG006 cannot tell a dead endpoint from one the capture did not exercise.
- Path items that `$ref` another part of the same spec are resolved; references to other files are not fetched, so such a path counts as documented with unknown methods and SAG002 and SAG006 cannot check it. Request and response bodies are not compared with schemas.
- Matching is by path template and method. Two different backends serving the same path look the same.
- SAG004 trusts the status code in the capture: a `200` that renders a login page is still reported.

## License

[Apache License 2.0](LICENSE).
