# Contributing

Thanks for helping improve ShadowAPI Guard. This guide covers the `shadowapi-guard` CLI under `src/shadowapi_guard/`. The experimental components each document their own tooling in [docs/PLATFORM.md](docs/PLATFORM.md).

## Setup

```bash
git clone https://github.com/Santidelacarrera/ShadowAPI_Guard.git
cd ShadowAPI_Guard
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
```

## Before opening a pull request

Run the same checks as CI (`.github/workflows/ci.yml`, job `cli`):

```bash
ruff check src tests
ruff format --check src tests   # `ruff format src tests` fixes formatting
mypy                             # strict mode, configured in pyproject.toml
pytest --cov=shadowapi_guard --cov-fail-under=90
```

CI runs them on Python 3.10, 3.11, 3.12 and 3.13, and also builds the Docker image.

## Guidelines

- **Stay passive.** The CLI must never send network requests. A feature that needs active probing belongs in a separate, explicit, opt-in command, and needs discussion in an issue first.
- **Never leak secrets.** Reports may contain methods, path templates, counts and status codes. They must never contain header values, query values or request bodies. `tests/test_cli.py::test_secrets_never_reach_reports` guards this; extend it when you add output.
- **Synthetic data only.** Fixtures and examples must use invented hosts (`example.com`), placeholder credentials such as `<redacted>`, and no real personal data, customer names or captures from real systems.
- **Exit codes are a public contract**: `0` clean, `1` findings at or above `--fail-on`, `2` usage or input error. Malformed input must raise `InputError` (exit `2`), never a traceback.
- **New rules** need: an entry in `RULES` in `rules.py` with a rationale explaining *why* it matters, a check function, tests for positive and negative cases, a row in the README rules table and a CHANGELOG entry. Rule ids are never reused.
- Keep comments for the *why* (thresholds, exceptions, trade-offs), not for restating the code.

## Commits and pull requests

- One logical change per pull request, with tests.
- Describe the user-visible effect in the PR, and add it under `Unreleased` in [CHANGELOG.md](CHANGELOG.md).
- By contributing you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).

## Releasing (maintainers)

1. Move the `Unreleased` entries in `CHANGELOG.md` under a new version heading and bump `__version__` in `src/shadowapi_guard/__init__.py` (the only place the version lives).
2. Merge to the default branch, then tag and push: `git tag -a vX.Y.Z -m "shadowapi-guard vX.Y.Z" && git push origin vX.Y.Z`.
3. `.github/workflows/release.yml` verifies the tag, builds the package and creates the GitHub release. It publishes to PyPI only when the `PYPI_PUBLISH` repository variable is `true`.

## Reporting bugs and security issues

Open a GitHub issue for bugs, with a minimal synthetic spec and capture that reproduce them. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
