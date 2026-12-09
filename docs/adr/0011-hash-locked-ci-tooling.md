# 11. Hash-locked tooling for CI, the Action and the image

Date: 2026-12-09 · Status: Accepted

## Context

ADR 0007 pinned actions by SHA and the base image by digest but left `pip install` unpinned: every CI run, release build, Action run and image build downloaded whatever versions PyPI served at that moment, including the build backend. That is the gap OpenSSF Scorecard reports under Pinned-Dependencies, and it means a compromised release of any tool would run in the release job.

## Decision

- `requirements/*.in` list what each context needs; `uv pip compile --universal --generate-hashes` produces `requirements/*.txt` with exact versions and SHA-256 hashes for every supported Python (3.10 to 3.15):
  - `ci.txt`: lint, type-check, test and build tooling;
  - `tools.txt`: `ci.txt` plus Bandit, the CycloneDX generator and mutmut, for the security, release and mutation jobs;
  - `action.txt`: PyYAML and setuptools, all the Action and the Docker image need.
- Every install of these uses `--require-hashes`; the package itself is installed with `--no-deps --no-build-isolation`, so the build backend also comes from the lock file. The release builds with `python -m build --no-isolation`.
- Dependabot updates the lock files weekly, as one grouped pull request.

## Consequences

- CI, the release, the Action and the image install byte-for-byte reviewed files.
- Changing a tool version means editing a `.in` file and re-running the compile commands listed at the top of `requirements/ci.in`.
- The experimental components' jobs still install unpinned dependencies; they are outside the release (docs/PLATFORM.md).
