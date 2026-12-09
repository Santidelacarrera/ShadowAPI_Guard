# 7. Keyless signed releases and pinned build inputs

Date: 2026-12-09 · Status: Accepted

## Context

Users of a security tool need to check that the wheel they install was built from this repository by its release workflow, and that the workflow itself was not altered through a mutable dependency (a moved action tag or a replaced base image). Long-lived signing keys would have to be stored, rotated and protected by a single maintainer.

## Decision

- Every third-party GitHub Action is pinned to a full commit SHA, with the version in a comment; Docker base images are pinned by digest. Dependabot proposes updates to both.
- The release workflow signs SLSA build provenance for the wheel and sdist, and a CycloneDX SBOM of the installed wheel, as GitHub artifact attestations. They are signed keylessly with Sigstore through the workflow's OIDC identity: no key is stored anywhere.
- PyPI publishing uses trusted publishing (OIDC), which also uploads PEP 740 attestations. No PyPI token exists.
- OpenSSF Scorecard runs weekly and on every push to `main`, and its results are published.

## Consequences

- Anyone can verify an artifact with `gh attestation verify <file> --repo Santidelacarrera/ShadowAPI_Guard`.
- Workflow jobs need `id-token: write` and `attestations: write` only where they sign.
- `pip install` steps in CI are not hash-pinned yet; Scorecard reports this under Pinned-Dependencies. Hash-locking the dev tooling is the next step if that score matters.
