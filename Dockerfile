# syntax=docker/dockerfile:1
# Multi-stage image for the shadowapi-guard CLI.
# Base images are pinned by digest (reproducible, tamper-evident); Dependabot proposes digest updates.
#   docker build -t shadowapi-guard .
#   docker run --rm -v "$PWD/examples:/work:ro" shadowapi-guard scan --spec /work/openapi.yaml --traffic /work/traffic.json

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
WORKDIR /src
COPY requirements/action.txt ./requirements/
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
# Build backend and runtime dependency come from a hash-locked file (ADR 0011).
RUN pip install --no-cache-dir --require-hashes -r requirements/action.txt \
 && pip wheel --no-cache-dir --no-deps --no-build-isolation --wheel-dir /dist . \
 && pip download --no-cache-dir --require-hashes --no-deps --only-binary=:all: -r requirements/action.txt --dest /deps

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime
LABEL org.opencontainers.image.title="shadowapi-guard" \
      org.opencontainers.image.description="Passive detection of shadow and unauthenticated API endpoints" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/Santidelacarrera/ShadowAPI_Guard"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY --from=build /dist/*.whl /deps/*.whl /tmp/wheels/
RUN pip install --no-cache-dir --no-index --no-deps /tmp/wheels/*.whl && rm -rf /tmp/wheels \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin guard
# The CLI only reads input files and writes reports; it needs no privileges or network.
USER 10001
WORKDIR /work
ENTRYPOINT ["shadowapi-guard"]
CMD ["--help"]
