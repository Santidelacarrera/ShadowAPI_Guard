# syntax=docker/dockerfile:1
# Multi-stage image for the shadowapi-guard CLI.
#   docker build -t shadowapi-guard .
#   docker run --rm -v "$PWD/examples:/work:ro" shadowapi-guard scan --spec /work/openapi.yaml --traffic /work/traffic.json

FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir build \
 && python -m build --wheel --outdir /dist

FROM python:3.12-slim AS runtime
LABEL org.opencontainers.image.title="shadowapi-guard" \
      org.opencontainers.image.description="Passive detection of shadow and unauthenticated API endpoints" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/Santidelacarrera/ShadowAPI_Guard"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin guard
# The CLI only reads input files and writes reports; it needs no privileges or network.
USER 10001
WORKDIR /work
ENTRYPOINT ["shadowapi-guard"]
CMD ["--help"]
